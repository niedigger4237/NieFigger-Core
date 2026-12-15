package masque

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
)

type nfLifeDevice struct {
	Device
	done chan struct{}
	once sync.Once
	starts atomic.Int32
	closes atomic.Int32
}
func (d *nfLifeDevice) Start() error {d.starts.Add(1);return nil}
func (d *nfLifeDevice) Read(_ [][]byte,_ []int,_ int)(int,error){<-d.done;return 0,net.ErrClosed}
func (d *nfLifeDevice) Close()error{d.once.Do(func(){d.closes.Add(1);close(d.done)});return nil}

type nfLifeConn struct{
	done chan struct{}
	fail chan struct{}
	once sync.Once
	closes atomic.Int32
}
func(c *nfLifeConn)ReadPacket()([]byte,error){
	select{case <-c.done:return nil,net.ErrClosed;case <-c.fail:return nil,io.EOF}
}
func(c *nfLifeConn)WritePacket([]byte)([]byte,error){<-c.done;return nil,net.ErrClosed}
func(c *nfLifeConn)Close()error{c.once.Do(func(){c.closes.Add(1);close(c.done)});return nil}

func nfLifeTunnel(t *testing.T,connect tunnelConnectFunc)(*Tunnel,*nfLifeDevice){
	ctx,cancel:=context.WithCancel(t.Context())
	d:=&nfLifeDevice{done:make(chan struct{})}
	e:=&Tunnel{ctx:ctx,cancel:cancel,logger:log.NewNOPFactory().Logger(),device:d,
		options:TunnelOptions{ReconnectDelay:time.Millisecond,HandshakeTimeout:time.Second},connect:connect}
	t.Cleanup(func(){_ = e.Close()})
	return e,d
}

func nfWait(t *testing.T,ch <-chan struct{}){
	t.Helper()
	select{case <-ch:case <-time.After(3*time.Second):t.Fatal("timed out waiting for MASQUE lifecycle")}
}

func TestNFMasqueCloseCancelsHandshake(t *testing.T){
	entered:=make(chan struct{})
	exited:=make(chan struct{})
	e,d:=nfLifeTunnel(t,func(ctx context.Context)(io.Closer,IpConn,*http.Response,error){
		close(entered)
		<-ctx.Done()
		close(exited)
		return nil,nil,nil,ctx.Err()
	})
	if err:=e.Start(true);err!=nil{t.Fatal(err)}
	if err:=e.Start(true);err!=nil{t.Fatal(err)}
	nfWait(t,entered)
	done:=make(chan struct{})
	go func(){_ = e.Close();close(done)}()
	nfWait(t,done);nfWait(t,exited)
	if d.starts.Load()!=1||d.closes.Load()!=1{t.Fatal("duplicate start or close")}
	if !errors.Is(e.Start(true),net.ErrClosed){t.Fatal("restart after close allowed")}
}

func TestNFMasqueReconnectAndRejectStaleFailure(t *testing.T){
	first:=&nfLifeConn{done:make(chan struct{}),fail:make(chan struct{})}
	second:=&nfLifeConn{done:make(chan struct{}),fail:make(chan struct{})}
	firstDial:=make(chan struct{})
	secondDial:=make(chan struct{})
	var attempts atomic.Int32
	e,_:=nfLifeTunnel(t,func(ctx context.Context)(io.Closer,IpConn,*http.Response,error){
		switch attempts.Add(1){
		case 1:close(firstDial);return closerFunc(first.Close),first,&http.Response{StatusCode:200},nil
		case 2:close(secondDial);return closerFunc(second.Close),second,&http.Response{StatusCode:200},nil
		default:return nil,nil,nil,errors.New("unexpected third attempt")
		}
	})
	if err:=e.Start(true);err!=nil{t.Fatal(err)}
	nfWait(t,firstDial)
	s1,err:=e.getSession();if err!=nil{t.Fatal(err)}
	start:=time.Now()
	close(first.fail)
	nfWait(t,secondDial)
	if time.Since(start)<200*time.Millisecond{t.Fatal("reconnect spun without backoff")}
	s2,err:=e.getSession();if err!=nil{t.Fatal(err)}
	if s1==s2||s2.conn!=second{t.Fatal("wrong replacement")}
	e.invalidate(s1,io.EOF)
	if s,err:=e.getSession();err!=nil||s!=s2{t.Fatal("stale failure closed replacement",err)}
	var wg sync.WaitGroup
	for i:=0;i<5;i++{wg.Add(1);go func(){defer wg.Done();_ = e.Close()}()}
	done:=make(chan struct{})
	go func(){wg.Wait();close(done)}()
	nfWait(t,done)
	if first.closes.Load()!=1||second.closes.Load()!=1||attempts.Load()!=2{t.Fatal("incorrect session ownership")}
}

func TestNFMasqueCloseInterruptsRetryDelay(t *testing.T){
	attempted:=make(chan struct{})
	var attempts atomic.Int32
	e,_:=nfLifeTunnel(t,func(ctx context.Context)(io.Closer,IpConn,*http.Response,error){
		if attempts.Add(1)==1{close(attempted)}
		return nil,nil,&http.Response{StatusCode:403},nil
	})
	e.options.ReconnectDelay=time.Minute
	if err:=e.Start(true);err!=nil{t.Fatal(err)}
	nfWait(t,attempted)
	done:=make(chan struct{})
	go func(){_ = e.Close();close(done)}()
	nfWait(t,done)
	if attempts.Load()!=1{t.Fatal("retry continued after close")}
}

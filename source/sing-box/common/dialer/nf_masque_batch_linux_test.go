//go:build linux

package dialer

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

func TestNFMasqueBatchReads(t *testing.T) {
	for _, network:=range []string{"udp4","udp6"} {
		t.Run(network,func(t *testing.T){
			host:="127.0.0.1"
			if network=="udp6" { host="::1" }
			peer,err:=net.ListenUDP(network,&net.UDPAddr{IP:net.ParseIP(host)})
			if err!=nil { if network=="udp6" {t.Skip(err)};t.Fatal(err) }
			defer peer.Close()
			udp,err:=net.DialUDP(network,nil,peer.LocalAddr().(*net.UDPAddr))
			if err!=nil {t.Fatal(err)}
			defer udp.Close()
			raw,err:=udp.SyscallConn()
			if err!=nil {t.Fatal(err)}
			conn:=&udpConn{Conn:udp,rawConn:raw}
			var counted int64
			outer:=bufio.NewCounterConn(conn,[]N.CountFunc{func(n int64){counted+=n}},nil)
			reader,_:=N.UnwrapCountReader(outer,nil)
			enable,ok:=reader.(interface{EnableMasqueBatchReads() bool})
			if !ok || !enable.EnableMasqueBatchReads() {t.Fatal("native socket not found through counter")}
			_ = outer.SetReadDeadline(time.Now().Add(5*time.Second))
			for i:=0;i<40;i++ {
				data:=bytes.Repeat([]byte{byte(i)},20+i)
				if _,err:=peer.WriteToUDP(data,udp.LocalAddr().(*net.UDPAddr));err!=nil {t.Fatal(err)}
			}
			buf:=make([]byte,1452)
			var total int64
			for i:=0;i<40;i++ {
				n,err:=outer.Read(buf)
				want:=bytes.Repeat([]byte{byte(i)},20+i)
				if err!=nil || !bytes.Equal(buf[:n],want){t.Fatalf("datagram %d: n=%d err=%v",i,n,err)}
				total+=int64(n)
			}
			if counted!=total {t.Fatalf("counter=%d total=%d",counted,total)}
			for _,data:=range [][]byte{bytes.Repeat([]byte{1},3000),{2,3,4}} {
				if _,err:=peer.WriteToUDP(data,udp.LocalAddr().(*net.UDPAddr));err!=nil {t.Fatal(err)}
			}
			n,err:=outer.Read(buf)
			if err!=nil || n!=len(buf) {t.Fatalf("truncate n=%d err=%v",n,err)}
			n,err=outer.Read(buf)
			if err!=nil || !bytes.Equal(buf[:n],[]byte{2,3,4}) {t.Fatal("next datagram damaged")}
			_ = outer.SetReadDeadline(time.Now().Add(20*time.Millisecond))
			_,err=outer.Read(buf)
			var netErr net.Error
			if !errors.As(err,&netErr)||!netErr.Timeout(){t.Fatalf("deadline: %v",err)}
			_ = outer.SetReadDeadline(time.Time{})
			done:=make(chan error,1)
			go func(){_,err:=outer.Read(buf);done<-err}()
			_ = outer.Close()
			select {case err:=<-done:if err==nil{t.Fatal("close did not interrupt read")};case <-time.After(time.Second):t.Fatal("blocked after close")}
		})
	}
}

package masque

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
)

func TestNFMasqueAutoHTTP2Policy(t *testing.T) {
	for _, tc := range []struct{
		name string
		rsp *http.Response
		err error
		want bool
	}{
		{"timeout",nil,context.DeadlineExceeded,true},
		{"refused",nil,&net.OpError{Op:"dial",Err:syscall.ECONNREFUSED},true},
		{"unreachable",nil,syscall.ENETUNREACH,true},
		{"canceled",nil,context.Canceled,false},
		{"pin",nil,x509.CertificateInvalidError{Reason:x509.Expired},false},
		{"ambiguous",nil,io.EOF,false},
		{"auth",&http.Response{StatusCode:403},context.DeadlineExceeded,false},
		{"accepted",&http.Response{StatusCode:200},context.DeadlineExceeded,false},
	}{
		t.Run(tc.name,func(t *testing.T){
			if got:=isHTTP2FallbackEligible(tc.rsp,tc.err);got!=tc.want{t.Fatalf("fallback=%v want %v",got,tc.want)}
		})
	}
}

func TestNFMasqueAutoHTTP2StickyAndTimeout(t *testing.T){
	var h3,h2 atomic.Int32
	a:=autoHTTP2Connector{timeout:30*time.Millisecond,logger:log.NewNOPFactory().Logger(),
		h3:func(ctx context.Context)(io.Closer,IpConn,*http.Response,error){
			h3.Add(1);<-ctx.Done();return nil,nil,nil,ctx.Err()
		},
		h2:func(ctx context.Context)(io.Closer,IpConn,*http.Response,error){
			h2.Add(1)
			if ctx.Err()!=nil{return nil,nil,nil,ctx.Err()}
			c:=&nfLifeConn{done:make(chan struct{}),fail:make(chan struct{})}
			return closerFunc(c.Close),c,&http.Response{StatusCode:200},nil
		},
	}
	for i:=0;i<2;i++{
		closer,conn,_,err:=a.connect(t.Context())
		if err!=nil{t.Fatal(err)}
		_ = closer.Close();_ = conn.Close()
	}
	if h3.Load()!=1||h2.Load()!=2||!a.preferH2{t.Fatal("fallback not sticky")}
}

func TestNFMasqueAutoHTTP2NoDowngradeOnRejection(t *testing.T){
	for _, tc:=range []struct{rsp *http.Response;err error}{
		{&http.Response{StatusCode:403},errors.New("rejected")},
		{nil,x509.CertificateInvalidError{Reason:x509.Expired}},
		{nil,context.Canceled},
	}{
		a:=autoHTTP2Connector{timeout:time.Second,logger:log.NewNOPFactory().Logger(),
			h3:func(context.Context)(io.Closer,IpConn,*http.Response,error){return nil,nil,tc.rsp,tc.err},
			h2:func(context.Context)(io.Closer,IpConn,*http.Response,error){t.Error("unexpected fallback");return nil,nil,nil,errors.New("unexpected fallback")},
		}
		if _,_,_,err:=a.connect(t.Context());err==nil||a.preferH2{t.Fatal("invalid primary accepted")}
	}
}

func TestNFMasqueAutoReportsBothFailures(t *testing.T) {
	h2Err := errors.New("h2 setup failed")
	a := autoHTTP2Connector{timeout: time.Second, logger: log.NewNOPFactory().Logger(),
		h3: func(context.Context)(io.Closer,IpConn,*http.Response,error){return nil,nil,nil,context.DeadlineExceeded},
		h2: func(context.Context)(io.Closer,IpConn,*http.Response,error){return nil,nil,nil,h2Err},
	}
	_,_,_,err := a.connect(t.Context())
	if !errors.Is(err,context.DeadlineExceeded) || !errors.Is(err,h2Err) { t.Fatalf("missing transport failure: %v",err) }
}

func TestNFMasqueAutoH3TimeoutDefaultAndOverride(t *testing.T) {
	if got := autoH3Timeout(0); got != 3*time.Second {
		t.Fatalf("default H3 budget = %v", got)
	}
	if got := autoH3Timeout(7*time.Second); got != 7*time.Second {
		t.Fatalf("explicit H3 budget = %v", got)
	}
}

func TestNFMasqueAutoIndependentTransportBudgets(t *testing.T) {
	a := autoHTTP2Connector{timeout: time.Second, h3Timeout: 15*time.Millisecond, logger: log.NewNOPFactory().Logger(),
		h3: func(ctx context.Context)(io.Closer,IpConn,*http.Response,error){
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > 15*time.Millisecond { t.Error("wrong H3 deadline") }
			<-ctx.Done()
			return nil,nil,nil,ctx.Err()
		},
		h2: func(ctx context.Context)(io.Closer,IpConn,*http.Response,error){
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) < 500*time.Millisecond { t.Error("H2 did not receive its own budget") }
			c:= &nfLifeConn{done:make(chan struct{}),fail:make(chan struct{})}
			return closerFunc(c.Close),c,&http.Response{StatusCode:200},nil
		},
	}
	closer,conn,_,err:=a.connect(t.Context())
	if err!=nil{t.Fatal(err)}
	_ = closer.Close(); _ = conn.Close()
	if !a.preferH2 { t.Fatal("H2 not selected") }
}

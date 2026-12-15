package include

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

func TestNFWindowsDNSBoxOptIn(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP:net.IPv4(127,0,0,1)})
	if err != nil { t.Fatal(err) }
	defer listener.Close()
	var requests atomic.Int32
	ready := make(chan struct{})
	server := &mDNS.Server{
		PacketConn:listener,
		NotifyStartedFunc:func(){close(ready)},
		Handler:mDNS.HandlerFunc(func(w mDNS.ResponseWriter,q *mDNS.Msg){
			requests.Add(1)
			reply := new(mDNS.Msg)
			reply.SetReply(q)
			reply.Answer = []mDNS.RR{&mDNS.A{Hdr:mDNS.RR_Header{Name:q.Question[0].Name,Rrtype:mDNS.TypeA,Class:mDNS.ClassINET,Ttl:600},A:net.IPv4(192,0,2,42)}}
			_ = w.WriteMsg(reply)
		}),
	}
	done := make(chan error,1)
	go func(){done <- server.ActivateAndServe()}()
	select {
	case <-ready:
	case err := <-done: t.Fatal(err)
	case <-time.After(5*time.Second):t.Fatal("fixture startup timeout")
	}
	defer func(){
		ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
		defer cancel()
		if err:=server.ShutdownContext(ctx);err!=nil{t.Error(err)}
	}()
	path:=filepath.Join(t.TempDir(),"nf-windows-dns-cache-v1","cache.db")
	config:=func(path string) string {
		return fmt.Sprintf("{\"log\":{\"disabled\":true},\"dns\":{\"servers\":[{\"type\":\"udp\",\"tag\":\"fixture\",\"server\":\"127.0.0.1\",\"server_port\":%d,\"detour\":\"local\"}],\"final\":\"fixture\",\"nf_windows_persistent_dns\":true},\"outbounds\":[{\"type\":\"direct\",\"tag\":\"local\",\"inet4_bind_address\":\"127.0.0.1\"}],\"experimental\":{\"cache_file\":{\"enabled\":true,\"path\":%q,\"cache_id\":\"box\",\"store_dns\":true}}}",listener.LocalAddr().(*net.UDPAddr).Port,path)
	}
	create:=func(raw string)(context.Context,*box.Box,error){
		ctx:=service.ContextWithDefaultRegistry(Context(t.Context()))
		var opts option.Options
		if err:=json.UnmarshalContext(ctx,[]byte(raw),&opts);err!=nil{return ctx,nil,err}
		instance,err:=box.New(box.Options{Context:ctx,Options:opts})
		return ctx,instance,err
	}
	t.Run("incompatible",func(t *testing.T){
		raw:=config(path)
		for _,bad:=range []string{
			strings.Replace(raw,"\"127.0.0.1\"","\"1.1.1.1\"",1),
			strings.Replace(raw,"\"nf_windows_persistent_dns\":true","\"nf_windows_persistent_dns\":true,\"nf_root_persistent_dns\":true",1),
			strings.Replace(raw,"\"store_dns\":true","\"store_dns\":true,\"store_fakeip\":true",1),
			config(filepath.Join(t.TempDir(),"cache.db")),
		}{
			_,instance,err:=create(bad)
			if err==nil{_ = instance.Close();t.Fatal("incompatible configuration admitted")}
		}
	})
	exercise:=func(ctx context.Context,wantDisk bool) {
		t.Helper()
		router:=service.FromContext[adapter.DNSRouter](ctx)
		store:=service.FromContext[adapter.CacheFile](ctx)
		if router==nil||store==nil||store.StoreDNS()!=wantDisk{t.Fatal("unexpected router or disk service state")}
		query:=new(mDNS.Msg)
		query.SetQuestion("box.nf-cache.invalid.",mDNS.TypeA)
		response,err:=router.Exchange(ctx,query,adapter.DNSQueryOptions{})
		if err!=nil||response==nil||len(response.Answer)!=1{t.Fatalf("DNS failed: %v %v",response,err)}
	}
	t.Run("missing-fallback",func(t *testing.T){
		ctx,instance,err:=create(config(path))
		if err!=nil{t.Fatal(err)}
		defer instance.Close()
		if err:=instance.Start();err!=nil{t.Fatal(err)}
		exercise(ctx,false)
		if _,err:=os.Stat(path);!os.IsNotExist(err){t.Fatal("runtime created missing DB")}
	})
	if err:=cachefile.PrepareWindowsDNSStorage(path);err!=nil{t.Fatal(err)}
	t.Run("native-box-lifecycle",func(t *testing.T){
		ctx,instance,err:=create(config(path))
		if err!=nil{t.Fatal(err)}
		defer instance.Close()
		if err:=instance.Start();err!=nil{t.Fatal(err)}
		exercise(ctx,true)
		if err:=instance.Close();err!=nil{t.Fatal(err)}
		info,err:=os.Stat(path)
		if err!=nil||info.Size()==0{t.Fatalf("prepared DB not initialized: %v",err)}
		t.Log("PASS native Box Windows DNS opt-in and lifecycle")
	})
	t.Run("reserved-path-not-legacy",func(t *testing.T){
		before,err:=os.ReadFile(path)
		if err!=nil{t.Fatal(err)}
		raw:=strings.Replace(config(path),"\"nf_windows_persistent_dns\":true","\"nf_windows_persistent_dns\":false",1)
		_,instance,err:=create(raw)
		if err==nil{
			err=instance.Start()
			_ = instance.Close()
		}
		if err==nil{t.Fatal("ordinary cache opened reserved path")}
		after,err:=os.ReadFile(path)
		if err!=nil||!bytes.Equal(before,after){t.Fatalf("ordinary cache modified reserved DB: %v",err)}
	})
	if requests.Load()<2{t.Fatal("fixture did not receive DNS exchanges")}
}

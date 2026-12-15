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
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

func TestNFWindowsDNSBoxOptIn(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP:net.IPv4(127,0,0,1)})
	if err != nil { t.Fatal(err) }
	defer listener.Close()
	var requests atomic.Int32
	var answerOctet atomic.Uint32
	answerOctet.Store(42)
	ready := make(chan struct{})
	server := &mDNS.Server{
		PacketConn:listener,
		NotifyStartedFunc:func(){close(ready)},
		Handler:mDNS.HandlerFunc(func(w mDNS.ResponseWriter,q *mDNS.Msg){
			requests.Add(1)
			reply := new(mDNS.Msg)
			reply.SetReply(q)
			reply.Answer = []mDNS.RR{&mDNS.A{Hdr:mDNS.RR_Header{Name:q.Question[0].Name,Rrtype:mDNS.TypeA,Class:mDNS.ClassINET,Ttl:600},A:net.IPv4(192,0,2,byte(answerOctet.Load()))}}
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
	// Require a positive native observer identity. Unknown identity is
	// safe, but must not make the positive L1/L2 regression pass.
	waitScope := func(t *testing.T, ctx context.Context) (adapter.PersistentDNSNetworkContext, string) {
		t.Helper()
		provider := service.FromContext[adapter.PersistentDNSNetworkContext](ctx)
		if provider == nil {
			t.Fatal("Windows combined scope provider missing")
		}
		deadline := time.Now().Add(8*time.Second)
		for {
			g, f := provider()
			if g != 0 && len(f) == 64 {
				return provider, f
			}
			if time.Now().After(deadline) {
				// Read the same native underlay immediately on failure. Keep
				// the positive test mandatory even if the diagnostic succeeds.
				v4, v6, err := tun.NFReadWindowsDNSUnderlay(nil)
				t.Logf("native underlay diagnostic: IPv4=%t IPv6=%t err=%v", v4 != nil, v6 != nil, err)
				t.Fatal("native combined scope unavailable; positive cache regression not established")
			}
			time.Sleep(20*time.Millisecond)
		}
	}
	expect := func(t *testing.T, ctx context.Context, provider adapter.PersistentDNSNetworkContext, scope string, name string, answer byte, upstream int32) {
		t.Helper()
		before := requests.Load()
		g, f := provider()
		if g == 0 || f != scope {
			t.Fatal("physical/config scope changed before DNS regression")
		}
		router := service.FromContext[adapter.DNSRouter](ctx)
		if router == nil {
			t.Fatal("DNS router unavailable")
		}
		query := new(mDNS.Msg)
		query.SetQuestion(name, mDNS.TypeA)
		queryCtx, cancel := context.WithTimeout(ctx,5*time.Second)
		defer cancel()
		reply, err := router.Exchange(queryCtx,query,adapter.DNSQueryOptions{})
		if err != nil || reply == nil || reply.Rcode != mDNS.RcodeSuccess || len(reply.Answer) != 1 {
			t.Fatalf("DNS exchange failed: %v %v",reply,err)
		}
		record, ok := reply.Answer[0].(*mDNS.A)
		if !ok || record.Hdr.Name != name || !record.A.Equal(net.IPv4(192,0,2,answer)) ||
			record.Hdr.Ttl == 0 || record.Hdr.Ttl > 600 {
			t.Fatalf("unexpected DNS response: %v",reply)
		}
		if nextG,nextF := provider(); nextG != g || nextF != f {
			t.Fatal("network changed during positive DNS cache regression")
		}
		if delta := requests.Load()-before; delta != upstream {
			t.Fatalf("upstream DNS count: got %d want %d",delta,upstream)
		}
	}
	t.Run("missing-fallback",func(t *testing.T){
		ctx,instance,err:=create(config(path))
		if err!=nil{t.Fatal(err)}
		defer instance.Close()
		if err:=instance.Start();err!=nil{t.Fatal(err)}
		exercise(ctx,false)
		provider, scope := waitScope(t,ctx)
		const name = "ram-only.nf-cache.invalid."
		answerOctet.Store(46)
		expect(t,ctx,provider,scope,name,46,1)
		answerOctet.Store(47)
		expect(t,ctx,provider,scope,name,46,0)
		answerOctet.Store(42)
		if _,err:=os.Stat(path);!os.IsNotExist(err){t.Fatal("runtime created missing DB")}
		t.Log("PASS native Box L1 RAM hit with missing persistent storage and zero repeated upstream requests")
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
	t.Run("native-L1-L2-restart-and-clear",func(t *testing.T){
		const name = "persistent.nf-cache.invalid."
		var firstScope string
		run := func(raw string, exercise func(context.Context,adapter.PersistentDNSNetworkContext,string)){
			t.Helper()
			ctx,instance,err:=create(raw)
			if err!=nil{t.Fatal(err)}
			defer func(){if err:=instance.Close();err!=nil{t.Error(err)}}()
			if err:=instance.Start();err!=nil{t.Fatal(err)}
			if store:=service.FromContext[adapter.CacheFile](ctx);store==nil||!store.StoreDNS(){
				t.Fatal("prepared persistent store unavailable")
			}
			provider,scope:=waitScope(t,ctx)
			exercise(ctx,provider,scope)
		}
		raw:=config(path)
		answerOctet.Store(51)
		run(raw,func(ctx context.Context,provider adapter.PersistentDNSNetworkContext,scope string){
			firstScope=scope
			expect(t,ctx,provider,scope,name,51,1)
			answerOctet.Store(52)
			expect(t,ctx,provider,scope,name,51,0)
			t.Log("PASS cold native DNS query and warm in-process cache hit")
		})
		run(raw,func(ctx context.Context,provider adapter.PersistentDNSNetworkContext,scope string){
			if scope!=firstScope{t.Fatal("unchanged native network/config produced different disk scope")}
			expect(t,ctx,provider,scope,name,51,0)
			t.Log("PASS native Box restart L2 disk hit with zero upstream requests")
		})
		// Changing an effective parsed configuration field must generate a
		// different scope even while sharing the same private file/cache ID.
		changed:=strings.Replace(raw,"\"final\":\"fixture\"","\"final\":\"fixture\",\"cache_capacity\":2048",1)
		if changed==raw{t.Fatal("configuration fixture mutation failed")}
		run(changed,func(ctx context.Context,provider adapter.PersistentDNSNetworkContext,scope string){
			if scope==firstScope{t.Fatal("changed configuration retained disk scope")}
			expect(t,ctx,provider,scope,name,52,1)
			t.Log("PASS changed effective config misses previous persistent namespace")
		})
		run(raw,func(ctx context.Context,provider adapter.PersistentDNSNetworkContext,scope string){
			if scope!=firstScope{t.Fatal("original scope not restored")}
			expect(t,ctx,provider,scope,name,51,0)
			router:=service.FromContext[adapter.DNSRouter](ctx)
			router.ClearCache()
			answerOctet.Store(53)
			expect(t,ctx,provider,scope,name,53,1)
			t.Log("PASS cache clear forces new native upstream query")
		})
		run(raw,func(ctx context.Context,provider adapter.PersistentDNSNetworkContext,scope string){
			if scope!=firstScope{t.Fatal("unchanged scope not restored after clear")}
			expect(t,ctx,provider,scope,name,53,0)
			t.Log("PASS cleared and refreshed record persists across native Box restart")
		})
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

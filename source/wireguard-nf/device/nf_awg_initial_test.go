package device

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestNFAWGInitialBuffer(t *testing.T) {
	d:=new(Device)
	if b,err:=d.nfAWGInitialBuffer();b!=nil||err!=nil {t.Fatal("legacy path changed")}
	var n atomic.Uint32
	d.SetNieFiggerAWGInitialGenerator(func()([]byte,error){return []byte{byte(n.Add(1)),2,3},nil})
	a,err:=d.nfAWGInitialBuffer()
	if err!=nil {t.Fatal(err)}
	b,err:=d.nfAWGInitialBuffer()
	if err!=nil {t.Fatal(err)}
	if len(a)!=MessageEncapsulatingTransportSize+3||bytes.Equal(a,b)||!bytes.Equal(a[MessageEncapsulatingTransportSize:],[]byte{1,2,3}) {t.Fatal("framing or fresh generation")}
	d.SetNieFiggerAWGInitialGenerator(nil)
	if b,err:=d.nfAWGInitialBuffer();b!=nil||err!=nil {t.Fatal("legacy restoration")}
}

func TestNFAWGInitialFailure(t *testing.T) {
	d:=new(Device)
	for _,fn:=range []func()([]byte,error){
		func()([]byte,error){return nil,errors.New("secret-fixture")},
		func()([]byte,error){return nil,nil},
		func()([]byte,error){return make([]byte,1251),nil},
	} {
		d.SetNieFiggerAWGInitialGenerator(fn)
		b,err:=d.nfAWGInitialBuffer()
		if b!=nil||err==nil||strings.Contains(err.Error(),"secret-fixture"){t.Fatal("failure leaked or accepted")}
	}
}

func TestNFAWGInitialConcurrent(t *testing.T) {
	d:=new(Device)
	var n atomic.Uint32
	d.SetNieFiggerAWGInitialGenerator(func()([]byte,error){n.Add(1);return make([]byte,1200),nil})
	var wg sync.WaitGroup
	for i:=0;i<32;i++{
		wg.Add(1)
		go func(){defer wg.Done();if b,e:=d.nfAWGInitialBuffer();e!=nil||len(b)!=1200+MessageEncapsulatingTransportSize {t.Error("concurrent generate failed")}}()
	}
	wg.Wait()
	if n.Load()!=32 {t.Fatal("generation reused")}
}

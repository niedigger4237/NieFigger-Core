// Run from source/sing-box against each read-only source export. No services start.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

type registry interface {
	CreateOptions(string) (any, bool)
	OptionTypes() []string
}

func main() {
	ctx := include.Context(context.Background())
	fmt.Println("group,name,options,result")
	record := func(group, name string, create func(string) (any, bool)) {
		obj, ok := create(name)
		if !ok {
			panic(group + "/" + name)
		}
		status := "empty"
		if obj != nil {
			data, err := json.MarshalContext(ctx, obj)
			if err != nil {
				status = "required-fields"
			} else {
				status = fmt.Sprintf("%x", sha256.Sum256(data))
				out, _ := create(name)
				if err := json.UnmarshalContext(ctx, data, out); err != nil {
					status = "requires-values"
				} else if data2, err := json.MarshalContext(ctx, out); err != nil || !bytes.Equal(data, data2) {
					status = "noncanonical"
				}
			}
		}
		fmt.Printf("%s,%s,%T,%s\n", group, name, obj, status)
	}
	for _, reg := range []struct {
		group string
		r     registry
	}{
		{"in", include.InboundRegistry()}, {"out", include.OutboundRegistry()},
		{"endpoint", include.EndpointRegistry()}, {"dns", include.DNSTransportRegistry()},
		{"service", include.ServiceRegistry()}, {"certificate", include.CertificateProviderRegistry()},
	} {
		for _, name := range reg.r.OptionTypes() {
			record(reg.group, name, reg.r.CreateOptions)
		}
	}
	providers := include.ProviderRegistry()
	for _, name := range []string{"inline", "local", "remote"} {
		record("provider", name, providers.CreateOptions)
	}

	for _, example := range []struct{ name, config string }{
		{"minimal", `{}`},
		{"chain", `{"outbounds":[{"type":"socks","tag":"a","server":"127.0.0.1","server_port":1080},{"type":"http","tag":"b","server":"127.0.0.1","server_port":8888,"detour":"a"}],"route":{"final":"b"}}`},
		{"groups", `{"outbounds":[{"type":"direct","tag":"a"},{"type":"selector","tag":"s","outbounds":["a"]},{"type":"urltest","tag":"u","outbounds":["a"],"tolerance":70}]}`},
		{"route", `{"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":12345}],"outbounds":[{"type":"direct","tag":"fallback"}],"route":{"rules":[{"domain_suffix":[".test"],"action":"reject"},{"ip_cidr":["127.0.0.0/8"],"outbound":"fallback"}],"final":"fallback"}}`},
		{"hosts", `{"dns":{"servers":[{"type":"hosts","tag":"h","predefined":{"a.test":"127.0.0.1"}}],"final":"h"}}`},
		{"endpoint", `{"endpoints":[{"type":"wireguard","tag":"w","address":["10.1.0.1/32"],"mtu":1280,"preallocated_buffers_per_pool":8}]}`},
		{"masque", `{"outbounds":[{"type":"masque","tag":"m","auto_http2":true}]}`},
		{"auto", `{"outbounds":[{"type":"auto_select","tag":"auto","strategy":"random","members":[{"tag":"original","outbound":"p"}]},{"type":"socks","tag":"p","server":"127.0.0.1","server_port":1081}]}`},
	} {
		var cfg, again option.Options
		if err := json.UnmarshalContext(ctx, []byte(example.config), &cfg); err != nil {
			panic(err)
		}
		data, err := json.MarshalContext(ctx, &cfg)
		if err != nil {
			panic(err)
		}
		if strings.Contains(string(data), "nf_") {
			panic("opt-in by default")
		}
		if err = json.UnmarshalContext(ctx, data, &again); err != nil {
			panic(err)
		}
		data2, err := json.MarshalContext(ctx, &again)
		if err != nil || !bytes.Equal(data, data2) {
			panic(example.name)
		}
		fmt.Printf("config,%s,Options,%x\n", example.name, sha256.Sum256(data))
	}
}

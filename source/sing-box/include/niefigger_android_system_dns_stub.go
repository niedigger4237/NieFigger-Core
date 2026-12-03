//go:build !android || !cgo || !nf_root_android_dns

package include

import "github.com/sagernet/sing-box/dns"

func registerNieFiggerAndroidDNS(registry *dns.TransportRegistry) {}

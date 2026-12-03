//go:build android && cgo && nf_root_android_dns

package include

import (
 "context"
 "github.com/sagernet/sing-box/adapter"
 "github.com/sagernet/sing-box/dns"
 "github.com/sagernet/sing-box/dns/transport/local"
 "github.com/sagernet/sing-box/dns/transport/local/systemconfig"
 "github.com/sagernet/sing-box/log"
 "github.com/sagernet/sing-box/option"
)
const androidSystemDNSType = "nf-android-system"
type androidSystemDNS struct { *local.Transport }
func (t *androidSystemDNS) Type() string { return androidSystemDNSType }
func (t *androidSystemDNS) Environment() []string { return systemconfig.ManagedEnvironment() }
func (t *androidSystemDNS) ManagedCacheReady() bool { return systemconfig.ManagedCacheReady() }
func registerNieFiggerAndroidDNS(registry *dns.TransportRegistry) {
 dns.RegisterTransport[option.LocalDNSServerOptions](registry, androidSystemDNSType, func(ctx context.Context, logger log.ContextLogger, tag string, options option.LocalDNSServerOptions) (adapter.DNSTransport, error) {
  transport, err := local.NewTransport(systemconfig.WithManagedSource(ctx), logger, tag, options)
  if err != nil { return nil, err }
  return &androidSystemDNS{transport.(*local.Transport)}, nil
 })
}

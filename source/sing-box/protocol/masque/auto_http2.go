package masque

import (
	"errors"
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/option"
)

func validateAutoHTTP2(o option.MASQUEOutboundOptions) error {
	if !o.AutoHTTP2 {
		if o.HTTP2Address != "" || o.HTTP2Port != 0 {
			return errors.New("MASQUE HTTP/2 fallback endpoint requires auto_http2")
		}
		return nil
	}
	if o.UseHTTP2 || o.UseL4Proxy || o.System || o.Credentials == nil {
		return errors.New("MASQUE auto_http2 requires static CONNECT-IP credentials and HTTP/3 primary")
	}
	ip, err := netip.ParseAddr(o.HTTP2Address)
	if err != nil || !validStaticAddress(ip) || o.HTTP2Port == 0 {
		return errors.New("MASQUE auto_http2 requires explicit HTTP/2 IP endpoint and port")
	}
	return nil
}

func autoHTTP2Endpoint(o option.MASQUEOutboundOptions) *net.TCPAddr {
	if !o.AutoHTTP2 {
		return nil
	}
	return &net.TCPAddr{IP: net.ParseIP(o.HTTP2Address), Port: int(o.HTTP2Port)}
}

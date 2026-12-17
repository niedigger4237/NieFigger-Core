//go:build with_utls

package wireguard

import (
	"context"
	"errors"

	utls "github.com/metacubex/utls"
)

// Use the actual pinned uTLS presets (Chrome 133 / Firefox 148), reshaped
// for TLS 1.3 over QUIC. This is a browser-derived profile, not an exact
// reproduction of a current browser's complete QUIC wire fingerprint.
func nfQUICBrowserHello(domain string, scid []byte, browser string) ([]byte, error) {
	var id utls.ClientHelloID
	switch browser {
	case "chrome":
		id = utls.HelloChrome_133
	case "firefox":
		id = utls.HelloFirefox_148
	default:
		return nil, errors.New("amnezia: unsupported QUIC browser")
	}
	spec, err := utls.UTLSIdToSpec(id)
	if err != nil {
		return nil, errors.New("amnezia: uTLS preset unavailable")
	}
	spec.TLSVersMin, spec.TLSVersMax = utls.VersionTLS13, utls.VersionTLS13
	spec.CipherSuites = []uint16{utls.TLS_AES_128_GCM_SHA256, utls.TLS_AES_256_GCM_SHA384, utls.TLS_CHACHA20_POLY1305_SHA256}
	if browser == "firefox" {
		spec.CipherSuites[1], spec.CipherSuites[2] = spec.CipherSuites[2], spec.CipherSuites[1]
	}
	// A complete ClientHello must fit one Initial. Do not emit hybrid PQ
	// key shares or silently fragment an oversized packet.
	keepCurve := func(c utls.CurveID) bool {
		return c == utls.X25519 || c == utls.CurveP256 || c == utls.CurveP384 || c == utls.CurveP521
	}
	extensions := make([]utls.TLSExtension, 0, len(spec.Extensions)+2)
	hasPSK := false
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.SNIExtension, *utls.SignatureAlgorithmsExtension, *utls.UtlsCompressCertExtension,
			*utls.GREASEEncryptedClientHelloExtension:
		case *utls.ALPNExtension:
			e.AlpnProtocols = []string{"h3"}
		case *utls.SupportedVersionsExtension:
			e.Versions = []uint16{utls.VersionTLS13}
		case *utls.SupportedCurvesExtension:
			curves := make([]utls.CurveID, 0, len(e.Curves))
			for _, curve := range e.Curves {
				if keepCurve(curve) { curves = append(curves, curve) }
			}
			e.Curves = curves
		case *utls.KeyShareExtension:
			// Remove reuse markers attached to the deleted hybrid share.
			shares := make([]utls.KeyShare, 0, len(e.KeyShares))
			for _, share := range e.KeyShares {
				if keepCurve(share.Group) {
					shares = append(shares, utls.KeyShare{Group: share.Group})
				}
			}
			e.KeyShares = shares
		case *utls.PSKKeyExchangeModesExtension:
			hasPSK = true
		case *utls.ApplicationSettingsExtensionNew:
			if browser != "chrome" { continue }
			e.SupportedProtocols = []string{"h3"}
		default:
			// Drop TCP-only legacy extensions and unsupported fingerprint extras.
			// Keep only the preset's GREASE ECH, not a real encrypted SNI.
			continue
		}
		extensions = append(extensions, ext)
	}
	if !hasPSK {
		extensions = append(extensions, &utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}})
	}
	params := utls.TransportParameters{
		utls.MaxIdleTimeout(30000),
		utls.MaxUDPPayloadSize(1232),
		utls.ActiveConnectionIDLimit(8),
		utls.InitialMaxStreamsBidi(100),
		utls.InitialSourceConnectionID(append([]byte(nil),scid...)),
	}
	if browser=="chrome" {
		params=append(params,utls.InitialMaxData(15728640),
			utls.InitialMaxStreamDataBidiLocal(6291456),utls.InitialMaxStreamDataBidiRemote(6291456),
			utls.InitialMaxStreamDataUni(6291456),utls.InitialMaxStreamsUni(103),
			&utls.GREASETransportParameter{Length:8})
	} else {
		params=append(params,utls.InitialMaxData(25165824),
			utls.InitialMaxStreamDataBidiLocal(12582912),utls.InitialMaxStreamDataBidiRemote(1048576),
			utls.InitialMaxStreamDataUni(1048576),utls.InitialMaxStreamsUni(100),utls.MaxAckDelay(20))
	}
	extensions = append(extensions, &utls.QUICTransportParametersExtension{TransportParameters:params})
	spec.Extensions = extensions

	q := utls.UQUICClient(&utls.QUICConfig{TLSConfig:&utls.Config{
		ServerName:domain, MinVersion:utls.VersionTLS13, MaxVersion:utls.VersionTLS13,
		NextProtos:[]string{"h3"}, CurvePreferences:[]utls.CurveID{utls.X25519,utls.CurveP256,utls.CurveP384,utls.CurveP521},
	}}, utls.HelloCustom)
	defer q.Close()
	if err := q.ApplyPreset(&spec); err != nil { return nil,errors.New("amnezia: uTLS QUIC preset failed") }
	// Marshal once for this connection; GREASE values are per ClientHello.
	q.SetTransportParameters(params.Marshal())
	if err := q.Start(context.Background()); err != nil {return nil,errors.New("amnezia: uTLS QUIC start failed")}
	var hello []byte
	for {
		event := q.NextEvent()
		if event.Kind == utls.QUICNoEvent {break}
		if event.Kind == utls.QUICErrorEvent {return nil,errors.New("amnezia: uTLS QUIC event failed")}
		if event.Kind == utls.QUICWriteData && event.Level == utls.QUICEncryptionLevelInitial {
			if len(hello)+len(event.Data)>1232 {return nil,errors.New("amnezia: uTLS ClientHello exceeds bound")}
			hello=append(hello,event.Data...)
		}
	}
	if len(hello)<39 || hello[0]!=1 || int(hello[1])<<16|int(hello[2])<<8|int(hello[3]) != len(hello)-4 || hello[38]!=0 {
		return nil,errors.New("amnezia: invalid QUIC browser ClientHello")
	}
	return hello,nil
}

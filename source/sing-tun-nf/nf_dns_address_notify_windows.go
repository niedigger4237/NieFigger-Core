package tun

import "github.com/sagernet/sing-tun/internal/winipcfg"

// NFRegisterWindowsDNSAddressChange supplements the existing route/interface
// monitor using the original winipcfg unicast notification wrapper.
// Caller must unregister outside the callback.
func NFRegisterWindowsDNSAddressChange(callback func()) (func() error, error) {
	subscription, err := winipcfg.RegisterUnicastAddressChangeCallback(func(_ winipcfg.MibNotificationType, _ *winipcfg.MibUnicastIPAddressRow) {
		callback()
	})
	if err != nil {
		return nil, err
	}
	return subscription.Unregister, nil
}

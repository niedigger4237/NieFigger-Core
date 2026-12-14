//go:build windows && nf_windows_tun_integration

package tun

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"unsafe"

	"github.com/sagernet/sing-tun/internal/winsys"
	"golang.org/x/sys/windows"
)

// NFTestBlockRoutedTCP is built only for opt-in integration tests. It refuses
// non-fixture destinations and limits the dynamic block to this executable,
// TCP, the exact synthetic destination and the ephemeral listener port.
func NFTestBlockRoutedTCP(target netip.Addr, port uint16) (func() error, error) {
	if (target != netip.MustParseAddr("198.51.100.77") && target != netip.MustParseAddr("2001:db8::77")) || port < 1024 {
		return nil, fmt.Errorf("invalid WFP test tuple %s:%d", target, port)
	}
	var engine uintptr
	session := &winsys.FWPM_SESSION0{Flags: winsys.FWPM_SESSION_FLAG_DYNAMIC}
	if err := winsys.FwpmEngineOpen0(nil, winsys.RPC_C_AUTHN_DEFAULT, nil, session, unsafe.Pointer(&engine)); err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			_ = winsys.FwpmEngineClose0(engine)
		}
	}()
	key, err := windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	layer := winsys.FWPM_SUBLAYER0{SubLayerKey: key, Weight: 65535}
	layer.DisplayData = winsys.CreateDisplayData("NF CI routed filter", "isolated Wintun fixture only")
	if err := winsys.FwpmSubLayerAdd0(engine, &layer, 0); err != nil {
		return nil, err
	}
	appID, err := winsys.GetCurrentProcessAppID()
	if err != nil {
		return nil, err
	}
	defer winsys.FwpmFreeMemory0(unsafe.Pointer(&appID))
	layerKey := winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V4
	var ip6 winsys.FWP_BYTE_ARRAY16
	var remote winsys.FWP_CONDITION_VALUE0
	if target.Is4() {
		ip4 := target.As4()
		remote = winsys.FWP_CONDITION_VALUE0{Type: winsys.FWP_UINT32, Value: uintptr(binary.BigEndian.Uint32(ip4[:]))}
	} else {
		layerKey = winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V6
		ip6.ByteArray16 = target.As16()
		remote = winsys.FWP_CONDITION_VALUE0{Type: winsys.FWP_BYTE_ARRAY16_TYPE, Value: uintptr(unsafe.Pointer(&ip6))}
	}
	conditions := []winsys.FWPM_FILTER_CONDITION0{
		{FieldKey: winsys.FWPM_CONDITION_ALE_APP_ID, MatchType: winsys.FWP_MATCH_EQUAL, ConditionValue: winsys.FWP_CONDITION_VALUE0{Type: winsys.FWP_BYTE_BLOB_TYPE, Value: uintptr(unsafe.Pointer(appID))}},
		{FieldKey: winsys.FWPM_CONDITION_IP_PROTOCOL, MatchType: winsys.FWP_MATCH_EQUAL, ConditionValue: winsys.FWP_CONDITION_VALUE0{Type: winsys.FWP_UINT8, Value: 6}},
		{FieldKey: winsys.FWPM_CONDITION_IP_REMOTE_ADDRESS, MatchType: winsys.FWP_MATCH_EQUAL, ConditionValue: remote},
		{FieldKey: winsys.FWPM_CONDITION_IP_REMOTE_PORT, MatchType: winsys.FWP_MATCH_EQUAL, ConditionValue: winsys.FWP_CONDITION_VALUE0{Type: winsys.FWP_UINT16, Value: uintptr(port)}},
	}
	filter := winsys.FWPM_FILTER0{
		SubLayerKey: key, LayerKey: layerKey,
		NumFilterConditions: uint32(len(conditions)), FilterCondition: &conditions[0],
		Weight: winsys.FWP_VALUE0{Type: winsys.FWP_UINT8, Value: 15},
	}
	filter.DisplayData = winsys.CreateDisplayData("NF CI routed TCP block", "test-only application and synthetic address")
	filter.Action.Type = winsys.FWP_ACTION_BLOCK
	var id uint64
	err = winsys.FwpmFilterAdd0(engine, &filter, 0, &id)
	runtime.KeepAlive(ip6)
	runtime.KeepAlive(appID)
	runtime.KeepAlive(conditions)
	if err != nil {
		return nil, err
	}
	success = true
	return func() error { return winsys.FwpmEngineClose0(engine) }, nil
}

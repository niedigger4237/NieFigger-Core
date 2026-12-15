//go:build windows && nf_windows_tun_integration

package tun

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"time"
	"unsafe"

	"github.com/sagernet/sing-tun/internal/winsys"
	"golang.org/x/sys/windows"
)

// NFTestBlockRoutedTCP is built only for opt-in integration tests. It refuses
// non-fixture destinations and limits the dynamic block to this executable,
// TCP, the exact synthetic destination and the ephemeral listener port.
func NFTestBlockRoutedTCP(target netip.Addr, port uint16) (func() error, error) {
	if port < 1024 {
		return nil, fmt.Errorf("invalid ephemeral WFP test port %d", port)
	}
	closeFilter, _, err := nfTestBlockRoutedTuple(target, port, 6)
	return closeFilter, err
}

// NFTestBlockRoutedDNS blocks one transport of DNS to the synthetic Wintun
// destination only, for the current test executable. It never installs a
// host-wide port-53 policy.
func NFTestBlockRoutedDNS(target netip.Addr, protocol uint8) (func() error, uint64, error) {
	if protocol != 6 && protocol != 17 {
		return nil, 0, fmt.Errorf("invalid WFP DNS transport %d", protocol)
	}
	return nfTestBlockRoutedTuple(target, 53, protocol)
}

func nfTestBlockRoutedTuple(target netip.Addr, port uint16, protocol uint8) (func() error, uint64, error) {
	if (target != netip.MustParseAddr("198.51.100.77") && target != netip.MustParseAddr("2001:db8::77")) ||
		(protocol != 6 && protocol != 17) || (port < 1024 && port != 53) || (protocol == 17 && port != 53) {
		return nil, 0, fmt.Errorf("invalid WFP test tuple %s:%d protocol %d", target, port, protocol)
	}
	var engine uintptr
	session := &winsys.FWPM_SESSION0{Flags: winsys.FWPM_SESSION_FLAG_DYNAMIC}
	if err := winsys.FwpmEngineOpen0(nil, winsys.RPC_C_AUTHN_DEFAULT, nil, session, unsafe.Pointer(&engine)); err != nil {
		return nil, 0, err
	}
	success := false
	defer func() {
		if !success {
			_ = winsys.FwpmEngineClose0(engine)
		}
	}()
	key, err := windows.GenerateGUID()
	if err != nil {
		return nil, 0, err
	}
	layer := winsys.FWPM_SUBLAYER0{SubLayerKey: key, Weight: 65535}
	layer.DisplayData = winsys.CreateDisplayData("NF CI routed filter", "isolated Wintun fixture only")
	if err := winsys.FwpmSubLayerAdd0(engine, &layer, 0); err != nil {
		return nil, 0, err
	}
	appID, err := winsys.GetCurrentProcessAppID()
	if err != nil {
		return nil, 0, err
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
		{FieldKey: winsys.FWPM_CONDITION_IP_PROTOCOL, MatchType: winsys.FWP_MATCH_EQUAL, ConditionValue: winsys.FWP_CONDITION_VALUE0{Type: winsys.FWP_UINT8, Value: uintptr(protocol)}},
		{FieldKey: winsys.FWPM_CONDITION_IP_REMOTE_ADDRESS, MatchType: winsys.FWP_MATCH_EQUAL, ConditionValue: remote},
		{FieldKey: winsys.FWPM_CONDITION_IP_REMOTE_PORT, MatchType: winsys.FWP_MATCH_EQUAL, ConditionValue: winsys.FWP_CONDITION_VALUE0{Type: winsys.FWP_UINT16, Value: uintptr(port)}},
	}
	filter := winsys.FWPM_FILTER0{
		SubLayerKey: key, LayerKey: layerKey,
		NumFilterConditions: uint32(len(conditions)), FilterCondition: &conditions[0],
		Weight: winsys.FWP_VALUE0{Type: winsys.FWP_UINT8, Value: 15},
	}
	filter.DisplayData = winsys.CreateDisplayData("NF CI routed tuple block", "test-only application, transport, port and synthetic address")
	filter.Action.Type = winsys.FWP_ACTION_BLOCK
	var id uint64
	err = winsys.FwpmFilterAdd0(engine, &filter, 0, &id)
	runtime.KeepAlive(ip6)
	runtime.KeepAlive(appID)
	runtime.KeepAlive(conditions)
	if err != nil {
		return nil, 0, err
	}
	success = true
	return func() error { return winsys.FwpmEngineClose0(engine) }, id, nil
}

// Test-only readback of production WFP objects. No filters are added here.
// https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilterenum0
type nfStrictFilter struct {
	id          uint64
	description string
	layer       windows.GUID
	sublayer    windows.GUID
	action      uint32
	flags       uint32
	weightType  uint32
	weight      uintptr
	count       uint32
	field       windows.GUID
	match       uint32
	valueType   uint32
	value       uintptr
	appMatches  bool
	ndpValid    bool
}

// FWP_BYTE_BLOB has a UINT32 size and a pointer to its bytes. The winsys
// wrapper keeps these fields private; use the documented ABI for readback.
type nfWFPBlob struct {
	size uint32
	data *byte
}

func nfWFPBlobEqual(a, b *nfWFPBlob) bool {
	if a == nil || b == nil || a.size == 0 || a.size != b.size ||
		a.size > 1<<20 || a.data == nil || b.data == nil {
		return false
	}
	return bytes.Equal(unsafe.Slice(a.data, int(a.size)), unsafe.Slice(b.data, int(b.size)))
}

func nfReadStrictFilters(engine uintptr) (filters []nfStrictFilter, err error) {
	dll := windows.NewLazySystemDLL("fwpuclnt.dll")
	create := dll.NewProc("FwpmFilterCreateEnumHandle0")
	enum := dll.NewProc("FwpmFilterEnum0")
	destroy := dll.NewProc("FwpmFilterDestroyEnumHandle0")
	for _, proc := range []*windows.LazyProc{create, enum, destroy} {
		if err := proc.Find(); err != nil {
			return nil, err
		}
	}
	appID, err := winsys.GetCurrentProcessAppID()
	if err != nil {
		return nil, err
	}
	defer winsys.FwpmFreeMemory0(unsafe.Pointer(&appID))
	var handle uintptr
	status, _, _ := create.Call(engine, 0, uintptr(unsafe.Pointer(&handle)))
	if status != 0 {
		return nil, fmt.Errorf("FwpmFilterCreateEnumHandle0: %#x", status)
	}
	defer func() {
		status, _, _ := destroy.Call(engine, handle)
		if status != 0 && err == nil {
			err = fmt.Errorf("FwpmFilterDestroyEnumHandle0: %#x", status)
		}
	}()
	const batch = 128
	for {
		var entries **winsys.FWPM_FILTER0
		var count uint32
		status, _, _ := enum.Call(engine, handle, batch, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&count)))
		if status != 0 {
			return nil, fmt.Errorf("FwpmFilterEnum0: %#x", status)
		}
		if count > batch || (count != 0 && entries == nil) {
			if entries != nil {
				winsys.FwpmFreeMemory0(unsafe.Pointer(&entries))
			}
			return nil, fmt.Errorf("invalid WFP enumeration count %d", count)
		}
		if entries != nil {
			for _, f := range unsafe.Slice(entries, int(count)) {
				if f == nil || f.DisplayData.Name == nil || windows.UTF16PtrToString(f.DisplayData.Name) != TunnelType {
					continue
				}
				record := nfStrictFilter{
					id: f.FilterId, layer: f.LayerKey, sublayer: f.SubLayerKey,
					action: f.Action.Type, flags: f.Flags, weightType: f.Weight.Type,
					weight: f.Weight.Value, count: f.NumFilterConditions,
				}
				if f.DisplayData.Description != nil {
					record.description = windows.UTF16PtrToString(f.DisplayData.Description)
				}
				if f.NumFilterConditions == 1 && f.FilterCondition != nil {
					condition := f.FilterCondition
					record.field = condition.FieldKey
					record.match = condition.MatchType
					record.valueType = condition.ConditionValue.Type
					if record.valueType == winsys.FWP_BYTE_BLOB_TYPE {
						record.appMatches = nfWFPBlobEqual((*nfWFPBlob)(unsafe.Pointer(condition.ConditionValue.Value)), (*nfWFPBlob)(unsafe.Pointer(appID)))
					} else {
						record.value = condition.ConditionValue.Value
					}
				}
				if f.NumFilterConditions >= 3 && f.NumFilterConditions <= 4 && f.FilterCondition != nil {
					record.ndpValid = nfStrictNDPConditions(record.description, unsafe.Slice(f.FilterCondition, int(f.NumFilterConditions)))
				}
				filters = append(filters, record)
			}
			winsys.FwpmFreeMemory0(unsafe.Pointer(&entries))
		}
		if count < batch {
			return filters, nil
		}
	}
}

func nfWFPReadSession(fn func(uintptr) error) (err error) {
	var engine uintptr
	if err := winsys.FwpmEngineOpen0(nil, winsys.RPC_C_AUTHN_DEFAULT, nil, nil, unsafe.Pointer(&engine)); err != nil {
		return err
	}
	defer func() {
		if closeErr := winsys.FwpmEngineClose0(engine); err == nil {
			err = closeErr
		}
	}()
	return fn(engine)
}

// Require a clean disposable fixture; never delete other WFP objects.
func NFTestStrictRouteFiltersAbsent() error {
	return nfWFPReadSession(func(engine uintptr) error {
		filters, err := nfReadStrictFilters(engine)
		if err != nil {
			return err
		}
		if len(filters) != 0 {
			return fmt.Errorf("unexpected existing %s WFP filters: %+v", TunnelType, filters)
		}
		return nil
	})
}

func nfStrictSublayer(engine uintptr, key windows.GUID, absent bool) error {
	get := windows.NewLazySystemDLL("fwpuclnt.dll").NewProc("FwpmSubLayerGetByKey0")
	if err := get.Find(); err != nil {
		return err
	}
	var layer *winsys.FWPM_SUBLAYER0
	status, _, _ := get.Call(engine, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&layer)))
	if layer != nil {
		defer winsys.FwpmFreeMemory0(unsafe.Pointer(&layer))
	}
	if absent {
		// FWP_E_SUBLAYER_NOT_FOUND, not an arbitrary read failure.
		if status != 0x80320007 {
			return fmt.Errorf("expected deleted Strict Route sublayer, status=%#x", status)
		}
		return nil
	}
	if status != 0 || layer == nil {
		return fmt.Errorf("read Strict Route sublayer: %#x", status)
	}
	if layer.SubLayerKey != key || layer.Weight != 65535 ||
		layer.DisplayData.Name == nil || windows.UTF16PtrToString(layer.DisplayData.Name) != TunnelType ||
		layer.DisplayData.Description == nil || windows.UTF16PtrToString(layer.DisplayData.Description) != "auto-route rules" {
		return fmt.Errorf("unexpected Strict Route sublayer identity or weight")
	}
	return nil
}

// Validate the actual production dual-stack, DNS-disabled Strict Route
// policy, not a duplicate test policy. Return a fresh readback closure for
// after NativeTun.Close; FWP enumeration handles are snapshot-based.
func NFTestReadStrictRouteFilters(index uint32) (func() error, error) {
	_, cleanup, err := nfTestReadDualStackStrictRoute(index, false)
	return cleanup, err
}

func NFTestReadDNSLeakPolicy(index uint32) (map[string]uint64, func() error, error) {
	return nfTestReadDualStackStrictRoute(index, true)
}

func nfTestReadDualStackStrictRoute(index uint32, dnsHijack bool) (map[string]uint64, func() error, error) {
	if index == 0 {
		return nil, nil, fmt.Errorf("invalid Strict Route interface index")
	}
	var key windows.GUID
	blocks := make(map[string]uint64)
	err := nfWFPReadSession(func(engine uintptr) error {
		filters, err := nfReadStrictFilters(engine)
		if err != nil {
			return err
		}
		expected := 4
		if dnsHijack {
			expected += 2
		}
		if len(filters) != expected {
			return fmt.Errorf("expected %d production Strict Route filters, got %+v", expected, filters)
		}
		key = filters[0].sublayer
		seen := make(map[string]bool)
		for _, f := range filters {
			if f.id == 0 || f.sublayer != key ||
				f.flags&(winsys.FWPM_FILTER_FLAG_PERSISTENT | winsys.FWPM_FILTER_FLAG_BOOTTIME | winsys.FWPM_FILTER_FLAG_DISABLED) != 0 ||
				f.weightType != winsys.FWP_UINT8 || f.count != 1 || f.match != winsys.FWP_MATCH_EQUAL {
				return fmt.Errorf("unexpected Strict Route filter: %+v", f)
			}
			if seen[f.description] {
				return fmt.Errorf("duplicate Strict Route filter %s", f.description)
			}
			seen[f.description] = true
			expectedLayer := winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V4
			switch f.description {
			case "protect ipv6", "allow ipv6", "block ipv6 dns":
				expectedLayer = winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V6
			case "protect ipv4", "allow ipv4", "block ipv4 dns":
			default:
				return fmt.Errorf("unexpected Strict Route filter description: %q", f.description)
			}
			if f.layer != expectedLayer {
				return fmt.Errorf("wrong ALE layer: %+v", f)
			}
			switch f.description {
			case "protect ipv4", "protect ipv6":
				if f.action != winsys.FWP_ACTION_PERMIT || f.weight != 13 || f.field != winsys.FWPM_CONDITION_ALE_APP_ID ||
					f.valueType != winsys.FWP_BYTE_BLOB_TYPE || !f.appMatches ||
					f.flags&winsys.FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT == 0 {
					return fmt.Errorf("wrong app permit: %+v", f)
				}
			case "allow ipv4", "allow ipv6":
				if f.action != winsys.FWP_ACTION_PERMIT || f.weight != 11 || f.field != winsys.FWPM_CONDITION_LOCAL_INTERFACE_INDEX ||
					f.valueType != winsys.FWP_UINT32 || uint32(f.value) != index ||
					f.flags&winsys.FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT != 0 {
					return fmt.Errorf("wrong TUN permit: %+v", f)
				}
			case "block ipv4 dns", "block ipv6 dns":
				if !dnsHijack || f.action != winsys.FWP_ACTION_BLOCK || f.weight != 10 ||
					f.field != winsys.FWPM_CONDITION_IP_REMOTE_PORT || f.valueType != winsys.FWP_UINT16 ||
					f.value != 53 || f.flags&winsys.FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT != 0 {
					return fmt.Errorf("wrong native DNS block: %+v", f)
				}
				blocks[f.description] = f.id
			}
		}
		if dnsHijack && len(blocks) != 2 {
			return fmt.Errorf("missing native DNS block")
		}
		return nfStrictSublayer(engine, key, false)
	})
	if err != nil {
		return nil, nil, err
	}
	return blocks, func() error {
		return nfWFPReadSession(func(engine uintptr) error {
			filters, err := nfReadStrictFilters(engine)
			if err != nil {
				return err
			}
			for _, f := range filters {
				if f.sublayer == key {
					return fmt.Errorf("retained Strict Route filter: %+v", f)
				}
			}
			return nfStrictSublayer(engine, key, true)
		})
	}, nil
}

// SDK FWPM_NET_EVENT_HEADER0 / FWPM_NET_EVENT0 ABI. The address unions
// use UINT32 alignment, and the final union contains a pointer. Only the
// event type and classify-drop filter ID are read; the uniquely installed
// scoped filter itself establishes the application, protocol and destination.
type nfWFPNetEventHeader0 struct {
	timestamp  windows.Filetime
	flags      uint32
	ipVersion  uint32
	ipProtocol uint8
	localAddr  [4]uint32
	remoteAddr [4]uint32
	localPort  uint16
	remotePort uint16
	scopeID    uint32
	appID      nfWFPBlob
	userID     *windows.SID
}

type nfWFPNetEvent0 struct {
	header nfWFPNetEventHeader0
	kind   uint32
	drop   *nfWFPClassifyDrop0
}

type nfWFPClassifyDrop0 struct {
	filterID uint64
	layerID  uint16
}

// Read-only enumeration. Never enable/disable diagnostic collection or alter
// Windows firewall settings. A disabled/unavailable collector fails the test.
// https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmneteventenum0
func nfWFPHasClassifyDrop(engine uintptr, filterID uint64, app *nfWFPBlob, protocol uint8) (found bool, err error) {
	dll := windows.NewLazySystemDLL("fwpuclnt.dll")
	create := dll.NewProc("FwpmNetEventCreateEnumHandle0")
	enum := dll.NewProc("FwpmNetEventEnum0")
	destroy := dll.NewProc("FwpmNetEventDestroyEnumHandle0")
	for _, proc := range []*windows.LazyProc{create, enum, destroy} {
		if err := proc.Find(); err != nil {
			return false, err
		}
	}
	var handle uintptr
	status, _, _ := create.Call(engine, 0, uintptr(unsafe.Pointer(&handle)))
	if status != 0 {
		return false, fmt.Errorf("FwpmNetEventCreateEnumHandle0: %#x", status)
	}
	defer func() {
		status, _, _ := destroy.Call(engine, handle)
		if status != 0 && err == nil {
			err = fmt.Errorf("FwpmNetEventDestroyEnumHandle0: %#x", status)
		}
	}()
	const batch = 128
	for {
		var entries **nfWFPNetEvent0
		var count uint32
		status, _, _ := enum.Call(engine, handle, batch, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&count)))
		if status != 0 {
			return false, fmt.Errorf("FwpmNetEventEnum0: %#x (event collection must be available)", status)
		}
		if count > batch || (count != 0 && entries == nil) {
			if entries != nil {
				winsys.FwpmFreeMemory0(unsafe.Pointer(&entries))
			}
			return false, fmt.Errorf("invalid WFP event count %d", count)
		}
		if entries != nil {
			for _, event := range unsafe.Slice(entries, int(count)) {
				// FWPM_NET_EVENT_TYPE_CLASSIFY_DROP = 3.
				if event != nil && event.kind == 3 && event.drop != nil && event.drop.filterID == filterID &&
					(app == nil || (event.header.ipProtocol == protocol && event.header.remotePort == 53 && nfWFPBlobEqual(&event.header.appID, app))) {
					found = true
					break
				}
			}
			winsys.FwpmFreeMemory0(unsafe.Pointer(&entries))
		}
		if found || count < batch {
			return found, nil
		}
	}
}

// Each UDP DNS request uses a newly installed filter and thus a unique ID.
// Recreate the enumerator on every poll because it only exposes events
// recorded before handle creation.
func NFTestWaitClassifyDrop(filterID uint64) error {
	return nfTestWaitClassifyDrop(filterID, nil, 0)
}

// A unique copied executable identifies each isolated DNS probe. Match the
// production filter ID, application blob, protocol and remote DNS port.
func NFTestWaitDNSAppDrop(filterID uint64, executable string, protocol uint8) error {
	if protocol != 6 && protocol != 17 {
		return fmt.Errorf("invalid DNS protocol")
	}
	path, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		return err
	}
	var app *winsys.FWP_BYTE_BLOB
	if err := winsys.FwpmGetAppIdFromFileName0(path, unsafe.Pointer(&app)); err != nil {
		return err
	}
	defer winsys.FwpmFreeMemory0(unsafe.Pointer(&app))
	return nfTestWaitClassifyDrop(filterID, (*nfWFPBlob)(unsafe.Pointer(app)), protocol)
}

func nfTestWaitClassifyDrop(filterID uint64, app *nfWFPBlob, protocol uint8) error {
	if filterID == 0 {
		return fmt.Errorf("invalid WFP filter ID")
	}
	return nfWFPReadSession(func(engine uintptr) error {
		deadline := time.Now().Add(5 * time.Second)
		for {
			found, err := nfWFPHasClassifyDrop(engine, filterID, app, protocol)
			if err != nil {
				return err
			}
			if found {
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("no WFP CLASSIFY_DROP event for filter %d", filterID)
			}
			time.Sleep(200 * time.Millisecond)
		}
	})
}


// Check the production NDP exceptions by field, not enumeration order.
func nfStrictNDPConditions(name string, conditions []winsys.FWPM_FILTER_CONDITION0) bool {
	var icmpType uintptr
	switch name {
	case "allow ipv6 router solicitation":
		icmpType = 133
	case "allow ipv6 neighbor solicitation":
		icmpType = 135
	case "allow ipv6 neighbor advertisement":
		icmpType = 136
	default:
		return false
	}
	wantCount := 3
	if icmpType == 133 {
		wantCount = 4
	}
	if len(conditions) != wantCount {
		return false
	}
	seen := make(map[windows.GUID]bool)
	for _, c := range conditions {
		if c.MatchType != winsys.FWP_MATCH_EQUAL || seen[c.FieldKey] {
			return false
		}
		seen[c.FieldKey] = true
		v := c.ConditionValue
		switch c.FieldKey {
		case winsys.FWPM_CONDITION_IP_PROTOCOL:
			if v.Type != winsys.FWP_UINT8 || v.Value != uintptr(winsys.IPPROTO_ICMPV6) {
				return false
			}
		case winsys.FWPM_CONDITION_ICMP_TYPE:
			if v.Type != winsys.FWP_UINT16 || v.Value != icmpType {
				return false
			}
		case winsys.FWPM_CONDITION_ICMP_CODE:
			if v.Type != winsys.FWP_UINT16 || v.Value != 0 {
				return false
			}
		case winsys.FWPM_CONDITION_IP_REMOTE_ADDRESS:
			if icmpType != 133 || v.Type != winsys.FWP_BYTE_ARRAY16_TYPE || v.Value == 0 ||
				(*winsys.FWP_BYTE_ARRAY16)(unsafe.Pointer(v.Value)).ByteArray16 != netip.MustParseAddr("ff02::2").As16() {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// Read back the real IPv4-only Strict Route policy with DNS disabled.
// This function only reads WFP. Installing the global policy is restricted
// to the independently controlled isolated-VM test.
func NFTestReadIPv6LeakPolicy(index uint32) (uint64, func() error, error) {
	var blockID uint64
	var key windows.GUID
	err := nfWFPReadSession(func(engine uintptr) error {
		filters, err := nfReadStrictFilters(engine)
		if err != nil {
			return err
		}
		if index == 0 || len(filters) != 7 {
			return fmt.Errorf("expected seven IPv4-only Strict Route filters: %+v", filters)
		}
		key = filters[0].sublayer
		seen := make(map[string]bool)
		for _, f := range filters {
			if f.id == 0 || f.sublayer != key || seen[f.description] ||
				f.flags&(winsys.FWPM_FILTER_FLAG_PERSISTENT|winsys.FWPM_FILTER_FLAG_BOOTTIME|winsys.FWPM_FILTER_FLAG_DISABLED) != 0 ||
				f.weightType != winsys.FWP_UINT8 {
				return fmt.Errorf("unexpected IPv6 leak policy filter: %+v", f)
			}
			seen[f.description] = true
			layer := winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V6
			if f.description == "protect ipv4" || f.description == "allow ipv4" {
				layer = winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V4
			}
			if f.layer != layer {
				return fmt.Errorf("wrong ALE layer: %+v", f)
			}
			hardPermit := f.flags&winsys.FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT != 0
			switch f.description {
			case "protect ipv4", "protect ipv6":
				if f.action != winsys.FWP_ACTION_PERMIT || f.weight != 13 || !hardPermit ||
					f.count != 1 || f.match != winsys.FWP_MATCH_EQUAL || f.field != winsys.FWPM_CONDITION_ALE_APP_ID ||
					f.valueType != winsys.FWP_BYTE_BLOB_TYPE || !f.appMatches {
					return fmt.Errorf("wrong core exemption: %+v", f)
				}
			case "allow ipv4":
				if f.action != winsys.FWP_ACTION_PERMIT || f.weight != 11 || hardPermit ||
					f.count != 1 || f.match != winsys.FWP_MATCH_EQUAL || f.field != winsys.FWPM_CONDITION_LOCAL_INTERFACE_INDEX ||
					f.valueType != winsys.FWP_UINT32 || uint32(f.value) != index {
					return fmt.Errorf("wrong IPv4 TUN exemption: %+v", f)
				}
			case "allow ipv6 router solicitation", "allow ipv6 neighbor solicitation", "allow ipv6 neighbor advertisement":
				if f.action != winsys.FWP_ACTION_PERMIT || f.weight != 13 || hardPermit || !f.ndpValid {
					return fmt.Errorf("wrong IPv6 NDP exemption: %+v", f)
				}
			case "block ipv6":
				if f.action != winsys.FWP_ACTION_BLOCK || f.weight != 12 || hardPermit || f.count != 0 {
					return fmt.Errorf("wrong IPv6 block: %+v", f)
				}
				blockID = f.id
			default:
				return fmt.Errorf("unexpected production filter: %+v", f)
			}
		}
		if blockID == 0 {
			return fmt.Errorf("production IPv6 block missing")
		}
		return nfStrictSublayer(engine, key, false)
	})
	if err != nil {
		return 0, nil, err
	}
	return blockID, func() error {
		return nfWFPReadSession(func(engine uintptr) error {
			filters, err := nfReadStrictFilters(engine)
			if err != nil {
				return err
			}
			if len(filters) != 0 {
				return fmt.Errorf("Strict Route filters retained: %+v", filters)
			}
			return nfStrictSublayer(engine, key, true)
		})
	}, nil
}

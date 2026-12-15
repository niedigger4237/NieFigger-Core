package route

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"unsafe"

	"github.com/sagernet/sing-tun"
	"golang.org/x/sys/windows"
)

// MIB_IPNET_ROW2 uses these NL_NEIGHBOR_STATE values. Accept known
// dynamic resolved entries (Probe/Delay/Stale/Reachable) as passive
// identity candidates, not evidence of current reachability. Reject
// unresolved, explicitly unreachable, permanent and unknown states.
const (
	nfDNSNeighborProbe = 2
	nfDNSNeighborReachable = 5
	nfDNSNeighborUnreachableFlag = 1 << 1
)

func nfWindowsDNSNeighborIP(row *mibIPNetRow2) (netip.Addr, uint32) {
	switch row.Address.Family {
	case windows.AF_INET:
		return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address)).Addr), 0
	case windows.AF_INET6:
		return netip.AddrFrom16(row.Address.Addr), row.Address.Scope_id
	default:
		return netip.Addr{}, 0
	}
}

// Match the native route's LUID AND index. A partially matching identity
// is ambiguous, not a reason to silently select another cached entry.
func nfWindowsDNSSelectGatewayMAC(rows []mibIPNetRow2, index uint32, luid uint64, gateway netip.Addr) (net.HardwareAddr, error) {
	unknown := func(reason string) (net.HardwareAddr,error) {
		return nil,fmt.Errorf("%w: %s",tun.ErrNFWindowsDNSUnderlayUnknown,reason)
	}
	if index==0 || luid==0 || !gateway.IsValid() || gateway.Is4In6() || gateway.Zone()!="" ||
		gateway.IsUnspecified() || gateway.IsMulticast() || gateway.IsLoopback() {
		return unknown("invalid gateway identity")
	}
	var selected net.HardwareAddr
	for i:=range rows {
		row:=&rows[i]
		ip,zone:=nfWindowsDNSNeighborIP(row)
		if ip!=gateway || (row.InterfaceIndex!=index && row.InterfaceLUID!=luid) {
			continue
		}
		if row.InterfaceIndex!=index || row.InterfaceLUID!=luid {
			return unknown("neighbor interface identity mismatch")
		}
		if zone!=0 && zone!=index {
			return unknown("neighbor IPv6 scope mismatch")
		}
		if row.State<nfDNSNeighborProbe || row.State>nfDNSNeighborReachable ||
			row.Flags&nfDNSNeighborUnreachableFlag!=0 ||
			row.PhysicalAddressLength!=6 {
			return unknown("neighbor not dynamically resolved")
		}
		mac:=row.PhysicalAddress[:6]
		if mac[0]&1!=0 || bytes.Equal(mac,[]byte{0,0,0,0,0,0}) {
			return unknown("invalid gateway hardware address")
		}
		if selected!=nil && !bytes.Equal(selected,mac) {
			return unknown("conflicting gateway hardware addresses")
		}
		selected=append(net.HardwareAddr(nil),mac...)
	}
	if selected==nil {
		return unknown("gateway neighbor absent")
	}
	return selected,nil
}

func nfWindowsDNSGatewayHardwareAddress(index uint32,luid uint64,gateway netip.Addr)(net.HardwareAddr,error){
	var table *mibIPNetTable2
	family:=uint16(windows.AF_INET6)
	if gateway.Is4(){family=windows.AF_INET}
	result,_,_:=procGetIpNetTable2.Call(uintptr(family),uintptr(unsafe.Pointer(&table)))
	if result!=0||table==nil{
		return nil,fmt.Errorf("%w: GetIpNetTable2 status %s",tun.ErrNFWindowsDNSUnderlayUnknown,strconv.FormatUint(uint64(result),10))
	}
	defer procFreeMibTable.Call(uintptr(unsafe.Pointer(table)))
	return nfWindowsDNSSelectGatewayMAC(unsafe.Slice(&table.Table[0],table.NumEntries),index,luid,gateway)
}

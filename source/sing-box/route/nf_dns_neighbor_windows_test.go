package route

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"unsafe"

	"github.com/sagernet/sing-tun"
	"golang.org/x/sys/windows"
)

func TestNFWindowsDNSGatewayNeighborIdentity(t *testing.T){
	for _,ip:=range []netip.Addr{netip.MustParseAddr("192.0.2.1"),netip.MustParseAddr("fe80::1")}{
		t.Run(ip.String(),func(t *testing.T){
			row:=mibIPNetRow2{InterfaceIndex:7,InterfaceLUID:42,State:5,PhysicalAddressLength:6}
			copy(row.PhysicalAddress[:],[]byte{2,1,2,3,4,5})
			if ip.Is4(){
				raw:=(*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address))
				raw.Family=windows.AF_INET
				raw.Addr=ip.As4()
			}else{
				row.Address.Family=windows.AF_INET6
				row.Address.Addr=ip.As16()
				row.Address.Scope_id=7
			}
			expect:=func(rows []mibIPNetRow2,good bool){
				t.Helper()
				mac,err:=nfWindowsDNSSelectGatewayMAC(rows,7,42,ip)
				if good {
					if err!=nil||!bytes.Equal(mac,row.PhysicalAddress[:6]){t.Fatalf("valid neighbor rejected: %v %v",mac,err)}
				}else if mac!=nil||!errors.Is(err,tun.ErrNFWindowsDNSUnderlayUnknown){
					t.Fatalf("unsafe neighbor admitted: %v %v",mac,err)
				}
			}
			expect([]mibIPNetRow2{row},true)
			expect([]mibIPNetRow2{row,row},true)
			unrelated:=row
			unrelated.InterfaceIndex=8
			unrelated.InterfaceLUID=43
			expect([]mibIPNetRow2{unrelated,row},true)
			expect([]mibIPNetRow2{unrelated},false)
			for _,state:=range []uint32{2,3,4,5}{
				v:=row;v.State=state;expect([]mibIPNetRow2{v},true)
			}
			for _,state:=range []uint32{0,1,6,7,99}{
				v:=row;v.State=state;expect([]mibIPNetRow2{v},false)
			}
			for _,mutate:=range []func(*mibIPNetRow2){
				func(v *mibIPNetRow2){v.InterfaceLUID++},
				func(v *mibIPNetRow2){v.InterfaceIndex++},
				func(v *mibIPNetRow2){v.PhysicalAddressLength=5},
				func(v *mibIPNetRow2){v.PhysicalAddress=[32]byte{}},
				func(v *mibIPNetRow2){v.PhysicalAddress[0]=1},
				func(v *mibIPNetRow2){v.Flags=2},
			}{
				v:=row;mutate(&v);expect([]mibIPNetRow2{v},false)
				expect([]mibIPNetRow2{row,v},false)
			}
			conflict:=row;conflict.PhysicalAddress[5]++
			expect([]mibIPNetRow2{row,conflict},false)
			if ip.Is6(){v:=row;v.Address.Scope_id=8;expect([]mibIPNetRow2{v},false)}
			t.Log("PASS exact gateway LUID/index/address, neighbor state and conflict checks")
		})
	}
}

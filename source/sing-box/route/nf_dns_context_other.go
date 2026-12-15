//go:build !windows

package route

import "github.com/sagernet/sing-box/adapter"

func (r *NetworkManager) nfStartWindowsDNSContext(_ *adapter.Scope) {}
func (r *NetworkManager) nfWindowsDNSPowerEvent(_ int) {}

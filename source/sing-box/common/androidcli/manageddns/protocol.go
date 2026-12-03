// Adapted from Asterisk4Magisk/AndroidLibBoxLite commit 30ad55d3bfd314cc9eb1f90aa3c6e6394ed64f24.
// SPDX-License-Identifier: LGPL-3.0-or-later
// Package systemdns consumes DNS configuration, never Android DNS queries.
package manageddns

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
)

const MaxFrame = 8192

type dnsSnapshot struct {
	Generation uint64
	Servers []string
}

func decodeSnapshot(frame []byte) (dnsSnapshot, error) {
	var snapshot struct {
		Version int      `json:"version"`
		Generation uint64 `json:"generation"`
		Servers []string `json:"servers"`
	}
	decoder := json.NewDecoder(bytes.NewReader(frame))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&snapshot); err != nil {
		return dnsSnapshot{}, err
	}
	if decoder.Decode(new(any)) != io.EOF || snapshot.Version != 2 || snapshot.Generation == 0 || snapshot.Servers == nil || len(snapshot.Servers) > 32 {
		return dnsSnapshot{}, fmt.Errorf("invalid system DNS snapshot")
	}
	seen := make(map[string]bool)
	servers := make([]string, 0, len(snapshot.Servers))
	for _, server := range snapshot.Servers {
		endpoint, err := netip.ParseAddrPort(server)
		if err != nil || endpoint.Port() != 53 || endpoint.Addr().IsUnspecified() ||
			endpoint.Addr().IsLoopback() || endpoint.Addr().IsMulticast() {
			return dnsSnapshot{}, fmt.Errorf("invalid system DNS endpoint")
		}
		server = endpoint.String()
		if !seen[server] {
			seen[server] = true
			servers = append(servers, server)
		}
	}
	return dnsSnapshot{Generation: snapshot.Generation, Servers: servers}, nil
}

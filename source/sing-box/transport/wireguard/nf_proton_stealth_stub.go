//go:build !with_utls

package wireguard

import (
 "context"
 "errors"
 "net"
)

const protonStealthAvailable = false

func newProtonStealthUpgrade(string, bool, ...func(...any)) func(context.Context, net.Conn) (net.Conn, error) {
 return newConfiguredProtonStealthUpgrade(EndpointOptions{})
}

func newConfiguredProtonStealthUpgrade(EndpointOptions, ...func(...any)) func(context.Context, net.Conn) (net.Conn, error) {
 return func(context.Context, net.Conn) (net.Conn, error) {
  return nil, errors.New("proton stealth requires with_utls")
 }
}

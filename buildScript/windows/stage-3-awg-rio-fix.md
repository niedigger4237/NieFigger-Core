# Windows AWG diagnostic — RIO receive fix

CI 49372307983: all ten prior protocols passed. WG, fixed headers with S4=21, ranged headers with S4=21 passed. Both fixed and ranged custom headers with S4=0 failed after authenticated handshake. All three matched device-level fixtures passed using StdNetBind; Windows native endpoint uses NewDefaultBind (WinRingBind/RIO when available).

Source audit: WinRingBind.receiveIPv4 and receiveIPv6 unconditionally clear datagram bytes [1:4]. With S4=0 this destroys the upper bytes of the custom AWG transport type. With nonzero S4 it changes the padding prefix instead. The shared device already invokes nfClearReserved only when explicitly configured plain WG reserved bytes are enabled; nfreserved.Clear preserves all other datagrams.

Remove the unconditional clearing from both Windows RIO receive paths. Preserve explicit WARP normalization at device layer; no shared runtime edits, no change to Android source or release pin. Add IPv4/IPv6 native datagram preservation regression and run existing nfreserved tests, plus all five endpoint cases and full device sweep. New CI pending; source diagnosis is supported by the previous differential tests but the fix is not yet validated by runtime.

# W2 / 5D.5d — Windows DNS cache admission

Base aad40bf. Only the pre-existing opt-in, one literal loopback UDP/TCP resolver and
direct detour are eligible. The client does not query the OS to resolve cache keys.
The OS policy is an additional veto. Neither the forwarding chain of an arbitrary
loopback daemon nor the actual server used by another application is observable here.

## Read-only evidence

* [Get-DnsClientNrptPolicy -Effective](https://learn.microsoft.com/powershell/module/dnsclient/get-dnsclientnrptpolicy)
  without a namespace filter includes the effective namespace rules. Any returned
  rule vetoes the whole cache, even if unrelated to today's question. Errors,
  missing providers, malformed responses and timeouts also veto it. No registry
  fallback. A zero count only describes the current provider and security context.
* [Global settings](https://learn.microsoft.com/powershell/module/dnsclient/get-dnsclientglobalsetting),
  primary domain and [per-interface suffixes](https://learn.microsoft.com/dotnet/api/system.net.networkinformation.ipinterfaceproperties.dnssuffix)
  are configuration evidence. Preserve search order, devolution and selected
  interface association. Only a digest enters the key. An index is for lookup only.
* [GetAdaptersAddresses](https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses)
  and existing route, compartment, GUID and gateway checks validate the physical path.
  Reject different family paths, secondary active DNS, PPP/tunnels, ambiguous
  site-local/link-local resolvers and auxiliary gateways/suffixes. Preserve the exact
  three-address 5D.5c exception for otherwise eligible secondary interfaces.
* The native path is checked before and after the provider call. Two matching
  samples are needed. Adapter events invalidate the generation immediately on
  delivery. Policy-only changes may lag until polling (2 s cadence, 5 s maximum
  published age, 6.5 s cold and 2 s warm timeout). No atomic OS-wide snapshot or guarantee
  against an undetected change and reversal between polls. PowerShell startup cost
  and enterprise application-control restrictions require physical testing.
  An unknown scope bypasses scoped RAM and disk, while normal exchanges continue.
  Old namespaces are isolated, not deleted.

## Windows 10/11 manual gate

Run from a trusted checkout in Windows PowerShell 5.1 under the same account as
Core. No elevated rights, policy edits, execution-policy overrides or route changes
are required. Run the following before and after an independently performed handover.

    .\source\sing-box\route\nf_dns_policy.ps1

Output is aggregate counts only. A nonzero exit means unknown. A zero rule count
does not certify cache admission. Do not share verbose adapter inventories.
Use a controlled local resolver and count upstream requests. Check cold/warm and
restart, Wi-Fi to Ethernet, DHCP DNS renewal with unchanged gateway, sleep/resume,
existing enterprise VPN/NRPT and multi-interface hosts. Expect a miss on changed
scope and repeated successful upstream answers on veto. Check process overhead
and shutdown on managed machines. Verify system routes, DNS and firewall state
remain unchanged. Hosted CI cannot certify these physical transitions.

## W3 boundary

Start with a child process, version/config compatibility, readiness, graceful
shutdown and crash recovery in an unprivileged Desktop harness. Keep cache disabled
for TUN/proxy. Require a separate forwarding-provenance review before widening
admission. No change to Desktop or system policy in W2.

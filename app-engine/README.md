# VPNonly privileged engine

This directory is the exact source snapshot for VPNonly's privileged helper.
It is generated from the private application repository by the release command;
`SOURCE-MANIFEST.sha256` makes accidental drift visible.

The engine:

- asks macOS to allocate a free `utunN` interface instead of claiming a fixed one;
- records and validates VPNonly's exact root process, interface and socket;
- changes only the dedicated `com.apple/vpnonly` PF anchor during normal use;
- routes or blocks private per-app groups without changing the Mac's default route;
- with the app's Allow Local Network setting on (the default), lets those
  groups reach the private networks, /16 or narrower, that the Mac is on over
  Wi-Fi, Ethernet or a bridge, from its own address there, plus link-local
  addresses from its own link-local address and link-local multicast
  (224.0.0.0/24). Each network's router is reachable only on ports 53, 80 and
  443, which on most routers keeps its port-mapping services (UPnP, NAT-PMP,
  PCP) out of reach, and ports 1900 and 5351 are blocked on every local
  address. Every other destination still goes through the tunnel, and the
  engine leaves local access out while a system proxy is set or the proxy
  settings can't be read;
- tears down only a tunnel that its root-owned state proves VPNonly created.

Engine 24 adds `host=` and `endpoint=` to the existing `STATUS` line. The host
comes from the owned tunnel record; the endpoint is read from `wg show <owned
interface> endpoints`, without exposing private keys. Down reports `none` for
both. Missing, unsafe or ambiguous peer state reports unavailable. The app
accepts the older six-field status while upgrading, without inventing server
details.

Explicit NordVPN pins use the existing `profile` mode with a saved numeric
endpoint and peer public key. The app validates an exact standard hostname
in NordVPN's public catalog when a user creates a pin. Profile-mode
reconnects never call the recommendation API or advance to another candidate;
an unanswered handshake fails on the sole configured peer. Automatic
selection retains its existing recommendation and bounded retry behavior.

`up.sh <user> nord` takes `auto` (NordVPN's pick for where the Mac is), a
country code, or a country code and one of NordVPN's city numbers, such as
`us/8971718`. The city goes into a URL, so anything but digits is refused.

Engine 25 adds two things that are off unless the app asks for them:

- `up.sh … lookups` prepares the tunnel to carry name lookups, and
  `route.sh --lookups` sends them there. macOS makes every app's lookups in one
  system process (`_mdnsresponder`), so this covers the whole Mac, not single
  apps. Only that process's ports 53, 443 and 853 on `en*` interfaces are
  redirected; its IPv6 ones are refused so it asks over IPv4. The packets reach
  the DNS server the config names (or 1.1.1.1 through the tunnel), because the
  patched `wireguard-go` changes their destination on the way in and changes it
  back in the answers. No system DNS setting is touched. The rules exist only
  while apps are routed through a live tunnel, and are left out when the Mac's
  DNS server is a program on the Mac itself.
- `route.sh --forward <port>` sends a routed app's answers from that one TCP
  port back through the tunnel, so people can connect in to it. macOS drops
  those answers unless the tunnel has a route of its own, so while a port is
  forwarded it gets a default route scoped to its interface; only the routed
  apps may use it. Without `--forward` there is no such route.

`route.sh` reports both on its `ROUTES` line as `lookups=` and `forward=`. All
of the engine's programs are built for Apple Silicon and Intel.

The command-line version at the repository root (`vpnonly`, installed with
Homebrew) is a separate, smaller implementation of the same idea, and it is
supported. It is not this engine: it loads its own `com.apple/vpnonly-cli` PF
anchor and keeps its own state. It does share one file with this engine: the
inner-source patch (`wireguard-go-nat.patch`), which its Homebrew formula
builds into `wireguard-go` so the CLI, like the Mac app, works with any
WireGuard provider.

VPNonly's own source in this directory is MIT licensed. The bundled WireGuard
programs retain their upstream licences; see `licenses/` and
`THIRD-PARTY-NOTICES.txt`.

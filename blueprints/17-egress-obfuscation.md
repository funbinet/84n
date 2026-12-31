# Blueprint 17 - Egress and Obfuscation

## Egress profiles
- `direct` (lab/default when no provider), `tor`, `http_proxy`, `socks5_rotating`, `vpn_hop`.
- Per-phase policy: passive=tor/proxy, active=rotating residential, exploit/C2=VPS hop.

## Controls
- Pluggable providers: Smartproxy, Bright Data, Oxylabs, IPRoyal; mock adapter required.
- Rotation: per target / per phase / per N requests.
- DNS-over-HTTPS for passive DNS.
- TLS fingerprint realism via `curl_cffi`/`tls-client` adapter for compatible HTTP flows.
- Real UA/header profiles and human jitter; low-and-slow default.
- Concurrency caps per target and per egress profile.

## Safety/ops
- Health checks before phase start; unhealthy profile => park and alert.
- Killswitch rotates identity and blocks new egress.
- Attribution separation: hosting cloud != egress cloud != operator origin.

## Acceptance
- Policy engine selects correct profile per phase.
- Rotation and DoH behavior verified with mock resolver/proxy.

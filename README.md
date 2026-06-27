# Izzy Firewall (IF)

A teaching firewall for university networking labs (Ohio University, McClure School / Emerging Communication Technologies). It runs on a single Ubuntu 24.04 VM in GNS3 and ships behaving as a fully open router. The student's job is to write the rules that say no.

> The teaching thesis: **a firewall is a router that can say no.** The "Allow All" and "Default Deny" rules are real, visible rows, not hidden behavior, and the compiled `nft` output is something the UI shows you, not magic it hides.

## Quickstart (fresh VM)

```bash
git clone https://github.com/OHIO-ECT/if.git ~/if
cd ~/if
sudo ./setup.sh
```

Then open `http://<box-ip>/` and sign in with `itsclass` / `class115#`.

`setup.sh` installs and configures everything (nginx, the Python backend, dnsmasq, nftables, NetworkManager, the config tree, services) and is idempotent. It is meant for a disposable GNS3 VM: by default it frees port 53 from systemd-resolved, hands interface management to NetworkManager, and applies a live firewall. Run it with `--install-only` to skip the live/destructive parts.

Wire GNS3 so the **first NIC is the WAN uplink** (DHCP) and the **second NIC is the LAN** (static `10.0.0.254/24`); `setup.sh` maps logical WAN/LAN onto the first two NICs in order.

## How it works

Intent lives in CSV files (the single source of truth, tracked by git). A privileged backend daemon compiles ("renders") those CSVs into live service configs (nftables ruleset, dnsmasq.conf, NetworkManager keyfiles), validates, then applies. Rendered configs are throwaway build artifacts; they are never tracked.

```
browser / script
   |  HTTP :80 (cleartext, lab only)
 nginx  (www-data, unprivileged: static UI + reverse proxy)
   |  Unix socket /run/izzy/izzy.sock
 backend daemon  (FastAPI, privileged, sole writer of the config tree)
   |  runs: nft, git, dnsmasq, nmcli
 /etc/izzy/config/   (git-tracked CSV tree = source of truth)
   |  rendered into
 live nft ruleset + dnsmasq.conf + NetworkManager keyfiles  (build artifacts, untracked)
```

The security boundary: nginx never runs `nft` and never touches the config tree. The backend daemon is the only thing that can change the firewall. The socket is group `www-data`, mode `0660`, so nginx can connect but holds no privilege.

### The firewall model

- **Inbound only.** Student rules compile into the `forward` chain. First match, top to bottom; CSV row order is evaluation order.
- **Ships open.** Per-interface IPv4 "Allow All" rules sit above one shared, visible "Default Deny". You say no by pausing an Allow All (global no for that interface) or inserting deny rows above it (targeted no).
- **Default Deny** is one locked row (`interface=any`, `family=any`). It cannot be deleted, moved, or disabled; only its action toggles between `drop` and `reject` (the hang vs refused lesson). The UI paints it at the bottom of every interface view.
- **No default established/related rule.** Return traffic flows because the box ships open. The statefulness lesson arrives when a student writes their first deny, breaks their own return traffic, and discovers `state=established,related`.
- **IPv6 blocked by default.** With `ipv6_enabled=false`, IPv6 falls through to the `family=any` Default Deny. The daemon (not just the UI) rejects `family=ipv6` rules while IPv6 mode is off.
- **Anti-lockout.** Management access (UI and SSH) is input-chain traffic, allowed on every interface. Student rules only ever touch the `forward` chain, so a student structurally cannot firewall off the UI.

### Lifecycle (VyOS-style verbs over git)

`stage` (every edit) writes the CSV and `git add`s it. `apply` validates, renders, dry-checks with `nft -c`, applies atomically, and commits. `apply` with **commit-confirm** arms a dead-man timer that auto-reverts if you do not `confirm` in time. `rollback`, `diff`, `savepoint`, `export` (zip), `import`, and `reset` (back to the `default` tag) round it out. Every restore path ends in re-render-and-reapply, so the tree and live services never diverge.

## Repository layout

```
if/
  setup.sh                 fresh-VM provisioner (the entrypoint)
  backend/izzy/            FastAPI daemon
    models/                Pydantic schemas + cross-file validators (teaching errors)
    store/                 atomic CSV store + git store
    renderers/             nft.py, dnsmasq.py, networkmanager.py (pure: tree in, text out)
    apply.py               validate -> render -> nft -c -> apply -> commit-confirm timer
    api/v1/                rules, interfaces, dhcp, dns, routes, settings, system, config, auth
    cli.py                 izzy-ctl init / apply (used by setup.sh)
  frontend/                static ENE-styled UI (vanilla JS + vendored Alpine, no build)
  config-defaults/         the shipped default CSV tree (== the `default` git tag)
  deploy/                  nginx site, systemd unit, tmpfiles, sysctl, netplan (NM renderer flip)
```

## API

JSON over `/api/v1`, versioned from day one, with auto-generated Swagger at `/docs`. The UI is just the first client; scripts authenticate with HTTP Basic (`itsclass` / `class115#`) and get the same endpoints. Example:

```bash
curl -u itsclass:class115# http://<box-ip>/api/v1/rules
curl -u itsclass:class115# http://<box-ip>/api/v1/system/counters   # live per-rule hit counts
```

## Observability

The highest-value teaching feature: per-rule live packet/byte counters next to each rule, the compiled `nft` ruleset shown beside the CSV, a log tail for rules with `log=true`, and the conntrack state table.

## Development (no live apply)

The whole daemon runs unprivileged against a temp tree with apply stubbed:

```bash
cd backend
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
IZZY_APPLY=off \
IZZY_CONFIG_DIR=/tmp/izzy/config IZZY_RUN_DIR=/tmp/izzy/run \
IZZY_VAR_DIR=/tmp/izzy/var IZZY_CONFIG_DEFAULTS="$PWD/../config-defaults" \
IZZY_HTTP=127.0.0.1:8099 .venv/bin/python -m izzy.main
# UI + API now at http://127.0.0.1:8099/
```

`IZZY_APPLY=off` runs validate + render + `nft -c` only and never touches live services. Run the tests with:

```bash
cd backend && python -m pytest tests -q
```

The first test asserts the default tree compiles to the exact expected nft ruleset (a golden-file test).

## Image gotchas baked into setup.sh

- systemd-resolved stub listener is turned off (`DNSStubListener=no`) so dnsmasq can own port 53.
- systemd-networkd is handed off to NetworkManager via a netplan renderer flip (skip with `--keep-networkd`).
- `net.ipv4.ip_forward=1` and IPv6 forwarding are persisted via sysctl.
- The backend unit starts `Before=nginx`, so a 502 cleanly means "backend died", not a firewall problem.
- The per-boot session secret is generated in `/run/izzy`, so cloned VMs get distinct secrets and a reboot invalidates old cookies.

## Out of scope (v1)

Outbound/egress filtering, zone-based firewalling, VPN, IDS/IPS, QoS, HA, NAT (a natural v1.x addition), source-port matching, ICMP-type granularity, named aliases, time-based rules, and input-chain device rules. The free-text columns in `rules.csv` leave room to add aliases later without a schema change.

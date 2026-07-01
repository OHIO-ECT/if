<p align="center">
  <img src="frontend/assets/logo.png" alt="Izzy Firewall logo" width="140" />
</p>

<h1 align="center">Izzy Firewall (IF)</h1>

<p align="center"><em>A router that can say no.</em></p>

A teaching firewall for university networking labs (Ohio University, McClure School / Emerging Communication Technologies). It runs on a single Ubuntu 24.04 VM in GNS3 and ships as a working edge router: the LAN reaches the internet through NAT, the WAN is protected by a single visible Default Deny, and the student's job is to write the rules that say no.

> The teaching thesis: **a firewall is a router that can say no.** The "Allow All" and "Default Deny" rules are real, visible rows, not hidden behavior, and the compiled `nft` output is something the UI shows you, not magic it hides.

## A learning tool for students - never for production

Izzy Firewall is a **teaching tool, built for students to learn on.** Its whole purpose is
to make firewall, routing, NAT, and DHCP/DNS concepts visible and hands-on in a classroom
lab.

**It is NOT a production firewall, and it must NEVER, EVER be used to protect a real
network.** It deliberately trades hardening for clarity: one shared lab credential, a
plain-HTTP (not HTTPS) web UI, broad teaching conveniences, and defaults chosen to be easy
to reason about rather than secure. Run it only inside an isolated lab / GNS3 environment.
Do not put it on the public internet, on a campus production network, or in front of
anything you actually care about. If you need a real firewall, use a real firewall.

## Quickstart (fresh VM)

```bash
git clone https://github.com/OHIO-ECT/if.git ~/if
cd ~/if
sudo ./setup.sh
```

Then open `http://<box-ip>/` and sign in with `admin` / `admin`.

`setup.sh` installs and configures everything (nginx, the Python backend, dnsmasq, nftables, NetworkManager, the config tree, services) and is idempotent. It is meant for a disposable GNS3 VM: by default it frees port 53 from systemd-resolved, hands interface management to NetworkManager, and applies a live firewall. Run it with `--install-only` to skip the live/destructive parts.

Wire GNS3 so the **first NIC is the WAN uplink** (DHCP) and the **second NIC is the LAN** (static `10.0.0.254/24`); `setup.sh` maps logical WAN/LAN onto the first two NICs in order.

`setup.sh` disables predictable interface naming (`net.ifnames=0 biosdevname=0`) so the NICs come up as `eth0..ethN` in stable positional order: the names are enumeration-order (not MAC-derived), so a GNS3 clone keeps the same names. This needs one reboot to take effect; `setup.sh` prompts for it, and on the way back up a boot-time service re-pins the interfaces to whatever NICs are present and re-applies, so the box self-heals (see below).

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

- **Inbound, first-match.** First match wins, top to bottom; CSV row order is evaluation order. Each rule has a **direction**: `through` (routed traffic, the `forward` chain) or `to firewall` (traffic to the box itself, the `input` chain).
- **Per-rule match.** A rule matches on protocol (`tcp`, `udp`, `tcp/udp` for both at once, or `icmp`), destination port(s) (single, list, or range), source/destination address, and connection state, plus the interface and direction above.
- **LAN open, WAN protected.** The LAN ships with its "Allow All" enabled (clients reach the internet through NAT); the WAN ships with its "Allow All" paused and only return traffic (`established,related`), ping, and DHCP allowed in. Each is a real, visible row. You say no by pausing an Allow All (global no for that interface) or inserting deny rows above it (targeted no).
- **Default Deny** is one locked row (`interface=any`, `family=any`). It cannot be deleted, moved, or disabled; only its action toggles between `drop` and `reject` (the hang vs refused lesson). The UI paints it at the bottom of every interface view.
- **Statefulness is visible.** The WAN ships with an explicit `established,related` rule so its replies work while it is otherwise closed. The LAN ships fully open, so the statefulness lesson still arrives when a student locks the LAN down, breaks their own return traffic, and rediscovers `state=established,related`.
- **IPv6 blocked by default.** With `ipv6_enabled=false`, IPv6 falls through to the `family=any` Default Deny. The daemon (not just the UI) rejects `family=ipv6` rules while IPv6 mode is off.
- **Anti-lockout.** The on-box localhost UI is always allowed (`iif "lo"`), so you cannot fully lock yourself out, and the LAN ships with a locked "Management" rule so the LAN can always reach the box. `to firewall` rules govern management access per interface.
- **NAT.** A source-network list masquerades out the WAN (the LAN by default), so LAN/OPT clients reach the uplink; destination NAT (port forwarding / redirection) exposes an internal service. Both live on the NAT page.
- **SSH access.** The SSH server (`sshd`) is **off by default** (a firewall appliance should not expose SSH unless you mean to) and is toggled in **Settings**. You also pick which interfaces it listens on: leave all unchecked to listen everywhere, or restrict it (e.g. LAN only) and the box binds `sshd` to those interfaces' addresses via `ListenAddress`. Enabling SSH still needs a `to firewall` rule allowing `tcp/22` on those interfaces - the toggle manages the service, not the firewall. The setting applies on the next `apply` (and on every boot), so turning SSH off and applying stops `sshd` and will drop an existing SSH session.

### Lifecycle (VyOS-style verbs over git)

`stage` (every edit) writes the CSV and `git add`s it. `apply` validates, renders, dry-checks with `nft -c`, applies atomically, and commits. `apply` with **commit-confirm** arms a dead-man timer that auto-reverts if you do not `confirm` in time. `rollback`, `diff`, `savepoint`, **Config Backup** (zip export, filename `YYYY_MM_DD-hhmmss-izzy-config.zip`), **Config Restore** (import), and `reset` (re-seeds from the shipped `config-defaults`, so Reset to Defaults matches a fresh install) round it out. Every restore path ends in re-render-and-reapply, so the tree and live services never diverge.

## Repository layout

```
if/
  setup.sh                 fresh-VM provisioner (the entrypoint)
  backend/izzy/            FastAPI daemon
    models/                Pydantic schemas + cross-file validators (teaching errors)
    store/                 atomic CSV store + git store
    renderers/             nft.py, dnsmasq.py, networkmanager.py, sshd.py (pure: tree in, text out)
    apply.py               validate -> render -> nft -c -> apply -> commit-confirm timer
    api/v1/                rules, interfaces, dhcp, dns, routes, nat, settings, system, config, auth
    cli.py                 izzy-ctl init / apply / detect-interfaces / remap-interfaces (used by setup.sh + izzy-detect)
  frontend/                static ENE-styled UI (vanilla JS + vendored Alpine, no build)
  config-defaults/         the shipped default CSV tree (what a fresh install and Reset to Defaults both seed from)
  deploy/                  nginx site, systemd units (backend + boot-time izzy-detect), tmpfiles, sysctl, netplan (NM renderer flip), grub.d (net.ifnames)
```

## API

JSON over `/api/v1`, versioned from day one, with auto-generated Swagger at `/api/v1/docs` (the top-level `/docs` is the static project documentation). The UI is just the first client; scripts authenticate with HTTP Basic (`admin` / `admin`) and get the same endpoints. Example:

```bash
curl -u admin:admin http://<box-ip>/api/v1/rules
curl -u admin:admin http://<box-ip>/api/v1/system/counters   # live per-rule hit counts
```

## Observability

The highest-value teaching feature: per-rule live packet/byte counters next to each rule, the compiled `nft` ruleset shown beside the CSV, a log tail for rules with `log=true`, and the conntrack state table.

## Reports

A **Reports** page (left sidebar and Main Menu, below Observe) gathers the box's live state into copy-and-paste text blocks for a student's lab report. Backed by `GET /api/v1/system/report`, each tab is one area shown as a plain, concept-first table rather than raw tool syntax: **Interfaces** (from `nmcli`), **Routes** (sorted most-specific first, IPv6 gated on IPv6 mode), **Firewall** (the policy as interfaces x directions x rules with Allow/Drop/Reject, plus a Zone view of interfaces and from-zone -> to-zone policies when Zones are on), **NAT** (masquerade networks + port forwards), **DHCP & DNS** (scopes, upstreams/records, and live leases), **Status**, and the raw **Conntrack** and **Logs**. Each tab has a Copy button; the **All** tab joins the areas into one block, with a checkbox per area so a student can leave some out before copying.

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
- Predictable NIC naming is disabled (`net.ifnames=0 biosdevname=0`, a `grub.d` drop-in) so interfaces are `eth0..ethN` in stable positional order. This needs a reboot to take effect; a full `setup.sh` prompts for it (`--no-reboot` to skip).
- The hostname is set to `izzy-firewall` (and added to `/etc/hosts`).
- A boot-time oneshot, `izzy-detect`, runs `izzy-ctl remap-interfaces` then `apply` before the backend starts: it re-pins each logical interface to the present NIC **by position** while keeping its addressing, then re-applies. So after the `net.ifnames` rename, or on a GNS3 clone with a different NIC set, the box self-heals without anyone clicking "Populate from system NICs".
- The backend unit starts `Before=nginx`, so a 502 cleanly means "backend died", not a firewall problem.
- The per-boot session secret is generated in `/run/izzy`, so cloned VMs get distinct secrets and a reboot invalidates old cookies.

## Out of scope (v1)

Outbound/egress filtering, VPN, IDS/IPS, QoS, HA, source-port matching, ICMP-type granularity, named aliases, and time-based rules. (Zone-based firewalling is no longer fully out: an optional **Zones** view, switched on in Settings, presents a from-zone -> to-zone matrix as a lossless lens over the rules - it renders no `nft` of its own, so `rules.csv` stays the single source of truth.) The free-text columns in `rules.csv` leave room to add aliases later without a schema change.

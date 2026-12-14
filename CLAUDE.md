# Izzy Firewall (IF) - permanent memory

This file is the permanent working memory for the Izzy Firewall project (`~/if`,
github.com/OHIO-ECT/if). It is auto-loaded by Claude Code when working in this repo and
is git-tracked, so it travels with every clone. Read and follow it on every session.

## Hard rules

### Never use em dashes or en dashes (applies everywhere, not just this repo)
Never use em dashes or en dashes anywhere: chat responses, code, comments, docstrings,
UI strings, commit messages, docs. Use a plain hyphen "-", a comma, a colon, or
parentheses instead. The user stated this as a hardcore rule: NEVER, EVER. Write only
ASCII punctuation (a middle dot and arrow glyphs are acceptable; em and en dashes are
not). Before saving any file or sending any message, scrub for the two forbidden
characters and replace them.

### Every fix must be durable in setup.sh AND live on the box
Every change must land in TWO places:
1. The repo / `setup.sh`, so a fresh `git clone` + `sudo ./setup.sh` reproduces it.
2. The running copy on the box, so it is live immediately.

Never leave a change in only one place.

How to apply:
- Put config/service fixes in `deploy/` artifacts; put backend/frontend fixes in the
  source tree (repo durability).
- Push to the running copy with `sudo ./setup.sh --update` (syncs code + UI to
  `/opt/izzy/app`, editable pip install, reinstalls unit + nginx, restarts
  izzy-backend, reloads nginx; no network/firewall/DNS changes).
- The live box runs from `/opt/izzy/app` (not `~/if`), so a repo edit alone is NOT live
  until pushed.
- On THIS box `itsclass` has passwordless sudo, so Claude runs `sudo ./setup.sh --update`
  itself as part of the change. Do not hand the command to the user. If a box ever lacks
  passwordless sudo (`sudo -n true` fails), fall back to giving the user the exact
  command.

### If IF is installed on this machine, update the running copy too
When you change the software AND the project is also installed (running) on the machine
you are working on, updating the running/test copy is PART of the change, not an
optional follow-up. A change that lands only in the `~/if` repo is not done.

How to apply:
- Detect the install: `/opt/izzy/app` exists (the live box runs from there, not `~/if`),
  and `izzy-backend` is a systemd service. If present, the running copy must be updated
  in the same task.
- Push frontend/backend code with `sudo ./setup.sh --update`. Changes that touch
  packages or the network/renderer need a full `sudo ./setup.sh` (see the NetworkManager
  note below).
- `itsclass` has passwordless sudo on this box, so Claude runs the push itself (do not
  hand the user a command), then confirms the running copy reflects the change (e.g.
  re-check the file under `/opt/izzy/app`, or `systemctl status izzy-backend`). The
  change is not done until the live copy is updated. Fall back to handing the user the
  command only if `sudo -n true` fails.
- This sharpens the "durable in setup.sh AND live" rule above: repo for durability,
  running copy so it works on THIS box now. (Docs like this file are repo-only; they are
  never read from `/opt/izzy/app`, so they need no push.)

### Log every shipped change in TODO.md
Every change that ships (lands in the repo AND on the box) gets a Done entry in `TODO.md` -
including small UI fixes, bug fixes, and refinements, not just big features. Do not leave
shipped work as informal "session tail" notes; if it shipped, it gets an entry.

How to apply:
- Give it an ID reusing the area letters (F firewall, N NAT/network, S DHCP/DNS, L lifecycle,
  O observe, A auth, P provisioning, U UI), a short feature title, a tier (S/M/L/XL), and a
  Notes cell citing the files/functions touched and any tests added.
- Add it to the Done table and refresh the "most recent ships" line.
- TODO.md is a repo-only doc (never read from `/opt/izzy/app`), so it needs no `--update` push.

### Apply changes to the live test box; do not nag about commits
This box is a live TEST box. After a config / firewall / rules change, APPLY it to the
live box yourself so it is actually running - do not leave it staged for the user to
apply.

How to apply:
- Use the apply engine: `apply_change(message)` (renders, validates, dry-checks with
  `nft -c`, swaps live nft / reloads dnsmasq+NM+sshd, and commits the config tree).
  Run it with the service env (`IZZY_CONFIG_DIR=/etc/izzy/config`, `IZZY_APPLY=on`, etc.,
  matching the izzy-backend unit) under sudo.
- SAFETY (this box is reached over WAN SSH): before applying a firewall change, confirm
  the rendered nft still contains the anti-lockout paths - `iif "lo" accept`, the
  established/related accept, the SSH rule (WAN tcp/22), and the web-UI rule (LAN tcp/80,
  r-0005) - so the apply cannot drop the session. Established connections survive the nft
  swap via the unconditional established/related accept.
- The user knows the git / GitHub workflow and commits + pushes themselves. Do NOT end
  messages asking them to commit, push, or click Commit/Apply - just apply it and report
  what is now live.

### Networking uses NetworkManager
This project manages host network and interface configuration with NetworkManager,
not systemd-networkd.

Implemented 2026-06-25:
- Renderer `backend/izzy/renderers/networkmanager.py` (`render_networkmanager`)
  compiles interfaces.csv + routes.csv into NetworkManager keyfiles. DHCP maps to
  `method=auto`, a static CIDR to `method=manual` + `address1=`, IPv6 to `ignore`.
- `apply.py` writes the keyfiles to `/etc/NetworkManager/system-connections`
  (`IZZY_NM_CONN_DIR`) at mode 0600, then runs `nmcli connection reload` and
  `nmcli connection up <id>` per connection.
- `setup.sh` installs `network-manager` and flips the renderer to NetworkManager via
  `deploy/netplan/00-izzy-nm.yaml` + `netplan apply`, disabling systemd-networkd
  unless `--keep-networkd` is passed.

Implemented 2026-06-26:
- NM is stopped from auto-creating "Wired connection N" defaults:
  `deploy/NetworkManager/conf.d/00-izzy.conf` sets `[main] no-auto-default=*`, and
  both `setup.sh` and `apply.py` (`_delete_auto_wired`) delete any existing
  `Wired connection *`. Reason: a saved auto-profile pins to the NIC MAC, which
  changes on every GNS3 clone, so it renumbers itself and competes with
  izzy-wan/izzy-lan. izzy's keyfiles are the only wired profiles on the box.
- `setup.sh` prints a startup warning before the confirm prompt: live WAN/LAN device
  names (read from `/sys/class/net`, since predictable names vary with the VM's
  hardware/PCI layout), the `Wired connection *` deletion, the LAN DHCP pool, and NAT.
- NAT: `render_nft` emits a `postrouting` masquerade chain out the WAN device when
  the `nat_enabled` setting is on (default true), scoped to IPv4 via `meta nfproto
  ipv4`. This makes the box a router that NATs (LAN/OPT clients reach the uplink),
  not a pure router. Toggle in the Web UI Settings, then Apply. The `nat_enabled`
  setting mirrors `ipv6_enabled` across schemas.py, settings.csv, settings API, and
  system status.

Per the durability rule, a live box needs `sudo ./setup.sh` (full run, not just
`--update`) to pick up the package install and the renderer flip, because `--update`
makes no network changes. See the "durable in setup.sh AND live" rule above.

### SSH server toggle

Implemented 2026-06-28:
- Two settings (mirroring `nat_enabled`/`ipv6_enabled` across schemas.py, settings.csv,
  the settings API, and system status): `ssh_enabled` (bool, default false - a firewall
  appliance should not expose SSH unless deliberately turned on) and `ssh_listen` (CSV of
  interface NAMES; empty = listen on all interfaces).
- `renderers/sshd.py` (`render_sshd`) compiles those into an sshd drop-in
  (`/etc/ssh/sshd_config.d/00-izzy.conf`, `IZZY_SSHD_DROPIN`): empty `ssh_listen` emits no
  ListenAddress (sshd default), otherwise one `ListenAddress` per selected interface IP -
  the static host IP from interfaces.csv, else the live DHCP address. Selected-but-none-
  resolvable falls back to loopback (never silently listen-all).
- `apply.py` `_apply_ssh` (called from `apply_change` and `reapply_from_tree`, so it runs on
  every Apply and every boot) writes the drop-in only when `IZZY_APPLY` is on (a render
  artifact always goes to RENDER_DIR), then matches `ssh_enabled`: off runs
  `systemctl disable --now ssh.socket ssh.service`; on disables `ssh.socket` and runs
  `systemctl enable --now ssh.service` + `reload ssh.service` to pick up ListenAddress.
  Ubuntu 24.04 socket-activates sshd, and the socket ignores ListenAddress and keeps port
  22 open if only the service is stopped (A3). Service calls are best-effort
  (check=False) so a box without openssh-server does not fail the apply.
- UI: Settings page (reached from Main Menu -> Settings) has the SSH on/off pill plus an
  interface checkbox list. `setup.sh` installs `openssh-server`.
- Note: enabling SSH still needs a Rules entry allowing tcp/22 to-firewall on those
  interfaces; the toggle manages sshd only, not the firewall. Since the default is OFF,
  the next Apply/boot stops sshd - which drops a VS Code Remote / SSH session unless SSH is
  enabled in the UI first.

#!/usr/bin/env bash
#
# Izzy Firewall (IF) - fresh-VM provisioner.
#
#   git clone https://github.com/OHIO-ECT/if.git ~/if
#   cd ~/if && sudo ./setup.sh
#
# Installs and configures everything a brand-new Ubuntu 24.04 GNS3 VM needs to be
# a working teaching firewall. Idempotent - safe to re-run.
#
# Flags:
#   --update         push code + UI + service files to the running copy and restart,
#                    with NO network/firewall/DNS changes. Use this to make a repo
#                    change live on an already-provisioned box.
#   --install-only   install + configure, but do NOT apply the firewall live or
#                    touch networking (use on a box you don't want to reconfigure).
#   --keep-networkd  leave systemd-networkd managing interfaces (skip the NetworkManager flip).
#   --yes            skip the "this reconfigures the box" confirmation prompt.
#   --no-reboot      do not offer the end-of-run reboot (net.ifnames=0 needs one to
#                    take effect; without it NICs stay ens* until the next reboot).
#   --dev-config[=ZIP]  full build, then load a dev config tree from an exported zip
#                    (default: configs/dev-izzy-config.zip) and reboot the box. This is
#                    the "provision a box ready for me to work on" one-shot: it builds,
#                    imports + applies the saved config, then reboots (so eth0.. naming
#                    and izzy-detect's boot remap activate). Implies a full provision, so
#                    it cannot be combined with --install-only. Honors --no-reboot to skip
#                    the final reboot. The config is applied on the reboot regardless.
#
# WARNING: by default this flips interface management to NetworkManager, frees
# port 53 from systemd-resolved, and applies a live nftables ruleset. That is the
# point on a disposable VM, but it will drop a live SSH session on a desktop. Do
# not run it on a machine you can't reach via console. When run over SSH it
# refuses to proceed without an explicitly typed "yes" (the --yes flag does not
# bypass this), since the reconfigure usually severs the SSH connection itself.

set -euo pipefail

# ---- config ----------------------------------------------------------------
APP_DIR=/opt/izzy/app
VENV_DIR=/opt/izzy/venv
CONFIG_DIR=/etc/izzy/config
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

INSTALL_ONLY=0
KEEP_NETWORKD=0
ASSUME_YES=0
UPDATE=0
NO_REBOOT=0
DEV_CONFIG=0
DEV_CONFIG_ZIP="$SCRIPT_DIR/configs/dev-izzy-config.zip"
for arg in "$@"; do
  case "$arg" in
    --update) UPDATE=1 ;;
    --install-only) INSTALL_ONLY=1 ;;
    --keep-networkd) KEEP_NETWORKD=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
    --no-reboot) NO_REBOOT=1 ;;
    --dev-config) DEV_CONFIG=1 ;;
    --dev-config=*) DEV_CONFIG=1; DEV_CONFIG_ZIP="${arg#*=}" ;;
    *) echo "unknown flag: $arg" >&2; exit 2 ;;
  esac
done

# --dev-config wants a full provision (it imports + applies a config tree, then reboots).
# --install-only skips the live apply, and --update makes no config changes, so neither
# composes with it. Fail fast rather than silently doing half the job.
if [ "$DEV_CONFIG" -eq 1 ]; then
  [ "$INSTALL_ONLY" -eq 0 ] || die "--dev-config cannot be combined with --install-only (it needs the full build + live apply)."
  [ "$UPDATE" -eq 0 ] || die "--dev-config cannot be combined with --update (use a full run)."
  [ -f "$DEV_CONFIG_ZIP" ] || die "--dev-config: config zip not found: $DEV_CONFIG_ZIP"
fi

log()  { printf '\033[0;32m[izzy]\033[0m %s\n' "$*"; }
warn() { printf '\033[0;33m[izzy]\033[0m %s\n' "$*"; }
die()  { printf '\033[0;31m[izzy] %s\033[0m\n' "$*" >&2; exit 1; }

# True when this invocation arrived over SSH. sudo usually strips the SSH_* vars,
# so also walk the process ancestry for an sshd parent (covers `sudo ./setup.sh`).
is_ssh_session() {
  if [ -n "${SSH_CONNECTION:-}" ] || [ -n "${SSH_CLIENT:-}" ] || [ -n "${SSH_TTY:-}" ]; then
    return 0
  fi
  local pid=$PPID comm
  while [ "${pid:-0}" -gt 1 ]; do
    comm=$(cat "/proc/$pid/comm" 2>/dev/null) || break
    case "$comm" in sshd|sshd-session) return 0 ;; esac
    pid=$(awk '/^PPid:/{print $2}' "/proc/$pid/status" 2>/dev/null) || break
  done
  return 1
}

# Resolve the box admin (who should get passwordless live-push). Order:
# IZZY_SUDO_USER override -> SUDO_USER (whoever ran sudo) -> owner of the repo dir
# (covers `setup.sh` run as raw root). Empty if only root resolves. No hardcoded
# username, so this works on any clone under any account.
admin_user() {
  local u="${IZZY_SUDO_USER:-${SUDO_USER:-}}"
  [ -n "$u" ] || u="$(stat -c %U "$SCRIPT_DIR" 2>/dev/null || true)"
  if [ -n "$u" ] && [ "$u" != "root" ] && id "$u" >/dev/null 2>&1; then
    printf '%s' "$u"
  fi
}

# Install the scoped NOPASSWD drop-in so the admin can push changes live without a
# password (the "update both repo and live" workflow). Validated with visudo before
# it lands, so a bad template can never break sudo.
install_sudoers() {
  local u tmpl tmp; u="$(admin_user)"; tmpl="$SCRIPT_DIR/deploy/sudoers.d/izzy.template"
  if [ -z "$u" ]; then
    warn "No non-root admin user detected; set IZZY_SUDO_USER=<name> and re-run to enable"
    warn "passwordless live-push. Skipping sudoers drop-in."
    return 0
  fi
  [ -f "$tmpl" ] || { warn "missing $tmpl; skipping sudoers drop-in."; return 0; }
  log "Installing scoped passwordless live-push sudoers for '$u'..."
  tmp="$(mktemp)"
  sed -e "s|__IZZY_USER__|$u|g" -e "s|__REPO_DIR__|$SCRIPT_DIR|g" -e "s|__APP_DIR__|$APP_DIR|g" \
    "$tmpl" > "$tmp"
  if visudo -cf "$tmp" >/dev/null 2>&1; then
    install -m0440 -o root -g root "$tmp" /etc/sudoers.d/izzy
    log "Passwordless live-push enabled for '$u'."
  else
    warn "Generated sudoers failed visudo validation; NOT installing (check the template)."
  fi
  rm -f "$tmp"
}

# Set the box hostname to the teaching firewall name and keep /etc/hosts in sync,
# so the prompt, the Web UI, and sudo all show 'izzy-firewall'. Idempotent: a no-op
# once the name is already set.
set_hostname() {
  local want="izzy-firewall" cur
  cur="$(hostname 2>/dev/null || true)"
  if [ "$cur" != "$want" ]; then
    log "Setting hostname to '$want' (was '${cur:-unset}')..."
    hostnamectl set-hostname "$want" 2>/dev/null || printf '%s\n' "$want" > /etc/hostname
    # Repoint the 127.0.1.1 loopback line at the new name (replace, do not
    # duplicate); append one only if no such line exists yet.
    if grep -qE '^127\.0\.1\.1[[:space:]]' /etc/hosts; then
      sed -i -E "s/^127\.0\.1\.1[[:space:]].*/127.0.1.1 $want/" /etc/hosts
    else
      printf '127.0.1.1 %s\n' "$want" >> /etc/hosts
    fi
  fi
}

# Disable predictable / biosdevname NIC naming so interfaces come up as eth0, eth1,
# ... in stable positional order (reinforces IF's positional WAN/LAN/OPT detect).
# Installed as a grub.d drop-in that overrides GRUB_CMDLINE_LINUX (grub-mkconfig
# sources /etc/default/grub.d/*.cfg after /etc/default/grub). Idempotent; takes
# effect on the next reboot.
install_grub_cmdline() {
  local src="$SCRIPT_DIR/deploy/default/grub.d/99-izzy.cfg"
  [ -f "$src" ] || { warn "missing $src; skipping grub cmdline drop-in."; return 0; }
  log "Installing GRUB cmdline drop-in (net.ifnames=0 biosdevname=0)..."
  install -D -m0644 "$src" /etc/default/grub.d/99-izzy.cfg
  if command -v update-grub >/dev/null 2>&1; then
    update-grub >/dev/null 2>&1 || warn "update-grub failed; run 'sudo update-grub' manually."
  else
    warn "update-grub not found; drop-in installed but grub.cfg not regenerated."
  fi
}

# Map the box's own hostname to loopback when it does not already resolve, so sudo
# stops printing 'unable to resolve host <name>' on every call.
ensure_hostname() {
  local h; h="$(hostname 2>/dev/null || true)"
  if [ -n "$h" ] && ! getent hosts "$h" >/dev/null 2>&1; then
    log "Adding '$h' to /etc/hosts (silences the sudo host-resolution warning)..."
    printf '127.0.1.1 %s\n' "$h" >> /etc/hosts
  fi
}

# Drop an "Izzy Firewall" launcher on the admin's desktop that opens the default
# browser to the web UI, using the app's own logo (frontend/assets/logo.png) as the
# icon. Best-effort: the file is always written, while GNOME-trust steps that need a
# live login session are allowed to fail without aborting setup.
install_desktop_icon() {
  local u home uid grp desktop dst icon="$APP_DIR/frontend/assets/logo.png"
  u="$(admin_user)"
  if [ -z "$u" ]; then
    warn "No admin user detected; skipping desktop launcher."
    return 0
  fi
  home="$(getent passwd "$u" | cut -d: -f6)"
  if [ -z "$home" ] || [ ! -d "$home" ]; then
    warn "No home directory for '$u'; skipping desktop launcher."
    return 0
  fi
  uid="$(id -u "$u")"; grp="$(id -gn "$u")"

  # Resolve the localized Desktop dir from the user's own XDG config (runuser does
  # not set HOME, so pass it); fall back to ~/Desktop.
  desktop="$(runuser -u "$u" -- env HOME="$home" XDG_RUNTIME_DIR="/run/user/$uid" \
    xdg-user-dir DESKTOP 2>/dev/null || true)"
  [ -n "$desktop" ] || desktop="$home/Desktop"
  install -d -o "$u" -g "$grp" "$desktop"

  dst="$desktop/izzy-firewall.desktop"
  cat > "$dst" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=Izzy Firewall
Comment=Open the Izzy Firewall web UI in the default browser
Exec=xdg-open http://localhost/
Icon=$icon
Terminal=false
Categories=Network;
StartupNotify=true
EOF
  chmod 0755 "$dst"
  chown "$u":"$grp" "$dst"

  # GNOME flags launchers it does not trust as "Untrusted"; clearing that needs the
  # executable bit (set above) AND trusted metadata written through the user's
  # session bus. Best-effort - the user can also right-click > Allow Launching.
  runuser -u "$u" -- env HOME="$home" XDG_RUNTIME_DIR="/run/user/$uid" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
    gio set "$dst" metadata::trusted true >/dev/null 2>&1 || true

  # Park it in the desktop's upper-left grid cell. The GNOME "ding" extension reads
  # this gvfs metadata on session start, so "0,0" pins it top-left on a fresh login.
  runuser -u "$u" -- env HOME="$home" XDG_RUNTIME_DIR="/run/user/$uid" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
    gio set "$dst" metadata::nautilus-icon-position "0,0" >/dev/null 2>&1 || true

  log "Desktop launcher installed for '$u' -> $dst (top-left, opens http://localhost/)."
}

# ---- preflight -------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || die "run as root: sudo ./setup.sh"
. /etc/os-release 2>/dev/null || true
[ "${ID:-}" = "ubuntu" ] || warn "expected Ubuntu (found ${ID:-unknown}); continuing anyway."

# --- update mode: push repo changes to the running copy, nothing destructive ---
if [ "$UPDATE" -eq 1 ]; then
  log "Update mode: syncing code + UI to $APP_DIR and restarting (no network/firewall changes)."
  mkdir -p "$APP_DIR"
  tar -C "$SCRIPT_DIR" --exclude=.git --exclude='__pycache__' -cf - . | tar -C "$APP_DIR" -xf -
  [ -d "$VENV_DIR" ] || python3 -m venv "$VENV_DIR"
  "$VENV_DIR/bin/pip" install -q -e "$APP_DIR/backend" >/dev/null
  install -m0644 "$SCRIPT_DIR/deploy/systemd/izzy-backend.service" /etc/systemd/system/izzy-backend.service
  install -m0644 "$SCRIPT_DIR/deploy/systemd/izzy-detect.service" /etc/systemd/system/izzy-detect.service
  install -m0644 "$SCRIPT_DIR/deploy/nginx/izzy.conf" /etc/nginx/sites-available/izzy.conf
  ln -sf /etc/nginx/sites-available/izzy.conf /etc/nginx/sites-enabled/izzy.conf
  systemctl daemon-reload
  systemctl enable izzy-detect >/dev/null 2>&1 || true
  systemctl restart izzy-backend
  systemctl reload nginx 2>/dev/null || systemctl restart nginx
  set_hostname
  install_grub_cmdline
  ensure_hostname
  install_sudoers
  install_desktop_icon
  log "Update complete. Hard-refresh the browser (Ctrl+Shift+R)."
  exit 0
fi

if [ "$INSTALL_ONLY" -eq 0 ]; then
  # First two non-virtual NICs in sorted order become WAN, LAN (same convention
  # as detect-interfaces). Computed live so the listed names are always real:
  # before the net.ifnames=0 reboot they are still ens*, after it they are eth0..
  # (izzy-detect re-pins the config to whatever names the box actually has).
  IZ_NICS=()
  for d in $(ls /sys/class/net 2>/dev/null | sort); do
    case "$d" in lo|docker*|veth*|br-*|virbr*|tun*|tap*|vnet*) continue;; esac
    IZ_NICS+=("$d")
  done
  WAN_DEV="${IZ_NICS[0]:-<none detected>}"
  LAN_DEV="${IZ_NICS[1]:-<none detected>}"
  warn "setup.sh will RECONFIGURE this box's networking and firewall:"
  warn "  * ALL NetworkManager \"Wired connection *\" profiles will be DELETED."
  warn "  * ${WAN_DEV}  ->  WAN : DHCP client (address from the upstream network)."
  warn "  * ${LAN_DEV}  ->  LAN : static 10.0.0.254/24, DHCP pool 10.0.0.100-10.0.0.200, NAT to WAN."
  warn "  * systemd-resolved stub off (frees :53 for dnsmasq); a live nftables firewall applied."
  warn "  If those are not the right cards, fix the WAN/LAN Device in the Web UI after setup."
  if is_ssh_session; then
    # The renderer flip + new keyfiles will almost certainly drop THIS SSH
    # session, so require an explicit typed "yes". --yes does NOT bypass this:
    # auto-confirming a network reconfigure over SSH is how you lock yourself out
    # mid-run. Run from the VM console instead.
    warn "SSH SESSION DETECTED. Applying this will very likely drop your connection;"
    warn "run it from the VM console instead. If you must do it over SSH, run inside"
    warn "screen (or tmux) so setup survives a dropped link:  screen -S izzy  then re-run."
    warn "To proceed anyway, type the word 'yes'."
    read -r -p "Type 'yes' to continue over SSH: " ans </dev/tty 2>/dev/tty \
      || die "aborted (no terminal to confirm over SSH)."
    [ "$ans" = "yes" ] || die "aborted (SSH safety)."
  elif [ "$ASSUME_YES" -eq 0 ]; then
    read -r -p "Continue? [y/N] " ans
    [ "${ans,,}" = "y" ] || die "aborted."
  fi
fi

# ---- 1. packages -----------------------------------------------------------
log "Installing packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
  nginx python3-venv python3-pip conntrack dnsmasq nftables network-manager git curl ca-certificates \
  openssh-server \
  jool-dkms jool-tools \
  xdg-utils xdg-user-dirs \
  >/dev/null
log "Packages installed."

# Jool (NAT64) kernel module: load it at boot so the backend can (re)load its NAT64
# instance on every apply. The module is inert until an instance is configured, so this
# is harmless when NAT64 is off. (jool-dkms builds against the running kernel above.)
echo "jool" > /etc/modules-load.d/izzy-jool.conf
modprobe jool 2>/dev/null || warn "jool module not loadable yet (a reboot after a kernel update may be needed)."

# ---- 2. systemd-resolved stub off (frees :53 for dnsmasq) ------------------
log "Disabling systemd-resolved stub listener (port 53)..."
mkdir -p /etc/systemd/resolved.conf.d
cat > /etc/systemd/resolved.conf.d/izzy.conf <<'EOF'
[Resolve]
DNSStubListener=no
EOF
systemctl restart systemd-resolved || warn "could not restart systemd-resolved"

# ---- 3. kernel forwarding --------------------------------------------------
log "Enabling IP forwarding..."
install -m0644 "$SCRIPT_DIR/deploy/sysctl.d/99-izzy-forward.conf" /etc/sysctl.d/99-izzy-forward.conf
sysctl --system >/dev/null

# ---- 4. install app + venv -------------------------------------------------
log "Installing application to $APP_DIR..."
mkdir -p "$APP_DIR"
# copy the repo (excluding the source .git) to a stable system path
tar -C "$SCRIPT_DIR" --exclude=.git --exclude='__pycache__' -cf - . | tar -C "$APP_DIR" -xf -

log "Creating Python venv + installing backend (this pulls FastAPI/uvicorn/pydantic)..."
python3 -m venv "$VENV_DIR"
"$VENV_DIR/bin/pip" install -q --upgrade pip >/dev/null
# Editable install: a re-run of setup.sh re-syncs the code into $APP_DIR and the
# service picks it up on restart, with no version-bump dance.
"$VENV_DIR/bin/pip" install -q -e "$APP_DIR/backend" >/dev/null
log "Backend installed."

# ---- 5. seed the config tree (positional interface convention) -------------
log "Seeding config tree at $CONFIG_DIR..."
mkdir -p "$CONFIG_DIR"
if [ ! -f "$CONFIG_DIR/rules.csv" ]; then
  cp "$APP_DIR"/config-defaults/* "$CONFIG_DIR"/

  # Populate interfaces from the system's NICs: 1st = WAN, 2nd = LAN, rest =
  # OPT1, OPT2, ... (the same logic the UI's "Populate from system NICs" uses).
  log "Detecting NICs and populating interfaces (WAN, LAN, OPT1, OPT2, ...)..."
  IZZY_CONFIG_DIR="$CONFIG_DIR" IZZY_VAR_DIR=/var/lib/izzy IZZY_RUN_DIR=/run/izzy \
    "$VENV_DIR/bin/izzy-ctl" detect-interfaces
else
  log "Config tree already present - leaving it untouched."
fi

# ---- 6. runtime dirs -------------------------------------------------------
log "Creating runtime directories..."
install -m0644 "$SCRIPT_DIR/deploy/tmpfiles.d/izzy.conf" /etc/tmpfiles.d/izzy.conf
systemd-tmpfiles --create /etc/tmpfiles.d/izzy.conf || true

# ---- 7. service units ------------------------------------------------------
log "Installing systemd units + nginx site..."
install -m0644 "$SCRIPT_DIR/deploy/systemd/izzy-backend.service" /etc/systemd/system/izzy-backend.service
install -m0644 "$SCRIPT_DIR/deploy/systemd/izzy-detect.service" /etc/systemd/system/izzy-detect.service
install -m0644 "$SCRIPT_DIR/deploy/nginx/izzy.conf" /etc/nginx/sites-available/izzy.conf
ln -sf /etc/nginx/sites-available/izzy.conf /etc/nginx/sites-enabled/izzy.conf
rm -f /etc/nginx/sites-enabled/default
systemctl daemon-reload
# Boot-time interface remap (re-pin device names after the net.ifnames rename / on
# a clone, then apply). Enabled so it runs every boot; idempotent when nothing moved.
systemctl enable izzy-detect >/dev/null 2>&1 || true

# Admin conveniences: name the box, disable predictable NIC naming, resolve own
# hostname for sudo, grant scoped passwordless live-push, and drop a browser
# launcher for the web UI on the admin's desktop.
set_hostname
install_grub_cmdline
ensure_hostname
install_sudoers
install_desktop_icon

# ---- 8. init the git config tree + tag default -----------------------------
log "Initialising git config tree..."
IZZY_CONFIG_DIR="$CONFIG_DIR" IZZY_CONFIG_DEFAULTS="$APP_DIR/config-defaults" \
  IZZY_VAR_DIR=/var/lib/izzy IZZY_RUN_DIR=/run/izzy \
  "$VENV_DIR/bin/izzy-ctl" init

# ---- 9. networking + live apply --------------------------------------------
if [ "$INSTALL_ONLY" -eq 0 ]; then
  log "Ensuring NetworkManager / systemd-resolved are running..."
  systemctl enable --now NetworkManager >/dev/null 2>&1 || warn "could not start NetworkManager"
  systemctl enable --now systemd-resolved >/dev/null 2>&1 || true

  # Stop NM inventing its own "Wired connection N" defaults; izzy's keyfiles are
  # the only wired profiles this box should carry. Then delete any that already
  # exist (e.g. the desktop install's "Wired connection 1") so they cannot
  # compete with izzy-wan / izzy-lan or renumber themselves on a GNS3 clone.
  log "Suppressing NetworkManager auto-default profiles and clearing strays..."
  install -D -m0644 "$SCRIPT_DIR/deploy/NetworkManager/conf.d/00-izzy.conf" \
    /etc/NetworkManager/conf.d/00-izzy.conf
  nmcli general reload 2>/dev/null || systemctl reload NetworkManager 2>/dev/null || true
  nmcli -t -f NAME connection show 2>/dev/null | grep '^Wired connection' | while read -r c; do
    nmcli connection delete "$c" >/dev/null 2>&1 || true
  done

  # Flip first so NetworkManager owns the interfaces before izzy writes keyfiles.
  if [ "$KEEP_NETWORKD" -eq 0 ]; then
    log "Handing interface management to NetworkManager (renderer flip; disabling systemd-networkd)..."
    install -m0600 "$SCRIPT_DIR/deploy/netplan/00-izzy-nm.yaml" /etc/netplan/00-izzy-nm.yaml
    netplan generate >/dev/null 2>&1 || warn "netplan generate failed"
    netplan apply    >/dev/null 2>&1 || warn "netplan apply failed"
    systemctl disable --now systemd-networkd >/dev/null 2>&1 || true
  fi

  log "Applying the firewall + services (render -> nft -> dnsmasq -> NetworkManager)..."
  IZZY_CONFIG_DIR="$CONFIG_DIR" IZZY_CONFIG_DEFAULTS="$APP_DIR/config-defaults" \
    IZZY_VAR_DIR=/var/lib/izzy IZZY_RUN_DIR=/run/izzy IZZY_APPLY=on \
    "$VENV_DIR/bin/izzy-ctl" apply || warn "live apply reported a problem (see output above)"
else
  warn "--install-only: skipping live firewall apply and the NetworkManager flip."
fi

# ---- 9b. load the dev config tree (--dev-config) ---------------------------
# Overwrite the seeded tree with an exported config zip, commit it, and apply live.
# Done before the services start (step 10) so izzy-backend comes up already serving the
# imported config. The reboot at the end re-pins interfaces and reapplies regardless.
if [ "$DEV_CONFIG" -eq 1 ]; then
  log "Loading config from $DEV_CONFIG_ZIP ..."
  IZZY_CONFIG_DIR="$CONFIG_DIR" IZZY_CONFIG_DEFAULTS="$APP_DIR/config-defaults" \
    IZZY_VAR_DIR=/var/lib/izzy IZZY_RUN_DIR=/run/izzy IZZY_APPLY=on \
    "$VENV_DIR/bin/izzy-ctl" import "$DEV_CONFIG_ZIP" \
    || warn "config import reported a problem (see output above); the box still booted with the seeded tree."
fi

# ---- 10. start services ----------------------------------------------------
log "Starting services..."
# restart (not just enable --now) so a re-run applies updated code/unit/frontend.
systemctl enable izzy-backend >/dev/null
systemctl restart izzy-backend
sleep 1
systemctl restart nginx

# ---- done ------------------------------------------------------------------
IP=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)
log "Done."
echo
echo "  Izzy Firewall is up."
echo "    Web UI : http://${IP:-<box-ip>}/"
echo "    API    : http://${IP:-<box-ip>}/api/v1   (Swagger at /docs)"
echo "    Login  : admin / admin"
echo
echo "    Backend:  systemctl status izzy-backend"
echo "    Logs:     journalctl -u izzy-backend -f"

# ---- 11. reboot to activate net.ifnames=0 ----------------------------------
# net.ifnames=0 (the grub.d drop-in) only takes effect on a reboot. Until then the
# NICs keep their predictable names (ens*). On the reboot they become eth0..ethN and
# izzy-detect re-pins + re-applies the interfaces automatically. Only offer this on a
# full provision, only when a non-eth NIC is still present (a reboot is actually
# needed), and never non-interactively or with --no-reboot.

# --dev-config asked for "build, load config, reboot": reboot unconditionally (not just
# when NICs need renaming, and without prompting), since the reboot is the requested
# final step. --no-reboot is still honored as the escape hatch.
if [ "$DEV_CONFIG" -eq 1 ]; then
  echo
  if [ "$NO_REBOOT" -eq 1 ]; then
    warn "Dev config loaded. Reboot skipped (--no-reboot). Run 'sudo reboot' to finish."
  else
    log "Dev config loaded. Rebooting to activate eth0.. naming and reapply..."
    reboot
  fi
elif [ "$INSTALL_ONLY" -eq 0 ] && [ "$UPDATE" -eq 0 ]; then
  needs_rename=0
  for d in $(ls /sys/class/net 2>/dev/null | sort); do
    case "$d" in lo|docker*|veth*|br-*|virbr*|tun*|tap*|vnet*|eth*) continue;; esac
    needs_rename=1; break
  done
  if [ "$needs_rename" -eq 1 ]; then
    echo
    warn "net.ifnames=0 is set but not active yet: a reboot renames the NICs to"
    warn "eth0..ethN, after which izzy-detect re-pins and re-applies them automatically."
    if [ "$NO_REBOOT" -eq 1 ] || [ ! -t 0 ]; then
      warn "Reboot when ready:  sudo reboot   (skipped: --no-reboot or non-interactive)."
    else
      read -r -p "Reboot now to activate eth0.. naming and remap interfaces? [y/N] " ans
      if [ "${ans,,}" = "y" ]; then
        log "Rebooting..."
        reboot
      else
        warn "Not rebooting. Run 'sudo reboot' later to activate eth0.. naming."
      fi
    fi
  fi
fi

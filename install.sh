#!/usr/bin/env bash
#
# dnsec install.sh — install/uninstall dnsec and fully replace other DNS
# resolvers on a systemd Linux distro. Idempotent; --dry-run prints actions.
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PREFIX="/usr/local"
CONFIG_SRC=""
UNINSTALL=0
DRY_RUN=0
PURGE=0
WITH_DBUS=0
NO_BUILD=0
IMMUTABLE=0

BIN_DIR="$PREFIX/bin"
DNSEC_BIN="$BIN_DIR/dnsec"
CONFIG_DST="/etc/dnsec/dnsec.json"
UNIT_DST="/etc/systemd/system/dnsec.service"
UNIT_TEMPLATE="$SCRIPT_DIR/packaging/systemd/dnsec.service"
NSSWITCH="/etc/nsswitch.conf"
NSSWITCH_BAK="/etc/nsswitch.conf.dnsec.bak"
NM_CONF="/etc/NetworkManager/conf.d/90-dnsec.conf"
RESOLV_CONF="/etc/resolv.conf"
RESOLV_MARK="# managed by dnsec install.sh"
RESOLV_BAK="/etc/resolv.conf.dnsec.bak"

RESOLVER_UNITS=(
  systemd-resolved.service
  dnsmasq.service dnsmasq
  unbound.service unbound
  named.service bind9.service named-chroot.service
  coredns.service pdns.service
)

UNIT_FILES=""

if [[ -t 1 ]]; then
  C_INFO=$'\033[1;34m'; C_WARN=$'\033[1;33m'; C_ERR=$'\033[1;31m'
  C_OK=$'\033[1;32m';   C_DRY=$'\033[1;36m';  C_RST=$'\033[0m'
else
  C_INFO=""; C_WARN=""; C_ERR=""; C_OK=""; C_DRY=""; C_RST=""
fi

info() { printf '%s[info]%s %s\n'  "$C_INFO" "$C_RST" "$*"; }
warn() { printf '%s[warn]%s %s\n'  "$C_WARN" "$C_RST" "$*" >&2; }
err()  { printf '%s[err]%s %s\n'   "$C_ERR"  "$C_RST" "$*" >&2; }
ok()   { printf '%s[ ok ]%s %s\n'  "$C_OK"   "$C_RST" "$*"; }
dry()  { printf '%s[dry-run]%s would %s\n' "$C_DRY" "$C_RST" "$*"; }

usage() {
  cat <<EOF
Usage: sudo ./install.sh [options]

Options:
  --config <path>   Source config (default: $SCRIPT_DIR/dnsec.json)
  --prefix <dir>    Install prefix (default: /usr/local; binary -> \$prefix/bin/dnsec)
  --uninstall       Remove dnsec and restore system resolver settings
  --dry-run         Print planned actions, execute nothing
  --purge           Also remove resolver packages via the detected package manager
  --with-dbus       Build with --features dbus and install D-Bus policy files
  --no-build        Skip cargo build, use existing target/release artifacts
  --immutable       chattr +i /etc/resolv.conf after writing it
  -h, --help        Show this help

Environment:
  SUDO=1            Bypass the root check (non-root testing)
EOF
}

while (( $# )); do
  case "$1" in
    --config)    CONFIG_SRC="${2:?--config requires a path}"; shift 2 ;;
    --prefix)    PREFIX="${2:?--prefix requires a directory}"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    --dry-run)   DRY_RUN=1; shift ;;
    --purge)     PURGE=1; shift ;;
    --with-dbus) WITH_DBUS=1; shift ;;
    --no-build)  NO_BUILD=1; shift ;;
    --immutable) IMMUTABLE=1; shift ;;
    -h|--help)   usage; exit 0 ;;
    *) err "unknown option: $1"; usage; exit 1 ;;
  esac
done

[[ -z "$CONFIG_SRC" ]] && CONFIG_SRC="$SCRIPT_DIR/dnsec.json"

if (( ! DRY_RUN )) && (( EUID != 0 )); then
  if [[ -n "${SUDO:-}" ]]; then
    warn "SUDO override set; running as uid $EUID (not root)"
  else
    err "must run as root (re-run with sudo, or set SUDO=1 to bypass)"
    exit 1
  fi
fi

have() { command -v "$1" >/dev/null 2>&1; }

find_cargo() {
  if have cargo; then command -v cargo; return 0; fi
  if [[ -x "$HOME/.cargo/bin/cargo" ]]; then echo "$HOME/.cargo/bin/cargo"; return 0; fi
  return 1
}

detect_pkg() {
  if have apt-get; then echo apt
  elif have dnf; then echo dnf
  elif have pacman; then echo pacman
  elif have zypper; then echo zypper
  elif have apk; then echo apk
  else echo none
  fi
}

detect_libdir() {
  local trip=""
  if have dpkg-architecture; then
    trip="$(dpkg-architecture -qDEB_HOST_MULTIARCH 2>/dev/null || true)"
  fi
  if [[ -n "$trip" ]]; then echo "/usr/lib/$trip"; return 0; fi
  if [[ -d /usr/lib64 ]]; then echo /usr/lib64; return 0; fi
  echo /usr/lib
}

run_cmd() {
  if (( DRY_RUN )); then dry "run: $*"; return 0; fi
  "$@"
}

run_in_src() {
  if (( DRY_RUN )); then dry "run: (cd $SCRIPT_DIR && $*)"; return 0; fi
  ( cd "$SCRIPT_DIR" && "$@" )
}

write_file() {
  local path="$1" content="$2"
  if (( DRY_RUN )); then dry "write $path"; return 0; fi
  mkdir -p "$(dirname "$path")"
  printf '%s\n' "$content" > "$path"
  ok "wrote $path"
}

copy_file() {
  local src="$1" dst="$2" mode="${3:-0644}"
  if [[ ! -e "$src" ]]; then err "missing source file: $src"; return 1; fi
  if (( DRY_RUN )); then dry "copy $src -> $dst (mode $mode)"; return 0; fi
  if [[ -e "$dst" ]] && cmp -s "$src" "$dst"; then
    ok "unchanged: $dst"
    return 0
  fi
  mkdir -p "$(dirname "$dst")"
  install -m "$mode" "$src" "$dst"
  ok "installed $dst"
}

rm_path() {
  local path="$1"
  if (( DRY_RUN )); then dry "remove $path"; return 0; fi
  if [[ -e "$path" || -L "$path" ]]; then
    rm -rf "$path"
    ok "removed $path"
  else
    info "already absent: $path"
  fi
}

make_symlink() {
  local target="$1" link="$2"
  if (( DRY_RUN )); then dry "symlink $link -> $target"; return 0; fi
  ln -sfn "$target" "$link"
  ok "symlinked $link -> $target"
}

sc() {
  if (( DRY_RUN )); then dry "systemctl $*"; return 0; fi
  if ! have systemctl; then
    warn "systemctl not available; skipped: systemctl $*"
    return 0
  fi
  systemctl "$@"
}

sc_active() {
  have systemctl || return 1
  systemctl is-active --quiet "$1"
}

load_unit_files() {
  UNIT_FILES=""
  if have systemctl; then
    UNIT_FILES="$(systemctl list-unit-files --no-pager 2>/dev/null | awk '{print $1}' | sort -u)" || UNIT_FILES=""
  fi
}

unit_exists() {
  local u="$1"
  if [[ -z "$UNIT_FILES" ]]; then
    (( DRY_RUN )) && return 0
    return 1
  fi
  grep -qxF "$u" <<< "$UNIT_FILES" || grep -qxF "$u.service" <<< "$UNIT_FILES"
}

do_build() {
  local cargo
  if ! cargo="$(find_cargo)"; then
    err "cargo not found in PATH or ~/.cargo/bin"
    err "install Rust first, e.g.: curl https://sh.rustup.rs -sSf | sh"
    exit 1
  fi
  info "using cargo: $cargo"

  if (( NO_BUILD )); then
    info "--no-build: skipping cargo build"
  else
    local features=()
    (( WITH_DBUS )) && features=(--features dbus)
    run_in_src "$cargo" build --release ${features[@]+"${features[@]}"}
    run_in_src "$cargo" build --release --manifest-path nss/Cargo.toml
  fi

  local bin="$SCRIPT_DIR/target/release/dnsec"
  if (( DRY_RUN )); then
    dry "validate config: $bin --check --config $CONFIG_SRC"
    return 0
  fi
  if [[ ! -x "$bin" ]]; then
    err "build artifact missing: $bin (drop --no-build or build first)"
    exit 1
  fi
  run_cmd "$bin" --check --config "$CONFIG_SRC"
  ok "configuration validated"
}

find_nss_lib() {
  local c
  for c in "$SCRIPT_DIR/nss/target/release/libnss_dnsec.so" \
           "$SCRIPT_DIR/target/release/libnss_dnsec.so"; do
    if [[ -f "$c" ]]; then echo "$c"; return 0; fi
  done
  return 1
}

disable_resolvers() {
  load_unit_files
  local u
  for u in "${RESOLVER_UNITS[@]}"; do
    if unit_exists "$u"; then
      sc disable --now "$u" || true
      sc mask "$u"
    else
      info "unit not present, skipping: $u"
    fi
  done

  local p
  for p in dnsmasq unbound named bind9; do
    if (( DRY_RUN )); then
      dry "pkill stray daemon: $p"
      continue
    fi
    if have pkill; then
      pkill -x "$p" 2>/dev/null || true
    fi
  done

  write_file "$NM_CONF" "[main]
dns=none
rc-manager=unmanaged"
  if sc_active NetworkManager; then
    sc restart NetworkManager
  else
    info "NetworkManager not active; no restart needed"
  fi

  if have resolvconf; then
    warn "resolvconf binary detected — Debian resolvconf may overwrite $RESOLV_CONF"
    (( PURGE )) && warn "--purge will remove the resolvconf package"
  fi

  if (( PURGE )); then
    purge_packages
  fi
}

pkg_installed() {
  local mgr="$1" pkg="$2"
  case "$mgr" in
    apt)
      local st
      st="$(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null || true)"
      grep -q '^install ok installed' <<< "$st"
      ;;
    dnf|zypper) rpm -q "$pkg" >/dev/null 2>&1 ;;
    pacman) pacman -Qi "$pkg" >/dev/null 2>&1 ;;
    apk)    apk info -e "$pkg" >/dev/null 2>&1 ;;
    *)      return 1 ;;
  esac
}

purge_packages() {
  local mgr; mgr="$(detect_pkg)"
  local pkgs=() installed=() p
  case "$mgr" in
    apt)    pkgs=(dnsmasq unbound bind9 resolvconf) ;;
    dnf)    pkgs=(dnsmasq unbound bind) ;;
    pacman) pkgs=(dnsmasq unbound bind) ;;
    zypper) pkgs=(dnsmasq unbound bind) ;;
    apk)    pkgs=(dnsmasq unbound bind) ;;
    *)
      warn "no supported package manager detected; skipping package purge"
      return 0
      ;;
  esac
  for p in "${pkgs[@]}"; do
    pkg_installed "$mgr" "$p" && installed+=("$p")
  done
  if (( ${#installed[@]} == 0 )); then
    info "no resolver packages installed; nothing to purge"
    return 0
  fi
  info "purging packages ($mgr): ${installed[*]}"
  case "$mgr" in
    apt)    run_cmd apt-get purge -y "${installed[@]}" ;;
    dnf)    run_cmd dnf -y remove "${installed[@]}" ;;
    pacman) run_cmd pacman -Rns --noconfirm "${installed[@]}" ;;
    zypper) run_cmd zypper --non-interactive remove "${installed[@]}" ;;
    apk)    run_cmd apk del "${installed[@]}" ;;
  esac
}

write_resolv_conf() {
  # timeout:1 attempts:2 -> worst-case stall ~3s per lookup if the dnsec
  # daemon dies (nameserver points at 127.0.0.1, i.e. dnsec itself). The
  # higher timeout:2 attempts:3 would stall ~12s. Daemon-down coverage comes
  # from the NSS fallback env DNSEC_NSS_FALLBACK=system set in dnsec.service.
  local content="$RESOLV_MARK
nameserver 127.0.0.1
nameserver ::1
options timeout:1 attempts:2"

  if [[ -L "$RESOLV_CONF" ]]; then
    if (( DRY_RUN )); then
      dry "remove symlink $RESOLV_CONF -> $(readlink "$RESOLV_CONF" 2>/dev/null || echo '?')"
    else
      rm -f "$RESOLV_CONF"
      ok "removed symlink $RESOLV_CONF"
    fi
  fi
  if [[ -f "$RESOLV_CONF" ]] && grep -qF "$RESOLV_MARK" "$RESOLV_CONF" 2>/dev/null \
     && [[ "$(cat "$RESOLV_CONF")" == "$content" ]]; then
    ok "$RESOLV_CONF already managed by dnsec"
  else
    if [[ -f "$RESOLV_CONF" ]] && [[ ! -f "$RESOLV_BAK" ]]; then
      if (( DRY_RUN )); then
        dry "backup $RESOLV_CONF -> $RESOLV_BAK"
      else
        cp -p "$RESOLV_CONF" "$RESOLV_BAK" || true
        ok "backed up $RESOLV_CONF -> $RESOLV_BAK"
      fi
    fi
    if have chattr && [[ -f "$RESOLV_CONF" ]]; then
      (( DRY_RUN )) || chattr -i "$RESOLV_CONF" 2>/dev/null || true
    fi
    write_file "$RESOLV_CONF" "$content"
  fi

  if (( IMMUTABLE )); then
    if have chattr; then
      if (( DRY_RUN )); then dry "chattr +i $RESOLV_CONF"; else chattr +i "$RESOLV_CONF"; fi
      ok "immutable flag set on $RESOLV_CONF"
    else
      warn "chattr not available; cannot set immutable flag"
    fi
  fi
}

update_nsswitch() {
  if [[ ! -f "$NSSWITCH" ]]; then
    err "$NSSWITCH not found; cannot configure NSS"
    return 1
  fi

  if (( DRY_RUN )); then
    dry "backup $NSSWITCH -> $NSSWITCH_BAK (once)"
    dry "rewrite hosts: line to 'dnsec[!UNAVAIL=return] files dns' (indented + duplicate hosts: lines handled)"
    return 0
  fi

  if [[ ! -e "$NSSWITCH_BAK" ]]; then
    cp -p "$NSSWITCH" "$NSSWITCH_BAK"
    ok "backed up $NSSWITCH -> $NSSWITCH_BAK"
  else
    info "backup already exists: $NSSWITCH_BAK"
  fi

  local hosts_line n_hosts
  n_hosts="$(grep -cE '^[[:space:]]*hosts:' "$NSSWITCH" || true)"
  if (( n_hosts > 1 )); then
    awk '{ if ($0 ~ /^[[:space:]]*hosts:/ && h++) next; print }' \
      "$NSSWITCH" > "$NSSWITCH.dnsec.tmp"
    mv "$NSSWITCH.dnsec.tmp" "$NSSWITCH"
    ok "deduplicated hosts: lines ($n_hosts found, kept first)"
  fi

  # [!UNAVAIL=return] makes glibc fall through to files/dns when the dnsec
  # NSS module or the daemon is unavailable instead of hard-failing.
  hosts_line="$(grep -E '^[[:space:]]*hosts:' "$NSSWITCH" || true)"
  if [[ -z "$hosts_line" ]]; then
    printf 'hosts: dnsec[!UNAVAIL=return] files dns\n' >> "$NSSWITCH"
    ok "appended hosts: line"
  elif grep -qw resolve <<< "$hosts_line"; then
    sed -i '/^[[:space:]]*hosts:/ s/\bresolve\b/dnsec[!UNAVAIL=return]/' "$NSSWITCH"
    ok "replaced 'resolve' with 'dnsec[!UNAVAIL=return]' in hosts: line"
  elif grep -qw dnsec <<< "$hosts_line"; then
    if ! grep -q 'dnsec\[!UNAVAIL=return\]' <<< "$hosts_line"; then
      sed -i '/^[[:space:]]*hosts:/ s/\bdnsec\b/dnsec[!UNAVAIL=return]/' "$NSSWITCH"
      ok "upgraded dnsec entry to 'dnsec[!UNAVAIL=return]'"
    else
      ok "hosts: line already uses dnsec[!UNAVAIL=return]"
    fi
  else
    sed -i '0,/^[[:space:]]*hosts:/ s|^[[:space:]]*hosts:[[:space:]]*|&dnsec[!UNAVAIL=return] |' "$NSSWITCH"
    ok "inserted 'dnsec[!UNAVAIL=return]' after hosts:"
  fi

  if ! grep -qE '^[[:space:]]*hosts:.*dnsec' "$NSSWITCH"; then
    err "failed to configure hosts: line in $NSSWITCH"
    return 1
  fi
  info "hosts: $(grep -E '^[[:space:]]*hosts:' "$NSSWITCH")"
}

create_dnsec_user() {
  if id -u dnsec >/dev/null 2>&1; then
    ok "system user dnsec already exists"
    return 0
  fi
  if (( DRY_RUN )); then
    dry "create system group+user dnsec (nologin shell, no home)"
    return 0
  fi
  getent group dnsec >/dev/null 2>&1 || groupadd --system dnsec
  useradd --system --no-create-home --shell /usr/sbin/nologin -g dnsec dnsec
  ok "created system user dnsec"
}

install_binary() {
  local src="$SCRIPT_DIR/target/release/dnsec"
  if (( ! DRY_RUN )) && [[ ! -x "$src" ]]; then
    err "binary missing: $src"
    return 1
  fi
  run_cmd mkdir -p "$BIN_DIR"
  copy_file "$src" "$DNSEC_BIN" 0755
  if have setcap; then
    if (( DRY_RUN )); then
      dry "setcap cap_net_bind_service=+ep $DNSEC_BIN"
    else
      if setcap cap_net_bind_service=+ep "$DNSEC_BIN" 2>/dev/null; then
        ok "setcap applied to $DNSEC_BIN"
      else
        warn "setcap failed (filesystem may not support xattrs); continuing"
      fi
    fi
  else
    info "setcap not available; skipping capability grant"
  fi
}

install_unit() {
  if [[ ! -f "$UNIT_TEMPLATE" ]]; then
    err "unit template missing: $UNIT_TEMPLATE"
    return 1
  fi

  local content
  content="$(sed -e "s|^ExecStart=/usr/bin/dnsec|ExecStart=$DNSEC_BIN|" \
                 -e "s|/etc/dnsec/dnsec\.toml|$CONFIG_DST|" \
                 "$UNIT_TEMPLATE")"
  if ! grep -q '^WantedBy=multi-user.target' <<< "$content"; then
    content+="
[Install]
WantedBy=multi-user.target"
  fi
  if ! grep -qE '^After=.*network\.target' <<< "$content"; then
    content="$(printf '%s\n' "$content" | sed '/^After=/a After=network.target')"
  fi

  local exec_line
  exec_line="$(grep '^ExecStart=' <<< "$content" | head -n1 || true)"
  if [[ "$exec_line" != *"ExecStart=$DNSEC_BIN"* ]]; then
    err "unit verification failed: ExecStart does not point at $DNSEC_BIN (got: ${exec_line:-<missing>})"
    return 1
  fi
  if [[ "$exec_line" != *"$CONFIG_DST"* ]]; then
    err "unit verification failed: ExecStart does not reference config $CONFIG_DST (got: $exec_line)"
    return 1
  fi

  if (( DRY_RUN )); then
    dry "write $UNIT_DST (unit template with installed paths; ExecStart verified)"
    return 0
  fi
  mkdir -p "$(dirname "$UNIT_DST")"
  printf '%s\n' "$content" > "$UNIT_DST"
  chmod 0644 "$UNIT_DST"
  ok "wrote $UNIT_DST"
}

install_nss_lib() {
  local libdir src
  libdir="$(detect_libdir)"
  info "NSS lib directory: $libdir"

  if (( DRY_RUN )); then
    dry "locate nss/target/release/libnss_dnsec.so"
    dry "copy to $libdir/libnss_dnsec.so.2 and $libdir/libnss_dnsec.so"
    dry "run ldconfig"
    return 0
  fi

  if ! src="$(find_nss_lib)"; then
    err "libnss_dnsec.so not found (build the nss crate first)"
    return 1
  fi
  copy_file "$src" "$libdir/libnss_dnsec.so.2" 0644
  copy_file "$src" "$libdir/libnss_dnsec.so" 0644
  if have ldconfig; then
    run_cmd ldconfig
    ok "ldconfig refreshed"
  else
    warn "ldconfig not available"
  fi
}

install_dbus() {
  write_file "/usr/share/dbus-1/system-services/org.freedesktop.resolve1.service" \
"[D-BUS Service]
Name=org.freedesktop.resolve1
SystemdService=dnsec.service"
  write_file "/usr/share/dbus-1/system.d/dnsec.conf" \
'<?xml version="1.0" encoding="UTF-8"?>
<busconfig>
  <policy context="default">
    <allow own="org.freedesktop.resolve1"/>
    <allow send_destination="org.freedesktop.resolve1"/>
  </policy>
</busconfig>'
}

enable_service() {
  sc daemon-reload
  sc enable --now dnsec
}

verify_install() {
  if (( DRY_RUN )); then
    dry "wait ~2s then: systemctl is-active dnsec"
    dry "run: $DNSEC_BIN query example.com A"
    dry "run: dig @127.0.0.1 example.com A (if dig present)"
    dry "run: $DNSEC_BIN stats"
    return 0
  fi

  sleep 2
  local failed=0

  if have systemctl; then
    if systemctl is-active --quiet dnsec; then
      ok "dnsec service is active"
    else
      err "dnsec service is NOT active"
      failed=1
    fi
  else
    warn "systemctl not available; skipping service state check"
  fi

  if "$DNSEC_BIN" query example.com A; then
    ok "query example.com A succeeded"
  else
    err "query via daemon failed (is the daemon running?)"
    failed=1
  fi

  if have dig; then
    dig @127.0.0.1 example.com A +short +time=2 +tries=1 || warn "dig @127.0.0.1 failed"
  fi

  "$DNSEC_BIN" stats || warn "stats unavailable (daemon not answering UDS?)"

  if (( failed )); then
    if have journalctl; then
      err "recent dnsec logs:"
      journalctl -u dnsec -n 20 --no-pager || true
    fi
    err "dnsec verification failed; aborting installation"
    return 1
  fi
  ok "dnsec verification passed"
}

do_uninstall() {
  info "uninstalling dnsec"

  sc stop dnsec || true
  sc disable dnsec || true
  rm_path "$UNIT_DST"
  sc daemon-reload

  rm_path "$DNSEC_BIN"
  rm_path "/etc/dnsec"
  local libdir; libdir="$(detect_libdir)"
  rm_path "$libdir/libnss_dnsec.so.2"
  rm_path "$libdir/libnss_dnsec.so"
  if (( ! DRY_RUN )) && have ldconfig; then
    ldconfig
    ok "ldconfig refreshed"
  fi

  if [[ -f "$NSSWITCH_BAK" ]]; then
    if (( DRY_RUN )); then
      dry "restore $NSSWITCH from $NSSWITCH_BAK"
    else
      cp -p "$NSSWITCH_BAK" "$NSSWITCH"
      rm -f "$NSSWITCH_BAK"
      ok "restored $NSSWITCH from backup"
    fi
  else
    warn "no nsswitch backup found; leaving $NSSWITCH as-is"
  fi

  load_unit_files
  if unit_exists systemd-resolved.service; then
    sc unmask systemd-resolved.service || true
    sc enable --now systemd-resolved.service || true
    (( DRY_RUN )) || ok "systemd-resolved re-enabled"
  else
    info "systemd-resolved unit not present"
  fi

  if [[ -f "$RESOLV_CONF" ]] && grep -qF "$RESOLV_MARK" "$RESOLV_CONF" 2>/dev/null; then
    if (( ! DRY_RUN )) && have chattr; then
      chattr -i "$RESOLV_CONF" 2>/dev/null || true
    fi
    if sc_active systemd-resolved; then
      make_symlink "../run/systemd/resolve/stub-resolv.conf" "$RESOLV_CONF"
    elif [[ -f "$RESOLV_BAK" ]]; then
      if (( DRY_RUN )); then
        dry "restore $RESOLV_CONF from $RESOLV_BAK"
      else
        cp -p "$RESOLV_BAK" "$RESOLV_CONF"
        rm -f "$RESOLV_BAK"
        ok "restored $RESOLV_CONF from pre-install backup"
      fi
    else
      warn "systemd-resolved not active and no $RESOLV_BAK backup found"
      write_file "$RESOLV_CONF" "# neutral stub written by dnsec uninstall — point this at your resolver
nameserver 127.0.0.1"
      warn "wrote neutral nameserver 127.0.0.1 stub; edit $RESOLV_CONF if wrong"
    fi
  else
    info "$RESOLV_CONF not managed by dnsec; leaving as-is"
  fi

  rm_path "$NM_CONF"
  if sc_active NetworkManager; then
    sc restart NetworkManager
  fi

  if (( PURGE )); then
    purge_packages
  fi

  (( DRY_RUN )) || ok "uninstall complete"
}

do_install() {
  [[ -f "$CONFIG_SRC" ]] || { err "config file not found: $CONFIG_SRC"; exit 1; }

  do_build
  disable_resolvers
  write_resolv_conf
  update_nsswitch || exit 1
  create_dnsec_user
  install_binary || exit 1
  copy_file "$CONFIG_SRC" "$CONFIG_DST" 0644
  install_unit || exit 1
  install_nss_lib || exit 1
  if (( WITH_DBUS )); then
    install_dbus
  fi
  enable_service
  verify_install || exit 1

  ok "dnsec installation complete"
  info "binary:   $DNSEC_BIN"
  info "config:   $CONFIG_DST"
  info "unit:     $UNIT_DST"
  info "resolver: $RESOLV_CONF -> 127.0.0.1/::1"
}

if (( UNINSTALL )); then
  do_uninstall
else
  do_install
fi

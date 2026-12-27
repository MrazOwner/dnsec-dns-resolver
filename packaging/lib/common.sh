# shellcheck shell=bash
#
# packaging/lib/common.sh — helpers shared by install.sh: logging, dry-run
# wrappers, package management, nsswitch/resolv.conf rewriting.
# Caller must define: SCRIPT_DIR, PREFIX, DRY_RUN (and PURGE for purge path).
# Path/global variables below are consumed across sourced files (install.sh,
# init.sh), so shellcheck cannot see their uses from this file alone.
# shellcheck disable=SC2034

# --- Paths derived from PREFIX (computed after CLI parsing) ---
BIN_DIR="$PREFIX/bin"
DNSEC_BIN="$BIN_DIR/dnsec"
CONFIG_DST="/etc/dnsec/dnsec.json"
UNIT_DST="/etc/systemd/system/dnsec.service"
UNIT_TEMPLATE="$SCRIPT_DIR/packaging/systemd/dnsec.service"
OPENRC_TEMPLATE="$SCRIPT_DIR/packaging/openrc/dnsec.runscript"
SYSV_TEMPLATE="$SCRIPT_DIR/packaging/sysv/dnsec.initd"
RUNIT_TEMPLATE="$SCRIPT_DIR/packaging/runit/dnsec/run"
OPENRC_DST="/etc/init.d/dnsec"
SYSV_DST="/etc/init.d/dnsec"
RUNIT_SV_DST="/etc/sv/dnsec"
RUNIT_RUN_DST="$RUNIT_SV_DST/run"
RUNIT_SERVICE_LINK="/etc/service/dnsec"
NSSWITCH="/etc/nsswitch.conf"
NSSWITCH_BAK="/etc/nsswitch.conf.dnsec.bak"
NM_CONF="/etc/NetworkManager/conf.d/90-dnsec.conf"
RESOLV_CONF="/etc/resolv.conf"
RESOLV_MARK="# managed by dnsec install.sh"
RESOLV_BAK="/etc/resolv.conf.dnsec.bak"

# (Re)derive PREFIX-dependent paths; called by install.sh after CLI parsing
# so --prefix actually relocates the binary/unit paths.
derive_prefix_paths() {
  BIN_DIR="$PREFIX/bin"
  DNSEC_BIN="$BIN_DIR/dnsec"
}

# Resolvers disabled on every init system (per-init disable logic lives in
# packaging/lib/init.sh).
RESOLVER_NAMES=(dnsmasq unbound named bind9 coredns pdns)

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

have() { command -v "$1" >/dev/null 2>&1; }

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
  # from the NSS fallback env DNSEC_NSS_FALLBACK=system set by the service
  # definition (systemd unit Environment=, init scripts export it).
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

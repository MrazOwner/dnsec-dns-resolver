#!/usr/bin/env bash
#
# dnsec install.sh — install/uninstall dnsec and fully replace other DNS
# resolvers on Linux. Manages the service via systemd, OpenRC, runit or
# SysV init (auto-detected, or forced with --init); "none" installs all
# files but skips service management. Idempotent; --dry-run prints actions.
#
# Shared helpers live in packaging/lib/common.sh (logging, dry-run wrappers,
# nsswitch/resolv.conf/package logic) and packaging/lib/init.sh (init
# detection + per-init service install/enable/disable/verify/uninstall).
# Service templates live under packaging/<init>/ and use @BIN@/@CONFIG@
# placeholders that are patched to the installed paths at install time.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PREFIX="/usr/local"
CONFIG_SRC=""
INIT_OVERRIDE=""
UNINSTALL=0
DRY_RUN=0
PURGE=0
WITH_DBUS=0
NO_BUILD=0
IMMUTABLE=0

# shellcheck source=packaging/lib/common.sh
source "$SCRIPT_DIR/packaging/lib/common.sh"
# shellcheck source=packaging/lib/init.sh
source "$SCRIPT_DIR/packaging/lib/init.sh"

usage() {
  cat <<EOF
Usage: sudo ./install.sh [options]

Options:
  --config <path>   Source config (default: $SCRIPT_DIR/dnsec.json)
  --prefix <dir>    Install prefix (default: /usr/local; binary -> \$prefix/bin/dnsec)
  --init <init>     Init system to manage: systemd|openrc|runit|sysv|none
                    (default: auto-detect via /proc/1/comm and tool
                    availability; "none" installs files but skips service
                    management — resolv.conf/nsswitch/binary/NSS lib are
                    still written)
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
    --init)      INIT_OVERRIDE="${2:?--init requires systemd|openrc|runit|sysv|none}"; shift 2 ;;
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

# --prefix may have changed; re-derive PREFIX-dependent paths.
derive_prefix_paths

if (( ! DRY_RUN )) && (( EUID != 0 )); then
  if [[ -n "${SUDO:-}" ]]; then
    warn "SUDO override set; running as uid $EUID (not root)"
  else
    err "must run as root (re-run with sudo, or set SUDO=1 to bypass)"
    exit 1
  fi
fi

# Resolve the init system: explicit --init wins, else auto-detect.
if [[ -n "$INIT_OVERRIDE" ]]; then
  if ! valid_init "$INIT_OVERRIDE"; then
    err "invalid --init value: $INIT_OVERRIDE (expected systemd|openrc|runit|sysv|none)"
    exit 1
  fi
  INIT="$INIT_OVERRIDE"
else
  INIT="$(detect_init)"
fi
info "init system: $INIT"

service_target_desc() {
  case "$INIT" in
    systemd) echo "$UNIT_DST" ;;
    openrc)  echo "$OPENRC_DST" ;;
    sysv)    echo "$SYSV_DST" ;;
    runit)   echo "$RUNIT_RUN_DST (+ symlink $RUNIT_SERVICE_LINK)" ;;
    none)    echo "not managed (init=none)" ;;
  esac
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

# systemd unit: keep the original template patching + ExecStart verification.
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

verify_install() {
  if (( DRY_RUN )); then
    case "$INIT" in
      systemd) dry "wait ~2s then: systemctl is-active dnsec" ;;
      openrc)  dry "wait ~2s then: rc-service dnsec status" ;;
      runit)   dry "wait ~2s then: sv status dnsec" ;;
      sysv)    dry "wait ~2s then: service dnsec status" ;;
      none)    dry "wait ~2s then: skip service state check (init=none)" ;;
    esac
    dry "run: $DNSEC_BIN query example.com A"
    dry "run: dig @127.0.0.1 example.com A (if dig present)"
    dry "run: $DNSEC_BIN stats"
    return 0
  fi

  sleep 2
  local failed=0

  service_active_check || failed=1

  if "$DNSEC_BIN" query example.com A; then
    ok "query example.com A succeeded"
  elif [[ "$INIT" == "none" ]]; then
    warn "query failed (expected: init=none does not start the daemon)"
  else
    err "query via daemon failed (is the daemon running?)"
    failed=1
  fi

  if have dig; then
    dig @127.0.0.1 example.com A +short +time=2 +tries=1 || warn "dig @127.0.0.1 failed"
  fi

  "$DNSEC_BIN" stats || warn "stats unavailable (daemon not answering UDS?)"

  if (( failed )); then
    if [[ "$INIT" == "systemd" ]] && have journalctl; then
      err "recent dnsec logs:"
      journalctl -u dnsec -n 20 --no-pager || true
    fi
    err "dnsec verification failed; aborting installation"
    return 1
  fi
  ok "dnsec verification passed"
}

do_uninstall() {
  info "uninstalling dnsec (init: $INIT)"

  uninstall_service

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

  reenable_systemd_resolved

  if [[ -f "$RESOLV_CONF" ]] && grep -qF "$RESOLV_MARK" "$RESOLV_CONF" 2>/dev/null; then
    if (( ! DRY_RUN )) && have chattr; then
      chattr -i "$RESOLV_CONF" 2>/dev/null || true
    fi
    if [[ "$INIT" == "systemd" ]] && sc_active systemd-resolved; then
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
      warn "no $RESOLV_BAK backup found and no managed resolver to hand back to"
      write_file "$RESOLV_CONF" "# neutral stub written by dnsec uninstall — point this at your resolver
nameserver 127.0.0.1"
      warn "wrote neutral nameserver 127.0.0.1 stub; edit $RESOLV_CONF if wrong"
    fi
  else
    info "$RESOLV_CONF not managed by dnsec; leaving as-is"
  fi

  rm_path "$NM_CONF"
  if nm_active; then
    restart_nm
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
  install_service || exit 1
  install_nss_lib || exit 1
  if (( WITH_DBUS )); then
    install_dbus
  fi
  enable_service
  verify_install || exit 1

  ok "dnsec installation complete"
  info "binary:   $DNSEC_BIN"
  info "config:   $CONFIG_DST"
  info "service:  $(service_target_desc)"
  info "resolver: $RESOLV_CONF -> 127.0.0.1/::1"
}

if (( UNINSTALL )); then
  do_uninstall
else
  do_install
fi

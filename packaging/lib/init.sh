# shellcheck shell=bash
#
# packaging/lib/init.sh — init-system detection and per-init service
# management (install/enable/disable/verify/uninstall) for systemd, openrc,
# runit, sysv and "none". Sourced by install.sh; relies on helpers from
# packaging/lib/common.sh (have, run_cmd, dry, info, warn, err, ok,
# write_file, copy_file, rm_path, make_symlink, DRY_RUN, RESOLVER_NAMES...).

INIT=""              # resolved: systemd|openrc|runit|sysv|none
# shellcheck disable=SC2034
INIT_OVERRIDE=""     # value of --init, validated in install.sh

valid_init() {
  case "${1:-}" in
    systemd|openrc|runit|sysv|none) return 0 ;;
    *) return 1 ;;
  esac
}

# Detection order: systemd -> openrc -> runit -> sysv -> none.
detect_init() {
  local pid1
  pid1="$(cat /proc/1/comm 2>/dev/null || true)"
  if [[ "$pid1" == "systemd" ]] && have systemctl; then
    echo systemd; return 0
  fi
  if [[ -x /sbin/openrc-run ]] || have rc-service || have rc-update; then
    echo openrc; return 0
  fi
  if [[ -d /etc/sv ]] || have sv; then
    echo runit; return 0
  fi
  if have service && [[ -d /etc/init.d ]]; then
    echo sysv; return 0
  fi
  echo none
}

# --- systemd helpers (kept from the original installer) ---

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

# --- generic tool runner: dry-run aware, tolerates missing tools ---

run_tool() {
  local tool="$1"; shift
  if (( DRY_RUN )); then dry "run: $tool $*"; return 0; fi
  if ! have "$tool"; then
    warn "$tool not available; skipped: $tool $*"
    return 0
  fi
  "$tool" "$@"
}

# Restart NetworkManager with whatever init is in use; skipped gracefully
# when the active init cannot manage it.
restart_nm() {
  case "$INIT" in
    systemd) sc restart NetworkManager ;;
    openrc)  run_tool rc-service NetworkManager restart ;;
    sysv)    run_tool service NetworkManager restart ;;
    *)       warn "init=$INIT: cannot restart NetworkManager automatically; restart it manually" ;;
  esac
}

# Is NetworkManager running? systemd path first, else plain process check
# (NM is init-independent; restart is skipped when it is not active).
nm_active() {
  if [[ "$INIT" == "systemd" ]]; then
    sc_active NetworkManager && return 0
    return 1
  fi
  if (( DRY_RUN )); then return 1; fi
  { pidof NetworkManager || pgrep -x NetworkManager; } >/dev/null 2>&1
}

# Patch a template: @BIN@/@CONFIG@ placeholders -> installed paths.
patch_template() {
  local template="$1"
  sed -e "s|@BIN@|$DNSEC_BIN|g" -e "s|@CONFIG@|$CONFIG_DST|g" "$template"
}

# --- resolver disabling per init ---

disable_resolvers_systemd() {
  load_unit_files
  local u
  for u in systemd-resolved.service dnsmasq.service dnsmasq unbound.service \
          unbound named.service bind9.service named-chroot.service \
          coredns.service pdns.service; do
    if unit_exists "$u"; then
      sc disable --now "$u" || true
      sc mask "$u"
    else
      info "unit not present, skipping: $u"
    fi
  done
}

disable_resolvers_openrc() {
  local n init_script
  for n in "${RESOLVER_NAMES[@]}"; do
    init_script="/etc/init.d/$n"
    if [[ ! -e "$init_script" ]] && (( ! DRY_RUN )); then
      info "init script not present, skipping: $n"
      continue
    fi
    if [[ ! -e "$init_script" ]]; then
      info "would check/disable openrc service: $n"
    fi
    run_tool rc-service "$n" stop || true
    run_tool rc-update del "$n" default || true
  done
}

disable_resolvers_runit() {
  local n
  for n in "${RESOLVER_NAMES[@]}"; do
    if [[ ! -e "/etc/service/$n" ]] && (( ! DRY_RUN )); then
      info "service not present, skipping: $n"
      continue
    fi
    run_tool sv down "/etc/service/$n" || true
    rm_path "/etc/service/$n"
  done
}

disable_resolvers_sysv() {
  local n init_script
  for n in "${RESOLVER_NAMES[@]}"; do
    init_script="/etc/init.d/$n"
    if [[ ! -e "$init_script" ]] && (( ! DRY_RUN )); then
      info "init script not present, skipping: $n"
      continue
    fi
    run_tool service "$n" stop || true
    if have update-rc.d; then
      run_tool update-rc.d "$n" disable || true
    elif have chkconfig; then
      run_tool chkconfig "$n" off || true
    fi
  done
}

disable_resolvers_none() {
  info "init=none: skipping service-level resolver disabling"
}

disable_stray_daemons() {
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
}

disable_networkmanager() {
  write_file "$NM_CONF" "[main]
dns=none
rc-manager=unmanaged"
  if nm_active; then
    restart_nm
  else
    info "NetworkManager not active; no restart needed"
  fi
}

warn_resolvconf() {
  if have resolvconf; then
    warn "resolvconf binary detected — Debian resolvconf may overwrite $RESOLV_CONF"
    (( PURGE )) && warn "--purge will remove the resolvconf package"
  fi
}

disable_resolvers() {
  case "$INIT" in
    systemd) disable_resolvers_systemd ;;
    openrc)  disable_resolvers_openrc ;;
    runit)   disable_resolvers_runit ;;
    sysv)    disable_resolvers_sysv ;;
    none)    disable_resolvers_none ;;
  esac
  disable_stray_daemons
  disable_networkmanager
  warn_resolvconf
  if (( PURGE )); then
    purge_packages
  fi
}

# --- service installation per init ---

install_service_systemd() {
  install_unit || return 1
}

install_service_openrc() {
  if [[ ! -f "$OPENRC_TEMPLATE" ]]; then
    err "openrc template missing: $OPENRC_TEMPLATE"
    return 1
  fi
  local content
  content="$(patch_template "$OPENRC_TEMPLATE")"
  if grep -q '@BIN@\|@CONFIG@' <<< "$content"; then
    err "openrc template verification failed: unresolved placeholder"
    return 1
  fi
  if (( DRY_RUN )); then
    dry "write $OPENRC_DST (openrc runscript with installed paths)"
    return 0
  fi
  mkdir -p "$(dirname "$OPENRC_DST")"
  printf '%s\n' "$content" > "$OPENRC_DST"
  chmod 0755 "$OPENRC_DST"
  ok "wrote $OPENRC_DST"
}

install_service_sysv() {
  if [[ ! -f "$SYSV_TEMPLATE" ]]; then
    err "sysv template missing: $SYSV_TEMPLATE"
    return 1
  fi
  local content
  content="$(patch_template "$SYSV_TEMPLATE")"
  if grep -q '@BIN@\|@CONFIG@' <<< "$content"; then
    err "sysv template verification failed: unresolved placeholder"
    return 1
  fi
  if (( DRY_RUN )); then
    dry "write $SYSV_DST (LSB init script with installed paths)"
    return 0
  fi
  mkdir -p "$(dirname "$SYSV_DST")"
  printf '%s\n' "$content" > "$SYSV_DST"
  chmod 0755 "$SYSV_DST"
  ok "wrote $SYSV_DST"
}

install_service_runit() {
  if [[ ! -f "$RUNIT_TEMPLATE" ]]; then
    err "runit template missing: $RUNIT_TEMPLATE"
    return 1
  fi
  local content
  content="$(patch_template "$RUNIT_TEMPLATE")"
  if grep -q '@BIN@\|@CONFIG@' <<< "$content"; then
    err "runit template verification failed: unresolved placeholder"
    return 1
  fi
  if (( DRY_RUN )); then
    dry "write $RUNIT_RUN_DST (runit run script with installed paths)"
    dry "symlink $RUNIT_SERVICE_LINK -> $RUNIT_SV_DST"
    return 0
  fi
  mkdir -p "$RUNIT_SV_DST/log"
  printf '%s\n' "$content" > "$RUNIT_RUN_DST"
  chmod 0755 "$RUNIT_RUN_DST"
  ok "wrote $RUNIT_RUN_DST"
  mkdir -p /etc/service
  rm_path "$RUNIT_SERVICE_LINK"
  make_symlink "$RUNIT_SV_DST" "$RUNIT_SERVICE_LINK"
}

install_service_none() {
  info "init=none: skipping service definition installation"
}

install_service() {
  case "$INIT" in
    systemd) install_service_systemd ;;
    openrc)  install_service_openrc ;;
    sysv)    install_service_sysv ;;
    runit)   install_service_runit ;;
    none)    install_service_none ;;
  esac
}

# --- enable/start per init ---

enable_service() {
  case "$INIT" in
    systemd)
      sc daemon-reload
      sc enable --now dnsec
      ;;
    openrc)
      run_tool rc-update add dnsec default
      run_tool rc-service dnsec start
      ;;
    runit)
      # Service is linked under /etc/service during install_service; sv up
      # clears any stale "down" file so the supervisor starts it.
      if (( DRY_RUN )); then dry "run: sv up dnsec"; else
        if [[ -d "$RUNIT_SV_DST" ]] && have sv; then sv up dnsec || true; fi
      fi
      ;;
    sysv)
      if (( DRY_RUN )); then
        if have update-rc.d; then
          dry "run: update-rc.d dnsec defaults"
        elif have chkconfig; then
          dry "run: chkconfig --add dnsec"
        else
          dry "register dnsec at boot (update-rc.d/chkconfig not available here)"
        fi
      elif have update-rc.d; then
        run_tool update-rc.d dnsec defaults
      elif have chkconfig; then
        run_tool chkconfig --add dnsec
      else
        warn "no update-rc.d/chkconfig found; service not registered for boot"
      fi
      run_tool service dnsec start
      ;;
    none)
      info "init=none: skipping service start (start dnsec manually: $DNSEC_BIN run --config $CONFIG_DST)"
      ;;
  esac
}

# --- verification per init ---

service_active_check() {
  local failed=0
  case "$INIT" in
    systemd)
      if systemctl is-active --quiet dnsec; then
        ok "dnsec service is active"
      else
        err "dnsec service is NOT active"
        failed=1
      fi
      ;;
    openrc)
      if have rc-service && rc-service dnsec status >/dev/null 2>&1; then
        ok "dnsec openrc service is running"
      else
        err "dnsec openrc service is NOT running (rc-service dnsec status)"
        failed=1
      fi
      ;;
    runit)
      if have sv && sv status dnsec >/dev/null 2>&1; then
        ok "dnsec runit service is running"
      else
        err "dnsec runit service is NOT running (sv status dnsec)"
        failed=1
      fi
      ;;
    sysv)
      if have service && service dnsec status >/dev/null 2>&1; then
        ok "dnsec sysv service is running"
      else
        err "dnsec sysv service is NOT running (service dnsec status)"
        failed=1
      fi
      ;;
    none)
      info "init=none: skipping service state check"
      ;;
  esac
  return $failed
}

# --- uninstall per init ---

uninstall_service_systemd() {
  sc stop dnsec || true
  sc disable dnsec || true
  rm_path "$UNIT_DST"
  sc daemon-reload
}

uninstall_service_openrc() {
  run_tool rc-service dnsec stop || true
  run_tool rc-update del dnsec default || true
  rm_path "$OPENRC_DST"
}

uninstall_service_sysv() {
  run_tool service dnsec stop || true
  if (( DRY_RUN )); then
    if have update-rc.d; then
      dry "run: update-rc.d dnsec remove"
    elif have chkconfig; then
      dry "run: chkconfig --del dnsec"
    fi
  elif have update-rc.d; then
    run_tool update-rc.d dnsec remove || true
  elif have chkconfig; then
    run_tool chkconfig --del dnsec || true
  fi
  rm_path "$SYSV_DST"
}

uninstall_service_runit() {
  run_tool sv down dnsec || true
  rm_path "$RUNIT_SERVICE_LINK"
  rm_path "$RUNIT_SV_DST"
}

uninstall_service_none() {
  info "init=none: no service definition to remove"
}

uninstall_service() {
  case "$INIT" in
    systemd) uninstall_service_systemd ;;
    openrc)  uninstall_service_openrc ;;
    sysv)    uninstall_service_sysv ;;
    runit)   uninstall_service_runit ;;
    none)    uninstall_service_none ;;
  esac
}

# Re-enable systemd-resolved (only meaningful under systemd).
reenable_systemd_resolved() {
  if [[ "$INIT" != "systemd" ]]; then
    info "init=$INIT: skipping systemd-resolved re-enable"
    return 0
  fi
  load_unit_files
  if unit_exists systemd-resolved.service; then
    sc unmask systemd-resolved.service || true
    sc enable --now systemd-resolved.service || true
    (( DRY_RUN )) || ok "systemd-resolved re-enabled"
  else
    info "systemd-resolved unit not present"
  fi
}

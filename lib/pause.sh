#!/usr/bin/env bash
# ==============================================================================
# lib/pause.sh — Pausa y Desactivación Multinivel (15m, 1h, until-reboot, permanent)
# ADR-007: 4 niveles (all, realtime, usb, scheduled) + systemd-run + /run tmpfs
# ==============================================================================

[[ -n "${_CG_PAUSE_LOADED:-}" ]] && return 0
readonly _CG_PAUSE_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi
if [[ -z "${_CG_ACTIVITY_LOADED:-}" ]]; then
  # shellcheck source=lib/activity.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/activity.sh"
fi

_cg_pause_reset_vars() {
  CG_PAUSE_ALL="none"
  CG_PAUSE_REALTIME="none"
  CG_PAUSE_USB="none"
  CG_PAUSE_SCHEDULED="none"
  CG_PERM_PAUSE_ALL="false"
  CG_PERM_PAUSE_REALTIME="false"
  CG_PERM_PAUSE_USB="false"
  CG_PERM_PAUSE_SCHEDULED="false"
}

_cg_pause_parse_file() {
  local filepath="$1"
  [[ -r "$filepath" ]] || return 0
  local line key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ -z "$line" || "$line" == \#* || "$line" != *=* ]] && continue
    key="${line%%=*}"
    val="${line#*=}"
    if [[ "$val" == \"*\" && ${#val} -ge 2 ]]; then
      val="${val:1:${#val}-2}"
    fi
    case "$key" in
      CG_PAUSE_ALL|CG_PAUSE_REALTIME|CG_PAUSE_USB|CG_PAUSE_SCHEDULED|CG_PERM_PAUSE_ALL|CG_PERM_PAUSE_REALTIME|CG_PERM_PAUSE_USB|CG_PERM_PAUSE_SCHEDULED)
        printf -v "$key" '%s' "$val"
        ;;
    esac
  done < "$filepath"
}

_cg_pause_load() {
  cg_init_paths
  _cg_pause_reset_vars
  _cg_pause_parse_file "$CG_PAUSE_PERSIST_FILE"
  _cg_pause_parse_file "$CG_PAUSE_RUNTIME_FILE"
}

_cg_pause_scope_key() {
  case "${1:-}" in
    all)       printf 'ALL' ;;
    realtime)  printf 'REALTIME' ;;
    usb)       printf 'USB' ;;
    scheduled) printf 'SCHEDULED' ;;
    *)         return 1 ;;
  esac
}

_cg_pause_is_single_scope_active() {
  local scope="$1"
  local key_suffix
  key_suffix="$(_cg_pause_scope_key "$scope")" || return 1

  local perm_var="CG_PERM_PAUSE_${key_suffix}"
  local rt_var="CG_PAUSE_${key_suffix}"
  local perm_val="${!perm_var:-false}"
  local rt_val="${!rt_var:-none}"

  if [[ "$perm_val" == "true" ]]; then
    return 0
  fi
  if [[ "$rt_val" == "until-reboot" ]]; then
    return 0
  fi
  if [[ "$rt_val" == until:* ]]; then
    local until_epoch="${rt_val#until:}"
    local now_epoch
    now_epoch="$(date -u '+%s')"
    if [[ "$until_epoch" =~ ^[0-9]+$ ]] && (( now_epoch < until_epoch )); then
      return 0
    fi
  fi
  return 1
}

cg_pause_is_active() {
  local scope="${1:-all}"
  _cg_pause_load
  if _cg_pause_is_single_scope_active "all"; then
    return 0
  fi
  if [[ "$scope" != "all" ]] && _cg_pause_is_single_scope_active "$scope"; then
    return 0
  fi
  return 1
}

cg_pause_query() {
  _cg_pause_load
  CG_PAUSE_IS_ANY_ACTIVE="false"
  CG_PAUSE_ACTIVE_SCOPES=""
  CG_PAUSE_MODE="none"
  CG_PAUSE_REMAINING_SEC=0

  local now_epoch
  now_epoch="$(date -u '+%s')"

  local -a active_list=()
  local sc key_suffix perm_var rt_var perm_val rt_val rem

  for sc in all realtime usb scheduled; do
    key_suffix="$(_cg_pause_scope_key "$sc")"
    perm_var="CG_PERM_PAUSE_${key_suffix}"
    rt_var="CG_PAUSE_${key_suffix}"
    perm_val="${!perm_var:-false}"
    rt_val="${!rt_var:-none}"

    if [[ "$perm_val" == "true" ]]; then
      active_list+=("$sc")
      CG_PAUSE_MODE="permanent"
    elif [[ "$rt_val" == "until-reboot" ]]; then
      active_list+=("$sc")
      [[ "$CG_PAUSE_MODE" != "permanent" ]] && CG_PAUSE_MODE="until-reboot"
    elif [[ "$rt_val" == until:* ]]; then
      local until_epoch="${rt_val#until:}"
      if [[ "$until_epoch" =~ ^[0-9]+$ ]] && (( now_epoch < until_epoch )); then
        active_list+=("$sc")
        rem=$(( until_epoch - now_epoch ))
        if [[ "$CG_PAUSE_MODE" == "none" ]]; then
          CG_PAUSE_MODE="timed"
        fi
        if (( CG_PAUSE_REMAINING_SEC == 0 || rem > CG_PAUSE_REMAINING_SEC )); then
          CG_PAUSE_REMAINING_SEC="$rem"
        fi
      fi
    fi
  done

  if (( ${#active_list[@]} > 0 )); then
    CG_PAUSE_IS_ANY_ACTIVE="true"
    local IFS=','
    CG_PAUSE_ACTIVE_SCOPES="${active_list[*]}"
  fi
}

cg_pause_status() {
  cg_pause_query
  if [[ "$CG_PAUSE_IS_ANY_ACTIVE" != "true" ]]; then
    cg_log_ok "Protección activa (sin pausas vigentes)."
    return 0
  fi

  if [[ "$CG_PAUSE_MODE" == "timed" ]]; then
    local mins=$(( (CG_PAUSE_REMAINING_SEC + 59) / 60 ))
    cg_log_warn "Protección en pausa: niveles=[${CG_PAUSE_ACTIVE_SCOPES}] | modo=temporal (restan ~${mins} min / ${CG_PAUSE_REMAINING_SEC}s)"
  elif [[ "$CG_PAUSE_MODE" == "until-reboot" ]]; then
    cg_log_warn "Protección en pausa: niveles=[${CG_PAUSE_ACTIVE_SCOPES}] | modo=hasta el siguiente reinicio"
  else
    cg_log_warn "Protección DESACTIVADA permanentemente: niveles=[${CG_PAUSE_ACTIVE_SCOPES}]"
  fi
}

cg_pause_set() {
  local scope="${1:-}"
  local duration="${2:-}"

  case "$scope" in
    all|realtime|usb|scheduled) ;;
    *)
      cg_log_error "Nivel de pausa inválido: '${scope}'. Usa: all | realtime | usb | scheduled"
      return 1
      ;;
  esac

  case "$duration" in
    15m|1h|until-reboot|permanent) ;;
    *)
      cg_log_error "Duración de pausa inválida: '${duration}'. Usa: 15m | 1h | until-reboot | permanent"
      return 1
      ;;
  esac

  cg_require_root "pause set ${scope} ${duration}" || return 1
  cg_init_paths
  mkdir -p "$CG_RUN_DIR" "$CG_ETC_DIR"
  chmod 0755 "$CG_RUN_DIR"

  local key_suffix
  key_suffix="$(_cg_pause_scope_key "$scope")"
  local rt_key="CG_PAUSE_${key_suffix}"
  local perm_key="CG_PERM_PAUSE_${key_suffix}"

  local now_epoch secs=0 timer_spec=""
  now_epoch="$(date -u '+%s')"

  case "$duration" in
    15m)
      secs=900
      timer_spec="15m"
      ;;
    1h)
      secs=3600
      timer_spec="1h"
      ;;
  esac

  # Permitir override corto exclusivamente en sandbox de pruebas
  if [[ -n "${CG_ROOT_PREFIX:-}" && "${CG_ALLOW_NONROOT_SANDBOX:-0}" == "1" && -n "${CG_PAUSE_CUSTOM_SECONDS:-}" && "${CG_PAUSE_CUSTOM_SECONDS}" =~ ^[0-9]+$ ]]; then
    if [[ "$duration" == "15m" || "$duration" == "1h" ]]; then
      secs="$CG_PAUSE_CUSTOM_SECONDS"
      timer_spec="${secs}s"
    fi
  fi

  if [[ "$duration" == "permanent" ]]; then
    cg_set_config_key "$CG_PAUSE_PERSIST_FILE" "$perm_key" "true"
    chmod 0644 "$CG_PAUSE_PERSIST_FILE"
    cg_set_config_key "$CG_PAUSE_RUNTIME_FILE" "$rt_key" "none"
    chmod 0644 "$CG_PAUSE_RUNTIME_FILE"
  elif [[ "$duration" == "until-reboot" ]]; then
    cg_set_config_key "$CG_PAUSE_RUNTIME_FILE" "$rt_key" "until-reboot"
    chmod 0644 "$CG_PAUSE_RUNTIME_FILE"
    if [[ -f "$CG_PAUSE_PERSIST_FILE" ]]; then
      cg_set_config_key "$CG_PAUSE_PERSIST_FILE" "$perm_key" "false"
    fi
  else
    local until_epoch=$(( now_epoch + secs ))
    cg_set_config_key "$CG_PAUSE_RUNTIME_FILE" "$rt_key" "until:${until_epoch}"
    chmod 0644 "$CG_PAUSE_RUNTIME_FILE"
    if [[ -f "$CG_PAUSE_PERSIST_FILE" ]]; then
      cg_set_config_key "$CG_PAUSE_PERSIST_FILE" "$perm_key" "false"
    fi
  fi

  # Abortar limpiamente escaneos automáticos en curso del nivel pausado
  if [[ "$scope" == "all" || "$scope" == "scheduled" ]]; then
    cg_activity_cancel --admin --scope scheduled || true
  fi
  if [[ "$scope" == "all" || "$scope" == "usb" ]]; then
    cg_activity_cancel --admin --scope usb || true
  fi

  # Gobernar servicios systemd según duración (permanent=disable --now; temporal/reboot=stop)
  local ctl_cmd="stop"
  [[ "$duration" == "permanent" ]] && ctl_cmd="disable --now"

  if [[ "$scope" == "all" || "$scope" == "realtime" ]]; then
    # shellcheck disable=SC2086
    systemctl $ctl_cmd clamav-daemon clamav-daemon.socket clamav-clamonacc >/dev/null 2>&1 || true
  fi
  if [[ "$scope" == "all" || "$scope" == "scheduled" ]]; then
    # shellcheck disable=SC2086
    systemctl $ctl_cmd clamguard-incremental.timer clamguard-weekly.timer >/dev/null 2>&1 || true
  fi
  if [[ "$scope" == "all" ]]; then
    # shellcheck disable=SC2086
    systemctl $ctl_cmd clamav-freshclam >/dev/null 2>&1 || true
  fi

  # Programar reactivación automática mediante systemd-run en pausas temporales
  if [[ ( "$duration" == "15m" || "$duration" == "1h" ) && -n "$timer_spec" ]] && command -v systemd-run >/dev/null 2>&1; then
    systemctl stop "clamguard-autoresume-${scope}.timer" >/dev/null 2>&1 || true
    systemd-run \
      --unit="clamguard-autoresume-${scope}" \
      --on-active="$timer_spec" \
      "${CG_INSTALL_BIN_DIR}/clamguard" pause resume "$scope" --expired >/dev/null 2>&1 || true
  fi

  cg_log_warn "Protección pausada: nivel=${scope}, duración=${duration}."
  return 0
}

cg_pause_resume() {
  local scope="all"
  local is_expired="false"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --expired) is_expired="true" ;;
      all|realtime|usb|scheduled) scope="$1" ;;
      *)
        cg_log_error "Argumento no válido para 'pause resume': $1"
        return 1
        ;;
    esac
    shift
  done

  cg_require_root "pause resume ${scope}" || return 1
  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas

  local -a scopes_to_clear=()
  if [[ "$scope" == "all" && "$is_expired" != "true" ]]; then
    scopes_to_clear=(all realtime usb scheduled)
  else
    scopes_to_clear=("$scope")
  fi

  local sc key_suffix
  for sc in "${scopes_to_clear[@]}"; do
    key_suffix="$(_cg_pause_scope_key "$sc")"
    if [[ -f "$CG_PAUSE_RUNTIME_FILE" ]]; then
      cg_set_config_key "$CG_PAUSE_RUNTIME_FILE" "CG_PAUSE_${key_suffix}" "none"
    fi
    if [[ -f "$CG_PAUSE_PERSIST_FILE" ]]; then
      cg_set_config_key "$CG_PAUSE_PERSIST_FILE" "CG_PERM_PAUSE_${key_suffix}" "false"
    fi
    systemctl stop "clamguard-autoresume-${sc}.timer" >/dev/null 2>&1 || true
  done

  # Restaurar servicios que ya no tengan pausa activa
  if ! cg_pause_is_active "scheduled"; then
    systemctl enable --now clamguard-incremental.timer clamguard-weekly.timer >/dev/null 2>&1 || true
  fi
  if ! cg_pause_is_active "realtime"; then
    if declare -F cg_pkg_govern_daemons >/dev/null 2>&1; then
      cg_pkg_govern_daemons "$CG_EFF_PROFILE"
    else
      systemctl enable --now clamav-freshclam >/dev/null 2>&1 || true
    fi
  elif ! cg_pause_is_active "all"; then
    systemctl enable --now clamav-freshclam >/dev/null 2>&1 || true
  fi

  if declare -F cg_notify_send >/dev/null 2>&1; then
    cg_notify_send "low" "info" "Workstation-ClamGuard: Protección reanudada" "Nivel '${scope}' reactivado correctamente (perfil=${CG_EFF_PROFILE})."
  fi
  cg_log_ok "Protección reanudada (nivel=${scope})."
  return 0
}

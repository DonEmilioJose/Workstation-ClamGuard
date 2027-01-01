#!/usr/bin/env bash
# ==============================================================================
# lib/ephemeral_clamd.sh — Worker clamd Efímero Bajo Demanda en Perfil Ligero
# ADR-022 / Fase 24: Aceleración (~0.02 s en análisis consecutivos) + 0 MB idle
# ==============================================================================

[[ -n "${_CG_EPHEMERAL_CLAMD_LOADED:-}" ]] && return 0
readonly _CG_EPHEMERAL_CLAMD_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi
if [[ -z "${_CG_HW_DETECT_LOADED:-}" ]]; then
  # shellcheck source=lib/hw_detect.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/hw_detect.sh"
fi
if [[ -z "${_CG_PROFILES_LOADED:-}" ]]; then
  # shellcheck source=lib/profiles.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/profiles.sh"
fi

# ------------------------------------------------------------------------------
# Guardrails de hardware: MemAvailable explícito y batería crítica (<= 15%)
# ------------------------------------------------------------------------------
_cg_eph_mem_available_mib() {
  cg_init_paths
  local meminfo="${CG_PROC_MEMINFO:-/proc/meminfo}"
  [[ -r "$meminfo" ]] || return 1
  local kb=""
  kb="$(awk '$1 == "MemAvailable:" { print $2; exit }' "$meminfo" 2>/dev/null || true)"
  [[ "$kb" =~ ^[0-9]+$ ]] || return 1
  printf '%d\n' "$(( kb / 1024 ))"
  return 0
}

_cg_eph_battery_low() {
  cg_init_paths
  local power_dir="${CG_SYS_POWER_DIR:-/sys/class/power_supply}"
  [[ -d "$power_dir" ]] || return 1

  local entry ename etype bstat bcap
  shopt -s nullglob
  for entry in "$power_dir"/*; do
    [[ -d "$entry" ]] || continue
    ename="$(basename "$entry")"
    etype=""
    [[ -r "${entry}/type" ]] && IFS= read -r etype < "${entry}/type" || true
    etype="${etype%$'\r'}"
    if [[ "$ename" == BAT* || "$etype" == "Battery" ]]; then
      bstat=""
      bcap=""
      [[ -r "${entry}/status" ]] && IFS= read -r bstat < "${entry}/status" || true
      [[ -r "${entry}/capacity" ]] && IFS= read -r bcap < "${entry}/capacity" || true
      bstat="${bstat%$'\r'}"
      bcap="${bcap%$'\r'}"
      if [[ "$bstat" == "Discharging" && "$bcap" =~ ^[0-9]+$ ]] && (( bcap <= 15 )); then
        shopt -u nullglob
        return 0
      fi
    fi
  done
  shopt -u nullglob
  return 1
}

_cg_eph_has_active_scan_jobs() {
  cg_init_paths
  [[ -d "$CG_JOBS_DIR" ]] || return 1

  local jf jstate spid sstart
  shopt -s nullglob
  for jf in "${CG_JOBS_DIR}"/J-*.state; do
    [[ -f "$jf" && ! -L "$jf" ]] || continue
    jstate="$(awk -F= '$1=="CG_JOB_STATE"{gsub(/"/,"",$2); print $2; exit}' "$jf" 2>/dev/null || true)"
    case "$jstate" in
      preparing|scanning|scan_paused|self_testing|awaiting_decision)
        spid="$(awk -F= '$1=="CG_JOB_SUPER_PID"{gsub(/"/,"",$2); print $2; exit}' "$jf" 2>/dev/null || true)"
        sstart="$(awk -F= '$1=="CG_JOB_SUPER_STARTTIME"{gsub(/"/,"",$2); print $2; exit}' "$jf" 2>/dev/null || true)"
        if declare -F _cg_job_pid_alive >/dev/null 2>&1; then
          if _cg_job_pid_alive "${spid:-0}" "${sstart:-0}"; then
            shopt -u nullglob
            return 0
          fi
        elif [[ "${spid:-0}" =~ ^[0-9]+$ ]] && (( spid > 0 )) && kill -0 "$spid" 2>/dev/null; then
          shopt -u nullglob
          return 0
        fi
        ;;
    esac
  done
  shopt -u nullglob
  return 1
}

_cg_eph_write_state() {
  local active="${1:-false}"
  local started_ep="${2:-0}"
  local last_ep="${3:-0}"
  local last_job="${4:-}"
  local reason="${5:-idle}"

  cg_init_paths
  cg_is_root || return 0
  cg_ensure_safe_run_dir || return $?

  local tmp_f=""
  tmp_f="$(mktemp "${CG_RUN_DIR}/.eph.XXXXXX" 2>/dev/null)" || return 1
  cat > "$tmp_f" <<EOF
CG_EPH_ACTIVE="${active}"
CG_EPH_STARTED_EPOCH="${started_ep}"
CG_EPH_LAST_USED_EPOCH="${last_ep}"
CG_EPH_LAST_JOB_ID="${last_job}"
CG_EPH_REASON="${reason}"
EOF
  chmod 0644 "$tmp_f" 2>/dev/null || true
  mv -f "$tmp_f" "$CG_EPHEMERAL_STATE_FILE" 2>/dev/null || { rm -f "$tmp_f" 2>/dev/null || true; return 1; }
  return 0
}

# ------------------------------------------------------------------------------
# Consulta de estado (funciona sin root)
# ------------------------------------------------------------------------------
cg_ephemeral_clamd_query() {
  cg_init_paths
  cg_load_config
  if [[ -z "${CG_EFF_PROFILE:-}" ]]; then
    cg_detect_hardware
    cg_compute_adaptive_quotas
  fi

  CG_EPH_ACTIVE="false"
  CG_EPH_STARTED_EPOCH="0"
  CG_EPH_LAST_USED_EPOCH="0"
  CG_EPH_LAST_JOB_ID=""
  CG_EPH_REASON="idle"
  CG_EPH_EFFECTIVE_ACTIVE="false"
  CG_EPH_IDLE_REMAINING_SEC="0"

  local idle_min="${CG_EPHEMERAL_CLAMD_IDLE_MIN:-10}"
  [[ "$idle_min" =~ ^[0-9]+$ && "$idle_min" -ge 1 ]] || idle_min=10
  CG_EPH_IDLE_LIMIT_MIN="$idle_min"

  if [[ -f "$CG_EPHEMERAL_STATE_FILE" && ! -L "$CG_EPHEMERAL_STATE_FILE" && -r "$CG_EPHEMERAL_STATE_FILE" ]]; then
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
        CG_EPH_ACTIVE|CG_EPH_STARTED_EPOCH|CG_EPH_LAST_USED_EPOCH|CG_EPH_LAST_JOB_ID|CG_EPH_REASON)
          printf -v "$key" '%s' "$val"
          ;;
      esac
    done < "$CG_EPHEMERAL_STATE_FILE"
  fi

  if [[ "${CG_EFF_PROFILE:-ligero}" == "ligero" && "$CG_EPH_ACTIVE" == "true" ]]; then
    if command -v systemctl >/dev/null 2>&1 && [[ "$(systemctl is-active clamav-daemon 2>/dev/null || true)" == "active" ]]; then
      CG_EPH_EFFECTIVE_ACTIVE="true"
      local now_ep rem_sec
      now_ep="$(date -u '+%s')"
      if [[ "$CG_EPH_LAST_USED_EPOCH" =~ ^[0-9]+$ ]] && (( CG_EPH_LAST_USED_EPOCH > 0 )); then
        rem_sec=$(( idle_min * 60 - (now_ep - CG_EPH_LAST_USED_EPOCH) ))
        (( rem_sec < 0 )) && rem_sec=0
        CG_EPH_IDLE_REMAINING_SEC="$rem_sec"
      else
        CG_EPH_IDLE_REMAINING_SEC=$(( idle_min * 60 ))
      fi
    fi
  fi
  return 0
}

# ------------------------------------------------------------------------------
# Refresco de marca de último uso (reinicia ventana de inactividad)
# ------------------------------------------------------------------------------
cg_ephemeral_clamd_touch() {
  local job_id="${1:-}"
  cg_is_root || return 0
  cg_ephemeral_clamd_query

  if [[ "${CG_EFF_PROFILE:-ligero}" != "ligero" ]]; then
    return 0
  fi
  if command -v systemctl >/dev/null 2>&1 && [[ "$(systemctl is-active clamav-daemon 2>/dev/null || true)" == "active" ]]; then
    local now_ep
    now_ep="$(date -u '+%s')"
    local st_ep="${CG_EPH_STARTED_EPOCH:-0}"
    [[ "$st_ep" =~ ^[0-9]+$ && "$st_ep" -gt 0 ]] || st_ep="$now_ep"
    _cg_eph_write_state "true" "$st_ep" "$now_ep" "${job_id:-$CG_EPH_LAST_JOB_ID}" "on_demand" || true
  fi
  return 0
}

# ------------------------------------------------------------------------------
# Resolución de helper Nivel 1 para usuarios estándar
# ------------------------------------------------------------------------------
_cg_eph_resolve_ops_helper() {
  local lib_dir parent_dir
  lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  parent_dir="$(cd "${lib_dir}/.." && pwd)"
  if [[ -n "${CG_ROOT_PREFIX:-}" ]]; then
    if [[ -x "${CG_INSTALL_LIBEXEC_DIR}/clamguard-ops-pkexec" ]]; then
      printf '%s\n' "${CG_INSTALL_LIBEXEC_DIR}/clamguard-ops-pkexec"
    elif [[ -x "${parent_dir}/bin/clamguard-ops-pkexec" ]]; then
      printf '%s\n' "${parent_dir}/bin/clamguard-ops-pkexec"
    else
      return 1
    fi
  elif [[ -x "/usr/local/libexec/clamguard/clamguard-ops-pkexec" ]]; then
    printf '%s\n' "/usr/local/libexec/clamguard/clamguard-ops-pkexec"
  else
    return 1
  fi
}

# ------------------------------------------------------------------------------
# Arranque / reutilización bajo demanda del worker efímero en Perfil Ligero
# ------------------------------------------------------------------------------
cg_ephemeral_clamd_ensure() {
  local job_id="${1:-}"
  cg_load_config
  if [[ -z "${CG_EFF_PROFILE:-}" ]]; then
    cg_detect_hardware
    cg_compute_adaptive_quotas
  fi

  if [[ "${CG_EFF_PROFILE:-ligero}" != "ligero" ]]; then
    return 1
  fi
  if [[ "${CG_EPHEMERAL_CLAMD_ENABLED:-true}" != "true" ]]; then
    return 1
  fi
  command -v clamdscan >/dev/null 2>&1 || return 1
  command -v systemctl >/dev/null 2>&1 || return 1

  # Vía rápida: ya caliente y respondiendo (0.02 s)
  if [[ "$(systemctl is-active clamav-daemon 2>/dev/null || true)" == "active" ]] \
     && clamdscan --ping 1 >/dev/null 2>&1; then
    cg_ephemeral_clamd_touch "$job_id" || true
    return 0
  fi

  local min_mib="${CG_EPHEMERAL_CLAMD_MIN_MEM_MB:-1843}"
  [[ "$min_mib" =~ ^[0-9]+$ && "$min_mib" -ge 512 ]] || min_mib=1843

  local avail_mib=""
  if ! avail_mib="$(_cg_eph_mem_available_mib)"; then
    return 1
  fi
  if (( avail_mib < min_mib )); then
    return 1
  fi
  if _cg_eph_battery_low; then
    return 1
  fi
  if declare -F cg_pause_is_active >/dev/null 2>&1 && cg_pause_is_active "all"; then
    return 1
  fi

  # Usuario estándar: delegar silenciosamente en Polkit Nivel 1 (0 contraseñas)
  if ! cg_is_root; then
    local ops_helper=""
    if [[ "${CG_FORCE_NO_POLKIT:-0}" != "1" ]] \
       && ops_helper="$(_cg_eph_resolve_ops_helper 2>/dev/null)" \
       && command -v pkexec >/dev/null 2>&1; then
      if pkexec "$ops_helper" ephemeral-clamd-ensure >/dev/null 2>&1 \
         && clamdscan --ping 1 >/dev/null 2>&1; then
        return 0
      fi
    fi
    return 1
  fi

  cg_ensure_safe_run_dir || return 1
  local idle_min="${CG_EPHEMERAL_CLAMD_IDLE_MIN:-10}"
  [[ "$idle_min" =~ ^[0-9]+$ && "$idle_min" -ge 1 ]] || idle_min=10

  local rc=1
  (
    flock -x -w 30 9 || exit 1

    # Re-comprobar bajo lock por si otro job ya lo levantó
    if [[ "$(systemctl is-active clamav-daemon 2>/dev/null || true)" == "active" ]] \
       && clamdscan --ping 1 >/dev/null 2>&1; then
      cg_ephemeral_clamd_touch "$job_id" || true
      exit 0
    fi

    if [[ -n "$job_id" ]] && declare -F cg_job_update >/dev/null 2>&1; then
      cg_job_update "$job_id" --state "scanning" --phase "Iniciando motor efímero en RAM (caché ${idle_min}m)…"
    fi

    systemctl start clamav-daemon >/dev/null 2>&1 || exit 1

    # Protección contra mocks no-op: si systemd ni siquiera reporta active/activating, caer a clamscan en 0 ms
    local is_act=""
    is_act="$(systemctl is-active clamav-daemon 2>/dev/null || true)"
    if [[ "$is_act" != "active" && "$is_act" != "activating" ]]; then
      exit 1
    fi

    local max_wait="${CG_EPHEMERAL_PING_TIMEOUT_SEC:-90}"
    [[ "$max_wait" =~ ^[0-9]+$ && "$max_wait" -ge 1 ]] || max_wait=90
    local max_iters=$(( max_wait * 2 ))
    local i=0 ready="false"
    while (( i < max_iters )); do
      if [[ -n "$job_id" ]] && declare -F cg_job_is_cancelled >/dev/null 2>&1 && cg_job_is_cancelled "$job_id"; then
        exit 130
      fi
      if clamdscan --ping 1 >/dev/null 2>&1; then
        ready="true"
        break
      fi
      sleep 0.5
      i=$(( i + 1 ))
    done

    if [[ "$ready" != "true" ]]; then
      systemctl stop clamav-daemon clamav-daemon.socket >/dev/null 2>&1 || true
      exit 1
    fi

    local now_ep
    now_ep="$(date -u '+%s')"
    _cg_eph_write_state "true" "$now_ep" "$now_ep" "$job_id" "on_demand" || true
    systemctl start clamguard-ephemeral-clamd.timer >/dev/null 2>&1 || true
    exit 0
  ) 9>"$CG_EPHEMERAL_LOCK_FILE" && rc=0 || rc=$?

  return "$rc"
}

# ------------------------------------------------------------------------------
# Detención limpia y liberación del 100% de la RAM + auto-parada del timer 60s
# ------------------------------------------------------------------------------
cg_ephemeral_clamd_stop() {
  local reason="${1:-manual_stop}"
  cg_require_root "ephemeral-clamd stop" || return 1
  cg_load_config
  if [[ -z "${CG_EFF_PROFILE:-}" ]]; then
    cg_detect_hardware
    cg_compute_adaptive_quotas
  fi

  # Invariante crítico: jamás detener clamav-daemon si el usuario está en perfil realtime
  if [[ "${CG_EFF_PROFILE:-ligero}" == "realtime" ]]; then
    systemctl stop clamguard-ephemeral-clamd.timer >/dev/null 2>&1 || true
    _cg_eph_write_state "false" "0" "0" "" "realtime_profile" || true
    return 0
  fi

  systemctl stop clamav-daemon clamav-daemon.socket clamguard-ephemeral-clamd.timer >/dev/null 2>&1 || true
  _cg_eph_write_state "false" "0" "0" "" "$reason" || true
  cg_log_info "Worker clamd efímero detenido (${reason}); 100% de la RAM liberada (0 MB en reposo)."
  return 0
}

# ------------------------------------------------------------------------------
# Watchdog periódico (60 s) y hook de suspensión (--on-sleep)
# ------------------------------------------------------------------------------
cg_ephemeral_clamd_watchdog() {
  local on_sleep="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --on-sleep) on_sleep="true" ;;
      *) ;;
    esac
    shift
  done

  cg_require_root "ephemeral-clamd watchdog" || return 1
  cg_ephemeral_clamd_query

  if [[ "${CG_EFF_PROFILE:-ligero}" == "realtime" ]]; then
    systemctl stop clamguard-ephemeral-clamd.timer >/dev/null 2>&1 || true
    _cg_eph_write_state "false" "0" "0" "" "realtime_profile" || true
    return 0
  fi

  if [[ "$on_sleep" == "true" ]]; then
    cg_ephemeral_clamd_stop "system_sleep"
    return $?
  fi

  if ! command -v systemctl >/dev/null 2>&1 || [[ "$(systemctl is-active clamav-daemon 2>/dev/null || true)" != "active" ]]; then
    cg_ephemeral_clamd_stop "already_inactive"
    return 0
  fi

  # No interrumpir análisis en curso
  if _cg_eph_has_active_scan_jobs; then
    cg_ephemeral_clamd_touch "" || true
    return 0
  fi

  # Purga anticipada por batería crítica (<= 15% descargando)
  if _cg_eph_battery_low; then
    cg_ephemeral_clamd_stop "low_battery"
    return $?
  fi

  # Purga anticipada por presión de memoria (MemAvailable < 512 MiB)
  local evict_mib="${CG_EPHEMERAL_CLAMD_EVICT_MEM_MB:-512}"
  [[ "$evict_mib" =~ ^[0-9]+$ && "$evict_mib" -ge 128 ]] || evict_mib=512
  local avail_mib=""
  if avail_mib="$(_cg_eph_mem_available_mib)"; then
    if (( avail_mib < evict_mib )); then
      cg_ephemeral_clamd_stop "low_memory"
      return $?
    fi
  fi

  # Purga por expiración de ventana de inactividad (default 10 min)
  local idle_min="${CG_EPHEMERAL_CLAMD_IDLE_MIN:-10}"
  [[ "$idle_min" =~ ^[0-9]+$ && "$idle_min" -ge 1 ]] || idle_min=10
  local now_ep last_ep
  now_ep="$(date -u '+%s')"
  last_ep="${CG_EPH_LAST_USED_EPOCH:-0}"
  [[ "$last_ep" =~ ^[0-9]+$ ]] || last_ep=0

  if (( last_ep == 0 || (now_ep - last_ep) >= idle_min * 60 )); then
    cg_ephemeral_clamd_stop "idle_timeout"
    return $?
  fi

  return 0
}

cg_ephemeral_clamd_status() {
  local json_mode="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json) json_mode="true" ;;
      *) ;;
    esac
    shift
  done

  cg_ephemeral_clamd_query
  if [[ "$json_mode" == "true" ]]; then
    printf '{"enabled": %s, "active": %s, "idle_remaining_sec": %s, "idle_limit_min": %s, "reason": "%s"}\n' \
      "$(cg_json_bool "${CG_EPHEMERAL_CLAMD_ENABLED:-true}")" \
      "$(cg_json_bool "${CG_EPH_EFFECTIVE_ACTIVE:-false}")" \
      "${CG_EPH_IDLE_REMAINING_SEC:-0}" \
      "${CG_EPH_IDLE_LIMIT_MIN:-10}" \
      "$(cg_json_escape "${CG_EPH_REASON:-idle}")"
    return 0
  fi

  if [[ "${CG_EPH_EFFECTIVE_ACTIVE:-false}" == "true" ]]; then
    local rem_m=$(( (CG_EPH_IDLE_REMAINING_SEC + 59) / 60 ))
    cg_log_ok "Worker clamd efímero activo en RAM (restan ~${rem_m} min de caché antes de liberar RAM)."
  else
    cg_log_info "Worker clamd efímero inactivo (0 MB RAM en reposo; razón=${CG_EPH_REASON:-idle})."
  fi
}

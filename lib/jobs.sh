#!/usr/bin/env bash
# ==============================================================================
# lib/jobs.sh — Orquestador Multi-Job, Cola Híbrida por Perfil, SIGSTOP/SIGCONT
# y Confinamiento de Mínimo Privilegio (cuenta clamav + CAP_DAC_READ_SEARCH)
# ADR-009, ADR-010: 100% Bash nativo con soporte universal CG_ROOT_PREFIX
# ==============================================================================

[[ -n "${_CG_JOBS_LOADED:-}" ]] && return 0
readonly _CG_JOBS_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi
if [[ -z "${_CG_ACTIVITY_LOADED:-}" ]]; then
  # shellcheck source=lib/activity.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/activity.sh"
fi

# ------------------------------------------------------------------------------
# Helpers de ID, directorios y parseo seguro sin eval
# ------------------------------------------------------------------------------
cg_job_validate_id() {
  [[ "${1:-}" =~ ^J-[0-9]{14}-[a-f0-9]{6}$ ]]
}

cg_job_new_id() {
  local rand_hex
  rand_hex="$(head -c 3 /dev/urandom 2>/dev/null | od -An -tx1 | tr -d ' \n' || printf '%06x' "$$")"
  printf 'J-%s-%s\n' "$(date -u '+%Y%m%d%H%M%S')" "${rand_hex:0:6}"
}

_cg_job_resolve_user_jobs_dir() {
  local uid="${1:-}"
  local udir=""
  udir="$(_cg_activity_resolve_user_cache_dir "$uid" 2>/dev/null || true)"
  [[ -n "$udir" ]] || return 1
  printf '%s/jobs\n' "$udir"
}

_cg_job_proc_starttime() {
  local pid="${1:-0}"
  [[ "$pid" =~ ^[0-9]+$ ]] && (( pid > 0 )) || { printf '0\n'; return 0; }
  local proc_root="${CG_TEST_PROC_DIR:-/proc}"
  local stat_f="${proc_root}/${pid}/stat"
  if [[ -r "$stat_f" ]]; then
    local st=""
    st="$(awk '{ s=$0; sub(/^.*\)[[:space:]]+/, "", s); split(s, a, " "); if (a[20] ~ /^[0-9]+$/) print a[20] }' "$stat_f" 2>/dev/null || true)"
    if [[ "$st" =~ ^[0-9]+$ ]]; then
      printf '%s\n' "$st"
      return 0
    fi
  fi
  printf '0\n'
}

_cg_job_pid_alive() {
  local pid="${1:-0}"
  local expected_st="${2:-0}"
  [[ "$pid" =~ ^[0-9]+$ ]] && (( pid > 0 )) || return 1
  if [[ "${CG_SKIP_PID_CHECK:-0}" == "1" ]]; then
    return 0
  fi

  local proc_root="${CG_TEST_PROC_DIR:-/proc}"
  if [[ -n "${CG_TEST_PROC_DIR:-}" ]]; then
    [[ -r "${proc_root}/${pid}/stat" ]] || return 1
  else
    kill -0 "$pid" 2>/dev/null || return 1
  fi

  if [[ "$expected_st" =~ ^[0-9]+$ ]] && (( expected_st > 0 )) && [[ -r "${proc_root}/${pid}/stat" ]]; then
    local cur_st=""
    cur_st="$(_cg_job_proc_starttime "$pid")"
    if [[ "$cur_st" =~ ^[0-9]+$ ]] && (( cur_st > 0 )) && [[ "$cur_st" != "$expected_st" ]]; then
      return 1
    fi
  fi
  return 0
}

_cg_job_verify_engine_pid() {
  local pid="${1:-0}"
  local expected_st="${2:-0}"
  _cg_job_pid_alive "$pid" "$expected_st" || return 1

  local proc_root="${CG_TEST_PROC_DIR:-/proc}"
  local cmd_f="${proc_root}/${pid}/cmdline"
  if [[ -r "$cmd_f" ]]; then
    local cmd_str=""
    cmd_str="$(tr '\0' ' ' < "$cmd_f" 2>/dev/null || true)"
    if [[ -n "$cmd_str" ]]; then
      if [[ ! "$cmd_str" =~ (^|[[:space:]/])(clamscan|clamdscan|setpriv|freshclam|fangfrisch)([[:space:].]|$) ]]; then
        return 1
      fi
    fi
  fi
  return 0
}

cg_job_signal_engine() {
  local sig="${1:-TERM}"
  local pid="${2:-0}"
  local expected_st="${3:-0}"

  case "$sig" in
    STOP|CONT|TERM) ;;
    *) return 1 ;;
  esac

  if [[ ! "$pid" =~ ^[0-9]+$ ]] || (( pid <= 0 )); then
    return 1
  fi

  if ! _cg_job_verify_engine_pid "$pid" "$expected_st"; then
    cg_log_warn "Señal SIG${sig} bloqueada (anti-PID-reuse): PID ${pid} no corresponde a un motor ClamGuard válido."
    return 1
  fi

  if [[ -z "${CG_TEST_PROC_DIR:-}" ]]; then
    command -v pkill >/dev/null 2>&1 && pkill -"${sig}" -P "$pid" 2>/dev/null || true
    kill -"${sig}" "$pid" 2>/dev/null || true
  fi
  return 0
}

_cg_job_reset_vars() {
  CG_JOB_ID=""
  CG_JOB_STATE="idle"
  CG_JOB_PHASE_LABEL=""
  CG_JOB_SCAN_TYPE="none"
  CG_JOB_CURRENT="0"
  CG_JOB_TOTAL="0"
  CG_JOB_SUPER_PID="0"
  CG_JOB_SUPER_STARTTIME="0"
  CG_JOB_ENGINE_PID="0"
  CG_JOB_ENGINE_STARTTIME="0"
  CG_JOB_OWNER_UID="0"
  CG_JOB_SESSION_USER=""
  CG_JOB_PUBLIC_SCOPE=""
  CG_JOB_PRIVATE_TARGET=""
  CG_JOB_STARTED_ISO=""
  CG_JOB_STARTED_EPOCH="0"
  CG_JOB_UPDATED_EPOCH="0"
  CG_JOB_PAUSED_EPOCH="0"
  CG_JOB_HOLD_UNTIL_EPOCH="0"
  CG_JOB_RESULT=""
}

_cg_job_parse_file() {
  local filepath="$1"
  [[ -r "$filepath" && ! -L "$filepath" ]] || return 1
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
      CG_JOB_ID|CG_JOB_STATE|CG_JOB_PHASE_LABEL|CG_JOB_SCAN_TYPE|CG_JOB_CURRENT|CG_JOB_TOTAL|CG_JOB_SUPER_PID|CG_JOB_SUPER_STARTTIME|CG_JOB_ENGINE_PID|CG_JOB_ENGINE_STARTTIME|CG_JOB_OWNER_UID|CG_JOB_SESSION_USER|CG_JOB_PUBLIC_SCOPE|CG_JOB_PRIVATE_TARGET|CG_JOB_STARTED_ISO|CG_JOB_STARTED_EPOCH|CG_JOB_UPDATED_EPOCH|CG_JOB_PAUSED_EPOCH|CG_JOB_HOLD_UNTIL_EPOCH|CG_JOB_RESULT)
        printf -v "$key" '%s' "$val"
        ;;
    esac
  done < "$filepath"
}

_cg_job_find_file() {
  local job_id="$1"
  local caller_uid="${2:-${EUID:-$(id -u)}}"
  cg_init_paths
  if [[ -r "${CG_JOBS_DIR}/${job_id}.state" ]]; then
    printf '%s\n' "${CG_JOBS_DIR}/${job_id}.state"
    return 0
  fi
  local ujdir=""
  ujdir="$(_cg_job_resolve_user_jobs_dir "$caller_uid" 2>/dev/null || true)"
  if [[ -n "$ujdir" && -r "${ujdir}/${job_id}.state" ]]; then
    printf '%s\n' "${ujdir}/${job_id}.state"
    return 0
  fi
  return 1
}

_cg_job_write_state_files() {
  local job_id="$1"
  local owner_uid="${CG_JOB_OWNER_UID:-0}"
  local now_epoch
  now_epoch="$(date -u '+%s')"
  CG_JOB_UPDATED_EPOCH="$now_epoch"

  cg_init_paths
  local safe_scope safe_phase safe_suser safe_res safe_priv
  safe_scope="$(_cg_activity_escape_val "${CG_JOB_PUBLIC_SCOPE:-}")"
  safe_phase="$(_cg_activity_escape_val "${CG_JOB_PHASE_LABEL:-}")"
  safe_suser="$(_cg_activity_escape_val "${CG_JOB_SESSION_USER:-}")"
  safe_res="$(_cg_activity_escape_val "${CG_JOB_RESULT:-}")"
  safe_priv="$(_cg_activity_escape_val "${CG_JOB_PRIVATE_TARGET:-}")"

  local pub_body
  pub_body="$(printf 'CG_JOB_SCHEMA="1"\nCG_JOB_ID="%s"\nCG_JOB_STATE="%s"\nCG_JOB_PHASE_LABEL="%s"\nCG_JOB_SCAN_TYPE="%s"\nCG_JOB_CURRENT="%s"\nCG_JOB_TOTAL="%s"\nCG_JOB_SUPER_PID="%s"\nCG_JOB_SUPER_STARTTIME="%s"\nCG_JOB_ENGINE_PID="%s"\nCG_JOB_ENGINE_STARTTIME="%s"\nCG_JOB_OWNER_UID="%s"\nCG_JOB_SESSION_USER="%s"\nCG_JOB_PUBLIC_SCOPE="%s"\nCG_JOB_STARTED_ISO="%s"\nCG_JOB_STARTED_EPOCH="%s"\nCG_JOB_UPDATED_EPOCH="%s"\nCG_JOB_PAUSED_EPOCH="%s"\nCG_JOB_HOLD_UNTIL_EPOCH="%s"\nCG_JOB_RESULT="%s"\n' \
    "$job_id" \
    "${CG_JOB_STATE:-scanning}" \
    "$safe_phase" \
    "${CG_JOB_SCAN_TYPE:-path}" \
    "${CG_JOB_CURRENT:-0}" \
    "${CG_JOB_TOTAL:-0}" \
    "${CG_JOB_SUPER_PID:-$$}" \
    "${CG_JOB_SUPER_STARTTIME:-0}" \
    "${CG_JOB_ENGINE_PID:-0}" \
    "${CG_JOB_ENGINE_STARTTIME:-0}" \
    "$owner_uid" \
    "$safe_suser" \
    "$safe_scope" \
    "${CG_JOB_STARTED_ISO:-$(date -u '+%Y-%m-%dT%H:%M:%SZ')}" \
    "${CG_JOB_STARTED_EPOCH:-$now_epoch}" \
    "$now_epoch" \
    "${CG_JOB_PAUSED_EPOCH:-0}" \
    "${CG_JOB_HOLD_UNTIL_EPOCH:-0}" \
    "$safe_res")"

  if cg_is_root; then
    cg_ensure_safe_run_dir || return $?
    _cg_activity_write_atomic "${CG_JOBS_DIR}/${job_id}.state" 0644 "$pub_body" || return $?
  fi

  local ujdir=""
  ujdir="$(_cg_job_resolve_user_jobs_dir "${owner_uid:-${EUID:-$(id -u)}}" 2>/dev/null || true)"
  if [[ -n "$ujdir" ]]; then
    if ! mkdir -p "$ujdir" 2>/dev/null; then
      if ! cg_is_root; then
        cg_log_error "Fallo temprano: no se pudo crear '${ujdir}' (cuota o disco agotado)."
        return 28
      fi
      return 0
    fi
    chmod 0700 "$(dirname "$ujdir")" "$ujdir" 2>/dev/null || true
    local priv_body="${pub_body}CG_JOB_PRIVATE_TARGET=\"${safe_priv}\""$'\n'
    _cg_activity_write_atomic "${ujdir}/${job_id}.state" 0600 "$priv_body" || {
      if ! cg_is_root; then
        return 28
      fi
    }
  fi
  return 0
}

# ------------------------------------------------------------------------------
# Purga de jobs expirados/muertos y espejo retrocompatible en activity.state
# ------------------------------------------------------------------------------
cg_job_prune_stale() {
  cg_init_paths
  local now_epoch
  now_epoch="$(date -u '+%s')"
  local -a dirs=()
  [[ -d "$CG_JOBS_DIR" ]] && dirs+=("$CG_JOBS_DIR")
  local ujdir=""
  ujdir="$(_cg_job_resolve_user_jobs_dir "${EUID:-$(id -u)}" 2>/dev/null || true)"
  [[ -n "$ujdir" && -d "$ujdir" ]] && dirs+=("$ujdir")

  local d f
  shopt -s nullglob
  for d in "${dirs[@]}"; do
    for f in "${d}"/J-*.state; do
      [[ -f "$f" ]] || continue
      _cg_job_reset_vars
      _cg_job_parse_file "$f" || continue
      if [[ "$CG_JOB_STATE" == "completed" ]]; then
        if [[ ! "$CG_JOB_HOLD_UNTIL_EPOCH" =~ ^[0-9]+$ ]] || (( now_epoch >= CG_JOB_HOLD_UNTIL_EPOCH )); then
          rm -f "$f" "${f%.state}.cancel" 2>/dev/null || true
        fi
      else
        if ! _cg_job_pid_alive "$CG_JOB_SUPER_PID" "$CG_JOB_SUPER_STARTTIME"; then
          rm -f "$f" "${f%.state}.cancel" 2>/dev/null || true
        fi
      fi
    done
  done
  shopt -u nullglob

  # Limpiar temporales huérfanos antiguos (.act.* > 5 min y .tmp/ > 12 h)
  if cg_is_root && [[ -d "$CG_RUN_DIR" ]]; then
    find "$CG_RUN_DIR" -maxdepth 2 -type f -name '.act.*' -mmin +5 -delete 2>/dev/null || true
    if [[ -d "$CG_RUN_PRIV_TMP_DIR" ]]; then
      find "$CG_RUN_PRIV_TMP_DIR" -maxdepth 1 -type f -mmin +720 -delete 2>/dev/null || true
    fi
  fi
}

cg_jobs_sync_legacy_activity() {
  cg_init_paths
  local now_epoch
  now_epoch="$(date -u '+%s')"

  local best_file="" best_epoch=0 best_id=""
  local -a dirs=()
  if cg_is_root && [[ -d "$CG_JOBS_DIR" ]]; then
    dirs+=("$CG_JOBS_DIR")
  else
    local ujdir=""
    ujdir="$(_cg_job_resolve_user_jobs_dir "${EUID:-$(id -u)}" 2>/dev/null || true)"
    [[ -n "$ujdir" && -d "$ujdir" ]] && dirs+=("$ujdir")
  fi

  local d f
  shopt -s nullglob
  for d in "${dirs[@]}"; do
    for f in "${d}"/J-*.state; do
      [[ -f "$f" ]] || continue
      _cg_job_reset_vars
      _cg_job_parse_file "$f" || continue
      [[ "$CG_JOB_STATE" == "completed" || "$CG_JOB_STATE" == "idle" ]] && continue
      _cg_job_pid_alive "$CG_JOB_SUPER_PID" "$CG_JOB_SUPER_STARTTIME" || continue
      if [[ -z "$best_file" ]] || (( CG_JOB_STARTED_EPOCH < best_epoch )); then
        best_file="$f"
        best_epoch="${CG_JOB_STARTED_EPOCH:-0}"
        best_id="$CG_JOB_ID"
      fi
    done
  done
  shopt -u nullglob

  if [[ -n "$best_file" ]]; then
    _cg_job_reset_vars
    _cg_job_parse_file "$best_file" || true
    local legacy_state="scanning"
    case "$CG_JOB_STATE" in
      updating)            legacy_state="updating" ;;
      activating_realtime) legacy_state="activating_realtime" ;;
      scan_paused)         legacy_state="scan_paused" ;;
      *)                   legacy_state="scanning" ;;
    esac
    local active_pid="$CG_JOB_ENGINE_PID"
    [[ "$active_pid" =~ ^[0-9]+$ && "$active_pid" -gt 0 ]] || active_pid="$CG_JOB_SUPER_PID"

    CG_ACT_CUR_STATE="$legacy_state"
    CG_ACT_CUR_SCAN_TYPE="$CG_JOB_SCAN_TYPE"
    CG_ACT_CUR_TOTAL="$CG_JOB_TOTAL"
    CG_ACT_CUR_OWNER_UID="$CG_JOB_OWNER_UID"
    CG_ACT_CUR_PUBLIC_SCOPE="$CG_JOB_PUBLIC_SCOPE"
    CG_ACT_CUR_PRIVATE_TARGET="$CG_JOB_PRIVATE_TARGET"
    CG_ACT_CUR_STARTED_ISO="$CG_JOB_STARTED_ISO"
    CG_ACT_CUR_STARTED_EPOCH="$CG_JOB_STARTED_EPOCH"
    cg_activity_progress "${CG_JOB_CURRENT:-0}" "${CG_JOB_TOTAL:-0}" "$active_pid"
  else
    local idle_body
    idle_body="$(printf 'CG_ACT_SCHEMA="1"\nCG_ACT_STATE="idle"\nCG_ACT_SCAN_TYPE="none"\nCG_ACT_CURRENT="0"\nCG_ACT_TOTAL="0"\nCG_ACT_PID="0"\nCG_ACT_OWNER_UID="0"\nCG_ACT_PUBLIC_SCOPE=""\nCG_ACT_STARTED_ISO=""\nCG_ACT_STARTED_EPOCH="0"\nCG_ACT_UPDATED_EPOCH="%s"\n' "$now_epoch")"
    if cg_is_root; then
      _cg_activity_write_atomic "$CG_ACTIVITY_STATE_FILE" 0644 "$idle_body"
    fi
    local udir=""
    udir="$(_cg_activity_resolve_user_cache_dir "${EUID:-$(id -u)}" 2>/dev/null || true)"
    if [[ -n "$udir" && -f "${udir}/activity.state" ]]; then
      _cg_activity_write_atomic "${udir}/activity.state" 0600 "${idle_body}CG_ACT_PRIVATE_TARGET=\"\""$'\n'
    fi
  fi
}

# ------------------------------------------------------------------------------
# Ciclo de vida de un Job (create / update / read / is_cancelled / is_paused / finish)
# ------------------------------------------------------------------------------
cg_job_create() {
  local state="${1:-preparing}"
  local scan_type="${2:-path}"
  local total="${3:-0}"
  local owner_uid="${4:-${EUID:-$(id -u)}}"
  local public_scope="${5:-}"
  local private_target="${6:-}"
  local super_pid="${7:-$$}"
  local phase_label="${8:-Preparando…}"
  local session_user="${9:-}"

  cg_init_paths
  cg_job_prune_stale

  # Cuota máxima de tareas activas/en cola por usuario no-root (ADR-017 / Fase 21)
  if [[ "$owner_uid" =~ ^[0-9]+$ && "$owner_uid" != "0" ]]; then
    local max_per_uid="${CG_MAX_JOBS_PER_UID_OVERRIDE:-}"
    if [[ -z "$max_per_uid" ]]; then
      cg_load_config
      max_per_uid="${CG_MAX_JOBS_PER_UID:-4}"
    fi
    [[ "$max_per_uid" =~ ^[0-9]+$ && "$max_per_uid" -ge 1 ]] || max_per_uid=4

    local user_active=0
    local -a q_dirs=() q_seen=()
    [[ -d "$CG_JOBS_DIR" ]] && q_dirs+=("$CG_JOBS_DIR")
    local q_ujdir=""
    q_ujdir="$(_cg_job_resolve_user_jobs_dir "$owner_uid" 2>/dev/null || true)"
    [[ -n "$q_ujdir" && -d "$q_ujdir" ]] && q_dirs+=("$q_ujdir")

    local qd qf qdup qsid
    shopt -s nullglob
    for qd in "${q_dirs[@]}"; do
      for qf in "${qd}"/J-*.state; do
        [[ -f "$qf" ]] || continue
        _cg_job_reset_vars
        _cg_job_parse_file "$qf" || continue
        [[ "$CG_JOB_OWNER_UID" == "$owner_uid" ]] || continue
        qdup="false"
        for qsid in "${q_seen[@]+"${q_seen[@]}"}"; do
          [[ "$qsid" == "$CG_JOB_ID" ]] && { qdup="true"; break; }
        done
        [[ "$qdup" == "true" ]] && continue
        q_seen+=("$CG_JOB_ID")
        case "$CG_JOB_STATE" in
          preparing|queued|scanning|scan_paused|awaiting_decision)
            _cg_job_pid_alive "$CG_JOB_SUPER_PID" "$CG_JOB_SUPER_STARTTIME" || continue
            user_active=$((user_active + 1))
            ;;
        esac
      done
    done
    shopt -u nullglob

    if (( user_active >= max_per_uid )); then
      cg_log_error "Cuota de tareas alcanzada para UID ${owner_uid} (máximo ${max_per_uid} análisis simultáneos/en cola)."
      return 29
    fi
  fi

  local job_id
  job_id="$(cg_job_new_id)"
  [[ -n "$public_scope" ]] || public_scope="$(cg_activity_sanitize_scope "$scan_type" "$private_target")"

  if [[ -z "$session_user" && -n "$private_target" ]]; then
    if [[ "$private_target" =~ /media/([^/]+)/ ]]; then
      session_user="${BASH_REMATCH[1]}"
    fi
  fi

  _cg_job_reset_vars
  CG_JOB_ID="$job_id"
  CG_JOB_STATE="$state"
  CG_JOB_PHASE_LABEL="$phase_label"
  CG_JOB_SCAN_TYPE="$scan_type"
  CG_JOB_CURRENT="0"
  CG_JOB_TOTAL="$total"
  CG_JOB_SUPER_PID="$super_pid"
  CG_JOB_SUPER_STARTTIME="$(_cg_job_proc_starttime "$super_pid")"
  CG_JOB_ENGINE_PID="0"
  CG_JOB_ENGINE_STARTTIME="0"
  CG_JOB_OWNER_UID="$owner_uid"
  CG_JOB_SESSION_USER="$session_user"
  CG_JOB_PUBLIC_SCOPE="$public_scope"
  CG_JOB_PRIVATE_TARGET="$private_target"
  CG_JOB_STARTED_ISO="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  CG_JOB_STARTED_EPOCH="$(date -u '+%s')"
  CG_JOB_UPDATED_EPOCH="$CG_JOB_STARTED_EPOCH"
  CG_JOB_PAUSED_EPOCH="0"
  CG_JOB_HOLD_UNTIL_EPOCH="0"
  CG_JOB_RESULT=""

  CG_CURRENT_JOB_ID="$job_id"
  _cg_job_write_state_files "$job_id" || return $?
  cg_jobs_sync_legacy_activity || return $?
}

cg_job_read() {
  local job_id="$1"
  local caller_uid="${2:-${EUID:-$(id -u)}}"
  _cg_job_reset_vars
  local f=""
  f="$(_cg_job_find_file "$job_id" "$caller_uid")" || return 1
  _cg_job_parse_file "$f" || return 1
  # Si existe copia privada del propietario, enriquecer private_target
  local ujdir=""
  ujdir="$(_cg_job_resolve_user_jobs_dir "${CG_JOB_OWNER_UID:-$caller_uid}" 2>/dev/null || true)"
  if [[ -n "$ujdir" && -r "${ujdir}/${job_id}.state" && "${ujdir}/${job_id}.state" != "$f" ]]; then
    local saved_priv=""
    saved_priv="$(awk -F'=' '/^CG_JOB_PRIVATE_TARGET=/{sub(/^[^=]*=/,""); gsub(/^"|"$|\r$/,""); print; exit}' "${ujdir}/${job_id}.state" 2>/dev/null || true)"
    [[ -n "$saved_priv" ]] && CG_JOB_PRIVATE_TARGET="$saved_priv"
  fi
  return 0
}

cg_job_update() {
  local job_id="$1"
  shift
  cg_init_paths
  local jlock=""
  if cg_is_root; then
    cg_ensure_safe_run_dir || return $?
    jlock="${CG_LOCK_DIR}/clamguard-jobs.lock"
  else
    local ujdir=""
    ujdir="$(_cg_job_resolve_user_jobs_dir "${EUID:-$(id -u)}" 2>/dev/null || true)"
    if [[ -n "$ujdir" ]]; then
      mkdir -p "$ujdir" 2>/dev/null || return 28
      jlock="${ujdir}/.jobs.lock"
    else
      jlock="/tmp/clamguard-jobs-${EUID:-$(id -u)}.lock"
    fi
  fi

  (
    flock -x -w 2 9 2>/dev/null || true
    cg_job_read "$job_id" || exit 0
    local prev_state="$CG_JOB_STATE"
    local force_state="false"
    local req_state="" req_phase=""

    while [[ $# -gt 0 ]]; do
      case "$1" in
        --force-state)  force_state="true" ;;
        --state)        shift; req_state="${1:-}" ;;
        --phase)        shift; req_phase="${1:-}" ;;
        --current)      shift; CG_JOB_CURRENT="${1:-$CG_JOB_CURRENT}" ;;
        --total)        shift; CG_JOB_TOTAL="${1:-$CG_JOB_TOTAL}" ;;
        --engine-pid)
          shift
          local _new_epid="${1:-$CG_JOB_ENGINE_PID}"
          if [[ "$_new_epid" != "$CG_JOB_ENGINE_PID" || "${CG_JOB_ENGINE_STARTTIME:-0}" == "0" ]]; then
            CG_JOB_ENGINE_PID="$_new_epid"
            if [[ "$CG_JOB_ENGINE_PID" =~ ^[0-9]+$ ]] && (( CG_JOB_ENGINE_PID > 0 )); then
              CG_JOB_ENGINE_STARTTIME="$(_cg_job_proc_starttime "$CG_JOB_ENGINE_PID")"
            else
              CG_JOB_ENGINE_STARTTIME="0"
            fi
          fi
          ;;
        --engine-starttime) shift; CG_JOB_ENGINE_STARTTIME="${1:-0}" ;;
        --paused-epoch) shift; CG_JOB_PAUSED_EPOCH="${1:-0}" ;;
        --hold-until)   shift; CG_JOB_HOLD_UNTIL_EPOCH="${1:-0}" ;;
        --result)       shift; CG_JOB_RESULT="${1:-}" ;;
        --scope)        shift; CG_JOB_PUBLIC_SCOPE="${1:-$CG_JOB_PUBLIC_SCOPE}" ;;
        *)              shift; continue ;;
      esac
      shift
    done

    if [[ "$prev_state" == "scan_paused" && "$req_state" == "scanning" && "$force_state" != "true" ]]; then
      CG_JOB_STATE="scan_paused"
      CG_JOB_PHASE_LABEL="En pausa"
    else
      [[ -n "$req_state" ]] && CG_JOB_STATE="$req_state"
      [[ -n "$req_phase" ]] && CG_JOB_PHASE_LABEL="$req_phase"
    fi

    _cg_job_write_state_files "$job_id"
    cg_jobs_sync_legacy_activity
  ) 9>"$jlock"
}

cg_job_is_cancelled() {
  local job_id="${1:-${CG_CURRENT_JOB_ID:-}}"
  cg_init_paths
  if [[ -n "$job_id" ]]; then
    [[ -f "${CG_JOBS_DIR}/${job_id}.cancel" ]] && return 0
    local ujdir=""
    ujdir="$(_cg_job_resolve_user_jobs_dir "${EUID:-$(id -u)}" 2>/dev/null || true)"
    [[ -n "$ujdir" && -f "${ujdir}/${job_id}.cancel" ]] && return 0
  fi
  cg_activity_is_cancelled
}

cg_job_is_paused() {
  local job_id="${1:-${CG_CURRENT_JOB_ID:-}}"
  [[ -n "$job_id" ]] || return 1
  cg_job_read "$job_id" || return 1
  [[ "$CG_JOB_STATE" == "scan_paused" ]]
}

cg_job_finish() {
  local job_id="$1"
  local files_scanned="${2:-0}"
  local threats_found="${3:-0}"
  local result_label="${4:-clean}"
  local no_history="${5:-false}"

  cg_init_paths
  if cg_job_read "$job_id"; then
    local now_epoch hold_sec
    now_epoch="$(date -u '+%s')"
    hold_sec="${CG_JOB_HOLD_SEC:-3}"
    [[ "$hold_sec" =~ ^[0-9]+$ ]] || hold_sec=3

    CG_ACT_CUR_STARTED_EPOCH="${CG_JOB_STARTED_EPOCH:-$now_epoch}"
    local rec_type="$CG_JOB_SCAN_TYPE"
    local rec_scope="$CG_JOB_PUBLIC_SCOPE"
    local rec_uid="$CG_JOB_OWNER_UID"

    if [[ "$result_label" == "cancelled" || "$result_label" == "auto_cancelled_pause_timeout" ]]; then
      rm -f "${CG_JOBS_DIR}/${job_id}.state" "${CG_JOBS_DIR}/${job_id}.cancel" 2>/dev/null || true
      local ujdir=""
      ujdir="$(_cg_job_resolve_user_jobs_dir "$rec_uid" 2>/dev/null || true)"
      [[ -n "$ujdir" ]] && rm -f "${ujdir}/${job_id}.state" "${ujdir}/${job_id}.cancel" 2>/dev/null || true
    else
      CG_JOB_STATE="completed"
      CG_JOB_PHASE_LABEL="Completado"
      CG_JOB_CURRENT="$files_scanned"
      (( ${CG_JOB_TOTAL:-0} < files_scanned )) && CG_JOB_TOTAL="$files_scanned"
      CG_JOB_ENGINE_PID="0"
      CG_JOB_PAUSED_EPOCH="0"
      CG_JOB_HOLD_UNTIL_EPOCH=$(( now_epoch + hold_sec ))
      CG_JOB_RESULT="$result_label"
      _cg_job_write_state_files "$job_id"
      rm -f "${CG_JOBS_DIR}/${job_id}.cancel" 2>/dev/null || true
    fi

    if [[ "$no_history" != "true" && "$rec_type" != "none" ]]; then
      local hist_files="$files_scanned"
      [[ "$rec_type" == "self-test" && "$files_scanned" == "4" ]] && hist_files="1"
      cg_activity_record_history "$rec_type" "$rec_scope" "$hist_files" "$threats_found" "$result_label" "$rec_uid"
    fi
  fi

  cg_job_prune_stale
  cg_jobs_sync_legacy_activity
  cg_activity_clear_cancel
}

# ------------------------------------------------------------------------------
# Cola Híbrida según Perfil (ligero FIFO=1 / paralelo=2; realtime min(4, cores))
# ------------------------------------------------------------------------------
cg_job_max_slots() {
  local light_parallel="false"
  local owner_uid="${EUID:-$(id -u)}"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --light-parallel) light_parallel="true" ;;
      --owner-uid)      shift; owner_uid="${1:-0}" ;;
      *)                shift; continue ;;
    esac
    shift
  done

  cg_load_config
  if declare -F cg_detect_hardware >/dev/null 2>&1; then
    [[ -n "${CG_HW_CPU_CORES:-}" ]] || cg_detect_hardware
  fi
  if declare -F cg_compute_adaptive_quotas >/dev/null 2>&1; then
    [[ -n "${CG_EFF_PROFILE:-}" ]] || cg_compute_adaptive_quotas
  fi

  local daemon_active="false"
  if command -v systemctl >/dev/null 2>&1 && [[ "$(systemctl is-active clamav-daemon 2>/dev/null || true)" == "active" ]]; then
    daemon_active="true"
  fi

  if [[ "${CG_EFF_PROFILE:-ligero}" == "realtime" && "$daemon_active" == "true" ]]; then
    local cores="${CG_HW_CPU_CORES:-2}"
    local slots="$cores"
    (( slots < 2 )) && slots=2
    (( slots > 4 )) && slots=4
    printf '%d\n' "$slots"
    return 0
  fi

  # Perfil ligero: 1 por defecto (cola FIFO), 2 si el usuario/config habilitó paralelo
  if [[ "$light_parallel" == "true" || "${CG_LIGHT_PARALLEL_SCANS:-false}" == "true" ]]; then
    printf '2\n'
    return 0
  fi

  if [[ "$owner_uid" != "0" ]] && declare -F cg_user_policy_load >/dev/null 2>&1; then
    local uhome=""
    if [[ -n "${CG_SANDBOX_USER_HOME:-}" && -d "${CG_SANDBOX_USER_HOME}" ]]; then
      uhome="$CG_SANDBOX_USER_HOME"
    elif command -v getent >/dev/null 2>&1; then
      uhome="$(getent passwd "$owner_uid" 2>/dev/null | cut -d: -f6 || true)"
    fi
    if [[ -n "$uhome" ]]; then
      cg_user_policy_load "$uhome" >/dev/null 2>&1 || true
      if [[ "${CG_EFF_USER_LIGHT_PARALLEL:-false}" == "true" ]]; then
        printf '2\n'
        return 0
      fi
    fi
  fi

  printf '1\n'
}

cg_job_acquire_slot() {
  local job_id="$1"
  local max_slots="${2:-1}"
  [[ "$max_slots" =~ ^[0-9]+$ && "$max_slots" -ge 1 ]] || max_slots=1

  cg_init_paths
  cg_job_read "$job_id" || return 0
  local my_epoch="${CG_JOB_STARTED_EPOCH:-0}"
  local poll_sec="${CG_JOB_QUEUE_POLL_SEC:-0.25}"

  while true; do
    if cg_job_is_cancelled "$job_id"; then
      cg_job_finish "$job_id" "0" "0" "cancelled"
      return 130
    fi

    cg_job_prune_stale
    local active_before=0
    local -a seen_ids=()
    local -a dirs=()
    [[ -d "$CG_JOBS_DIR" ]] && dirs+=("$CG_JOBS_DIR")
    local ujdir=""
    ujdir="$(_cg_job_resolve_user_jobs_dir "${EUID:-$(id -u)}" 2>/dev/null || true)"
    [[ -n "$ujdir" && -d "$ujdir" ]] && dirs+=("$ujdir")

    local d f dup sid
    shopt -s nullglob
    for d in "${dirs[@]}"; do
      for f in "${d}"/J-*.state; do
        [[ -f "$f" ]] || continue
        _cg_job_reset_vars
        _cg_job_parse_file "$f" || continue
        [[ "$CG_JOB_ID" == "$job_id" ]] && continue
        # Deduplicar por JOB_ID entre /run y ~/.cache
        dup="false"
        for sid in "${seen_ids[@]+"${seen_ids[@]}"}"; do
          [[ "$sid" == "$CG_JOB_ID" ]] && { dup="true"; break; }
        done
        [[ "$dup" == "true" ]] && continue
        seen_ids+=("$CG_JOB_ID")

        case "$CG_JOB_STATE" in
          preparing|scanning|scan_paused|awaiting_decision)
            _cg_job_pid_alive "$CG_JOB_SUPER_PID" "$CG_JOB_SUPER_STARTTIME" || continue
            active_before=$((active_before + 1))
            ;;
          queued)
            _cg_job_pid_alive "$CG_JOB_SUPER_PID" "$CG_JOB_SUPER_STARTTIME" || continue
            if (( CG_JOB_STARTED_EPOCH < my_epoch )) || { (( CG_JOB_STARTED_EPOCH == my_epoch )) && [[ "$CG_JOB_ID" < "$job_id" ]]; }; then
              active_before=$((active_before + 1))
            fi
            ;;
        esac
      done
    done
    shopt -u nullglob

    if (( active_before < max_slots )); then
      return 0
    fi

    cg_job_update "$job_id" --state "queued" --phase "En cola"
    sleep "$poll_sec"
  done
}

# ------------------------------------------------------------------------------
# Control Zero-Trust: Pause (SIGSTOP) / Resume (SIGCONT) / Cancel (SIGTERM+CONT)
# ------------------------------------------------------------------------------
_cg_job_uid_to_user() {
  local uid="$1"
  if [[ -n "${CG_SANDBOX_CALLER_USER:-}" ]]; then
    printf '%s\n' "$CG_SANDBOX_CALLER_USER"
    return 0
  fi
  id -nu "$uid" 2>/dev/null || true
}

_cg_job_check_permission() {
  local caller_uid="$1"
  local is_admin="$2"

  if [[ "$is_admin" == "true" || "$caller_uid" == "0" ]]; then
    return 0
  fi
  if [[ "$CG_JOB_OWNER_UID" == "$caller_uid" ]]; then
    return 0
  fi
  if [[ ( "$CG_JOB_SCAN_TYPE" == "usb" || "$CG_JOB_SCAN_TYPE" == "device" ) && -n "$CG_JOB_SESSION_USER" ]]; then
    local caller_name
    caller_name="$(_cg_job_uid_to_user "$caller_uid")"
    if [[ -n "$caller_name" && "$caller_name" == "$CG_JOB_SESSION_USER" ]]; then
      return 0
    fi
  fi
  return 126
}

_cg_job_collect_target_ids() {
  local target="$1"
  local caller_uid="$2"
  cg_init_paths
  cg_job_prune_stale

  if [[ "$target" != "all" ]]; then
    printf '%s\n' "$target"
    return 0
  fi

  local -a dirs=()
  [[ -d "$CG_JOBS_DIR" ]] && dirs+=("$CG_JOBS_DIR")
  local ujdir=""
  ujdir="$(_cg_job_resolve_user_jobs_dir "$caller_uid" 2>/dev/null || true)"
  [[ -n "$ujdir" && -d "$ujdir" ]] && dirs+=("$ujdir")

  local -a seen=()
  local d f base id dup s
  shopt -s nullglob
  for d in "${dirs[@]}"; do
    for f in "${d}"/J-*.state; do
      [[ -f "$f" ]] || continue
      base="$(basename "$f")"
      id="${base%.state}"
      dup="false"
      for s in "${seen[@]+"${seen[@]}"}"; do
        [[ "$s" == "$id" ]] && { dup="true"; break; }
      done
      [[ "$dup" == "true" ]] && continue
      seen+=("$id")
      printf '%s\n' "$id"
    done
  done
  shopt -u nullglob

  # Limpiar temporales huérfanos antiguos (.act.* > 5 min y .tmp/ > 12 h)
  if cg_is_root && [[ -d "$CG_RUN_DIR" ]]; then
    find "$CG_RUN_DIR" -maxdepth 2 -type f -name '.act.*' -mmin +5 -delete 2>/dev/null || true
    if [[ -d "$CG_RUN_PRIV_TMP_DIR" ]]; then
      find "$CG_RUN_PRIV_TMP_DIR" -maxdepth 1 -type f -mmin +720 -delete 2>/dev/null || true
    fi
  fi
}

cg_job_pause() {
  local target="${1:-}"
  shift || true
  local caller_uid="${EUID:-$(id -u)}"
  local is_admin="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --caller-uid) shift; caller_uid="${1:-0}" ;;
      --admin)      is_admin="true" ;;
      *)            shift; continue ;;
    esac
    shift
  done

  if [[ -z "$target" ]] || { [[ "$target" != "all" ]] && ! cg_job_validate_id "$target"; }; then
    cg_log_error "Uso: jobs pause <JOB_ID|all>"
    return 64
  fi

  local id denied=0 acted=0
  while IFS= read -r id; do
    [[ -n "$id" ]] || continue
    cg_job_read "$id" "$caller_uid" || continue
    [[ "$CG_JOB_STATE" == "completed" ]] && continue
    # Evitar auto-cancelación del proceso invocador (ej. self-update -> install)
    if [[ -n "${CG_JOB_SUPER_PID:-}" ]] && { [[ "$CG_JOB_SUPER_PID" == "$$" ]] || [[ "$CG_JOB_SUPER_PID" == "$PPID" ]] || [[ -n "${CG_SELF_UPDATE_CALLER_PID:-}" && "$CG_JOB_SUPER_PID" == "$CG_SELF_UPDATE_CALLER_PID" ]]; }; then
      continue
    fi
    if [[ -n "${CG_JOB_ENGINE_PID:-}" ]] && { [[ "$CG_JOB_ENGINE_PID" == "$$" ]] || [[ "$CG_JOB_ENGINE_PID" == "$PPID" ]] || [[ -n "${CG_SELF_UPDATE_CALLER_PID:-}" && "$CG_JOB_ENGINE_PID" == "$CG_SELF_UPDATE_CALLER_PID" ]]; }; then
      continue
    fi
    if ! _cg_job_check_permission "$caller_uid" "$is_admin"; then
      denied=1
      continue
    fi
    [[ "$CG_JOB_STATE" == "scanning" ]] || continue
    if [[ "$CG_JOB_ENGINE_PID" =~ ^[0-9]+$ ]] && (( CG_JOB_ENGINE_PID > 0 )); then
      if ! cg_job_signal_engine STOP "$CG_JOB_ENGINE_PID" "$CG_JOB_ENGINE_STARTTIME"; then
        continue
      fi
    fi
    cg_job_update "$id" --state "scan_paused" --phase "En pausa" --paused-epoch "$(date -u '+%s')"
    acted=$((acted + 1))
    cg_log_warn "Análisis ${id} pausado (SIGSTOP)."
  done < <(_cg_job_collect_target_ids "$target" "$caller_uid")

  if (( acted == 0 && denied == 1 )); then
    cg_log_error "Acceso denegado: no tienes permisos para pausar esta tarea."
    return 126
  fi
  return 0
}

cg_job_resume() {
  local target="${1:-}"
  shift || true
  local caller_uid="${EUID:-$(id -u)}"
  local is_admin="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --caller-uid) shift; caller_uid="${1:-0}" ;;
      --admin)      is_admin="true" ;;
      *)            shift; continue ;;
    esac
    shift
  done

  if [[ -z "$target" ]] || { [[ "$target" != "all" ]] && ! cg_job_validate_id "$target"; }; then
    cg_log_error "Uso: jobs resume <JOB_ID|all>"
    return 64
  fi

  local id denied=0 acted=0
  while IFS= read -r id; do
    [[ -n "$id" ]] || continue
    cg_job_read "$id" "$caller_uid" || continue
    [[ "$CG_JOB_STATE" == "completed" ]] && continue
    # Evitar auto-cancelación del proceso invocador (ej. self-update -> install)
    if [[ -n "${CG_JOB_SUPER_PID:-}" ]] && { [[ "$CG_JOB_SUPER_PID" == "$$" ]] || [[ "$CG_JOB_SUPER_PID" == "$PPID" ]] || [[ -n "${CG_SELF_UPDATE_CALLER_PID:-}" && "$CG_JOB_SUPER_PID" == "$CG_SELF_UPDATE_CALLER_PID" ]]; }; then
      continue
    fi
    if [[ -n "${CG_JOB_ENGINE_PID:-}" ]] && { [[ "$CG_JOB_ENGINE_PID" == "$$" ]] || [[ "$CG_JOB_ENGINE_PID" == "$PPID" ]] || [[ -n "${CG_SELF_UPDATE_CALLER_PID:-}" && "$CG_JOB_ENGINE_PID" == "$CG_SELF_UPDATE_CALLER_PID" ]]; }; then
      continue
    fi
    if ! _cg_job_check_permission "$caller_uid" "$is_admin"; then
      denied=1
      continue
    fi
    [[ "$CG_JOB_STATE" == "scan_paused" ]] || continue
    if [[ "$CG_JOB_ENGINE_PID" =~ ^[0-9]+$ ]] && (( CG_JOB_ENGINE_PID > 0 )); then
      if ! cg_job_signal_engine CONT "$CG_JOB_ENGINE_PID" "$CG_JOB_ENGINE_STARTTIME"; then
        continue
      fi
    fi
    cg_job_update "$id" --force-state --state "scanning" --phase "Escaneando" --paused-epoch "0"
    acted=$((acted + 1))
    cg_log_ok "Análisis ${id} reanudado (SIGCONT)."
  done < <(_cg_job_collect_target_ids "$target" "$caller_uid")

  if (( acted == 0 && denied == 1 )); then
    cg_log_error "Acceso denegado: no tienes permisos para reanudar esta tarea."
    return 126
  fi
  return 0
}

cg_job_cancel() {
  local target="${1:-}"
  shift || true
  local caller_uid="${EUID:-$(id -u)}"
  local is_admin="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --caller-uid) shift; caller_uid="${1:-0}" ;;
      --admin)      is_admin="true" ;;
      *)            shift; continue ;;
    esac
    shift
  done

  if [[ -z "$target" ]] || { [[ "$target" != "all" ]] && ! cg_job_validate_id "$target"; }; then
    cg_log_error "Uso: jobs cancel <JOB_ID|all>"
    return 64
  fi

  local id denied=0 acted=0
  while IFS= read -r id; do
    [[ -n "$id" ]] || continue
    cg_job_read "$id" "$caller_uid" || continue
    [[ "$CG_JOB_STATE" == "completed" ]] && continue
    # Evitar auto-cancelación del proceso invocador (ej. self-update -> install)
    if [[ -n "${CG_JOB_SUPER_PID:-}" ]] && { [[ "$CG_JOB_SUPER_PID" == "$$" ]] || [[ "$CG_JOB_SUPER_PID" == "$PPID" ]] || [[ -n "${CG_SELF_UPDATE_CALLER_PID:-}" && "$CG_JOB_SUPER_PID" == "$CG_SELF_UPDATE_CALLER_PID" ]]; }; then
      continue
    fi
    if [[ -n "${CG_JOB_ENGINE_PID:-}" ]] && { [[ "$CG_JOB_ENGINE_PID" == "$$" ]] || [[ "$CG_JOB_ENGINE_PID" == "$PPID" ]] || [[ -n "${CG_SELF_UPDATE_CALLER_PID:-}" && "$CG_JOB_ENGINE_PID" == "$CG_SELF_UPDATE_CALLER_PID" ]]; }; then
      continue
    fi
    if ! _cg_job_check_permission "$caller_uid" "$is_admin"; then
      denied=1
      continue
    fi
    if cg_is_root; then
      mkdir -p "$CG_JOBS_DIR" 2>/dev/null || true
      printf '%s\n' "$(date -u '+%s')" > "${CG_JOBS_DIR}/${id}.cancel"
    fi
    local ujdir=""
    ujdir="$(_cg_job_resolve_user_jobs_dir "${CG_JOB_OWNER_UID:-$caller_uid}" 2>/dev/null || true)"
    if [[ -n "$ujdir" ]]; then
      mkdir -p "$ujdir" 2>/dev/null || true
      printf '%s\n' "$(date -u '+%s')" > "${ujdir}/${id}.cancel"
    fi
    # Enviar SIGTERM + SIGCONT obligatoriamente validando starttime/cmdline (anti-PID-reuse)
    if [[ "$CG_JOB_ENGINE_PID" =~ ^[0-9]+$ ]] && (( CG_JOB_ENGINE_PID > 0 )); then
      cg_job_signal_engine TERM "$CG_JOB_ENGINE_PID" "$CG_JOB_ENGINE_STARTTIME" || true
      cg_job_signal_engine CONT "$CG_JOB_ENGINE_PID" "$CG_JOB_ENGINE_STARTTIME" || true
    fi
    acted=$((acted + 1))
    cg_log_warn "Cancelación solicitada para análisis ${id}."
  done < <(_cg_job_collect_target_ids "$target" "$caller_uid")

  if (( acted == 0 && denied == 1 )); then
    cg_log_error "Acceso denegado: no tienes permisos para cancelar esta tarea."
    return 126
  fi
  return 0
}

cg_jobs_list() {
  local as_json="false"
  local caller_uid="${EUID:-$(id -u)}"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json)       as_json="true" ;;
      --caller-uid) shift; caller_uid="${1:-0}" ;;
      *)            shift; continue ;;
    esac
    shift
  done

  cg_init_paths
  cg_job_prune_stale

  local -a ids=()
  local id
  while IFS= read -r id; do
    [[ -n "$id" ]] && ids+=("$id")
  done < <(_cg_job_collect_target_ids "all" "$caller_uid")

  if [[ "$as_json" == "true" ]]; then
    printf '[\n'
    local first="true"
    for id in "${ids[@]+"${ids[@]}"}"; do
      cg_job_read "$id" "$caller_uid" || continue
      local priv_out=""
      if [[ "$CG_JOB_OWNER_UID" == "$caller_uid" || "$caller_uid" == "0" ]]; then
        priv_out="$CG_JOB_PRIVATE_TARGET"
      fi
      [[ "$first" == "true" ]] && first="false" || printf ',\n'
      printf '  {"job_id": "%s", "state": "%s", "phase": "%s", "scan_type": "%s", "current": %s, "total": %s, "super_pid": %s, "engine_pid": %s, "owner_uid": %s, "session_user": "%s", "public_scope": "%s", "private_target": "%s", "started_iso": "%s", "paused_epoch": %s, "hold_until_epoch": %s, "result": "%s"}' \
        "$(cg_json_escape "$CG_JOB_ID")" \
        "$(cg_json_escape "$CG_JOB_STATE")" \
        "$(cg_json_escape "$CG_JOB_PHASE_LABEL")" \
        "$(cg_json_escape "$CG_JOB_SCAN_TYPE")" \
        "${CG_JOB_CURRENT:-0}" \
        "${CG_JOB_TOTAL:-0}" \
        "${CG_JOB_SUPER_PID:-0}" \
        "${CG_JOB_ENGINE_PID:-0}" \
        "${CG_JOB_OWNER_UID:-0}" \
        "$(cg_json_escape "$CG_JOB_SESSION_USER")" \
        "$(cg_json_escape "$CG_JOB_PUBLIC_SCOPE")" \
        "$(cg_json_escape "$priv_out")" \
        "$(cg_json_escape "$CG_JOB_STARTED_ISO")" \
        "${CG_JOB_PAUSED_EPOCH:-0}" \
        "${CG_JOB_HOLD_UNTIL_EPOCH:-0}" \
        "$(cg_json_escape "$CG_JOB_RESULT")"
    done
    printf '\n]\n'
    return 0
  fi

  if (( ${#ids[@]} == 0 )); then
    cg_log_info "Sin tareas activas ni en cola."
    return 0
  fi

  printf '%-25s %-16s %-10s %-9s %-18s %s\n' "JOB_ID" "ESTADO" "TIPO" "PROGRESO" "FASE" "ÁMBITO"
  printf '%-25s %-16s %-10s %-9s %-18s %s\n' "-------------------------" "----------------" "----------" "---------" "------------------" "------"
  for id in "${ids[@]}"; do
    cg_job_read "$id" "$caller_uid" || continue
    printf '%-25s %-16s %-10s %-9s %-18s %s\n' \
      "$CG_JOB_ID" "$CG_JOB_STATE" "$CG_JOB_SCAN_TYPE" \
      "${CG_JOB_CURRENT}/${CG_JOB_TOTAL}" "${CG_JOB_PHASE_LABEL:0:18}" "$CG_JOB_PUBLIC_SCOPE"
  done
}

# ------------------------------------------------------------------------------
# Confinamiento de Mínimo Privilegio (ADR-010: cuenta clamav + CAP_DAC_READ_SEARCH)
# ------------------------------------------------------------------------------
cg_prepare_engine_filelist() {
  local src_list="$1"
  cg_init_paths
  if [[ "${EUID:-$(id -u)}" -eq 0 && -z "${CG_ROOT_PREFIX:-}" ]] && id -u clamav >/dev/null 2>&1; then
    cg_ensure_safe_run_dir || return $?
    # Si ya reside en CG_RUN_PRIV_TMP_DIR (creado vía cg_mktemp_work), evitar copia duplicada
    if [[ "$src_list" == "${CG_RUN_PRIV_TMP_DIR}/"* ]]; then
      chown root:clamav "$src_list" 2>/dev/null || true
      chmod 0640 "$src_list" 2>/dev/null || true
      printf '%s\n' "$src_list"
      return 0
    fi
    local confined_list=""
    if ! confined_list="$(mktemp "${CG_RUN_PRIV_TMP_DIR}/fl.XXXXXX" 2>/dev/null)"; then
      cg_log_error "Fallo temprano: imposible crear lista confinada en '${CG_RUN_PRIV_TMP_DIR}'."
      return 28
    fi
    if ! cp -- "$src_list" "$confined_list" 2>/dev/null; then
      rm -f "$confined_list" 2>/dev/null || true
      cg_log_error "Fallo temprano: sin espacio en '${CG_RUN_PRIV_TMP_DIR}' al preparar lista del motor."
      return 28
    fi
    chown root:clamav "$confined_list" 2>/dev/null || true
    chmod 0640 "$confined_list" 2>/dev/null || true
    printf '%s\n' "$confined_list"
    return 0
  fi
  printf '%s\n' "$src_list"
}

cg_wait_engine_stream_flush() {
  local count_tmp="${1:-}"
  [[ -n "$count_tmp" ]] || return 0
  local done_marker="${count_tmp}.done"
  local _i
  for _i in $(seq 1 40); do
    [[ -f "$done_marker" ]] && break
    sleep 0.02
  done
  rm -f "$done_marker" 2>/dev/null || true
}

_CG_CONFINED_CLAMSCAN_OK=""

_cg_can_run_confined_clamscan() {
  if [[ -n "$_CG_CONFINED_CLAMSCAN_OK" ]]; then
    [[ "$_CG_CONFINED_CLAMSCAN_OK" == "true" ]]
    return $?
  fi

  if [[ "${EUID:-$(id -u)}" -ne 0 || -n "${CG_ROOT_PREFIX:-}" ]] || ! id -u clamav >/dev/null 2>&1 || ! command -v setpriv >/dev/null 2>&1; then
    _CG_CONFINED_CLAMSCAN_OK="false"
    return 1
  fi

  cg_ensure_safe_run_dir || { _CG_CONFINED_CLAMSCAN_OK="false"; return 1; }
  local pdir="" pfile="" rc=1
  if ! pdir="$(mktemp -d "${CG_RUN_PRIV_TMP_DIR}/.capprobe.XXXXXX" 2>/dev/null)"; then
    _CG_CONFINED_CLAMSCAN_OK="false"
    return 1
  fi
  pfile="${pdir}/probe"
  printf 'ok\n' > "$pfile" 2>/dev/null || true
  chmod 0700 "$pdir" 2>/dev/null || true
  chmod 0600 "$pfile" 2>/dev/null || true

  # Sonda real de access(path, R_OK) + lectura sobre 0600/0700 root:root bajo --securebits=+no_setuid_fixup
  if command -v python3 >/dev/null 2>&1; then
    setpriv \
      --securebits=+no_setuid_fixup,+no_setuid_fixup_locked \
      --reuid=clamav --regid=clamav --clear-groups \
      --inh-caps=+dac_read_search --ambient-caps=+dac_read_search \
      --no-new-privs -- \
      python3 -c 'import os, sys; p = sys.argv[1]; sys.exit(0 if os.access(p, os.R_OK) and open(p, "rb").read(2) == b"ok" else 1)' "$pfile" >/dev/null 2>&1 && rc=0 || rc=1
  else
    setpriv \
      --securebits=+no_setuid_fixup,+no_setuid_fixup_locked \
      --reuid=clamav --regid=clamav --clear-groups \
      --inh-caps=+dac_read_search --ambient-caps=+dac_read_search \
      --no-new-privs -- \
      cat "$pfile" >/dev/null 2>&1 && rc=0 || rc=1
  fi

  rm -rf "$pdir" 2>/dev/null || true
  if (( rc == 0 )); then
    _CG_CONFINED_CLAMSCAN_OK="true"
    return 0
  fi
  _CG_CONFINED_CLAMSCAN_OK="false"
  return 1
}

cg_spawn_clamscan_engine() {
  local out_tmp="$1"
  local count_tmp="$2"
  shift 2
  : > "$out_tmp"
  printf '0\n' > "$count_tmp"
  rm -f "${count_tmp}.done" 2>/dev/null || true

  local -a prefix_cmd=()
  if command -v stdbuf >/dev/null 2>&1; then
    prefix_cmd+=(stdbuf -oL)
  fi

  # Filtro por exclusión: descarta únicamente líneas limpias (: OK / : Empty file / : Excluded)
  # y conserva tanto FOUND como cualquier error por archivo (: Access denied, : Can't open, etc.)
  local awk_prog='
    {
      sub(/\r$/, "")
      c++
      if (c <= 100 || c % 50 == 0) {
        printf "%d\n", c > cf
        close(cf)
      }
    }
    /: OK$/ || /: Empty file$/ || /: Excluded$/ || /^[[:space:]]*$/ {
      next
    }
    {
      print >> tf
      close(tf)
    }
    END {
      printf "%d\n", c+0 > cf
      close(cf)
      printf "1\n" > df
      close(df)
    }
  '

  # En host real como root, confinar clamscan como usuario clamav con solo-lectura CAP_DAC_READ_SEARCH
  # y --securebits=+no_setuid_fixup para que access(R_OK) del kernel no borre la capability (ADR-013)
  if _cg_can_run_confined_clamscan; then
    "${prefix_cmd[@]}" setpriv \
      --securebits=+no_setuid_fixup,+no_setuid_fixup_locked \
      --reuid=clamav --regid=clamav --clear-groups \
      --inh-caps=+dac_read_search --ambient-caps=+dac_read_search \
      --no-new-privs -- clamscan "$@" \
      > >(awk -v tf="$out_tmp" -v cf="$count_tmp" -v df="${count_tmp}.done" "$awk_prog") 2>&1 &
    CG_SPAWNED_ENGINE_PID=$!
    return 0
  fi

  "${prefix_cmd[@]}" clamscan "$@" \
    > >(awk -v tf="$out_tmp" -v cf="$count_tmp" -v df="${count_tmp}.done" "$awk_prog") 2>&1 &
  CG_SPAWNED_ENGINE_PID=$!
}

cg_spawn_clamdscan_engine() {
  local out_tmp="$1"
  local count_tmp="$2"
  shift 2
  : > "$out_tmp"
  printf '0\n' > "$count_tmp"
  rm -f "${count_tmp}.done" 2>/dev/null || true

  local -a prefix_cmd=()
  if command -v stdbuf >/dev/null 2>&1; then
    prefix_cmd+=(stdbuf -oL)
  fi

  local awk_prog='
    {
      sub(/\r$/, "")
      c++
      if (c <= 100 || c % 50 == 0) {
        printf "%d\n", c > cf
        close(cf)
      }
    }
    /: OK$/ || /: Empty file$/ || /: Excluded$/ || /^[[:space:]]*$/ {
      next
    }
    {
      print >> tf
      close(tf)
    }
    END {
      printf "%d\n", c+0 > cf
      close(cf)
      printf "1\n" > df
      close(df)
    }
  '

  "${prefix_cmd[@]}" clamdscan "$@" \
    > >(awk -v tf="$out_tmp" -v cf="$count_tmp" -v df="${count_tmp}.done" "$awk_prog") 2>&1 &
  CG_SPAWNED_ENGINE_PID=$!
}

cg_run_as_clamav_updater() {
  cg_init_paths
  mkdir -p "$CG_LOCK_DIR" 2>/dev/null || true
  local lock_file="${CG_LOCK_DIR}/clamguard-signatures.lock"

  (
    flock -x -w 60 9 || exit 1
    if [[ "${EUID:-$(id -u)}" -eq 0 && -z "${CG_ROOT_PREFIX:-}" ]] && id -u clamav >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
      [[ -d "$CG_VAR_CLAMAV_DIR" ]] && chown -R clamav:clamav "$CG_VAR_CLAMAV_DIR" 2>/dev/null || true
      [[ -d "$CG_VAR_FANGFRISCH_DIR" ]] && chown -R clamav:clamav "$CG_VAR_FANGFRISCH_DIR" 2>/dev/null || true
      if [[ -f "$CG_FANGFRISCH_CONF" ]]; then
        chown root:clamav "$CG_FANGFRISCH_CONF" 2>/dev/null || true
        chmod 0640 "$CG_FANGFRISCH_CONF" 2>/dev/null || true
      fi
      runuser -u clamav -- "$@"
    else
      "$@"
    fi
  ) 9>"$lock_file"
}

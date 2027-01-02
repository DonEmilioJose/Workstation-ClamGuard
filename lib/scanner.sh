#!/usr/bin/env bash
# ==============================================================================
# lib/scanner.sh — Motores de Escaneo, Firmas y Autoprueba EICAR
# ADR-004, ADR-005, ADR-006: Cadencia dual por timestamp, defer AC y cuarentena TSV v1
# ==============================================================================

[[ -n "${_CG_SCANNER_LOADED:-}" ]] && return 0
readonly _CG_SCANNER_LOADED=1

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
if [[ -z "${_CG_QUARANTINE_LOADED:-}" ]]; then
  # shellcheck source=lib/quarantine.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/quarantine.sh"
fi
if [[ -z "${_CG_USER_POLICY_LOADED:-}" ]]; then
  # shellcheck source=lib/user_policy.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/user_policy.sh"
fi
if [[ -z "${_CG_NOTIFY_LOADED:-}" ]]; then
  # shellcheck source=lib/notify.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/notify.sh"
fi
if [[ -z "${_CG_ACTIVITY_LOADED:-}" ]]; then
  # shellcheck source=lib/activity.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/activity.sh"
fi
if [[ -z "${_CG_JOBS_LOADED:-}" ]]; then
  # shellcheck source=lib/jobs.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/jobs.sh"
fi
if [[ -z "${_CG_PAUSE_LOADED:-}" ]]; then
  # shellcheck source=lib/pause.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pause.sh"
fi
if [[ -z "${_CG_WHITELIST_LOADED:-}" ]]; then
  # shellcheck source=lib/whitelist.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/whitelist.sh"
fi
if [[ -z "${_CG_PATHS_EXCLUSIONS_LOADED:-}" ]]; then
  # shellcheck source=lib/paths_exclusions.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/paths_exclusions.sh"
fi
if [[ -z "${_CG_EPHEMERAL_CLAMD_LOADED:-}" && -f "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ephemeral_clamd.sh" ]]; then
  # shellcheck source=lib/ephemeral_clamd.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ephemeral_clamd.sh"
fi

# ------------------------------------------------------------------------------
# Helpers de targets, exclusiones y construcción segura de lista de archivos
# ------------------------------------------------------------------------------
_cg_scanner_collect_context() {
  local scope="${1:-scheduled}"
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  CG_SCAN_RESOLVED_TARGETS=()
  CG_SCAN_RESOLVED_EXCLUDES=()

  local t mapped
  while IFS= read -r t; do
    [[ -n "$t" ]] || continue
    if [[ -n "$prefix" && "$t" != "${prefix}"* ]]; then
      mapped="${prefix}${t}"
    else
      mapped="$t"
    fi
    if [[ -e "$mapped" ]]; then
      CG_SCAN_RESOLVED_TARGETS+=("$mapped")
    fi
  done < <(cg_paths_resolve_scheduled_dirs)

  # Exclusiones globales del rol activo + exclusiones personalizadas persistentes (ADR-008)
  cg_exclusions_collect_for_scope "$scope"
  local pat ep
  for ep in "${CG_EFF_EXCL_PATHS[@]}"; do
    [[ -n "$ep" ]] || continue
    local phys_ep
    phys_ep="$(_cg_paths_to_physical "$ep")"
    CG_SCAN_RESOLVED_EXCLUDES+=("$phys_ep" "${phys_ep}/*")
  done
  for pat in "${CG_EFF_EXCL_GLOBS[@]}"; do
    [[ -n "$pat" ]] && CG_SCAN_RESOLVED_EXCLUDES+=("$pat")
  done

  # Siempre excluir cuarentena, estado interno y directorio runtime
  CG_SCAN_RESOLVED_EXCLUDES+=("${CG_QUARANTINE_DIR}/*" "${CG_STATE_DIR}/*" "${CG_RUN_DIR}/*")

  # Recolectar rutas extra y exclusiones permitidas por usuario (Zero-Trust)
  local home_root="${prefix}/home"
  if [[ -d "$home_root" ]]; then
    local uhome uname
    shopt -s nullglob
    for uhome in "${home_root}"/*; do
      [[ -d "$uhome" ]] || continue
      uname="$(basename "$uhome")"
      cg_user_policy_load "$uname" >/dev/null 2>&1 || true

      if [[ -n "${CG_EFF_USER_EXTRA_SCAN_PATHS:-}" ]]; then
        local -a extra_arr=()
        local ep
        IFS='|' read -r -a extra_arr <<< "$CG_EFF_USER_EXTRA_SCAN_PATHS"
        for ep in "${extra_arr[@]}"; do
          [[ -e "$ep" ]] && CG_SCAN_RESOLVED_TARGETS+=("$ep")
        done
      fi

      if [[ -n "${CG_EFF_USER_EXCLUDE_PATTERNS:-}" ]]; then
        local -a uexcl_arr=()
        local up
        IFS='|' read -r -a uexcl_arr <<< "$CG_EFF_USER_EXCLUDE_PATTERNS"
        for up in "${uexcl_arr[@]}"; do
          [[ -n "$up" ]] && CG_SCAN_RESOLVED_EXCLUDES+=("$up")
        done
      fi
    done
    shopt -u nullglob
  fi
}

_cg_scanner_has_unmounted_ecryptfs() {
  cg_init_paths
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"
  local home_root="${prefix}/home"
  [[ -d "$home_root" ]] || return 1

  local mounts_file="${CG_PROC_MOUNTS:-/proc/mounts}"
  local uhome uname logical_home
  shopt -s nullglob
  for uhome in "${home_root}"/*; do
    [[ -d "$uhome" ]] || continue
    uname="$(basename "$uhome")"
    [[ "$uname" == ".ecryptfs" ]] && continue
    if [[ -e "${uhome}/.Private" || -L "${uhome}/.Private" || -d "${home_root}/.ecryptfs/${uname}" ]]; then
      logical_home="$uhome"
      if [[ -n "$prefix" && "$logical_home" == "${prefix}"/* ]]; then
        logical_home="${logical_home#"$prefix"}"
      fi
      if [[ -r "$mounts_file" ]] && awk -v mp1="$uhome" -v mp2="$logical_home" '($2 == mp1 || $2 == mp2) && $3 == "ecryptfs" { f=1; exit } END { exit (f ? 0 : 1) }' "$mounts_file" 2>/dev/null; then
        continue
      fi
      shopt -u nullglob
      return 0
    fi
  done
  shopt -u nullglob
  return 1
}

_cg_scanner_build_filelist() {
  local out_file="$1"
  local newer_ref="${2:-}"
  local fallback_mtime_days="${3:-}"
  local require_readable="${4:-false}"
  local max_mb="${CG_MAX_FILE_SIZE_MB:-200}"
  : > "$out_file"

  if (( ${#CG_SCAN_RESOLVED_TARGETS[@]} == 0 )); then
    return 0
  fi

  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  local -a norm_targets=()
  local t
  for t in "${CG_SCAN_RESOLVED_TARGETS[@]}"; do
    [[ -n "$t" ]] || continue
    if [[ "$t" != "/" ]]; then
      t="${t%/}"
    fi
    norm_targets+=("$t")
  done
  (( ${#norm_targets[@]} > 0 )) || return 0

  # Poda real de raíz (-prune) obligatoria: pseudo-FS kernel, bóvedas eCryptfs, directorios internos y montajes de red
  local -a prune_pats=(
    "${prefix}/proc"
    "${prefix}/sys"
    "${prefix}/dev"
    "${prefix}/home/.ecryptfs"
    "*/.ecryptfs"
    "*/.Private"
    "${CG_QUARANTINE_DIR}"
    "${CG_STATE_DIR}"
    "${CG_RUN_DIR}"
  )
  if [[ "${CG_SCAN_INCLUDE_NETWORK:-false}" != "true" ]]; then
    local _net_mp
    while IFS= read -r _net_mp; do
      [[ -n "$_net_mp" ]] && prune_pats+=("$_net_mp")
    done < <(cg_list_network_mountpoints)
  fi
  local -a filter_args=()
  local pat dpat
  for pat in "${CG_SCAN_RESOLVED_EXCLUDES[@]+"${CG_SCAN_RESOLVED_EXCLUDES[@]}"}"; do
    [[ -n "$pat" ]] || continue
    if [[ "$pat" == *"/*" ]]; then
      dpat="${pat%/*}"
      if [[ -n "$dpat" && "$dpat" != "*" ]]; then
        prune_pats+=("$dpat")
      fi
      filter_args+=( -not -path "$pat" )
    elif [[ "$pat" != *"*"* && "$pat" != *"?"* && "$pat" != *"["* ]]; then
      prune_pats+=("$pat")
    else
      filter_args+=( -not -path "$pat" )
    fi
  done

  local -a find_args=("${norm_targets[@]}" "(")
  local first_p="true" pp
  for pp in "${prune_pats[@]}"; do
    [[ -n "$pp" ]] || continue
    if [[ "$first_p" == "true" ]]; then
      first_p="false"
    else
      find_args+=("-o")
    fi
    find_args+=(-path "$pp")
  done
  find_args+=(")" -prune -o "(")

  if (( ${#filter_args[@]} > 0 )); then
    find_args+=("${filter_args[@]}")
  fi

  find_args+=( -type f )
  if [[ "$require_readable" == "true" ]]; then
    find_args+=( -readable )
  fi

  if [[ -n "$newer_ref" && -f "$newer_ref" ]]; then
    find_args+=( -newer "$newer_ref" )
  elif [[ -n "$fallback_mtime_days" && "$fallback_mtime_days" =~ ^[0-9]+$ && "$fallback_mtime_days" -gt 0 ]]; then
    find_args+=( -mtime "-${fallback_mtime_days}" )
  fi

  # Usar bytes exactos (c) para evitar el redondeo de bloques de GNU find -size -NM
  if [[ "$max_mb" =~ ^[0-9]+$ ]] && (( max_mb > 0 )); then
    local max_bytes=$(( max_mb * 1048576 + 1 ))
    find_args+=( -size "-${max_bytes}c" )
  fi

  find_args+=( -print ")" )

  find "${find_args[@]}" 2>/dev/null | sort -u > "$out_file" || true
}

# ------------------------------------------------------------------------------
# Helpers Nivel 1 Polkit, OS-Safe Hybrid Quarantine y Supervisor con SIGSTOP/CONT
# ------------------------------------------------------------------------------
_cg_scanner_resolve_ops_helper() {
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

_cg_scanner_exec_ops_pkexec() {
  local ops_helper=""
  if ! ops_helper="$(_cg_scanner_resolve_ops_helper 2>/dev/null)" || ! command -v pkexec >/dev/null 2>&1; then
    return 127
  fi
  local rc=0
  local -a extra_flags=()
  case "${1:-}" in
    scan-*) extra_flags+=(--allow-rc1) ;;
  esac
  cg_exec_elevated "${extra_flags[@]}" ops "$ops_helper" "$@" || rc=$?
  return "$rc"
}

_cg_scanner_is_os_safe_quarantine_path() {
  local raw_path="${1:-}"
  local logical="$raw_path"
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"
  if [[ -n "$prefix" && "$logical" == "${prefix}"/* ]]; then
    logical="${logical#"$prefix"}"
  fi
  case "$logical" in
    /home/*|/tmp/*|/var/tmp/*|/srv/*|/root/*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

_cg_scanner_wait_engine() {
  local job_id="$1"
  local clam_pid="$2"
  local count_tmp="$3"
  local total="$4"
  local poll_sec="$5"
  local scan_type="${6:-}"

  CG_WAIT_ABORT_REASON=""
  local clam_starttime
  clam_starttime="$(_cg_job_proc_starttime "$clam_pid")"
  cg_job_update "$job_id" --state "scanning" --phase "Cargando firmas en RAM (local, sin red)…" --current 0 --total "$total" --engine-pid "$clam_pid" --engine-starttime "$clam_starttime"

  local max_pause="${CG_JOB_MAX_PAUSE_SEC_OVERRIDE:-${CG_JOB_MAX_PAUSE_SEC:-3600}}"
  [[ "$max_pause" =~ ^[0-9]+$ && "$max_pause" -gt 0 ]] || max_pause=3600

  while kill -0 "$clam_pid" 2>/dev/null; do
    if cg_job_is_cancelled "$job_id"; then
      CG_WAIT_ABORT_REASON="cancelled"
      cg_job_signal_engine TERM "$clam_pid" "$clam_starttime" || true
      cg_job_signal_engine CONT "$clam_pid" "$clam_starttime" || true
      break
    fi

    if [[ "$scan_type" == "incremental" || "$scan_type" == "full" ]] && cg_pause_is_active "scheduled"; then
      CG_WAIT_ABORT_REASON="paused"
      cg_job_signal_engine TERM "$clam_pid" "$clam_starttime" || true
      cg_job_signal_engine CONT "$clam_pid" "$clam_starttime" || true
      break
    fi

    if cg_job_is_paused "$job_id"; then
      local now_ep p_ep
      now_ep="$(date -u '+%s')"
      p_ep="${CG_JOB_PAUSED_EPOCH:-0}"
      if [[ "$p_ep" =~ ^[0-9]+$ ]] && (( p_ep > 0 && (now_ep - p_ep) >= max_pause )); then
        CG_WAIT_ABORT_REASON="auto_cancelled_pause_timeout"
        cg_job_signal_engine TERM "$clam_pid" "$clam_starttime" || true
        cg_job_signal_engine CONT "$clam_pid" "$clam_starttime" || true
        cg_notify_send "normal" "info" "Workstation-ClamGuard: Análisis auto-cancelado" \
          "El análisis en pausa (${job_id}) fue cancelado automáticamente tras superar el límite de pausa para liberar RAM."
        break
      fi
      sleep "$poll_sec"
      continue
    fi

    local cur_n=0 ph="Cargando firmas en RAM (local, sin red)…"
    if [[ -r "$count_tmp" ]]; then
      IFS= read -r cur_n < "$count_tmp" 2>/dev/null || cur_n=0
    fi
    [[ "$cur_n" =~ ^[0-9]+$ ]] || cur_n=0
    (( cur_n > total )) && cur_n="$total"
    (( cur_n > 0 )) && ph="Escaneando"
    cg_job_update "$job_id" --state "scanning" --phase "$ph" --current "$cur_n" --total "$total" --engine-pid "$clam_pid"
    sleep "$poll_sec"
  done
}

# ------------------------------------------------------------------------------
# Clasificador de salidas rc=2 (ENOENT efímero vs error real del motor) — ADR-022
# ------------------------------------------------------------------------------
_cg_scanner_classify_rc2_output() {
  local out_file="$1"
  CG_LAST_SCAN_VANISHED_COUNT=0
  [[ -s "$out_file" ]] || return 1

  local line cand_path vanished=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ -n "${line//[[:space:]]/}" ]] || continue

    # Nunca degradar si hay amenazas o errores reales de permisos/motor
    if [[ "$line" == *" FOUND" || "$line" == *"Permission denied"* || "$line" == *"Access denied"* || "$line" == *"LibClamAV Error"* ]]; then
      return 1
    fi

    cand_path=""
    case "$line" in
      "WARNING: Can't open file "*": No such file or directory"|"ERROR: Can't open file "*": No such file or directory"|"Can't open file "*": No such file or directory")
        cand_path="${line#*Can\'t open file }"
        cand_path="${cand_path%: No such file or directory}"
        ;;
      "WARNING: Can't access file "*|"ERROR: Can't access file "*|"Can't access file "*)
        cand_path="${line#*Can\'t access file }"
        ;;
      *": Can't access file")
        cand_path="${line%: Can\'t access file}"
        cand_path="${cand_path#WARNING: }"
        cand_path="${cand_path#ERROR: }"
        ;;
      *": lstat() failed: No such file or directory")
        cand_path="${line%: lstat() failed: No such file or directory}"
        cand_path="${cand_path#WARNING: }"
        cand_path="${cand_path#ERROR: }"
        ;;
      *": No such file or directory")
        cand_path="${line%: No such file or directory}"
        cand_path="${cand_path#WARNING: }"
        cand_path="${cand_path#ERROR: }"
        ;;
      *)
        return 1
        ;;
    esac

    if [[ "$cand_path" != /* || -e "$cand_path" || -L "$cand_path" ]]; then
      return 1
    fi
    vanished=$(( vanished + 1 ))
  done < "$out_file"

  (( vanished > 0 )) || return 1
  CG_LAST_SCAN_VANISHED_COUNT="$vanished"
  return 0
}

# ------------------------------------------------------------------------------
# Ejecución del motor ClamAV y aislamiento transaccional sin usar --move
# ------------------------------------------------------------------------------
_cg_scanner_run_filelist() {
  local filelist="$1"
  local scan_type="$2"
  local origin_type="$3"
  local action_mode="$4"
  local log_file="$5"
  local raw_target="${6:-}"
  local job_id="${7:-}"
  local owner_uid_arg="${8:-}"
  local light_parallel="${9:-false}"

  CG_LAST_SCAN_FILES_COUNT=0
  CG_LAST_SCAN_THREATS_COUNT=0
  CG_LAST_SCAN_QUARANTINED_COUNT=0
  CG_LAST_SCAN_OS_ALERT_COUNT=0
  CG_LAST_SCAN_FOREIGN_UID_ALERT_COUNT=0
  CG_LAST_SCAN_DB_SAFE_COUNT=0
  CG_LAST_SCAN_NO_SPACE_COUNT=0
  CG_LAST_SCAN_VANISHED_COUNT=0
  CG_LAST_SCAN_ERR_DETAIL=""
  CG_LAST_SCAN_RC=0

  mkdir -p "$(dirname "$log_file")"

  if [[ ! -s "$filelist" ]]; then
    printf '%s [%s] Sin archivos candidatos para escanear.\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$scan_type" >> "$log_file"
    if [[ -n "$job_id" ]]; then
      cg_job_finish "$job_id" "0" "0" "clean"
    fi
    return 0
  fi

  CG_LAST_SCAN_FILES_COUNT="$(wc -l < "$filelist" | tr -d ' ')"

  local owner_uid=0
  if [[ -n "$owner_uid_arg" && "$owner_uid_arg" =~ ^[0-9]+$ ]]; then
    owner_uid="$owner_uid_arg"
  elif ! cg_is_root; then
    owner_uid="${EUID:-$(id -u)}"
  fi
  local public_scope
  public_scope="$(cg_activity_sanitize_scope "$scan_type" "$raw_target")"

  if [[ -z "$job_id" ]]; then
    cg_job_create "preparing" "$scan_type" "$CG_LAST_SCAN_FILES_COUNT" "$owner_uid" "$public_scope" "$raw_target" "$$" "Preparando…" || { CG_LAST_SCAN_RC=$?; return "$CG_LAST_SCAN_RC"; }
    job_id="$CG_CURRENT_JOB_ID"
    local -a slot_args=(--owner-uid "$owner_uid")
    [[ "$light_parallel" == "true" ]] && slot_args+=(--light-parallel)
    local max_slots
    max_slots="$(cg_job_max_slots "${slot_args[@]}")"
    if ! cg_job_acquire_slot "$job_id" "$max_slots"; then
      CG_LAST_SCAN_RC=130
      return 130
    fi
  fi

  local max_mb="${CG_MAX_FILE_SIZE_MB:-200}"
  local use_clamd="false"
  local used_ephemeral="false"
  if [[ "${CG_EFF_PROFILE:-ligero}" == "realtime" ]] && command -v clamdscan >/dev/null 2>&1; then
    if command -v systemctl >/dev/null 2>&1 && [[ "$(systemctl is-active clamav-daemon 2>/dev/null || true)" == "active" ]]; then
      use_clamd="true"
    fi
  elif [[ "${CG_EFF_PROFILE:-ligero}" == "ligero" ]] && declare -F cg_ephemeral_clamd_ensure >/dev/null 2>&1; then
    if cg_ephemeral_clamd_ensure "$job_id"; then
      use_clamd="true"
      used_ephemeral="true"
    fi
  fi

  local out_tmp="" count_tmp="" engine_filelist=""
  cg_mktemp_work "out" out_tmp || { cg_job_finish "$job_id" "0" "0" "error"; CG_LAST_SCAN_RC=28; return 28; }
  cg_mktemp_work "cnt" count_tmp || { rm -f "$out_tmp"; cg_job_finish "$job_id" "0" "0" "error"; CG_LAST_SCAN_RC=28; return 28; }
  local clam_rc=0
  local clam_pid=0
  local poll_sec="${CG_SCAN_PROGRESS_POLL_SEC:-0.2}"

  if [[ "$use_clamd" == "true" ]]; then
    cg_spawn_clamdscan_engine "$out_tmp" "$count_tmp" --fdpass --no-summary --file-list="$filelist"
    clam_pid="$CG_SPAWNED_ENGINE_PID"
    _cg_scanner_wait_engine "$job_id" "$clam_pid" "$count_tmp" "$CG_LAST_SCAN_FILES_COUNT" "$poll_sec" "$scan_type"
    wait "$clam_pid" 2>/dev/null || clam_rc=$?
    cg_wait_engine_stream_flush "$count_tmp"
    if [[ "$used_ephemeral" == "true" ]] && (( clam_rc < 2 )) && declare -F cg_ephemeral_clamd_touch >/dev/null 2>&1; then
      cg_ephemeral_clamd_touch "$job_id" || true
    fi
    if (( clam_rc >= 2 )) && [[ -z "$CG_WAIT_ABORT_REASON" ]] && command -v clamscan >/dev/null 2>&1; then
      cg_log_warn "clamdscan devolvió código ${clam_rc}; degradando a clamscan local."
      clam_rc=0
      : > "$out_tmp"
      engine_filelist="$(cg_prepare_engine_filelist "$filelist")" || { rm -f "$out_tmp" "$count_tmp" "${count_tmp}.done"; cg_job_finish "$job_id" "0" "0" "error"; CG_LAST_SCAN_RC=28; return 28; }
      cg_spawn_clamscan_engine "$out_tmp" "$count_tmp" --no-summary --max-filesize="${max_mb}M" --file-list="$engine_filelist"
      clam_pid="$CG_SPAWNED_ENGINE_PID"
      _cg_scanner_wait_engine "$job_id" "$clam_pid" "$count_tmp" "$CG_LAST_SCAN_FILES_COUNT" "$poll_sec" "$scan_type"
      wait "$clam_pid" 2>/dev/null || clam_rc=$?
      cg_wait_engine_stream_flush "$count_tmp"
      [[ "$engine_filelist" != "$filelist" ]] && rm -f "$engine_filelist"
    fi
  else
    if ! command -v clamscan >/dev/null 2>&1; then
      rm -f "$out_tmp" "$count_tmp" "${count_tmp}.done"
      cg_job_finish "$job_id" "0" "0" "error"
      cg_log_error "No se encontró el binario 'clamscan' en PATH."
      CG_LAST_SCAN_RC=2
      return 2
    fi
    engine_filelist="$(cg_prepare_engine_filelist "$filelist")" || { rm -f "$out_tmp" "$count_tmp" "${count_tmp}.done"; cg_job_finish "$job_id" "0" "0" "error"; CG_LAST_SCAN_RC=28; return 28; }
    cg_spawn_clamscan_engine "$out_tmp" "$count_tmp" --no-summary --max-filesize="${max_mb}M" --file-list="$engine_filelist"
    clam_pid="$CG_SPAWNED_ENGINE_PID"
    _cg_scanner_wait_engine "$job_id" "$clam_pid" "$count_tmp" "$CG_LAST_SCAN_FILES_COUNT" "$poll_sec" "$scan_type"
    wait "$clam_pid" 2>/dev/null || clam_rc=$?
    cg_wait_engine_stream_flush "$count_tmp"
    [[ "$engine_filelist" != "$filelist" ]] && rm -f "$engine_filelist"
  fi

  if [[ -n "$CG_WAIT_ABORT_REASON" ]] || cg_job_is_cancelled "$job_id"; then
    local abort_lbl="${CG_WAIT_ABORT_REASON:-cancelled}"
    rm -f "$out_tmp" "$count_tmp" "${count_tmp}.done"
    cg_job_finish "$job_id" "$CG_LAST_SCAN_FILES_COUNT" "0" "$abort_lbl"
    CG_LAST_SCAN_RC=130
    return 130
  fi

  cg_job_update "$job_id" --state "scanning" --phase "Finalizando…" --current "$CG_LAST_SCAN_FILES_COUNT" --total "$CG_LAST_SCAN_FILES_COUNT" --engine-pid 0

  {
    printf '=== %s [%s] files=%s rc=%s ===\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$scan_type" "$CG_LAST_SCAN_FILES_COUNT" "$clam_rc"
    cat "$out_tmp"
  } >> "$log_file"

  if (( clam_rc == 1 )); then
    local line without_found threat infected_path qid ops_helper=""
    if [[ "$action_mode" == "quarantine-ops" ]]; then
      ops_helper="$(_cg_scanner_resolve_ops_helper 2>/dev/null || true)"
    fi
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%$'\r'}"
      [[ "$line" == *" FOUND" ]] || continue

      without_found="${line% FOUND}"
      threat="${without_found##*: }"
      infected_path="${without_found%: "${threat}"}"

      [[ -n "$infected_path" && -n "$threat" ]] || continue

      if [[ -f "$infected_path" ]] && cg_whitelist_is_trusted_file "$infected_path"; then
        printf '%s [WHITELIST-SKIP] THREAT=%s PATH=%s\n' \
          "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$threat" "$infected_path" >> "$log_file"
        continue
      fi

      CG_LAST_SCAN_THREATS_COUNT=$(( CG_LAST_SCAN_THREATS_COUNT + 1 ))

      local inf_sha inf_uid inf_scope iso_rc action_taken="alert_only"
      inf_sha="$(sha256sum -- "$infected_path" 2>/dev/null | awk '{print $1}' || echo unknown)"
      inf_uid="$(stat -c '%u' -- "$infected_path" 2>/dev/null || echo "$owner_uid")"
      if [[ -n "${CG_ROOT_PREFIX:-}" && "${CG_ALLOW_NONROOT_SANDBOX:-0}" == "1" && -n "${CG_SANDBOX_FILE_OWNER_UID:-}" && "${CG_SANDBOX_FILE_OWNER_UID}" =~ ^[0-9]+$ ]]; then
        inf_uid="$CG_SANDBOX_FILE_OWNER_UID"
      fi
      inf_scope="$(cg_activity_sanitize_scope "$scan_type" "$infected_path")"

      qid=""
      if [[ "$action_mode" == "quarantine" || "$action_mode" == "os-safe" || "$action_mode" == "quarantine-ops" || "$action_mode" == "quarantine-caller-uid" ]] && cg_is_protected_home_database "$infected_path"; then
        CG_LAST_SCAN_DB_SAFE_COUNT=$(( CG_LAST_SCAN_DB_SAFE_COUNT + 1 ))
        action_taken="db_safe_alert"
        printf '%s [DB-SAFE-ALERT-ONLY] THREAT=%s PATH=%s\n' \
          "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$threat" "$infected_path" >> "$log_file"
        cg_log_warn "Base de datos activa en /home preservada sin mover (DB-Safe Solo-Alerta): ${threat} | ${infected_path}"
        cg_notify_send "critical" "threat" "Workstation-ClamGuard: ¡Alerta DB-Safe en Base de Datos!" \
          "Amenaza '${threat}' detectada en base de datos local (${inf_scope}). Archivo preservado sin mover para evitar corrupción."
      elif [[ "$action_mode" == "quarantine" ]]; then
        iso_rc=0
        qid="$(cg_quarantine_isolate --print-qid "$infected_path" "$threat" "$origin_type")" || iso_rc=$?
        if (( iso_rc == 0 )) && [[ -n "$qid" ]]; then
          CG_LAST_QID="$qid"
          CG_LAST_SCAN_QUARANTINED_COUNT=$(( CG_LAST_SCAN_QUARANTINED_COUNT + 1 ))
          action_taken="quarantined"
          printf '%s [QUARANTINED] QID=%s THREAT=%s PATH=%s\n' \
            "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$qid" "$threat" "$infected_path" >> "$log_file"
          cg_log_warn "Amenaza aislada: QID=${qid} | ${threat} | ${infected_path}"
        elif (( iso_rc == 28 )); then
          CG_LAST_SCAN_NO_SPACE_COUNT=$(( CG_LAST_SCAN_NO_SPACE_COUNT + 1 ))
          action_taken="alert_no_space"
          printf '%s [NO-SPACE-ALERT-ONLY] THREAT=%s PATH=%s\n' \
            "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$threat" "$infected_path" >> "$log_file"
          cg_log_warn "Sin espacio/inodos en cuarentena; amenaza preservada en Solo-Alerta: ${threat} | ${infected_path}"
          cg_notify_send "critical" "threat" "Workstation-ClamGuard: Cuarentena sin espacio" \
            "Amenaza '${threat}' detectada en ${inf_scope}, pero /var/quarantine no tiene capacidad suficiente. Archivo preservado en Solo-Alerta."
        else
          action_taken="alert_only"
          cg_log_error "No se pudo aislar '${infected_path}' (${threat})."
        fi
      elif [[ "$action_mode" == "os-safe" ]]; then
        if _cg_scanner_is_os_safe_quarantine_path "$infected_path"; then
          iso_rc=0
          qid="$(cg_quarantine_isolate --print-qid "$infected_path" "$threat" "$origin_type")" || iso_rc=$?
          if (( iso_rc == 0 )) && [[ -n "$qid" ]]; then
            CG_LAST_QID="$qid"
            CG_LAST_SCAN_QUARANTINED_COUNT=$(( CG_LAST_SCAN_QUARANTINED_COUNT + 1 ))
            action_taken="quarantined"
            printf '%s [QUARANTINED-OS-SAFE] QID=%s THREAT=%s PATH=%s\n' \
              "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$qid" "$threat" "$infected_path" >> "$log_file"
            cg_log_warn "Amenaza aislada (OS-Safe): QID=${qid} | ${threat} | ${infected_path}"
          elif (( iso_rc == 28 )); then
            CG_LAST_SCAN_NO_SPACE_COUNT=$(( CG_LAST_SCAN_NO_SPACE_COUNT + 1 ))
            action_taken="alert_no_space"
            printf '%s [NO-SPACE-ALERT-ONLY] THREAT=%s PATH=%s\n' \
              "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$threat" "$infected_path" >> "$log_file"
            cg_notify_send "critical" "threat" "Workstation-ClamGuard: Cuarentena sin espacio" \
              "Amenaza '${threat}' detectada en ${inf_scope}, pero /var/quarantine no tiene capacidad suficiente."
          else
            action_taken="alert_only"
            cg_log_error "No se pudo aislar '${infected_path}' (${threat})."
          fi
        else
          CG_LAST_SCAN_OS_ALERT_COUNT=$(( CG_LAST_SCAN_OS_ALERT_COUNT + 1 ))
          action_taken="os_safe_alert"
          printf '%s [OS-SAFE-ALERT-ONLY] THREAT=%s PATH=%s\n' \
            "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$threat" "$infected_path" >> "$log_file"
          cg_log_warn "Amenaza en ruta crítica del SO (OS-Safe Solo-Alerta, archivo preservado): ${threat} | ${infected_path}"
        fi
      elif [[ "$action_mode" == "quarantine-caller-uid" ]]; then
        if ! _cg_scanner_is_os_safe_quarantine_path "$infected_path"; then
          CG_LAST_SCAN_OS_ALERT_COUNT=$(( CG_LAST_SCAN_OS_ALERT_COUNT + 1 ))
          action_taken="os_safe_alert"
          printf '%s [OS-SAFE-ALERT-ONLY] THREAT=%s PATH=%s\n' \
            "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$threat" "$infected_path" >> "$log_file"
          cg_log_warn "Amenaza en ruta crítica del SO (OS-Safe Solo-Alerta, archivo preservado): ${threat} | ${infected_path}"
        elif [[ "$inf_uid" != "$owner_uid" ]]; then
          CG_LAST_SCAN_FOREIGN_UID_ALERT_COUNT=$(( CG_LAST_SCAN_FOREIGN_UID_ALERT_COUNT + 1 ))
          action_taken="alert_only"
          printf '%s [ZERO-TRUST-UID-ALERT-ONLY] CALLER_UID=%s FILE_UID=%s THREAT=%s PATH=%s\n' \
            "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$owner_uid" "$inf_uid" "$threat" "$infected_path" >> "$log_file"
          cg_log_warn "Amenaza en archivo de otro propietario (UID=${inf_uid}, Solo-Alerta Zero-Trust): ${threat} | ${infected_path}"
        else
          iso_rc=0
          qid="$(cg_quarantine_isolate --print-qid "$infected_path" "$threat" "$origin_type")" || iso_rc=$?
          if (( iso_rc == 0 )) && [[ -n "$qid" ]]; then
            CG_LAST_QID="$qid"
            CG_LAST_SCAN_QUARANTINED_COUNT=$(( CG_LAST_SCAN_QUARANTINED_COUNT + 1 ))
            action_taken="quarantined"
            printf '%s [QUARANTINED-UID-OWN] QID=%s THREAT=%s PATH=%s\n' \
              "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$qid" "$threat" "$infected_path" >> "$log_file"
            cg_log_warn "Amenaza aislada (Propietario UID=${owner_uid}): QID=${qid} | ${threat} | ${infected_path}"
          elif (( iso_rc == 28 )); then
            CG_LAST_SCAN_NO_SPACE_COUNT=$(( CG_LAST_SCAN_NO_SPACE_COUNT + 1 ))
            action_taken="alert_no_space"
            printf '%s [NO-SPACE-ALERT-ONLY] THREAT=%s PATH=%s\n' \
              "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$threat" "$infected_path" >> "$log_file"
            cg_notify_send "critical" "threat" "Workstation-ClamGuard: Cuarentena sin espacio" \
              "Amenaza '${threat}' detectada en ${inf_scope}, pero /var/quarantine no tiene capacidad suficiente."
          else
            action_taken="alert_only"
            cg_log_error "No se pudo aislar '${infected_path}' (${threat})."
          fi
        fi
      elif [[ "$action_mode" == "quarantine-ops" ]]; then
        if [[ -n "$ops_helper" ]] && command -v pkexec >/dev/null 2>&1; then
          local b64_p b64_t
          b64_p="$(cg_b64url_encode "$infected_path")"
          b64_t="$(cg_b64url_encode "$threat")"
          iso_rc=0
          qid="$(pkexec "$ops_helper" quarantine-isolate-verified "$b64_p" "$b64_t" 2>/dev/null | tail -n1)" || iso_rc=$?
          if (( iso_rc == 0 )) && [[ -n "$qid" ]]; then
            CG_LAST_QID="$qid"
            action_taken="quarantined"
            printf '%s [QUARANTINED-OPS] QID=%s THREAT=%s PATH=%s\n' \
              "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$qid" "$threat" "$infected_path" >> "$log_file"
            cg_log_warn "Amenaza aislada (Nivel 1): QID=${qid} | ${threat} | ${infected_path}"
          elif (( iso_rc == 28 )); then
            CG_LAST_SCAN_NO_SPACE_COUNT=$(( CG_LAST_SCAN_NO_SPACE_COUNT + 1 ))
            action_taken="alert_no_space"
            printf '%s [NO-SPACE-ALERT-ONLY] THREAT=%s PATH=%s\n' \
              "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$threat" "$infected_path" >> "$log_file"
          else
            action_taken="alert_only"
            printf '%s [ALERT-ONLY] THREAT=%s PATH=%s\n' \
              "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$threat" "$infected_path" >> "$log_file"
            cg_log_warn "Amenaza detectada (solo-alerta): ${threat} | ${infected_path}"
          fi
        else
          action_taken="alert_only"
          printf '%s [ALERT-ONLY] THREAT=%s PATH=%s\n' \
            "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$threat" "$infected_path" >> "$log_file"
          cg_log_warn "Amenaza detectada (solo-alerta): ${threat} | ${infected_path}"
        fi
      else
        action_taken="alert_only"
        printf '%s [ALERT-ONLY] THREAT=%s PATH=%s\n' \
          "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$threat" "$infected_path" >> "$log_file"
        cg_log_warn "Amenaza detectada (solo-alerta): ${threat} | ${infected_path}"
      fi

      cg_threats_record "$scan_type" "$inf_uid" "$inf_scope" "$threat" "$inf_sha" "$action_taken" "${qid:-}"

      if declare -F cg_plugins_emit >/dev/null 2>&1; then
        cg_plugins_emit "on_threat_detected" \
          "SCAN_TYPE=${scan_type}" \
          "TARGET_PATH=${infected_path}" \
          "THREAT_NAME=${threat}" \
          "QUARANTINE_ID=${qid:-}" \
          "ACTION_TAKEN=${action_taken}" \
          "EXIT_CODE=1"
      fi
    done < "$out_tmp"

    if (( CG_LAST_SCAN_THREATS_COUNT == 0 )); then
      clam_rc=0
    fi
  fi

  # Tolerancia a archivos efímeros desaparecidos (ENOENT) y extracción diagnóstica en rc>=2 (ADR-022)
  if (( clam_rc == 2 && CG_LAST_SCAN_THREATS_COUNT == 0 )); then
    if _cg_scanner_classify_rc2_output "$out_tmp"; then
      printf '%s [TRANSIENT-VANISHED-SKIP] %s archivo(s) efímero(s) desaparecido(s) durante el análisis; degradando rc=2 -> 0.\n' \
        "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$CG_LAST_SCAN_VANISHED_COUNT" >> "$log_file"
      clam_rc=0
    fi
  fi

  if (( clam_rc >= 2 )); then
    local _raw_err_summary=""
    _raw_err_summary="$(awk 'NF { a[++n]=$0; if (n==3) exit } END { for (i=1; i<=n; i++) printf "%s%s", (i>1 ? " | " : ""), a[i] }' "$out_tmp" 2>/dev/null || true)"
    if [[ -n "$_raw_err_summary" ]]; then
      CG_LAST_SCAN_ERR_DETAIL="$(cg_sanitize_display_text "$_raw_err_summary")"
    else
      CG_LAST_SCAN_ERR_DETAIL="El motor ClamAV finalizó con código ${clam_rc} sin salida detallada."
    fi
  fi

  local res_lbl="clean"
  if (( clam_rc == 1 )); then
    if (( CG_LAST_SCAN_NO_SPACE_COUNT > 0 )); then
      res_lbl="alert_no_space"
    elif (( CG_LAST_SCAN_DB_SAFE_COUNT > 0 )); then
      res_lbl="db_safe_alert"
    elif [[ ( "$action_mode" == "os-safe" || "$action_mode" == "quarantine-caller-uid" ) && "$CG_LAST_SCAN_OS_ALERT_COUNT" -gt 0 ]]; then
      res_lbl="os_safe_alert"
    elif [[ "$action_mode" == "quarantine-caller-uid" && "$CG_LAST_SCAN_FOREIGN_UID_ALERT_COUNT" -gt 0 && "$CG_LAST_SCAN_QUARANTINED_COUNT" -eq 0 ]]; then
      res_lbl="alert_only"
    elif [[ "$action_mode" == "quarantine" || "$action_mode" == "quarantine-ops" || "$action_mode" == "os-safe" || "$action_mode" == "quarantine-caller-uid" ]]; then
      res_lbl="threats_isolated"
    else
      res_lbl="alert_only"
    fi
  elif (( clam_rc >= 2 )); then
    res_lbl="error"
  fi
  cg_job_finish "$job_id" "$CG_LAST_SCAN_FILES_COUNT" "$CG_LAST_SCAN_THREATS_COUNT" "$res_lbl"

  rm -f "$out_tmp" "$count_tmp" "${count_tmp}.done"
  CG_LAST_SCAN_RC="$clam_rc"
  return "$clam_rc"
}

_cg_scanner_record_last_scan() {
  local scan_type="$1"
  local ts_iso="$2"
  mkdir -p "$CG_STATE_DIR"
  printf '%s (%s)\n' "$ts_iso" "$scan_type" > "${CG_STATE_DIR}/last_scan.ts"
}

# ------------------------------------------------------------------------------
# 1. Escaneo incremental por marca de tiempo persistente (ADR-006)
# ------------------------------------------------------------------------------
cg_scan_incremental() {
  local force_battery="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --force-battery) force_battery="true" ;;
      *)
        cg_log_error "Opción no reconocida para 'scan incremental': $1"
        return 1
        ;;
    esac
    shift
  done

  if ! cg_is_root; then
    local -a _inc_ops=(scan-incremental)
    [[ "$force_battery" == "true" ]] && _inc_ops+=(--force-battery)
    if _cg_scanner_resolve_ops_helper >/dev/null 2>&1 && command -v pkexec >/dev/null 2>&1; then
      _cg_scanner_exec_ops_pkexec "${_inc_ops[@]}"
      return $?
    fi
    cg_require_root "scan incremental" || return 1
  fi
  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas

  # Respetar pausa activa sobre escaneos programados sin alterar last_incremental.ts
  if cg_pause_is_active "scheduled"; then
    cg_log_info "Escaneo incremental omitido: los escaneos programados están en pausa."
    return 0
  fi

  # Aplazamiento energético en batería sin alterar last_incremental.ts
  if [[ "$CG_EFF_ON_BATTERY_DEFER" == "true" && "$CG_HW_ON_AC" == "false" && "$force_battery" != "true" ]]; then
    cg_log_step "Escaneo incremental aplazado: equipo en batería (ON_BATTERY_DEFER=true). Se retomará al conectar AC."
    return 0
  fi

  mkdir -p "$CG_STATE_DIR" "$CG_LOG_DIR"
  local ref_file="${CG_STATE_DIR}/last_incremental.ts"
  local next_ts_file="${CG_STATE_DIR}/.next_incremental.ts"
  local start_iso
  start_iso="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  printf '%s\n' "$start_iso" > "$next_ts_file"

  local filelist="" log_file
  cg_mktemp_work "inc" filelist || { rm -f "$next_ts_file"; return 28; }
  log_file="${CG_LOG_DIR}/incremental-$(date -u '+%Y-%m-%d').log"

  _cg_scanner_collect_context
  # Si no existe last_incremental.ts aún, acotar el primer incremental a las últimas 24 h (-mtime -1)
  _cg_scanner_build_filelist "$filelist" "$ref_file" "1"

  if cg_pause_is_active "scheduled"; then
    rm -f "$filelist" "$next_ts_file"
    cg_log_info "Escaneo incremental abortado antes de iniciar motor: pausa activa."
    return 0
  fi

  local unmounted_ecryptfs="false"
  if _cg_scanner_has_unmounted_ecryptfs; then
    unmounted_ecryptfs="true"
  fi

  local rc=0
  if [[ ! -s "$filelist" ]]; then
    printf '%s [incremental] Sin archivos nuevos desde %s.\n' "$start_iso" "$(cat "$ref_file" 2>/dev/null || echo 'últimas 24h')" >> "$log_file"
    if [[ "$unmounted_ecryptfs" == "true" ]]; then
      rm -f "$next_ts_file"
      cg_log_warn "Detectado HOME eCryptfs desmontado (sesión cerrada); se preserva last_incremental.ts para analizarlo al iniciar sesión."
    else
      mv -f "$next_ts_file" "$ref_file"
      _cg_scanner_record_last_scan "incremental" "$start_iso"
      cg_activity_record_history "incremental" "/home,/tmp" "0" "0" "clean" "0"
    fi
    rm -f "$filelist"
    cg_notify_send "low" "info" "Workstation-ClamGuard: Escaneo incremental limpio" "Sin archivos nuevos o modificados."
    cg_log_ok "Escaneo incremental completado: sin archivos nuevos."
    return 0
  fi

  _cg_scanner_run_filelist "$filelist" "incremental" "local" "quarantine" "$log_file" || rc=$?
  rm -f "$filelist"

  if (( rc == 0 )); then
    if [[ "$unmounted_ecryptfs" == "true" ]]; then
      rm -f "$next_ts_file"
      cg_log_warn "Detectado HOME eCryptfs desmontado (sesión cerrada); se preserva last_incremental.ts para analizarlo al iniciar sesión."
    else
      mv -f "$next_ts_file" "$ref_file"
      _cg_scanner_record_last_scan "incremental" "$start_iso"
    fi
    cg_notify_send "low" "info" "Workstation-ClamGuard: Escaneo incremental limpio" "Analizados ${CG_LAST_SCAN_FILES_COUNT} archivos sin amenazas."
    cg_log_ok "Escaneo incremental limpio (${CG_LAST_SCAN_FILES_COUNT} archivos)."
    if declare -F cg_plugins_emit >/dev/null 2>&1; then
      cg_plugins_emit "on_scan_complete" "SCAN_TYPE=incremental" "EXIT_CODE=0"
    fi
    return 0
  elif (( rc == 1 )); then
    if [[ "$unmounted_ecryptfs" == "true" ]]; then
      rm -f "$next_ts_file"
      cg_log_warn "Detectado HOME eCryptfs desmontado (sesión cerrada); se preserva last_incremental.ts para analizarlo al iniciar sesión."
    else
      mv -f "$next_ts_file" "$ref_file"
      _cg_scanner_record_last_scan "incremental" "$start_iso"
    fi
    cg_notify_send "critical" "threat" "Workstation-ClamGuard: Amenaza aislada" "Se aislaron ${CG_LAST_SCAN_THREATS_COUNT} amenaza(s) en cuarentena. Revisa ${log_file}."
    cg_log_warn "Escaneo incremental finalizado con ${CG_LAST_SCAN_THREATS_COUNT} amenaza(s) aislada(s)."
    if declare -F cg_plugins_emit >/dev/null 2>&1; then
      cg_plugins_emit "on_scan_complete" "SCAN_TYPE=incremental" "QUARANTINE_ID=${CG_LAST_QID:-}" "EXIT_CODE=1"
    fi
    return 0
  elif (( rc == 130 )); then
    rm -f "$next_ts_file"
    cg_log_warn "Escaneo incremental cancelado limpiamente (marca de tiempo preservada)."
    return 0
  else
    rm -f "$next_ts_file"
    cg_notify_send "normal" "error" "Workstation-ClamGuard: Error en escaneo incremental" "El motor devolvió código ${rc}. Revisa ${log_file}."
    cg_log_error "Escaneo incremental falló con código ${rc} (marca de tiempo preservada)."
    return "$rc"
  fi
}

# ------------------------------------------------------------------------------
# 2. Escaneo completo semanal en AC (ADR-006)
# ------------------------------------------------------------------------------
cg_scan_full() {
  local force_battery="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --force-battery) force_battery="true" ;;
      *)
        cg_log_error "Opción no reconocida para 'scan full': $1"
        return 1
        ;;
    esac
    shift
  done

  if ! cg_is_root; then
    local -a _full_ops=(scan-full)
    [[ "$force_battery" == "true" ]] && _full_ops+=(--force-battery)
    if _cg_scanner_resolve_ops_helper >/dev/null 2>&1 && command -v pkexec >/dev/null 2>&1; then
      _cg_scanner_exec_ops_pkexec "${_full_ops[@]}"
      return $?
    fi
    cg_require_root "scan full" || return 1
  fi
  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas

  if cg_pause_is_active "scheduled"; then
    cg_log_info "Escaneo completo semanal omitido: los escaneos programados están en pausa."
    return 0
  fi

  if [[ "$CG_HW_HAS_BATTERY" == "true" && "$CG_HW_ON_AC" == "false" && "$force_battery" != "true" ]]; then
    cg_log_step "Escaneo completo semanal aplazado: requiere alimentación AC."
    return 0
  fi

  mkdir -p "$CG_STATE_DIR" "$CG_LOG_DIR"
  local ref_file="${CG_STATE_DIR}/last_incremental.ts"
  local next_ts_file="${CG_STATE_DIR}/.next_full.ts"
  local start_iso
  start_iso="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  printf '%s\n' "$start_iso" > "$next_ts_file"

  local filelist="" log_file
  cg_mktemp_work "full" filelist || { rm -f "$next_ts_file"; return 28; }
  log_file="${CG_LOG_DIR}/full-$(date -u '+%Y-%m-%d').log"

  _cg_scanner_collect_context
  _cg_scanner_build_filelist "$filelist" ""

  if cg_pause_is_active "scheduled"; then
    rm -f "$filelist" "$next_ts_file"
    cg_log_info "Escaneo completo abortado antes de iniciar motor: pausa activa."
    return 0
  fi

  local rc=0
  _cg_scanner_run_filelist "$filelist" "full" "local" "quarantine" "$log_file" || rc=$?
  rm -f "$filelist"

  if (( rc == 0 )); then
    mv -f "$next_ts_file" "$ref_file"
    _cg_scanner_record_last_scan "full" "$start_iso"
    cg_notify_send "low" "info" "Workstation-ClamGuard: Escaneo completo limpio" "Analizados ${CG_LAST_SCAN_FILES_COUNT} archivos sin amenazas."
    cg_log_ok "Escaneo completo limpio (${CG_LAST_SCAN_FILES_COUNT} archivos)."
    if declare -F cg_plugins_emit >/dev/null 2>&1; then
      cg_plugins_emit "on_scan_complete" "SCAN_TYPE=full" "EXIT_CODE=0"
    fi
    return 0
  elif (( rc == 1 )); then
    mv -f "$next_ts_file" "$ref_file"
    _cg_scanner_record_last_scan "full" "$start_iso"
    cg_notify_send "critical" "threat" "Workstation-ClamGuard: Amenazas aisladas (Full)" "Se aislaron ${CG_LAST_SCAN_THREATS_COUNT} amenaza(s) en cuarentena. Revisa ${log_file}."
    cg_log_warn "Escaneo completo finalizado con ${CG_LAST_SCAN_THREATS_COUNT} amenaza(s) aislada(s)."
    if declare -F cg_plugins_emit >/dev/null 2>&1; then
      cg_plugins_emit "on_scan_complete" "SCAN_TYPE=full" "QUARANTINE_ID=${CG_LAST_QID:-}" "EXIT_CODE=1"
    fi
    return 0
  else
    rm -f "$next_ts_file"
    cg_notify_send "normal" "error" "Workstation-ClamGuard: Error en escaneo completo" "El motor devolvió código ${rc}. Revisa ${log_file}."
    cg_log_error "Escaneo completo falló con código ${rc}."
    return "$rc"
  fi
}

# ------------------------------------------------------------------------------
# Sonda rápida de legibilidad en targets (ADR-022 / HotFix 23)
# ------------------------------------------------------------------------------
_cg_scanner_count_unreadable_in_targets() {
  local mode="${1:---probe-first}"
  shift
  local -a probe_targets=("$@")
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  local unreadable_count=0
  local -a dir_list=()
  local t
  for t in "${probe_targets[@]}"; do
    [[ -n "$t" ]] || continue
    if [[ ! -r "$t" ]] || { [[ -d "$t" && ! -x "$t" ]]; }; then
      unreadable_count=$(( unreadable_count + 1 ))
      if [[ "$mode" == "--probe-first" ]]; then
        return 0
      fi
      continue
    fi
    if [[ -d "$t" ]]; then
      if [[ "$t" != "/" ]]; then
        t="${t%/}"
      fi
      dir_list+=("$t")
    fi
  done

  if (( ${#dir_list[@]} > 0 )); then
    local -a prune_pats=(
      "${prefix}/proc"
      "${prefix}/sys"
      "${prefix}/dev"
      "${prefix}/home/.ecryptfs"
      "*/.ecryptfs"
      "*/.Private"
      "${CG_QUARANTINE_DIR}"
      "${CG_STATE_DIR}"
      "${CG_RUN_DIR}"
    )
    if [[ "${CG_SCAN_INCLUDE_NETWORK:-false}" != "true" ]]; then
      local _net_mp
      while IFS= read -r _net_mp; do
        [[ -n "$_net_mp" ]] && prune_pats+=("$_net_mp")
      done < <(cg_list_network_mountpoints)
    fi
    local -a filter_args=()
    local pat dpat
    for pat in "${CG_SCAN_RESOLVED_EXCLUDES[@]+"${CG_SCAN_RESOLVED_EXCLUDES[@]}"}"; do
      [[ -n "$pat" ]] || continue
      if [[ "$pat" == *"/*" ]]; then
        dpat="${pat%/*}"
        [[ -n "$dpat" && "$dpat" != "*" ]] && prune_pats+=("$dpat")
        filter_args+=( -not -path "$pat" )
      elif [[ "$pat" != *"*"* && "$pat" != *"?"* && "$pat" != *"["* ]]; then
        prune_pats+=("$pat")
      else
        filter_args+=( -not -path "$pat" )
      fi
    done

    local -a find_probe=("${dir_list[@]}" "(")
    local first_p="true" pp
    for pp in "${prune_pats[@]}"; do
      [[ -n "$pp" ]] || continue
      if [[ "$first_p" == "true" ]]; then
        first_p="false"
      else
        find_probe+=("-o")
      fi
      find_probe+=(-path "$pp")
    done
    find_probe+=(")" -prune -o "(")
    if (( ${#filter_args[@]} > 0 )); then
      find_probe+=("${filter_args[@]}")
    fi
    find_probe+=("(" -type d "(" ! -readable -o ! -executable ")" -o -type f ! -readable ")" -print)
    if [[ "$mode" == "--probe-first" ]]; then
      find_probe+=(-quit)
    fi
    find_probe+=(")")

    if [[ "$mode" == "--probe-first" ]]; then
      local first_hit=""
      first_hit="$(find "${find_probe[@]}" 2>/dev/null || true)"
      if [[ -n "$first_hit" ]]; then
        return 0
      fi
    else
      local sub_cnt=0
      sub_cnt="$(find "${find_probe[@]}" 2>/dev/null | wc -l | tr -d ' ' || echo 0)"
      [[ "$sub_cnt" =~ ^[0-9]+$ ]] || sub_cnt=0
      unreadable_count=$(( unreadable_count + sub_cnt ))
    fi
  fi

  if [[ "$mode" == "--probe-first" ]]; then
    return 1
  fi
  printf '%d\n' "$unreadable_count"
  return 0
}

# ------------------------------------------------------------------------------
# 3. Escaneo bajo demanda sobre archivo(s) o carpeta(s) (`scan path`, Nemo %F)
# ------------------------------------------------------------------------------
cg_scan_path() {
  local -a targets=()
  local action_mode="quarantine"
  local origin_type="manual"
  local no_excludes="false"
  local light_parallel="false"
  local include_network="false"
  local caller_uid=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --alert-only)
        action_mode="alert-only"
        ;;
      --action-mode)
        shift
        case "${1:-}" in
          quarantine|alert-only|os-safe|quarantine-caller-uid)
            action_mode="$1"
            ;;
          *)
            cg_log_error "Modo de acción no válido para 'scan path': ${1:-}"
            return 64
            ;;
        esac
        ;;
      --no-excludes)
        no_excludes="true"
        ;;
      --light-parallel)
        light_parallel="true"
        ;;
      --include-network)
        include_network="true"
        ;;
      --caller-uid)
        shift
        caller_uid="${1:-}"
        ;;
      --origin)
        shift
        origin_type="${1:-manual}"
        ;;
      --origin=*)
        origin_type="${1#*=}"
        ;;
      *)
        targets+=("$1")
        ;;
    esac
    shift
  done

  if (( ${#targets[@]} == 0 )); then
    cg_log_error "Uso: clamguard scan path <TARGET1> [TARGET2...] [--alert-only] [--no-excludes] [--light-parallel]"
    return 1
  fi

  local t
  for t in "${targets[@]}"; do
    if [[ ! -e "$t" ]]; then
      cg_log_error "Ruta objetivo no encontrada: '${t}'"
      return 1
    fi
  done

  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas

  # Si el usuario apunta explícitamente a la bóveda de ClamTk (~/.clamtk/viruses),
  # degradar a solo-alerta y permitir inspeccionarla sin mover archivos ni romper ~/.clamtk/restore (ADR-025).
  local explicit_clamtk_vault="false"
  local _ct_log
  for t in "${targets[@]}"; do
    _ct_log="$(_cg_paths_to_logical "$t" 2>/dev/null || printf '%s' "$t")"
    case "$_ct_log" in
      */.clamtk/viruses|*/.clamtk/viruses/*)
        explicit_clamtk_vault="true"
        break
        ;;
    esac
  done
  if [[ "$explicit_clamtk_vault" == "true" ]]; then
    action_mode="alert-only"
    cg_log_info "Objetivo dentro de la bóveda de ClamTk (~/.clamtk/viruses): análisis en modo solo-alerta para preservar ~/.clamtk/restore."
  fi

  # Preparar exclusiones efectivas antes de la sonda de legibilidad para no elevar por rutas excluidas
  CG_SCAN_RESOLVED_EXCLUDES=("${CG_QUARANTINE_DIR}/*" "${CG_STATE_DIR}/*" "${CG_RUN_DIR}/*")
  if [[ "$no_excludes" != "true" ]]; then
    local dir_scope="scheduled"
    [[ "$origin_type" == "usb" ]] && dir_scope="usb"
    cg_exclusions_collect_for_scope "$dir_scope"
    local ep eg phys_ep
    for ep in "${CG_EFF_EXCL_PATHS[@]}"; do
      [[ -n "$ep" ]] || continue
      phys_ep="$(_cg_paths_to_physical "$ep")"
      CG_SCAN_RESOLVED_EXCLUDES+=("$phys_ep" "${phys_ep}/*")
    done
    for eg in "${CG_EFF_EXCL_GLOBS[@]}"; do
      [[ -n "$eg" ]] || continue
      if [[ "$explicit_clamtk_vault" == "true" && ( "$eg" == "*/.clamtk/viruses" || "$eg" == "*/.clamtk/viruses/*" ) ]]; then
        continue
      fi
      CG_SCAN_RESOLVED_EXCLUDES+=("$eg")
    done
  fi

  local need_root_read="false"
  local require_readable_only="false"
  if ! cg_is_root; then
    if CG_SCAN_INCLUDE_NETWORK="$include_network" _cg_scanner_count_unreadable_in_targets --probe-first "${targets[@]}"; then
      need_root_read="true"
    fi
  fi

  # Si no somos root y alguna ruta/subarchivo exige privilegios de lectura, delegar en Nivel 1 (sin contraseña)
  if ! cg_is_root && [[ "$need_root_read" == "true" ]]; then
    local ops_helper=""
    if [[ "${CG_FORCE_NO_POLKIT:-0}" != "1" ]] \
       && ops_helper="$(_cg_scanner_resolve_ops_helper 2>/dev/null)" \
       && command -v pkexec >/dev/null 2>&1; then
      local -a ops_args=(scan-path)
      [[ "$no_excludes" == "true" ]] && ops_args+=(--no-excludes)
      [[ "$light_parallel" == "true" ]] && ops_args+=(--light-parallel)
      [[ "$action_mode" == "alert-only" ]] && ops_args+=(--alert-only)
      [[ "$include_network" == "true" ]] && ops_args+=(--include-network)
      for t in "${targets[@]}"; do
        ops_args+=("$(cg_b64url_encode "$t")")
      done
      cg_exec_elevated --allow-rc1 ops "$ops_helper" "${ops_args[@]}"
      return $?
    fi
    require_readable_only="true"
    local skipped_cnt=0
    skipped_cnt="$(CG_SCAN_INCLUDE_NETWORK="$include_network" _cg_scanner_count_unreadable_in_targets --count "${targets[@]}")"
    cg_log_warn "Polkit no disponible: se omitieron ${skipped_cnt} ruta(s) sin permiso de lectura; analizando archivos legibles."
  fi

  # Usuario normal sobre rutas legibles: corre sin contraseña y eleva solo si detecta amenaza;
  # si corre elevado vía Nivel 1 con CALLER_UID != 0, aplicar Zero-Trust OS-Safe por UID.
  if ! cg_is_root && [[ "$action_mode" == "quarantine" ]]; then
    action_mode="quarantine-ops"
  elif cg_is_root && [[ "$action_mode" == "quarantine" && -n "$caller_uid" && "$caller_uid" =~ ^[0-9]+$ && "$caller_uid" != "0" ]]; then
    action_mode="quarantine-caller-uid"
  fi

  local owner_uid="${caller_uid:-0}"
  if ! cg_is_root; then
    owner_uid="${EUID:-$(id -u)}"
  fi

  local primary_target="${targets[0]}"
  local scope_label="$primary_target"
  if (( ${#targets[@]} > 1 )); then
    scope_label="${primary_target} (+$(( ${#targets[@]} - 1 )))"
  fi
  local pub_scope
  pub_scope="$(cg_activity_sanitize_scope "path" "$primary_target")"

  cg_job_create "preparing" "path" "0" "$owner_uid" "$pub_scope" "$scope_label" "$$" "Enumerando archivos…" || return $?
  local job_id="$CG_CURRENT_JOB_ID"
  local -a slot_args=(--owner-uid "$owner_uid")
  [[ "$light_parallel" == "true" ]] && slot_args+=(--light-parallel)
  local max_slots
  max_slots="$(cg_job_max_slots "${slot_args[@]}")"
  if ! cg_job_acquire_slot "$job_id" "$max_slots"; then
    return 130
  fi
  cg_job_update "$job_id" --state "preparing" --phase "Enumerando archivos…"

  local filelist="" log_file=""
  cg_mktemp_work "path" filelist || { cg_job_finish "$job_id" "0" "0" "error"; return 28; }
  if cg_is_root; then
    mkdir -p "$CG_LOG_DIR"
    log_file="${CG_LOG_DIR}/path-$(date -u '+%Y-%m-%d').log"
  else
    cg_mktemp_work "pathlog" log_file || { rm -f "$filelist"; cg_job_finish "$job_id" "0" "0" "error"; return 28; }
  fi

  local -a dir_targets=()
  for t in "${targets[@]}"; do
    if [[ -f "$t" && ! -L "$t" ]]; then
      if [[ "$require_readable_only" == "true" && ! -r "$t" ]]; then
        continue
      fi
      local abs_dir
      abs_dir="$(cd "$(dirname -- "$t")" && pwd -P)"
      printf '%s/%s\n' "$abs_dir" "$(basename -- "$t")" >> "$filelist"
    elif [[ -d "$t" ]]; then
      if [[ "$require_readable_only" == "true" && ( ! -r "$t" || ! -x "$t" ) ]]; then
        continue
      fi
      dir_targets+=("$t")
    else
      rm -f "$filelist"
      cg_job_finish "$job_id" "0" "0" "error"
      cg_log_error "Objetivo no válido (enlace simbólico o tipo no soportado): '${t}'"
      return 1
    fi
  done

  if (( ${#dir_targets[@]} > 0 )); then
    local dir_list=""
    cg_mktemp_work "dirlist" dir_list || { rm -f "$filelist"; cg_job_finish "$job_id" "0" "0" "error"; return 28; }
    CG_SCAN_RESOLVED_TARGETS=("${dir_targets[@]}")
    CG_SCAN_INCLUDE_NETWORK="$include_network" _cg_scanner_build_filelist "$dir_list" "" "" "$require_readable_only"
    cat "$dir_list" >> "$filelist"
    rm -f "$dir_list"
  fi

  if [[ -s "$filelist" ]]; then
    sort -u "$filelist" -o "$filelist"
  fi

  local rc=0
  _cg_scanner_run_filelist "$filelist" "path" "$origin_type" "$action_mode" "$log_file" "$scope_label" "$job_id" "$owner_uid" "$light_parallel" || rc=$?
  rm -f "$filelist"

  if cg_is_root; then
    _cg_scanner_record_last_scan "path" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  else
    rm -f "$log_file"
  fi

  if (( rc == 0 )); then
    cg_log_ok "Escaneo de '${scope_label}' limpio (${CG_LAST_SCAN_FILES_COUNT} archivos)."
    cg_notify_send "low" "info" "Workstation-ClamGuard: Análisis limpio" "Analizados ${CG_LAST_SCAN_FILES_COUNT} archivo(s) en ${scope_label} sin amenazas."
  elif (( rc == 1 )); then
    cg_notify_send "critical" "threat" "Workstation-ClamGuard: Amenaza en '${scope_label}'" "Detectadas ${CG_LAST_SCAN_THREATS_COUNT} amenaza(s) (modo=${action_mode})."
  elif (( rc >= 2 )); then
    cg_log_error "Escaneo de '${scope_label}' falló (código ${rc}): ${CG_LAST_SCAN_ERR_DETAIL:-Error interno del motor ClamAV.}"
  fi

  if declare -F cg_plugins_emit >/dev/null 2>&1; then
    cg_plugins_emit "on_scan_complete" "SCAN_TYPE=path" "TARGET_PATH=${primary_target}" "QUARANTINE_ID=${CG_LAST_QID:-}" "EXIT_CODE=${rc}"
  fi

  return "$rc"
}

# ------------------------------------------------------------------------------
# 3.1 Escaneo completo del sistema de archivos `/` con Cuarentena Híbrida OS-Safe
# ------------------------------------------------------------------------------
cg_scan_system() {
  local no_excludes="false"
  local light_parallel="false"
  local caller_uid=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --no-excludes)    no_excludes="true" ;;
      --light-parallel) light_parallel="true" ;;
      --caller-uid)     shift; caller_uid="${1:-}" ;;
      *)
        cg_log_error "Opción no reconocida para 'scan system': $1"
        return 1
        ;;
    esac
    shift
  done

  if ! cg_is_root; then
    if _cg_scanner_resolve_ops_helper >/dev/null 2>&1 && command -v pkexec >/dev/null 2>&1; then
      local -a ops_args=(scan-system)
      [[ "$no_excludes" == "true" ]] && ops_args+=(--no-excludes)
      [[ "$light_parallel" == "true" ]] && ops_args+=(--light-parallel)
      _cg_scanner_exec_ops_pkexec "${ops_args[@]}"
      return $?
    fi
    cg_require_root "scan system" || return 1
  fi

  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas

  local owner_uid="${caller_uid:-0}"
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"
  local sys_root="${prefix:-}/"

  cg_job_create "preparing" "system" "0" "$owner_uid" "/" "/" "$$" "Enumerando sistema (/)…" || return $?
  local job_id="$CG_CURRENT_JOB_ID"
  local -a slot_args=(--owner-uid "$owner_uid")
  [[ "$light_parallel" == "true" ]] && slot_args+=(--light-parallel)
  local max_slots
  max_slots="$(cg_job_max_slots "${slot_args[@]}")"
  if ! cg_job_acquire_slot "$job_id" "$max_slots"; then
    return 130
  fi
  cg_job_update "$job_id" --state "preparing" --phase "Enumerando sistema (/)…"

  mkdir -p "$CG_LOG_DIR" "$CG_STATE_DIR"
  local filelist="" log_file
  cg_mktemp_work "sys" filelist || { cg_job_finish "$job_id" "0" "0" "error"; return 28; }
  log_file="${CG_LOG_DIR}/system-$(date -u '+%Y-%m-%d').log"

  # Podar obligatoriamente pseudo-FS del kernel, bóvedas eCryptfs, runtime y firmas
  local -a prune_paths=(
    "${prefix}/proc"
    "${prefix}/sys"
    "${prefix}/dev"
    "${prefix}/run"
    "${prefix}/home/.ecryptfs"
    "*/.ecryptfs"
    "*/.Private"
    "${CG_QUARANTINE_DIR}"
    "${CG_VAR_CLAMAV_DIR}"
    "${CG_STATE_DIR}"
    "${CG_RUN_DIR}"
  )
  local _sys_net_mp
  while IFS= read -r _sys_net_mp; do
    [[ -n "$_sys_net_mp" ]] && prune_paths+=("$_sys_net_mp")
  done < <(cg_list_network_mountpoints)

  local -a excl_args=()
  if [[ "$no_excludes" != "true" ]]; then
    cg_exclusions_collect_for_scope "scheduled"
    local ep eg phys_ep dpat
    for ep in "${CG_EFF_EXCL_PATHS[@]}"; do
      [[ -n "$ep" ]] || continue
      phys_ep="$(_cg_paths_to_physical "$ep")"
      prune_paths+=("$phys_ep")
    done
    for eg in "${CG_EFF_EXCL_GLOBS[@]}"; do
      [[ -n "$eg" ]] || continue
      if [[ "$eg" == *"/*" ]]; then
        dpat="${eg%/*}"
        [[ -n "$dpat" && "$dpat" != "*" ]] && prune_paths+=("$dpat")
      fi
      excl_args+=( -not -path "$eg" )
    done
  fi

  local -a find_cmd=("$sys_root" "(")
  local first_p="true" pp
  for pp in "${prune_paths[@]}"; do
    [[ "$first_p" == "true" ]] && first_p="false" || find_cmd+=("-o")
    find_cmd+=(-path "$pp")
  done
  find_cmd+=(")" -prune -o)
  if (( ${#excl_args[@]} > 0 )); then
    find_cmd+=("${excl_args[@]}")
  fi
  find_cmd+=(-type f)

  local max_mb="${CG_MAX_FILE_SIZE_MB:-200}"
  if [[ "$max_mb" =~ ^[0-9]+$ ]] && (( max_mb > 0 )); then
    local max_bytes=$(( max_mb * 1048576 + 1 ))
    find_cmd+=(-size "-${max_bytes}c")
  fi
  find_cmd+=(-print)

  find "${find_cmd[@]}" 2>/dev/null | sed 's|^//|/|' | sort -u > "$filelist" || true

  local rc=0
  _cg_scanner_run_filelist "$filelist" "system" "local" "os-safe" "$log_file" "/" "$job_id" "$owner_uid" "$light_parallel" || rc=$?
  rm -f "$filelist"

  if (( rc == 0 )); then
    _cg_scanner_record_last_scan "system" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    cg_notify_send "low" "info" "Workstation-ClamGuard: Sistema (/) limpio" "Analizados ${CG_LAST_SCAN_FILES_COUNT} archivos del sistema sin amenazas."
    cg_log_ok "Escaneo del sistema (/) limpio (${CG_LAST_SCAN_FILES_COUNT} archivos)."
  elif (( rc == 1 )); then
    _cg_scanner_record_last_scan "system" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    local iso_cnt=$(( CG_LAST_SCAN_THREATS_COUNT - CG_LAST_SCAN_OS_ALERT_COUNT ))
    cg_notify_send "critical" "threat" "Workstation-ClamGuard: Amenazas en Sistema (/)" \
      "Detectadas ${CG_LAST_SCAN_THREATS_COUNT} amenaza(s): ${iso_cnt} aislada(s) y ${CG_LAST_SCAN_OS_ALERT_COUNT} en Solo-Alerta (OS-Safe). Revisa ${log_file}."
    cg_log_warn "Escaneo sistema (/): ${iso_cnt} aislada(s), ${CG_LAST_SCAN_OS_ALERT_COUNT} en Solo-Alerta OS-Safe."
  fi

  if declare -F cg_plugins_emit >/dev/null 2>&1; then
    cg_plugins_emit "on_scan_complete" "SCAN_TYPE=system" "TARGET_PATH=/" "QUARANTINE_ID=${CG_LAST_QID:-}" "EXIT_CODE=${rc}"
  fi

  return "$rc"
}

# ------------------------------------------------------------------------------
# 4. Gestión de firmas (`signatures status|update|fangfrisch-sync`)
# ------------------------------------------------------------------------------
cg_signatures_status() {
  cg_load_config
  printf '%s=== Estado de Firmas ClamAV (%s) ===%s\n' "${CG_CLR_BOLD}" "${CG_VAR_CLAMAV_DIR}" "${CG_CLR_RESET}"

  if [[ ! -d "$CG_VAR_CLAMAV_DIR" || ! -r "$CG_VAR_CLAMAV_DIR" ]]; then
    cg_log_warn "Directorio de firmas no accesible o inexistente: ${CG_VAR_CLAMAV_DIR}"
    return 0
  fi

  local count=0 f base size mtime_iso
  shopt -s nullglob
  for f in \
    "${CG_VAR_CLAMAV_DIR}"/*.cvd \
    "${CG_VAR_CLAMAV_DIR}"/*.cld \
    "${CG_VAR_CLAMAV_DIR}"/*.ndb \
    "${CG_VAR_CLAMAV_DIR}"/*.ldb \
    "${CG_VAR_CLAMAV_DIR}"/*.hdb \
    "${CG_VAR_CLAMAV_DIR}"/*.msb; do
    [[ -f "$f" ]] || continue
    count=$((count + 1))
    base="$(basename "$f")"
    size="$(stat -c '%s' -- "$f" 2>/dev/null || echo 0)"
    mtime_iso="$(date -u -d "@$(stat -c '%Y' -- "$f" 2>/dev/null || echo 0)" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo "unknown")"
    printf '  - %-28s %10s bytes  (%s)\n' "$base" "$size" "$mtime_iso"
  done
  shopt -u nullglob

  if (( count == 0 )); then
    cg_log_warn "No se encontraron bases de firmas locales en ${CG_VAR_CLAMAV_DIR}."
  else
    cg_log_ok "Total de archivos de firmas locales: ${count}"
  fi
}

cg_signatures_update() {
  if ! cg_is_root; then
    if _cg_scanner_resolve_ops_helper >/dev/null 2>&1 && command -v pkexec >/dev/null 2>&1; then
      _cg_scanner_exec_ops_pkexec signatures-update
      return $?
    fi
    cg_require_root "signatures update" || return 1
  fi
  if ! command -v freshclam >/dev/null 2>&1; then
    cg_log_error "No se encontró el binario 'freshclam' en PATH."
    return 1
  fi

  local restart_daemon="false"
  if command -v systemctl >/dev/null 2>&1 && [[ "$(systemctl is-active clamav-freshclam 2>/dev/null || true)" == "active" ]]; then
    restart_daemon="true"
    systemctl stop clamav-freshclam >/dev/null 2>&1 || true
  fi

  local rc=0
  cg_log_step "Actualizando firmas oficiales ClamAV vía freshclam (cuenta clamav)..."
  cg_job_create "updating" "signatures" "0" "0" "freshclam" "" "$$" "Actualizando firmas ClamAV…"
  local job_id="$CG_CURRENT_JOB_ID"
  cg_run_as_clamav_updater freshclam || rc=$?
  if (( rc == 0 )); then
    if command -v systemctl >/dev/null 2>&1 && [[ "$(systemctl is-active clamav-daemon 2>/dev/null || true)" == "active" ]] && command -v clamdscan >/dev/null 2>&1; then
      clamdscan --reload >/dev/null 2>&1 || true
    fi
    cg_job_finish "$job_id" "0" "0" "updated"
  else
    cg_job_finish "$job_id" "0" "0" "error"
  fi

  if [[ "$restart_daemon" == "true" ]]; then
    systemctl start clamav-freshclam >/dev/null 2>&1 || true
  fi

  if (( rc == 0 )); then
    cg_log_ok "Firmas oficiales ClamAV actualizadas."
  else
    cg_log_error "freshclam finalizó con código ${rc}."
  fi
  return "$rc"
}

cg_signatures_fangfrisch_sync() {
  if ! cg_is_root; then
    if _cg_scanner_resolve_ops_helper >/dev/null 2>&1 && command -v pkexec >/dev/null 2>&1; then
      _cg_scanner_exec_ops_pkexec fangfrisch-sync
      return $?
    fi
    cg_require_root "signatures fangfrisch-sync" || return 1
  fi
  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas

  if ! command -v fangfrisch >/dev/null 2>&1; then
    cg_log_error "No se encontró el binario 'fangfrisch' en PATH."
    return 1
  fi

  if [[ ! -f "$CG_FANGFRISCH_CONF" ]] && declare -F cg_pkg_configure_fangfrisch >/dev/null 2>&1; then
    cg_pkg_configure_fangfrisch "$CG_EFF_FANGFRISCH_FEEDS"
  fi

  mkdir -p "$CG_VAR_FANGFRISCH_DIR"
  if [[ ! -f "${CG_VAR_FANGFRISCH_DIR}/db.sqlite" ]]; then
    fangfrisch --conf "$CG_FANGFRISCH_CONF" initdb >/dev/null 2>&1 || true
  fi

  cg_ensure_safe_run_dir || return $?
  local ff_bak=""
  if ! ff_bak="$(mktemp -d "${CG_RUN_PRIV_TMP_DIR}/ffbak.XXXXXX" 2>/dev/null)"; then
    cg_log_error "Fallo temprano: no se pudo crear directorio temporal para canary check en '${CG_RUN_PRIV_TMP_DIR}'."
    return 28
  fi
  mkdir -p "${ff_bak}/prev"
  chmod 0750 "$ff_bak" "${ff_bak}/prev" 2>/dev/null || true

  # Respaldar bases no oficiales previas antes de refrescar Fangfrisch (ADR-017 / Fase 21)
  local _ff_f _ff_base
  shopt -s nullglob
  for _ff_f in \
    "${CG_VAR_CLAMAV_DIR}"/*.ndb "${CG_VAR_CLAMAV_DIR}"/*.ldb \
    "${CG_VAR_CLAMAV_DIR}"/*.hdb "${CG_VAR_CLAMAV_DIR}"/*.msb \
    "${CG_VAR_CLAMAV_DIR}"/*.cdb "${CG_VAR_CLAMAV_DIR}"/*.hsb \
    "${CG_VAR_CLAMAV_DIR}"/*.ign2 "${CG_VAR_CLAMAV_DIR}"/*.fp; do
    [[ -f "$_ff_f" ]] || continue
    _ff_base="$(basename -- "$_ff_f")"
    [[ "$_ff_base" == "clamguard-local.fp" ]] && continue
    cp -p -- "$_ff_f" "${ff_bak}/prev/${_ff_base}" 2>/dev/null || true
  done
  shopt -u nullglob

  cg_log_step "Sincronizando feeds adicionales con fangfrisch (cuenta clamav)..."
  cg_job_create "updating" "fangfrisch" "0" "0" "fangfrisch" "" "$$" "Sincronizando feeds Fangfrisch…"
  local job_id="$CG_CURRENT_JOB_ID"
  local f_rc=0
  cg_run_as_clamav_updater fangfrisch --conf "$CG_FANGFRISCH_CONF" refresh || f_rc=$?
  if (( f_rc == 0 )); then
    # Canary check post-fangfrisch antes de recargar clamd (evita bases corruptas o falsos positivos globales)
    local has_db="false"
    shopt -s nullglob
    for _ff_f in \
      "${CG_VAR_CLAMAV_DIR}"/*.cvd "${CG_VAR_CLAMAV_DIR}"/*.cld \
      "${CG_VAR_CLAMAV_DIR}"/*.ndb "${CG_VAR_CLAMAV_DIR}"/*.ldb \
      "${CG_VAR_CLAMAV_DIR}"/*.hdb "${CG_VAR_CLAMAV_DIR}"/*.msb \
      "${CG_VAR_CLAMAV_DIR}"/*.cdb "${CG_VAR_CLAMAV_DIR}"/*.hsb; do
      [[ -f "$_ff_f" ]] && { has_db="true"; break; }
    done
    shopt -u nullglob

    if [[ "$has_db" == "true" ]] && command -v clamscan >/dev/null 2>&1; then
      local canary_file="${ff_bak}/canary.txt"
      printf 'CLAMGUARD_CANARY_BENIGN_SAMPLE\n' > "$canary_file"
      chmod 0644 "$canary_file" 2>/dev/null || true
      local canary_rc=0
      clamscan --no-summary -d "$CG_VAR_CLAMAV_DIR" "$canary_file" >/dev/null 2>&1 || canary_rc=$?
      if (( canary_rc != 0 )); then
        shopt -s nullglob
        for _ff_f in \
          "${CG_VAR_CLAMAV_DIR}"/*.ndb "${CG_VAR_CLAMAV_DIR}"/*.ldb \
          "${CG_VAR_CLAMAV_DIR}"/*.hdb "${CG_VAR_CLAMAV_DIR}"/*.msb \
          "${CG_VAR_CLAMAV_DIR}"/*.cdb "${CG_VAR_CLAMAV_DIR}"/*.hsb \
          "${CG_VAR_CLAMAV_DIR}"/*.ign2 "${CG_VAR_CLAMAV_DIR}"/*.fp; do
          [[ -f "$_ff_f" ]] || continue
          _ff_base="$(basename -- "$_ff_f")"
          [[ "$_ff_base" == "clamguard-local.fp" ]] && continue
          rm -f -- "$_ff_f" 2>/dev/null || true
        done
        for _ff_f in "${ff_bak}/prev"/*; do
          [[ -f "$_ff_f" ]] || continue
          _ff_base="$(basename -- "$_ff_f")"
          cp -p -- "$_ff_f" "${CG_VAR_CLAMAV_DIR}/${_ff_base}" 2>/dev/null || true
          if [[ "${EUID:-$(id -u)}" -eq 0 && -z "${CG_ROOT_PREFIX:-}" ]] && id -u clamav >/dev/null 2>&1; then
            chown clamav:clamav -- "${CG_VAR_CLAMAV_DIR}/${_ff_base}" 2>/dev/null || true
          fi
        done
        shopt -u nullglob
        rm -rf -- "$ff_bak"
        cg_job_finish "$job_id" "0" "0" "canary_rollback"
        cg_notify_send "critical" "error" "Workstation-ClamGuard: Feed Fangfrisch revertido" \
          "Se detectó una base de firmas corrupta o anómala tras sincronizar Fangfrisch (rc=${canary_rc}); se restauraron las firmas previas."
        cg_log_error "Canary check post-fangfrisch falló (rc=${canary_rc}); rollback aplicado para proteger clamd."
        return 2
      fi
    fi

    if command -v systemctl >/dev/null 2>&1 && [[ "$(systemctl is-active clamav-daemon 2>/dev/null || true)" == "active" ]] && command -v clamdscan >/dev/null 2>&1; then
      clamdscan --reload >/dev/null 2>&1 || true
    fi
    rm -rf -- "$ff_bak"
    cg_job_finish "$job_id" "0" "0" "updated"
    cg_log_ok "Sincronización fangfrisch completada y validada (canary OK)."
  else
    rm -rf -- "$ff_bak"
    cg_job_finish "$job_id" "0" "0" "error"
  fi
  return "$f_rc"
}

# ------------------------------------------------------------------------------
# 5. Autoprueba E2E segura con EICAR (`self-test`)
# ------------------------------------------------------------------------------
cg_self_test() {
  if ! cg_is_root; then
    local ops_helper=""
    if ops_helper="$(_cg_scanner_resolve_ops_helper 2>/dev/null)" && command -v pkexec >/dev/null 2>&1; then
      cg_exec_elevated ops "$ops_helper" self-test
      return $?
    fi
    cg_require_root "self-test" || return 1
  fi
  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas
  cg_ensure_safe_run_dir || return $?

  cg_job_create "self_testing" "self-test" "4" "0" "self-test" "" "$$" "Autoprueba EICAR…" || return $?
  local st_job_id="$CG_CURRENT_JOB_ID"

  local st_dir=""
  if ! st_dir="$(mktemp -d "${CG_RUN_PRIV_TMP_DIR}/selftest.XXXXXX" 2>/dev/null)"; then
    cg_job_finish "$st_job_id" "0" "0" "error"
    cg_log_error "Fallo temprano: no se pudo crear directorio temporal para self-test en '${CG_RUN_PRIV_TMP_DIR}'."
    return 28
  fi
  chmod 0700 "$st_dir" 2>/dev/null || true

  local test_file="${st_dir}/eicar_selftest.com"
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  cg_log_step "Iniciando self-test E2E seguro con EICAR en ${st_dir}..."

  if [[ -r "${prefix}/usr/share/clamav-testfiles/eicar.com" ]]; then
    cp "${prefix}/usr/share/clamav-testfiles/eicar.com" "$test_file"
  elif [[ -z "$prefix" && -r "/usr/share/clamav-testfiles/eicar.com" ]]; then
    cp "/usr/share/clamav-testfiles/eicar.com" "$test_file"
  else
    local eicar_p1='X5O!P%@AP[4\PZX54(P^)7CC)7}$'
    local eicar_p2='EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    printf '%s%s\n' "$eicar_p1" "$eicar_p2" > "$test_file"
  fi
  chmod 0600 "$test_file"

  local orig_sha
  orig_sha="$(sha256sum -- "$test_file" | awk '{print $1}')"

  # Paso 1: Detección contra la base real de firmas bajo el mismo job 'self-test' (sin fila duplicada 'path')
  cg_job_update "$st_job_id" --current 1 --phase "Detectando EICAR…"
  local st_fl="" st_out="" st_cnt="" st_efl=""
  cg_mktemp_work "stfl" st_fl || { rm -rf "$st_dir"; cg_job_finish "$st_job_id" "1" "0" "error"; return 28; }
  cg_mktemp_work "stout" st_out || { rm -rf "$st_dir" "$st_fl"; cg_job_finish "$st_job_id" "1" "0" "error"; return 28; }
  cg_mktemp_work "stcnt" st_cnt || { rm -rf "$st_dir" "$st_fl" "$st_out"; cg_job_finish "$st_job_id" "1" "0" "error"; return 28; }
  printf '%s\n' "$test_file" > "$st_fl"

  local use_clamd="false"
  local used_ephemeral="false"
  if [[ "${CG_EFF_PROFILE:-ligero}" == "realtime" ]] && command -v clamdscan >/dev/null 2>&1; then
    if command -v systemctl >/dev/null 2>&1 && [[ "$(systemctl is-active clamav-daemon 2>/dev/null || true)" == "active" ]]; then
      use_clamd="true"
    fi
  elif [[ "${CG_EFF_PROFILE:-ligero}" == "ligero" ]] && declare -F cg_ephemeral_clamd_ensure >/dev/null 2>&1; then
    if cg_ephemeral_clamd_ensure "$st_job_id"; then
      use_clamd="true"
      used_ephemeral="true"
    fi
  fi

  local scan_rc=0 clam_pid=0 poll_sec="${CG_SCAN_PROGRESS_POLL_SEC:-0.2}"
  if [[ "$use_clamd" == "true" ]]; then
    cg_spawn_clamdscan_engine "$st_out" "$st_cnt" --fdpass --no-summary --file-list="$st_fl"
    clam_pid="$CG_SPAWNED_ENGINE_PID"
    _cg_scanner_wait_engine "$st_job_id" "$clam_pid" "$st_cnt" "4" "$poll_sec" "self-test"
    wait "$clam_pid" 2>/dev/null || scan_rc=$?
    cg_wait_engine_stream_flush "$st_cnt"
    if [[ "$used_ephemeral" == "true" ]] && (( scan_rc < 2 )) && declare -F cg_ephemeral_clamd_touch >/dev/null 2>&1; then
      cg_ephemeral_clamd_touch "$st_job_id" || true
    fi
    if (( scan_rc >= 2 )) && [[ -z "$CG_WAIT_ABORT_REASON" ]] && command -v clamscan >/dev/null 2>&1; then
      scan_rc=0
      : > "$st_out"
      st_efl="$(cg_prepare_engine_filelist "$st_fl")" || { rm -rf "$st_dir" "$st_fl" "$st_out" "$st_cnt" "${st_cnt}.done"; cg_job_finish "$st_job_id" "1" "0" "error"; return 28; }
      cg_spawn_clamscan_engine "$st_out" "$st_cnt" --no-summary --max-filesize="${CG_MAX_FILE_SIZE_MB:-200}M" --file-list="$st_efl"
      clam_pid="$CG_SPAWNED_ENGINE_PID"
      _cg_scanner_wait_engine "$st_job_id" "$clam_pid" "$st_cnt" "4" "$poll_sec" "self-test"
      wait "$clam_pid" 2>/dev/null || scan_rc=$?
      cg_wait_engine_stream_flush "$st_cnt"
      [[ -n "$st_efl" && "$st_efl" != "$st_fl" ]] && rm -f "$st_efl"
    fi
  else
    if ! command -v clamscan >/dev/null 2>&1; then
      rm -rf "$st_dir" "$st_fl" "$st_out" "$st_cnt" "${st_cnt}.done"
      cg_job_finish "$st_job_id" "1" "0" "error"
      cg_log_error "Self-Test fallido: no se encontró el binario 'clamscan' en PATH."
      return 1
    fi
    st_efl="$(cg_prepare_engine_filelist "$st_fl")" || { rm -rf "$st_dir" "$st_fl" "$st_out" "$st_cnt" "${st_cnt}.done"; cg_job_finish "$st_job_id" "1" "0" "error"; return 28; }
    cg_spawn_clamscan_engine "$st_out" "$st_cnt" --no-summary --max-filesize="${CG_MAX_FILE_SIZE_MB:-200}M" --file-list="$st_efl"
    clam_pid="$CG_SPAWNED_ENGINE_PID"
    _cg_scanner_wait_engine "$st_job_id" "$clam_pid" "$st_cnt" "4" "$poll_sec" "self-test"
    wait "$clam_pid" 2>/dev/null || scan_rc=$?
    cg_wait_engine_stream_flush "$st_cnt"
    [[ -n "$st_efl" && "$st_efl" != "$st_fl" ]] && rm -f "$st_efl"
  fi

  if [[ -n "$CG_WAIT_ABORT_REASON" ]] || cg_job_is_cancelled "$st_job_id"; then
    rm -rf "$st_dir" "$st_fl" "$st_out" "$st_cnt" "${st_cnt}.done"
    cg_job_finish "$st_job_id" "1" "0" "cancelled"
    cg_log_warn "Self-Test cancelado limpiamente."
    return 130
  fi

  if (( scan_rc != 1 )); then
    local err_detail=""
    err_detail="$(awk 'NF { print; exit }' "$st_out" 2>/dev/null || true)"
    rm -rf "$st_dir" "$st_fl" "$st_out" "$st_cnt" "${st_cnt}.done"
    cg_job_finish "$st_job_id" "1" "0" "error"
    if [[ -n "$err_detail" ]]; then
      cg_log_error "Self-Test fallido en fase de detección (rc=${scan_rc}: ${err_detail})."
    else
      cg_log_error "Self-Test fallido en fase de detección/cuarentena (rc=${scan_rc})."
    fi
    return 1
  fi

  local st_threat="Eicar-Test-Signature" _fline="" _wf=""
  _fline="$(grep -m1 ' FOUND$' "$st_out" 2>/dev/null || true)"
  if [[ -n "$_fline" ]]; then
    _wf="${_fline% FOUND}"
    st_threat="${_wf##*: }"
  fi
  rm -f "$st_fl" "$st_out" "$st_cnt" "${st_cnt}.done"

  local st_qid=""
  if ! st_qid="$(cg_quarantine_isolate --print-qid "$test_file" "${st_threat:-Eicar-Test-Signature}" "manual")" || [[ -z "$st_qid" || -e "$test_file" ]]; then
    rm -rf "$st_dir"
    cg_job_finish "$st_job_id" "1" "0" "error"
    cg_log_error "Self-Test fallido al aislar EICAR en cuarentena TSV v1."
    return 1
  fi
  CG_LAST_QID="$st_qid"

  # Paso 2: Verificación SHA-256 en cuarentena
  cg_job_update "$st_job_id" --current 2 --phase "Verificando SHA-256…"
  if ! cg_quarantine_verify "$st_qid"; then
    cg_quarantine_delete "$st_qid" --caller-uid 0 >/dev/null 2>&1 || true
    rm -rf "$st_dir"
    cg_job_finish "$st_job_id" "2" "0" "error"
    cg_log_error "Self-Test fallido al verificar integridad SHA-256 de ${st_qid}."
    return 1
  fi

  # Paso 3: Restauración segura y verificación de hash
  cg_job_update "$st_job_id" --current 3 --phase "Restaurando y limpiando…"
  if ! cg_quarantine_restore "$st_qid" --caller-uid 0; then
    cg_quarantine_delete "$st_qid" --caller-uid 0 >/dev/null 2>&1 || true
    rm -rf "$st_dir"
    cg_job_finish "$st_job_id" "3" "0" "error"
    cg_log_error "Self-Test fallido al restaurar ${st_qid}."
    return 1
  fi

  local restored_sha=""
  if [[ -f "$test_file" ]]; then
    restored_sha="$(sha256sum -- "$test_file" | awk '{print $1}')"
  fi
  rm -rf "$st_dir"

  if [[ "$restored_sha" != "$orig_sha" ]]; then
    cg_job_finish "$st_job_id" "3" "0" "error"
    cg_log_error "Self-Test fallido: SHA-256 restaurado no coincide."
    return 1
  fi

  # Paso 4: Notificación de cierre (1 solo evento 'self-test' en history.tsv, 0 amenazas reales)
  cg_job_finish "$st_job_id" "4" "0" "ok"
  cg_notify_send "low" "info" "Workstation-ClamGuard: Self-Test E2E OK" "Detección EICAR, cuarentena TSV v1 (${st_qid}), SHA-256 y limpieza verificados."
  cg_log_ok "Self-Test E2E superado correctamente (QID=${st_qid}, directorio temporal limpiado)."
  return 0
}

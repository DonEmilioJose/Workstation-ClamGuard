#!/usr/bin/env bash
# ==============================================================================
# lib/activity.sh — Telemetría en Vivo X/N con Privacidad DAC, Cancelación e Historial
# ADR-007: /run/clamguard/activity.state (0644 público) + ~/.cache/... (0600 privado)
# ==============================================================================

[[ -n "${_CG_ACTIVITY_LOADED:-}" ]] && return 0
readonly _CG_ACTIVITY_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi

readonly CG_HISTORY_HEADER=$'TIMESTAMP_ISO\tEVENT_TYPE\tOWNER_UID\tPUBLIC_SCOPE\tFILES_SCANNED\tTHREATS_FOUND\tDURATION_SEC\tRESULT'
readonly CG_HISTORY_MAX_ROWS=50
readonly CG_MILESTONES_HEADER=$'KEY\tTIMESTAMP_ISO\tEPOCH\tFILES_SCANNED\tTHREATS_FOUND\tRESULT'
readonly CG_THREATS_HEADER=$'INCIDENT_ID\tTIMESTAMP_ISO\tSCAN_TYPE\tOWNER_UID\tPUBLIC_SCOPE\tTHREAT_NAME\tSHA256\tACTION_TAKEN\tQID'
readonly CG_THREATS_MAX_ROWS=5000

# ------------------------------------------------------------------------------
# Helpers de privacidad DAC y resolución de caché por usuario
# ------------------------------------------------------------------------------
cg_activity_sanitize_scope() {
  local scan_type="${1:-path}"
  local raw_target="${2:-}"
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  case "$scan_type" in
    incremental|full)
      printf '/home,/tmp\n'
      return 0
      ;;
    usb)
      local label
      label="$(basename -- "${raw_target%/}" 2>/dev/null || echo "USB")"
      label="$(printf '%s' "$label" | tr '\t\r\n"' '    ')"
      printf 'USB:%s\n' "${label:-dispositivo}"
      return 0
      ;;
    device)
      local dlabel
      dlabel="$(basename -- "${raw_target%/}" 2>/dev/null || echo "dispositivo")"
      dlabel="$(printf '%s' "$dlabel" | tr '\t\r\n"' '    ')"
      printf 'DISPOSITIVO:%s\n' "${dlabel:-dispositivo}"
      return 0
      ;;
    system)
      printf '/\n'
      return 0
      ;;
    realtime_ctrl)
      printf 'realtime\n'
      return 0
      ;;
    vault)
      printf 'quarantine\n'
      return 0
      ;;
    signatures|fangfrisch)
      printf 'signatures\n'
      return 0
      ;;
    self-test)
      printf 'self-test\n'
      return 0
      ;;
  esac

  # Para escaneos de ruta: nunca exponer nombres de archivos privados dentro de /home/<user>/*
  local clean_path="$raw_target"
  if [[ -n "$prefix" && "$clean_path" == "${prefix}"* ]]; then
    clean_path="${clean_path#"$prefix"}"
  fi

  if [[ "$clean_path" =~ ^/home/([^/]+)(/.*)?$ ]]; then
    printf '/home/%s\n' "${BASH_REMATCH[1]}"
  elif [[ "$clean_path" =~ ^/media/([^/]+)/([^/]+)(/.*)?$ ]]; then
    printf 'USB:%s\n' "${BASH_REMATCH[2]}"
  elif [[ -n "$clean_path" ]]; then
    local base_dir
    base_dir="$(printf '%s' "$clean_path" | cut -d/ -f1-2)"
    printf '%s\n' "${base_dir:-/}"
  else
    printf 'manual\n'
  fi
}

_cg_activity_resolve_user_cache_dir() {
  local uid="${1:-}"
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  if [[ -z "$uid" || "$uid" == "0" ]]; then
    return 1
  fi

  local uhome=""
  if [[ -n "$prefix" ]]; then
    # En sandbox buscar HOME si coincide con HOME actual o bajo prefix/home
    if [[ -n "${CG_SANDBOX_USER_HOME:-}" && -d "${CG_SANDBOX_USER_HOME}" ]]; then
      uhome="${CG_SANDBOX_USER_HOME%/}"
    elif [[ -n "${HOME:-}" && "$HOME" == "${prefix}"* ]]; then
      uhome="${HOME%/}"
    fi
  else
    if command -v getent >/dev/null 2>&1; then
      uhome="$(getent passwd "$uid" 2>/dev/null | cut -d: -f6 || true)"
    fi
    if [[ -z "$uhome" && "${EUID:-$(id -u)}" == "$uid" && -n "${HOME:-}" ]]; then
      uhome="${HOME%/}"
    fi
  fi

  [[ -n "$uhome" && -d "$uhome" ]] || return 1
  printf '%s/.cache/clamguard\n' "$uhome"
}

_cg_activity_write_atomic() {
  local target_file="$1"
  local file_mode="$2"
  local content="$3"
  local parent_dir
  parent_dir="$(dirname "$target_file")"

  if cg_is_root && [[ "$target_file" == "${CG_RUN_DIR}/"* ]]; then
    cg_ensure_safe_run_dir || return $?
  fi

  if ! cg_is_root && [[ "$parent_dir" == "${CG_RUN_DIR}"* ]]; then
    return 0
  fi

  if ! mkdir -p "$parent_dir" 2>/dev/null; then
    cg_log_error "Fallo temprano: no se pudo crear '${parent_dir}' (almacenamiento o cuota agotada)."
    return 28
  fi
  if [[ ! -w "$parent_dir" ]]; then
    if ! cg_is_root; then
      return 0
    fi
    cg_log_error "Fallo temprano: directorio sin permisos de escritura '${parent_dir}'."
    return 28
  fi

  local tmp_file=""
  if ! tmp_file="$(mktemp "${parent_dir}/.act.XXXXXX" 2>/dev/null)"; then
    cg_log_error "Fallo temprano: imposible crear temporal en '${parent_dir}' (sin espacio o inodos agotados)."
    return 28
  fi

  if [[ -n "${CG_SIMULATE_ENOSPC_DIR:-}" && "$parent_dir" == "${CG_SIMULATE_ENOSPC_DIR}"* ]]; then
    rm -f "$tmp_file" 2>/dev/null || true
    cg_log_error "Fallo temprano: error de escritura en '${target_file}' (sin espacio en dispositivo o cuota agotada)."
    return 28
  fi

  if ! printf '%s' "$content" > "$tmp_file" 2>/dev/null; then
    rm -f "$tmp_file" 2>/dev/null || true
    cg_log_error "Fallo temprano: error de escritura en '${target_file}' (sin espacio en dispositivo o cuota agotada)."
    return 28
  fi

  chmod "$file_mode" "$tmp_file" 2>/dev/null || true
  if ! mv -f "$tmp_file" "$target_file" 2>/dev/null; then
    rm -f "$tmp_file" 2>/dev/null || true
    cg_log_error "Fallo temprano: no se pudo confirmar escritura atómica en '${target_file}'."
    return 28
  fi
  return 0
}

_cg_activity_escape_val() {
  local v="${1:-}"
  v="$(printf '%s' "$v" | tr '\r\n\t' '   ')"
  v="${v//\"/\'}"
  printf '%s' "$v"
}

# ------------------------------------------------------------------------------
# Ciclo de vida de telemetría (start / progress / finish / cancel / read)
# ------------------------------------------------------------------------------
cg_activity_clear_cancel() {
  cg_init_paths
  if cg_is_root; then
    rm -f "${CG_RUN_DIR}/cancel.flag" 2>/dev/null || true
  else
    local udir=""
    udir="$(_cg_activity_resolve_user_cache_dir "${EUID:-$(id -u)}" 2>/dev/null || true)"
    [[ -n "$udir" ]] && rm -f "${udir}/cancel.flag" 2>/dev/null || true
  fi
}

cg_activity_is_cancelled() {
  cg_init_paths
  if [[ -f "${CG_RUN_DIR}/cancel.flag" ]]; then
    return 0
  fi
  local udir=""
  udir="$(_cg_activity_resolve_user_cache_dir "${CG_ACT_CUR_OWNER_UID:-${EUID:-$(id -u)}}" 2>/dev/null || true)"
  if [[ -n "$udir" && -f "${udir}/cancel.flag" ]]; then
    return 0
  fi
  return 1
}

cg_activity_start() {
  local state="${1:-scanning}"
  local scan_type="${2:-path}"
  local total="${3:-0}"
  local owner_uid="${4:-${EUID:-$(id -u)}}"
  local public_scope="${5:-}"
  local private_target="${6:-}"
  local active_pid="${7:-$$}"

  cg_init_paths
  cg_activity_clear_cancel

  [[ -n "$public_scope" ]] || public_scope="$(cg_activity_sanitize_scope "$scan_type" "$private_target")"

  CG_ACT_CUR_STATE="$state"
  CG_ACT_CUR_SCAN_TYPE="$scan_type"
  CG_ACT_CUR_TOTAL="$total"
  CG_ACT_CUR_OWNER_UID="$owner_uid"
  CG_ACT_CUR_PUBLIC_SCOPE="$public_scope"
  CG_ACT_CUR_PRIVATE_TARGET="$private_target"
  CG_ACT_CUR_STARTED_ISO="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  CG_ACT_CUR_STARTED_EPOCH="$(date -u '+%s')"

  cg_activity_progress 0 "$total" "$active_pid"
}

cg_activity_progress() {
  local current="${1:-0}"
  local total="${2:-${CG_ACT_CUR_TOTAL:-0}}"
  local active_pid="${3:-$$}"
  local now_epoch
  now_epoch="$(date -u '+%s')"

  cg_init_paths
  local safe_scope
  safe_scope="$(_cg_activity_escape_val "${CG_ACT_CUR_PUBLIC_SCOPE:-}")"

  local pub_body
  pub_body="$(printf 'CG_ACT_SCHEMA="1"\nCG_ACT_STATE="%s"\nCG_ACT_SCAN_TYPE="%s"\nCG_ACT_CURRENT="%s"\nCG_ACT_TOTAL="%s"\nCG_ACT_PID="%s"\nCG_ACT_OWNER_UID="%s"\nCG_ACT_PUBLIC_SCOPE="%s"\nCG_ACT_STARTED_ISO="%s"\nCG_ACT_STARTED_EPOCH="%s"\nCG_ACT_UPDATED_EPOCH="%s"\n' \
    "${CG_ACT_CUR_STATE:-scanning}" \
    "${CG_ACT_CUR_SCAN_TYPE:-path}" \
    "$current" "$total" "$active_pid" \
    "${CG_ACT_CUR_OWNER_UID:-0}" \
    "$safe_scope" \
    "${CG_ACT_CUR_STARTED_ISO:-$(date -u '+%Y-%m-%dT%H:%M:%SZ')}" \
    "${CG_ACT_CUR_STARTED_EPOCH:-$now_epoch}" \
    "$now_epoch")"

  if cg_is_root; then
    mkdir -p "$CG_RUN_DIR" 2>/dev/null || true
    chmod 0755 "$CG_RUN_DIR" 2>/dev/null || true
    _cg_activity_write_atomic "$CG_ACTIVITY_STATE_FILE" 0644 "$pub_body"
  fi

  # Si hay ruta privada de usuario o ejecución sin root, escribir en ~/.cache (0600)
  local udir=""
  udir="$(_cg_activity_resolve_user_cache_dir "${CG_ACT_CUR_OWNER_UID:-${EUID:-$(id -u)}}" 2>/dev/null || true)"
  if [[ -n "$udir" ]]; then
    mkdir -p "$udir" 2>/dev/null || true
    chmod 0700 "$udir" 2>/dev/null || true
    local safe_priv
    safe_priv="$(_cg_activity_escape_val "${CG_ACT_CUR_PRIVATE_TARGET:-}")"
    local priv_body="${pub_body}CG_ACT_PRIVATE_TARGET=\"${safe_priv}\""$'\n'
    _cg_activity_write_atomic "${udir}/activity.state" 0600 "$priv_body"
  fi
}

cg_activity_record_history() {
  local event_type="${1:-scan}"
  local public_scope="${2:-}"
  local files_scanned="${3:-0}"
  local threats_found="${4:-0}"
  local result_label="${5:-clean}"
  local owner_uid="${6:-${CG_ACT_CUR_OWNER_UID:-0}}"

  cg_init_paths
  local now_iso now_epoch dur=0
  now_iso="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  now_epoch="$(date -u '+%s')"
  if [[ -n "${CG_ACT_CUR_STARTED_EPOCH:-}" && "${CG_ACT_CUR_STARTED_EPOCH}" =~ ^[0-9]+$ ]]; then
    dur=$(( now_epoch - CG_ACT_CUR_STARTED_EPOCH ))
    (( dur < 0 )) && dur=0
  fi

  public_scope="$(printf '%s' "$public_scope" | tr '\t\r\n' '   ')"
  result_label="$(printf '%s' "$result_label" | tr '\t\r\n' '   ')"

  local row
  row="$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$now_iso" "$event_type" "$owner_uid" "${public_scope:-system}" \
    "$files_scanned" "$threats_found" "$dur" "$result_label")"

  if cg_is_root; then
    mkdir -p "$CG_STATE_DIR" "$CG_LOCK_DIR" 2>/dev/null || return 0
    local lock_file="${CG_LOCK_DIR}/clamguard-history.lock"
    (
      flock -x -w 5 9 || exit 0
      if [[ ! -f "$CG_HISTORY_FILE" ]]; then
        printf '%s\n' "$CG_HISTORY_HEADER" > "$CG_HISTORY_FILE"
      fi
      printf '%s\n' "$row" >> "$CG_HISTORY_FILE"
      local tmp_h
      tmp_h="$(mktemp "${CG_STATE_DIR}/.hist.XXXXXX")"
      {
        printf '%s\n' "$CG_HISTORY_HEADER"
        tail -n +2 "$CG_HISTORY_FILE" | tail -n "$CG_HISTORY_MAX_ROWS"
      } > "$tmp_h"
      chmod 0644 "$tmp_h"
      mv -f "$tmp_h" "$CG_HISTORY_FILE"
    ) 9>"$lock_file" 2>/dev/null || true

    case "$event_type" in
      signatures|fangfrisch|incremental|full|system)
        if [[ "$result_label" != "cancelled" && "$result_label" != "auto_cancelled_pause_timeout" ]]; then
          cg_milestone_record "$event_type" "$now_iso" "$now_epoch" "$files_scanned" "$threats_found" "$result_label"
        fi
        ;;
    esac
  else
    local udir=""
    udir="$(_cg_activity_resolve_user_cache_dir "${EUID:-$(id -u)}" 2>/dev/null || true)"
    if [[ -n "$udir" ]]; then
      mkdir -p "$udir" 2>/dev/null || return 0
      chmod 0700 "$udir" 2>/dev/null || true
      local uhist="${udir}/history.tsv"
      if [[ ! -f "$uhist" ]]; then
        printf '%s\n' "$CG_HISTORY_HEADER" > "$uhist"
      fi
      printf '%s\n' "$row" >> "$uhist"
      local tmp_u
      tmp_u="$(mktemp "${udir}/.uhist.XXXXXX")"
      {
        printf '%s\n' "$CG_HISTORY_HEADER"
        tail -n +2 "$uhist" | tail -n "$CG_HISTORY_MAX_ROWS"
      } > "$tmp_u"
      chmod 0600 "$tmp_u"
      mv -f "$tmp_u" "$uhist"
    fi
  fi
}

cg_activity_finish() {
  local scan_type="${1:-${CG_ACT_CUR_SCAN_TYPE:-none}}"
  local public_scope="${2:-${CG_ACT_CUR_PUBLIC_SCOPE:-}}"
  local files_scanned="${3:-0}"
  local threats_found="${4:-0}"
  local result_label="${5:-clean}"
  local owner_uid="${6:-${CG_ACT_CUR_OWNER_UID:-0}}"

  cg_init_paths
  local now_epoch
  now_epoch="$(date -u '+%s')"

  local idle_body
  idle_body="$(printf 'CG_ACT_SCHEMA="1"\nCG_ACT_STATE="idle"\nCG_ACT_SCAN_TYPE="none"\nCG_ACT_CURRENT="0"\nCG_ACT_TOTAL="0"\nCG_ACT_PID="0"\nCG_ACT_OWNER_UID="0"\nCG_ACT_PUBLIC_SCOPE=""\nCG_ACT_STARTED_ISO=""\nCG_ACT_STARTED_EPOCH="0"\nCG_ACT_UPDATED_EPOCH="%s"\n' "$now_epoch")"

  if cg_is_root; then
    _cg_activity_write_atomic "$CG_ACTIVITY_STATE_FILE" 0644 "$idle_body"
  fi

  local udir=""
  udir="$(_cg_activity_resolve_user_cache_dir "$owner_uid" 2>/dev/null || true)"
  if [[ -n "$udir" && -f "${udir}/activity.state" ]]; then
    _cg_activity_write_atomic "${udir}/activity.state" 0600 "${idle_body}CG_ACT_PRIVATE_TARGET=\"\""$'\n'
  fi

  if [[ "$scan_type" != "none" ]]; then
    cg_activity_record_history "$scan_type" "$public_scope" "$files_scanned" "$threats_found" "$result_label" "$owner_uid"
  fi
  cg_activity_clear_cancel
}

_cg_activity_parse_file() {
  local filepath="$1"
  [[ -r "$filepath" ]] || return 1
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
      CG_ACT_STATE|CG_ACT_SCAN_TYPE|CG_ACT_CURRENT|CG_ACT_TOTAL|CG_ACT_PID|CG_ACT_OWNER_UID|CG_ACT_PUBLIC_SCOPE|CG_ACT_STARTED_ISO|CG_ACT_STARTED_EPOCH|CG_ACT_UPDATED_EPOCH|CG_ACT_PRIVATE_TARGET)
        printf -v "$key" '%s' "$val"
        ;;
    esac
  done < "$filepath"
}

cg_activity_read() {
  cg_init_paths
  CG_ACT_STATE="idle"
  CG_ACT_SCAN_TYPE="none"
  CG_ACT_CURRENT="0"
  CG_ACT_TOTAL="0"
  CG_ACT_PID="0"
  CG_ACT_OWNER_UID="0"
  CG_ACT_PUBLIC_SCOPE=""
  CG_ACT_STARTED_ISO=""
  CG_ACT_STARTED_EPOCH="0"
  CG_ACT_UPDATED_EPOCH="0"
  CG_ACT_PRIVATE_TARGET=""

  if [[ -r "$CG_ACTIVITY_STATE_FILE" ]]; then
    _cg_activity_parse_file "$CG_ACTIVITY_STATE_FILE" || true
  fi

  # Autorrecuperación ante PID huérfano si un proceso fue terminado abruptamente
  if [[ "$CG_ACT_STATE" != "idle" && "$CG_ACT_PID" =~ ^[0-9]+$ ]] && (( CG_ACT_PID > 0 )); then
    if ! kill -0 "$CG_ACT_PID" 2>/dev/null; then
      CG_ACT_STATE="idle"
      CG_ACT_SCAN_TYPE="none"
      CG_ACT_CURRENT="0"
      CG_ACT_TOTAL="0"
      CG_ACT_PID="0"
    fi
  fi
}

cg_activity_cancel() {
  local caller_uid="0"
  local is_admin="false"
  local scope="all"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --caller-uid) shift; caller_uid="${1:-0}" ;;
      --admin)      is_admin="true" ;;
      --scope)      shift; scope="${1:-all}" ;;
      *)            shift; continue ;;
    esac
    shift
  done

  cg_activity_read

  # Si no hay actividad global pero el usuario tiene un escaneo local en ~/.cache
  local target_file="$CG_ACTIVITY_STATE_FILE"
  local cancel_flag="${CG_RUN_DIR}/cancel.flag"
  if [[ "$CG_ACT_STATE" == "idle" && "$caller_uid" != "0" ]]; then
    local udir=""
    udir="$(_cg_activity_resolve_user_cache_dir "$caller_uid" 2>/dev/null || true)"
    if [[ -n "$udir" && -r "${udir}/activity.state" ]]; then
      _cg_activity_parse_file "${udir}/activity.state" || true
      target_file="${udir}/activity.state"
      cancel_flag="${udir}/cancel.flag"
    fi
  fi

  if [[ "$CG_ACT_STATE" == "idle" ]]; then
    return 0
  fi

  # Filtro por ámbito cuando lo invoca lib/pause.sh
  case "$scope" in
    usb)
      [[ "$CG_ACT_SCAN_TYPE" == "usb" ]] || return 0
      ;;
    scheduled)
      [[ "$CG_ACT_SCAN_TYPE" == "incremental" || "$CG_ACT_SCAN_TYPE" == "full" ]] || return 0
      ;;
    all|*)
      ;;
  esac

  # Validación Zero-Trust de propiedad UID
  if [[ "$is_admin" != "true" && "$caller_uid" != "0" && "$CG_ACT_OWNER_UID" != "$caller_uid" ]]; then
    cg_log_error "Acceso denegado: el escaneo activo pertenece al UID ${CG_ACT_OWNER_UID} (invocador: ${caller_uid})."
    return 126
  fi

  mkdir -p "$(dirname "$cancel_flag")" 2>/dev/null || true
  printf '%s\n' "$(date -u '+%s')" > "$cancel_flag"

  if [[ "$CG_ACT_PID" =~ ^[0-9]+$ ]] && (( CG_ACT_PID > 0 )) && [[ "$CG_ACT_PID" != "$$" ]]; then
    if command -v pkill >/dev/null 2>&1; then
      pkill -TERM -P "$CG_ACT_PID" 2>/dev/null || true
    fi
    kill -TERM "$CG_ACT_PID" 2>/dev/null || true
  fi

  local now_epoch
  now_epoch="$(date -u '+%s')"
  local idle_body
  idle_body="$(printf 'CG_ACT_SCHEMA="1"\nCG_ACT_STATE="idle"\nCG_ACT_SCAN_TYPE="none"\nCG_ACT_CURRENT="0"\nCG_ACT_TOTAL="0"\nCG_ACT_PID="0"\nCG_ACT_OWNER_UID="0"\nCG_ACT_PUBLIC_SCOPE=""\nCG_ACT_STARTED_ISO=""\nCG_ACT_STARTED_EPOCH="0"\nCG_ACT_UPDATED_EPOCH="%s"\n' "$now_epoch")"
  if [[ "$target_file" == "$CG_ACTIVITY_STATE_FILE" ]]; then
    _cg_activity_write_atomic "$target_file" 0644 "$idle_body"
  else
    _cg_activity_write_atomic "$target_file" 0600 "$idle_body"
  fi

  cg_activity_record_history "$CG_ACT_SCAN_TYPE" "$CG_ACT_PUBLIC_SCOPE" "$CG_ACT_CURRENT" "0" "cancelled" "$CG_ACT_OWNER_UID"
  cg_log_warn "Actividad '${CG_ACT_SCAN_TYPE}' cancelada limpiamente."
  return 0
}

cg_history_list() {
  local limit="50"
  local show_threats="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --threats) show_threats="true" ;;
      --limit) shift; limit="${1:-50}" ;;
      --limit=*) limit="${1#*=}" ;;
      *)
        cg_log_error "Opción no reconocida para 'history': $1"
        return 1
        ;;
    esac
    shift
  done
  if [[ "$show_threats" == "true" ]]; then
    cg_threats_list --limit "$limit"
    return $?
  fi
  [[ "$limit" =~ ^[0-9]+$ && "$limit" -gt 0 ]] || limit="50"

  cg_init_paths
  if [[ ! -r "$CG_HISTORY_FILE" ]]; then
    cg_log_info "Sin eventos registrados en el historial (${CG_HISTORY_FILE})."
    return 0
  fi

  printf '%-20s %-12s %-5s %-18s %-7s %-7s %-6s %s\n' \
    "TIMESTAMP_UTC" "EVENTO" "UID" "AMBITO" "ARCH." "AMEN." "DUR(s)" "RESULTADO"
  printf '%-20s %-12s %-5s %-18s %-7s %-7s %-6s %s\n' \
    "--------------------" "------------" "-----" "------------------" "-------" "-------" "------" "---------"

  tail -n +2 "$CG_HISTORY_FILE" | tail -n "$limit" | while IFS=$'\t' read -r ts ev uid scope files threats dur res; do
    [[ -n "$ts" ]] || continue
    printf '%-20s %-12s %-5s %-18s %-7s %-7s %-6s %s\n' \
      "$ts" "$ev" "$uid" "${scope:0:18}" "$files" "$threats" "$dur" "$res"
  done
}

# ------------------------------------------------------------------------------
# Hitos Operativos Persistentes (ADR-016: /var/lib/clamguard/milestones.tsv)
# Fuera del anillo de 50 filas de history.tsv, con fallback automático sin escritura
# ------------------------------------------------------------------------------
cg_milestone_record() {
  local key="${1:-}"
  local ts_iso="${2:-}"
  local epoch="${3:-0}"
  local files_scanned="${4:-0}"
  local threats_found="${5:-0}"
  local result_label="${6:-ok}"

  case "$key" in
    signatures|fangfrisch|incremental|full|system) ;;
    *) return 0 ;;
  esac

  cg_is_root || return 0
  cg_init_paths

  [[ -n "$ts_iso" ]] || ts_iso="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  [[ "$epoch" =~ ^[0-9]+$ && "$epoch" -gt 0 ]] || epoch="$(date -u '+%s')"
  [[ "$files_scanned" =~ ^[0-9]+$ ]] || files_scanned="0"
  [[ "$threats_found" =~ ^[0-9]+$ ]] || threats_found="0"
  result_label="$(printf '%s' "$result_label" | tr '\t\r\n' '   ')"
  [[ -n "$result_label" ]] || result_label="ok"

  mkdir -p "$CG_STATE_DIR" "$CG_LOCK_DIR" 2>/dev/null || return 0
  local lock_file="${CG_LOCK_DIR}/clamguard-milestones.lock"
  (
    flock -x -w 5 9 || exit 0
    local tmp_m=""
    tmp_m="$(mktemp "${CG_STATE_DIR}/.ms.XXXXXX" 2>/dev/null)" || exit 0
    awk -F'\t' -v OFS='\t' \
      -v hdr="$CG_MILESTONES_HEADER" \
      -v k="$key" -v ts="$ts_iso" -v ep="$epoch" -v fs="$files_scanned" -v th="$threats_found" -v res="$result_label" '
      BEGIN {
        order[1]="signatures"; order[2]="fangfrisch"; order[3]="incremental"; order[4]="full"; order[5]="system";
      }
      NR > 1 && $1 != "" {
        row[$1] = $0
      }
      END {
        row[k] = k OFS ts OFS ep OFS fs OFS th OFS res
        print hdr
        for (i = 1; i <= 5; i++) {
          ck = order[i]
          if (ck in row) print row[ck]
        }
      }
    ' "${CG_MILESTONES_FILE}" > "$tmp_m" 2>/dev/null || {
      printf '%s\n%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$CG_MILESTONES_HEADER" "$key" "$ts_iso" "$epoch" "$files_scanned" "$threats_found" "$result_label" > "$tmp_m"
    }
    chmod 0644 "$tmp_m" 2>/dev/null || true
    mv -f "$tmp_m" "$CG_MILESTONES_FILE" 2>/dev/null || rm -f "$tmp_m" 2>/dev/null || true
  ) 9>"$lock_file" 2>/dev/null || true
}

_cg_milestone_set_vars() {
  local upper="$1" ts="$2" ep="$3" files="$4" threats="$5" res="$6"
  printf -v "CG_MS_${upper}_TS" '%s' "$ts"
  printf -v "CG_MS_${upper}_EPOCH" '%s' "$ep"
  printf -v "CG_MS_${upper}_FILES" '%s' "$files"
  printf -v "CG_MS_${upper}_THREATS" '%s' "$threats"
  printf -v "CG_MS_${upper}_RESULT" '%s' "$res"
}

cg_milestones_query() {
  cg_init_paths
  local now_epoch
  now_epoch="$(date -u '+%s')"

  local u
  for u in SIGNATURES FANGFRISCH INCREMENTAL FULL SYSTEM; do
    _cg_milestone_set_vars "$u" "never" "0" "0" "0" "never"
    printf -v "CG_MS_${u}_AGE_MIN" '%s' "-1"
  done

  # Paso A: Leer milestones.tsv persistido
  if [[ -r "$CG_MILESTONES_FILE" && ! -L "$CG_MILESTONES_FILE" ]]; then
    local k ts ep files threats res
    while IFS=$'\t' read -r k ts ep files threats res; do
      [[ -n "$k" && "$k" != "KEY" ]] || continue
      [[ "$ep" =~ ^[0-9]+$ ]] || ep=0
      [[ "$files" =~ ^[0-9]+$ ]] || files=0
      [[ "$threats" =~ ^[0-9]+$ ]] || threats=0
      case "$k" in
        signatures)  _cg_milestone_set_vars "SIGNATURES"  "$ts" "$ep" "$files" "$threats" "$res" ;;
        fangfrisch)  _cg_milestone_set_vars "FANGFRISCH"  "$ts" "$ep" "$files" "$threats" "$res" ;;
        incremental) _cg_milestone_set_vars "INCREMENTAL" "$ts" "$ep" "$files" "$threats" "$res" ;;
        full)        _cg_milestone_set_vars "FULL"        "$ts" "$ep" "$files" "$threats" "$res" ;;
        system)      _cg_milestone_set_vars "SYSTEM"      "$ts" "$ep" "$files" "$threats" "$res" ;;
      esac
    done < "$CG_MILESTONES_FILE"
  fi

  # Paso B.1: Fallback automático sin escritura desde history.tsv para claves ausentes
  if [[ -r "$CG_HISTORY_FILE" && ! -L "$CG_HISTORY_FILE" ]]; then
    local h_ts h_ev h_uid h_scope h_files h_threats h_dur h_res h_ep
    local fb_sig_ts="" fb_sig_files=0 fb_sig_th=0 fb_sig_res=""
    local fb_ff_ts="" fb_ff_files=0 fb_ff_th=0 fb_ff_res=""
    local fb_inc_ts="" fb_inc_files=0 fb_inc_th=0 fb_inc_res=""
    local fb_full_ts="" fb_full_files=0 fb_full_th=0 fb_full_res=""
    local fb_sys_ts="" fb_sys_files=0 fb_sys_th=0 fb_sys_res=""

    while IFS=$'\t' read -r h_ts h_ev h_uid h_scope h_files h_threats h_dur h_res; do
      [[ -n "$h_ts" && "$h_ts" != "TIMESTAMP_ISO" ]] || continue
      [[ "$h_res" == "cancelled" || "$h_res" == "auto_cancelled_pause_timeout" ]] && continue
      [[ "$h_files" =~ ^[0-9]+$ ]] || h_files=0
      [[ "$h_threats" =~ ^[0-9]+$ ]] || h_threats=0
      case "$h_ev" in
        signatures)  fb_sig_ts="$h_ts";  fb_sig_files="$h_files";  fb_sig_th="$h_threats";  fb_sig_res="$h_res" ;;
        fangfrisch)  fb_ff_ts="$h_ts";   fb_ff_files="$h_files";   fb_ff_th="$h_threats";   fb_ff_res="$h_res" ;;
        incremental) fb_inc_ts="$h_ts";  fb_inc_files="$h_files";  fb_inc_th="$h_threats";  fb_inc_res="$h_res" ;;
        full)        fb_full_ts="$h_ts"; fb_full_files="$h_files"; fb_full_th="$h_threats"; fb_full_res="$h_res" ;;
        system)      fb_sys_ts="$h_ts";  fb_sys_files="$h_files";  fb_sys_th="$h_threats";  fb_sys_res="$h_res" ;;
      esac
    done < "$CG_HISTORY_FILE"

    if [[ "$CG_MS_SIGNATURES_TS" == "never" && -n "$fb_sig_ts" ]]; then
      h_ep="$(date -u -d "$fb_sig_ts" '+%s' 2>/dev/null || echo 0)"
      if [[ "$h_ep" =~ ^[0-9]+$ ]] && (( h_ep > 0 )); then
        _cg_milestone_set_vars "SIGNATURES" "$fb_sig_ts" "$h_ep" "$fb_sig_files" "$fb_sig_th" "$fb_sig_res"
      fi
    fi
    if [[ "$CG_MS_FANGFRISCH_TS" == "never" && -n "$fb_ff_ts" ]]; then
      h_ep="$(date -u -d "$fb_ff_ts" '+%s' 2>/dev/null || echo 0)"
      if [[ "$h_ep" =~ ^[0-9]+$ ]] && (( h_ep > 0 )); then
        _cg_milestone_set_vars "FANGFRISCH" "$fb_ff_ts" "$h_ep" "$fb_ff_files" "$fb_ff_th" "$fb_ff_res"
      fi
    fi
    if [[ "$CG_MS_INCREMENTAL_TS" == "never" && -n "$fb_inc_ts" ]]; then
      h_ep="$(date -u -d "$fb_inc_ts" '+%s' 2>/dev/null || echo 0)"
      if [[ "$h_ep" =~ ^[0-9]+$ ]] && (( h_ep > 0 )); then
        _cg_milestone_set_vars "INCREMENTAL" "$fb_inc_ts" "$h_ep" "$fb_inc_files" "$fb_inc_th" "$fb_inc_res"
      fi
    fi
    if [[ "$CG_MS_FULL_TS" == "never" && -n "$fb_full_ts" ]]; then
      h_ep="$(date -u -d "$fb_full_ts" '+%s' 2>/dev/null || echo 0)"
      if [[ "$h_ep" =~ ^[0-9]+$ ]] && (( h_ep > 0 )); then
        _cg_milestone_set_vars "FULL" "$fb_full_ts" "$h_ep" "$fb_full_files" "$fb_full_th" "$fb_full_res"
      fi
    fi
    if [[ "$CG_MS_SYSTEM_TS" == "never" && -n "$fb_sys_ts" ]]; then
      h_ep="$(date -u -d "$fb_sys_ts" '+%s' 2>/dev/null || echo 0)"
      if [[ "$h_ep" =~ ^[0-9]+$ ]] && (( h_ep > 0 )); then
        _cg_milestone_set_vars "SYSTEM" "$fb_sys_ts" "$h_ep" "$fb_sys_files" "$fb_sys_th" "$fb_sys_res"
      fi
    fi
  fi

  # Paso B.2: Fallbacks adicionales en disco (last_incremental.ts, last_scan.ts, bases ClamAV/Fangfrisch)
  local ls_raw="" ls_ts="" ls_ep=0
  if [[ -r "${CG_STATE_DIR}/last_scan.ts" && ! -L "${CG_STATE_DIR}/last_scan.ts" ]]; then
    IFS= read -r ls_raw < "${CG_STATE_DIR}/last_scan.ts" || true
    ls_raw="${ls_raw%$'\r'}"
    ls_ts="${ls_raw%% *}"
  fi

  if [[ "$CG_MS_INCREMENTAL_TS" == "never" ]]; then
    local inc_ts="" inc_ep=0
    if [[ -r "${CG_STATE_DIR}/last_incremental.ts" && ! -L "${CG_STATE_DIR}/last_incremental.ts" ]]; then
      IFS= read -r inc_ts < "${CG_STATE_DIR}/last_incremental.ts" || true
      inc_ts="${inc_ts%$'\r'}"
      inc_ep="$(date -u -d "$inc_ts" '+%s' 2>/dev/null || stat -c '%Y' "${CG_STATE_DIR}/last_incremental.ts" 2>/dev/null || echo 0)"
      if [[ "$inc_ep" =~ ^[0-9]+$ ]] && (( inc_ep > 0 )); then
        [[ -n "$inc_ts" ]] || inc_ts="$(date -u -d "@${inc_ep}" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo "unknown")"
        _cg_milestone_set_vars "INCREMENTAL" "$inc_ts" "$inc_ep" "0" "0" "clean"
      fi
    elif [[ "$ls_raw" == *"(incremental)" && -n "$ls_ts" ]]; then
      ls_ep="$(date -u -d "$ls_ts" '+%s' 2>/dev/null || echo 0)"
      if [[ "$ls_ep" =~ ^[0-9]+$ ]] && (( ls_ep > 0 )); then
        _cg_milestone_set_vars "INCREMENTAL" "$ls_ts" "$ls_ep" "0" "0" "clean"
      fi
    fi
  fi

  if [[ "$CG_MS_FULL_TS" == "never" && "$ls_raw" == *"(full)" && -n "$ls_ts" ]]; then
    ls_ep="$(date -u -d "$ls_ts" '+%s' 2>/dev/null || echo 0)"
    if [[ "$ls_ep" =~ ^[0-9]+$ ]] && (( ls_ep > 0 )); then
      _cg_milestone_set_vars "FULL" "$ls_ts" "$ls_ep" "0" "0" "clean"
    fi
  fi

  if [[ "$CG_MS_SYSTEM_TS" == "never" && "$ls_raw" == *"(system)" && -n "$ls_ts" ]]; then
    ls_ep="$(date -u -d "$ls_ts" '+%s' 2>/dev/null || echo 0)"
    if [[ "$ls_ep" =~ ^[0-9]+$ ]] && (( ls_ep > 0 )); then
      _cg_milestone_set_vars "SYSTEM" "$ls_ts" "$ls_ep" "0" "0" "clean"
    fi
  fi

  if [[ "$CG_MS_SIGNATURES_TS" == "never" && -d "$CG_VAR_CLAMAV_DIR" && -r "$CG_VAR_CLAMAV_DIR" ]]; then
    local f mtime newest_sig=0
    shopt -s nullglob
    for f in "${CG_VAR_CLAMAV_DIR}"/*.cvd "${CG_VAR_CLAMAV_DIR}"/*.cld; do
      [[ -f "$f" ]] || continue
      mtime="$(stat -c '%Y' "$f" 2>/dev/null || echo 0)"
      if [[ "$mtime" =~ ^[0-9]+$ ]] && (( mtime > newest_sig )); then
        newest_sig="$mtime"
      fi
    done
    shopt -u nullglob
    if (( newest_sig > 0 )); then
      local sig_iso
      sig_iso="$(date -u -d "@${newest_sig}" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo "unknown")"
      _cg_milestone_set_vars "SIGNATURES" "$sig_iso" "$newest_sig" "0" "0" "updated"
    fi
  fi

  if [[ "$CG_MS_FANGFRISCH_TS" == "never" ]]; then
    local ff_ep=0 mtime f
    if [[ -f "${CG_VAR_FANGFRISCH_DIR}/db.sqlite" ]]; then
      mtime="$(stat -c '%Y' "${CG_VAR_FANGFRISCH_DIR}/db.sqlite" 2>/dev/null || echo 0)"
      if [[ "$mtime" =~ ^[0-9]+$ ]] && (( mtime > ff_ep )); then
        ff_ep="$mtime"
      fi
    fi
    if [[ -d "$CG_VAR_CLAMAV_DIR" && -r "$CG_VAR_CLAMAV_DIR" ]]; then
      shopt -s nullglob
      for f in \
        "${CG_VAR_CLAMAV_DIR}"/*.ndb "${CG_VAR_CLAMAV_DIR}"/*.ldb \
        "${CG_VAR_CLAMAV_DIR}"/*.hdb "${CG_VAR_CLAMAV_DIR}"/*.msb \
        "${CG_VAR_CLAMAV_DIR}"/*.cdb "${CG_VAR_CLAMAV_DIR}"/*.hsb; do
        [[ -f "$f" ]] || continue
        mtime="$(stat -c '%Y' "$f" 2>/dev/null || echo 0)"
        if [[ "$mtime" =~ ^[0-9]+$ ]] && (( mtime > ff_ep )); then
          ff_ep="$mtime"
        fi
      done
      shopt -u nullglob
    fi
    if (( ff_ep > 0 )); then
      local ff_iso
      ff_iso="$(date -u -d "@${ff_ep}" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo "unknown")"
      _cg_milestone_set_vars "FANGFRISCH" "$ff_iso" "$ff_ep" "0" "0" "updated"
    fi
  fi

  # Calcular age_minutes para cada clave con epoch válido
  local ep_var age_m
  for u in SIGNATURES FANGFRISCH INCREMENTAL FULL SYSTEM; do
    ep_var="CG_MS_${u}_EPOCH"
    if [[ "${!ep_var}" =~ ^[0-9]+$ ]] && (( ${!ep_var} > 0 )); then
      age_m=$(( (now_epoch - ${!ep_var}) / 60 ))
      if (( age_m < 0 )); then
        age_m=0
      fi
      printf -v "CG_MS_${u}_AGE_MIN" '%s' "$age_m"
    fi
  done
}

# ------------------------------------------------------------------------------
# Libro Mayor Forense Inmune de Amenazas (ADR-017 / Fase 21: threats.tsv)
# Fuera del anillo de 50 filas de history.tsv, con privacidad DAC (0644) y sync
# ------------------------------------------------------------------------------
_cg_threats_new_id() {
  local ts hex
  ts="$(date -u '+%Y%m%d%H%M%S')"
  hex="$(od -An -N3 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' || true)"
  if [[ ! "$hex" =~ ^[a-f0-9]{6}$ ]]; then
    hex="$(printf '%06x' "$(( (RANDOM << 8) ^ RANDOM ^ $$ ))")"
    hex="${hex:0:6}"
  fi
  printf 'T-%s-%s\n' "$ts" "$hex"
}

cg_threats_record() {
  local scan_type="${1:-scan}"
  local owner_uid="${2:-0}"
  local scope_in="${3:-system}"
  local threat_name="${4:-Unknown-Threat}"
  local sha256="${5:-unknown}"
  local action_taken="${6:-alert_only}"
  local qid="${7:-}"

  cg_init_paths
  local inc_id now_iso pub_scope safe_threat safe_action safe_sha safe_qid
  inc_id="$(_cg_threats_new_id)"
  now_iso="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

  # Garantizar privacidad DAC: nunca persistir rutas privadas crudas en threats.tsv (0644)
  if [[ "$scope_in" == /home/*/* || "$scope_in" == "${CG_ROOT_PREFIX%/}/home/"*/* ]]; then
    pub_scope="$(cg_activity_sanitize_scope "path" "$scope_in")"
  else
    pub_scope="$scope_in"
  fi
  pub_scope="$(cg_sanitize_display_text "${pub_scope:-system}")"
  safe_threat="$(cg_sanitize_display_text "${threat_name:-Unknown-Threat}")"
  safe_action="$(cg_sanitize_display_text "${action_taken:-alert_only}")"
  safe_sha="$(cg_sanitize_display_text "${sha256:-unknown}")"
  safe_qid="$(cg_sanitize_display_text "${qid:-}")"
  [[ "$owner_uid" =~ ^[0-9]+$ ]] || owner_uid="0"

  local row
  row="$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$inc_id" "$now_iso" "$scan_type" "$owner_uid" "$pub_scope" \
    "$safe_threat" "$safe_sha" "$safe_action" "$safe_qid")"

  if cg_is_root; then
    mkdir -p "$CG_STATE_DIR" "$CG_LOCK_DIR" 2>/dev/null || return 0
    local lock_file="${CG_LOCK_DIR}/clamguard-threats.lock"
    (
      flock -x -w 5 9 || exit 0
      if [[ ! -f "$CG_THREATS_LEDGER_FILE" ]]; then
        printf '%s\n' "$CG_THREATS_HEADER" > "$CG_THREATS_LEDGER_FILE"
        chmod 0644 "$CG_THREATS_LEDGER_FILE" 2>/dev/null || true
      fi
      printf '%s\n' "$row" >> "$CG_THREATS_LEDGER_FILE"
      local row_cnt
      row_cnt="$(wc -l < "$CG_THREATS_LEDGER_FILE" 2>/dev/null | tr -d ' ' || echo 0)"
      if [[ "$row_cnt" =~ ^[0-9]+$ ]] && (( row_cnt > CG_THREATS_MAX_ROWS + 1 )); then
        local tmp_t=""
        if tmp_t="$(mktemp "${CG_STATE_DIR}/.threats.XXXXXX" 2>/dev/null)"; then
          {
            printf '%s\n' "$CG_THREATS_HEADER"
            tail -n +2 "$CG_THREATS_LEDGER_FILE" | tail -n "$CG_THREATS_MAX_ROWS"
          } > "$tmp_t"
          chmod 0644 "$tmp_t" 2>/dev/null || true
          cg_fsync_file "$tmp_t"
          mv -f "$tmp_t" "$CG_THREATS_LEDGER_FILE" 2>/dev/null || rm -f "$tmp_t" 2>/dev/null || true
        fi
      fi
      cg_fsync_file "$CG_THREATS_LEDGER_FILE"
    ) 9>"$lock_file" 2>/dev/null || true
  else
    local udir=""
    udir="$(_cg_activity_resolve_user_cache_dir "${EUID:-$(id -u)}" 2>/dev/null || true)"
    if [[ -n "$udir" ]]; then
      mkdir -p "$udir" 2>/dev/null || return 0
      chmod 0700 "$udir" 2>/dev/null || true
      local uth="${udir}/threats.tsv"
      if [[ ! -f "$uth" ]]; then
        printf '%s\n' "$CG_THREATS_HEADER" > "$uth"
        chmod 0600 "$uth" 2>/dev/null || true
      fi
      printf '%s\n' "$row" >> "$uth"
      cg_fsync_file "$uth"
    fi
  fi
}

cg_threats_query_summary() {
  cg_init_paths
  CG_THREATS_TOTAL_COUNT=0
  CG_THREATS_LAST_ISO="never"
  CG_THREATS_LAST_THREAT=""
  CG_THREATS_LAST_ACTION=""

  if [[ -r "$CG_THREATS_LEDGER_FILE" && ! -L "$CG_THREATS_LEDGER_FILE" ]]; then
    local total=0 last_line=""
    total="$(awk 'NR > 1 && NF > 0 { c++ } END { print c+0 }' "$CG_THREATS_LEDGER_FILE" 2>/dev/null || echo 0)"
    CG_THREATS_TOTAL_COUNT="${total:-0}"
    if (( CG_THREATS_TOTAL_COUNT > 0 )); then
      last_line="$(awk 'NR > 1 && NF > 0 { last = $0 } END { print last }' "$CG_THREATS_LEDGER_FILE" 2>/dev/null || true)"
      if [[ -n "$last_line" ]]; then
        local _id _ts _st _uid _sc _th _sh _ac _qd
        IFS=$'\t' read -r _id _ts _st _uid _sc _th _sh _ac _qd <<< "$last_line"
        CG_THREATS_LAST_ISO="${_ts:-never}"
        CG_THREATS_LAST_THREAT="${_th:-}"
        CG_THREATS_LAST_ACTION="${_ac:-}"
      fi
    fi
  fi
}

cg_threats_list() {
  local limit="50"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --limit) shift; limit="${1:-50}" ;;
      --limit=*) limit="${1#*=}" ;;
      *)
        cg_log_error "Opción no reconocida para 'history --threats': $1"
        return 1
        ;;
    esac
    shift
  done
  [[ "$limit" =~ ^[0-9]+$ && "$limit" -gt 0 ]] || limit="50"

  cg_init_paths
  if [[ ! -r "$CG_THREATS_LEDGER_FILE" ]]; then
    cg_log_info "Sin incidentes de amenazas registrados en el libro mayor (${CG_THREATS_LEDGER_FILE})."
    return 0
  fi

  printf '%-25s %-20s %-11s %-5s %-18s %-22s %-16s %s\n' \
    "INCIDENT_ID" "TIMESTAMP_UTC" "TIPO" "UID" "AMBITO" "AMENAZA" "ACCION" "QID"
  printf '%-25s %-20s %-11s %-5s %-18s %-22s %-16s %s\n' \
    "-------------------------" "--------------------" "-----------" "-----" "------------------" "----------------------" "----------------" "---"

  tail -n +2 "$CG_THREATS_LEDGER_FILE" | tail -n "$limit" | while IFS=$'\t' read -r iid ts st uid scope th sha act qid; do
    [[ -n "$iid" ]] || continue
    printf '%-25s %-20s %-11s %-5s %-18s %-22s %-16s %s\n' \
      "$iid" "$ts" "${st:0:11}" "$uid" "${scope:0:18}" "${th:0:22}" "${act:0:16}" "${qid:--}"
  done
}

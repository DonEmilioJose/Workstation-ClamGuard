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
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --limit) shift; limit="${1:-50}" ;;
      --limit=*) limit="${1#*=}" ;;
      *)
        cg_log_error "Opción no reconocida para 'history': $1"
        return 1
        ;;
    esac
    shift
  done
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

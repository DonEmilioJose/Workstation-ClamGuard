#!/usr/bin/env bash
# ==============================================================================
# lib/quarantine.sh — Motor Transaccional de Cuarentena TSV v1 (12 columnas)
# ADR-004, ADR-005, ADR-006 | Contrato: .dev_cache/tool_registry.md (Sección 4)
# ==============================================================================

[[ -n "${_CG_QUARANTINE_LOADED:-}" ]] && return 0
readonly _CG_QUARANTINE_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi

readonly CG_MANIFEST_HEADER=$'QID\tTIMESTAMP_ISO\tOWNER_UID\tOWNER_USER\tORIGIN_TYPE\tTHREAT_NAME\tSHA256\tSIZE_BYTES\tORIG_MODE\tORIG_PATH_B64\tSTORED_FILENAME\tSTATUS'

# ------------------------------------------------------------------------------
# Helpers de validación, Base64 exacto y generación de QID
# ------------------------------------------------------------------------------
cg_quarantine_validate_qid() {
  local qid="${1:-}"
  [[ "$qid" =~ ^Q-[0-9]{14}-[a-f0-9]{6,12}$ ]]
}

cg_b64_encode() {
  printf '%s' "${1:-}" | base64 -w0
}

cg_b64_decode_to_var() {
  local out_var="${1:-}"
  local b64_str="${2:-}"
  local decoded=""
  IFS= read -r -d '' decoded < <(printf '%s' "$b64_str" | base64 -d 2>/dev/null; printf '\0') || true
  printf -v "$out_var" '%s' "$decoded"
}

cg_quarantine_generate_qid() {
  local ts hex
  ts="$(date -u '+%Y%m%d%H%M%S')"
  hex="$(od -An -N3 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' || true)"
  if [[ ! "$hex" =~ ^[a-f0-9]{6}$ ]]; then
    hex="$(printf '%06x' "$(( (RANDOM << 8) ^ RANDOM ^ $$ ))")"
    hex="${hex:0:6}"
  fi
  printf 'Q-%s-%s\n' "$ts" "$hex"
}

cg_quarantine_sanitize_field() {
  cg_sanitize_display_text "${1:-}"
}

cg_quarantine_init() {
  cg_init_paths
  mkdir -p "$CG_QUARANTINE_DIR" "${CG_QUARANTINE_DIR}/blobs" "$CG_LOCK_DIR"
  chmod 0700 "$CG_QUARANTINE_DIR" "${CG_QUARANTINE_DIR}/blobs"

  if [[ ! -f "$CG_MANIFEST_PATH" ]]; then
    printf '%s\n' "$CG_MANIFEST_HEADER" > "$CG_MANIFEST_PATH"
    chmod 0600 "$CG_MANIFEST_PATH"
  fi
}

_cg_manifest_update_status_unlocked() {
  local target_qid="$1"
  local new_status="$2"
  local tmp_file
  tmp_file="$(mktemp "${CG_QUARANTINE_DIR}/.manifest.XXXXXX")"

  awk -F'\t' -v OFS='\t' -v qid="$target_qid" -v st="$new_status" '
    NR == 1 { print; next }
    $1 == qid { $12 = st }
    { print }
  ' "$CG_MANIFEST_PATH" > "$tmp_file"

  chmod 0600 "$tmp_file"
  cg_fsync_file "$tmp_file"
  mv -f "$tmp_file" "$CG_MANIFEST_PATH"
  cg_fsync_file "$CG_MANIFEST_PATH"
}

# ------------------------------------------------------------------------------
# Política DB-Safe en /home y Guarda de Capacidad/Inodos (ADR-017 / Fase 21)
# ------------------------------------------------------------------------------
cg_is_protected_home_database() {
  local filepath="${1:-}"
  [[ -n "$filepath" && -f "$filepath" && ! -L "$filepath" ]] || return 1

  local logical
  logical="$(cg_path_to_logical "$filepath")"
  [[ "$logical" == /home/* ]] || return 1

  # 1. Magic binario (SQLite 3, SQLite WAL, DuckDB)
  local hex16=""
  hex16="$(od -An -tx1 -N16 -- "$filepath" 2>/dev/null | tr -d ' \n\r\t' || true)"
  if [[ "$hex16" == "53514c69746520666f726d6174203300"* ]]; then
    return 0
  fi
  if [[ "$hex16" == "377f0682"* || "$hex16" == "377f0683"* ]]; then
    return 0
  fi
  if (( ${#hex16} >= 24 )) && [[ "${hex16:16:8}" == "4455434b" ]]; then
    return 0
  fi

  # 2. Extensiones canónicas y estructura de cluster (LevelDB / PostgreSQL)
  local base low_base parent_dir grand_dir
  base="$(basename -- "$filepath")"
  low_base="${base,,}"
  case "$low_base" in
    *.sqlite|*.sqlite3|*.sqlite-wal|*.sqlite-shm|*.sqlite-journal|*.db|*.db3|*.db-wal|*.db-shm|*.duckdb|*.duckdb.wal|*.ibd|*.frm|*.myd|*.myi)
      return 0
      ;;
  esac

  parent_dir="$(dirname -- "$filepath")"
  grand_dir="$(dirname -- "$parent_dir")"
  if [[ "$low_base" == *.ldb && -f "${parent_dir}/CURRENT" ]]; then
    return 0
  fi
  if [[ -f "${parent_dir}/PG_VERSION" || -f "${grand_dir}/PG_VERSION" ]]; then
    return 0
  fi

  # 3. Descriptor abierto por motor de BD activo (o override determinista en sandbox)
  local abs_path=""
  abs_path="$(cd -- "$parent_dir" 2>/dev/null && printf '%s/%s' "$(pwd -P)" "$base" || printf '%s' "$filepath")"
  if [[ -n "${CG_TEST_DB_OPEN_FILES:-}" ]]; then
    local _item
    while IFS= read -r _item; do
      [[ -n "$_item" ]] || continue
      if [[ "$_item" == "$filepath" || "$_item" == "$abs_path" || "$_item" == "$logical" ]]; then
        return 0
      fi
    done < <(printf '%s\n' "$CG_TEST_DB_OPEN_FILES" | tr '|' '\n')
  fi

  local proc_root="${CG_TEST_PROC_DIR:-/proc}"
  local pdir comm fd_link target_fd
  shopt -s nullglob
  for pdir in "${proc_root}"/[0-9]*; do
    [[ -r "${pdir}/comm" && -d "${pdir}/fd" ]] || continue
    IFS= read -r comm < "${pdir}/comm" 2>/dev/null || continue
    case "$comm" in
      postgres|mariadbd|mysqld|mongod|redis-server|duckdb|sqlite3)
        for fd_link in "${pdir}/fd"/*; do
          target_fd="$(readlink -- "$fd_link" 2>/dev/null || true)"
          if [[ "$target_fd" == "$abs_path" || "$target_fd" == "$filepath" ]]; then
            shopt -u nullglob
            return 0
          fi
        done
        ;;
    esac
  done
  shopt -u nullglob

  return 1
}

cg_quarantine_check_capacity() {
  local needed_bytes="${1:-0}"
  local src_path="${2:-}"
  cg_init_paths
  mkdir -p "$CG_QUARANTINE_DIR" 2>/dev/null || return 28

  local min_mb="${CG_QUARANTINE_MIN_FREE_MB:-64}"
  [[ "$min_mb" =~ ^[0-9]+$ ]] || min_mb=64
  local min_inodes=16

  local avail_kb="" avail_inodes=""
  if [[ -n "${CG_SIMULATE_QUARANTINE_AVAIL_KB:-}" ]]; then
    avail_kb="$CG_SIMULATE_QUARANTINE_AVAIL_KB"
  elif command -v df >/dev/null 2>&1; then
    avail_kb="$(df -Pk "$CG_QUARANTINE_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || true)"
  fi

  if [[ -n "${CG_SIMULATE_QUARANTINE_AVAIL_INODES:-}" ]]; then
    avail_inodes="$CG_SIMULATE_QUARANTINE_AVAIL_INODES"
  elif command -v df >/dev/null 2>&1; then
    avail_inodes="$(df -Pi "$CG_QUARANTINE_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || true)"
  fi

  if [[ "$avail_inodes" =~ ^[0-9]+$ ]] && (( avail_inodes < min_inodes )); then
    cg_log_error "Capacidad insuficiente (ENOSPC): inodos libres (${avail_inodes}) por debajo del mínimo (${min_inodes}) en '${CG_QUARANTINE_DIR}'."
    return 28
  fi

  local req_kb=$(( min_mb * 1024 ))
  local same_dev="false"
  if [[ -n "$src_path" && -e "$src_path" ]]; then
    local src_dev dst_dev
    src_dev="$(stat -c '%d' -- "$src_path" 2>/dev/null || echo 1)"
    dst_dev="$(stat -c '%d' -- "$CG_QUARANTINE_DIR" 2>/dev/null || echo 2)"
    [[ "$src_dev" == "$dst_dev" ]] && same_dev="true"
  fi
  if [[ "$same_dev" != "true" && "$needed_bytes" =~ ^[0-9]+$ ]] && (( needed_bytes > 0 )); then
    req_kb=$(( req_kb + (needed_bytes + 1023) / 1024 ))
  fi

  if [[ "$avail_kb" =~ ^[0-9]+$ ]] && (( avail_kb < req_kb )); then
    cg_log_error "Capacidad insuficiente (ENOSPC): disponibles ${avail_kb} KiB < requeridos ${req_kb} KiB en '${CG_QUARANTINE_DIR}'."
    return 28
  fi
  return 0
}

# ------------------------------------------------------------------------------
# 1. Aislamiento transaccional (isolate)
# Uso: cg_quarantine_isolate [--print-qid] <filepath> [threat_name] [origin_type]
# ------------------------------------------------------------------------------
cg_quarantine_isolate() {
  local print_qid_only="false"
  local orig_path_override=""
  local orig_uid_override=""
  local orig_user_override=""
  local orig_mode_override=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --print-qid)
        print_qid_only="true"
        shift
        ;;
      --orig-path)
        orig_path_override="${2:-}"
        shift 2
        ;;
      --orig-uid)
        orig_uid_override="${2:-}"
        shift 2
        ;;
      --orig-user)
        orig_user_override="${2:-}"
        shift 2
        ;;
      --orig-mode)
        orig_mode_override="${2:-}"
        shift 2
        ;;
      --)
        shift
        break
        ;;
      *)
        break
        ;;
    esac
  done

  local filepath="${1:-}"
  local threat_name="${2:-Manual-Quarantine}"
  local origin_type="${3:-manual}"

  cg_require_root "quarantine isolate" || return 1

  if [[ -z "$filepath" ]]; then
    cg_log_error "cg_quarantine_isolate: ruta de archivo requerida."
    return 1
  fi

  # Rechazar enlaces simbólicos y no-archivos regulares (mitigación symlink attack)
  if [[ -L "$filepath" ]]; then
    cg_log_error "cg_quarantine_isolate: rechazado enlace simbólico '${filepath}'."
    return 1
  fi
  if [[ ! -f "$filepath" ]]; then
    cg_log_error "cg_quarantine_isolate: archivo regular no encontrado '${filepath}'."
    return 1
  fi

  case "$origin_type" in
    local|usb|manual|realtime) ;;
    *)
      cg_log_error "cg_quarantine_isolate: origin_type inválido '${origin_type}' (esperado: local|usb|manual|realtime)."
      return 1
      ;;
  esac

  local abs_dir abs_path record_path
  abs_dir="$(cd "$(dirname -- "$filepath")" && pwd -P)"
  abs_path="${abs_dir}/$(basename -- "$filepath")"
  record_path="${orig_path_override:-$abs_path}"

  local owner_uid owner_user size_bytes orig_mode sha256 orig_path_b64 ts_iso qid stored_filename
  owner_uid="${orig_uid_override:-$(stat -c '%u' -- "$abs_path")}"
  owner_user="${orig_user_override:-$(stat -c '%U' -- "$abs_path")}"
  size_bytes="$(stat -c '%s' -- "$abs_path")"
  orig_mode="${orig_mode_override:-$(stat -c '%a' -- "$abs_path")}"

  # Overrides controlados exclusivamente en modo sandbox aislado para pruebas multi-usuario/antigüedad
  if [[ -n "${CG_ROOT_PREFIX:-}" && "${CG_ALLOW_NONROOT_SANDBOX:-0}" == "1" ]]; then
    if [[ -z "$orig_uid_override" && -n "${CG_SANDBOX_FORCE_OWNER_UID:-}" && "${CG_SANDBOX_FORCE_OWNER_UID}" =~ ^[0-9]+$ ]]; then
      owner_uid="$CG_SANDBOX_FORCE_OWNER_UID"
    fi
    if [[ -z "$orig_user_override" && -n "${CG_SANDBOX_FORCE_OWNER_USER:-}" ]]; then
      owner_user="$CG_SANDBOX_FORCE_OWNER_USER"
    fi
    if [[ -n "${CG_QUARANTINE_NOW_ISO:-}" ]]; then
      ts_iso="$CG_QUARANTINE_NOW_ISO"
    fi
  fi

  if [[ -z "$owner_user" || "$owner_user" == "UNKNOWN" ]]; then
    owner_user="$(id -nu "$owner_uid" 2>/dev/null || printf 'uid_%s' "$owner_uid")"
  fi
  owner_user="$(cg_quarantine_sanitize_field "$owner_user")"
  threat_name="$(cg_quarantine_sanitize_field "$threat_name")"
  [[ -n "$threat_name" ]] || threat_name="Manual-Quarantine"
  ts_iso="${ts_iso:-$(date -u '+%Y-%m-%dT%H:%M:%SZ')}"

  sha256="$(sha256sum -- "$abs_path" | awk '{print $1}')"
  orig_path_b64="$(cg_b64_encode "$record_path")"

  # Captura forense DFIR previa al movimiento (MACB, GID/inodo y xattrs user.xdg.*)
  local orig_gid orig_group orig_inode orig_dev mtime_ep atime_ep ctime_ep btime_ep
  IFS=' ' read -r orig_gid orig_group orig_inode orig_dev mtime_ep atime_ep ctime_ep btime_ep \
    <<< "$(stat -c '%g %G %i %d %Y %X %Z %W' -- "$abs_path" 2>/dev/null || printf '0 root 0 0 0 0 0 0')"
  orig_group="$(cg_quarantine_sanitize_field "${orig_group:-root}")"

  local xattr_origin_b64="" xattr_ref_b64="" xattr_dump_b64=""
  if command -v getfattr >/dev/null 2>&1; then
    local _xval=""
    _xval="$(getfattr --only-values -n user.xdg.origin.url -- "$abs_path" 2>/dev/null || true)"
    [[ -n "$_xval" ]] && xattr_origin_b64="$(cg_b64_encode "$_xval")"
    _xval="$(getfattr --only-values -n user.xdg.referrer.url -- "$abs_path" 2>/dev/null || true)"
    [[ -n "$_xval" ]] && xattr_ref_b64="$(cg_b64_encode "$_xval")"
    _xval="$(getfattr -d -m '^user\.' -e base64 -- "$abs_path" 2>/dev/null || true)"
    [[ -n "$_xval" ]] && xattr_dump_b64="$(cg_b64_encode "$_xval")"
  fi

  cg_quarantine_init
  cg_quarantine_check_capacity "$size_bytes" "$abs_path" || return $?
  local lock_file="${CG_LOCK_DIR}/clamguard-manifest.lock"
  local qid_tmp
  qid_tmp="$(mktemp "${CG_QUARANTINE_DIR}/.qid.XXXXXX")"

  local rc=0
  (
    flock -x -w 10 9 || exit 1

    local local_qid blob_path meta_path verify_sha
    local_qid="$(cg_quarantine_generate_qid)"
    stored_filename="${local_qid}.quar"
    blob_path="${CG_QUARANTINE_DIR}/blobs/${stored_filename}"

    # Evitar colisión extrema de QID en concurrencia
    while [[ -e "$blob_path" ]]; do
      local_qid="$(cg_quarantine_generate_qid)"
      stored_filename="${local_qid}.quar"
      blob_path="${CG_QUARANTINE_DIR}/blobs/${stored_filename}"
    done
    meta_path="${CG_QUARANTINE_DIR}/blobs/${local_qid}.meta"

    mv -- "$abs_path" "$blob_path"
    verify_sha="$(sha256sum -- "$blob_path" | awk '{print $1}')"
    if [[ "$verify_sha" != "$sha256" ]]; then
      cg_log_error "Error de integridad SHA-256 al aislar '${abs_path}'."
      exit 1
    fi

    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
      chown 0:0 -- "$blob_path" 2>/dev/null || true
    fi
    chmod 0000 -- "$blob_path"
    cg_fsync_file "$blob_path"

    {
      printf 'QID="%s"\n' "$local_qid"
      printf 'CAPTURED_UTC="%s"\n' "$ts_iso"
      printf 'ORIG_UID="%s"\n' "$owner_uid"
      printf 'ORIG_GID="%s"\n' "${orig_gid:-0}"
      printf 'ORIG_USER="%s"\n' "$owner_user"
      printf 'ORIG_GROUP="%s"\n' "${orig_group:-root}"
      printf 'ORIG_MODE="%s"\n' "$orig_mode"
      printf 'SIZE_BYTES="%s"\n' "$size_bytes"
      printf 'INODE="%s"\n' "${orig_inode:-0}"
      printf 'DEVICE_ID="%s"\n' "${orig_dev:-0}"
      printf 'SHA256="%s"\n' "$sha256"
      printf 'MTIME_EPOCH="%s"\n' "${mtime_ep:-0}"
      printf 'ATIME_EPOCH="%s"\n' "${atime_ep:-0}"
      printf 'CTIME_EPOCH="%s"\n' "${ctime_ep:-0}"
      printf 'BTIME_EPOCH="%s"\n' "${btime_ep:-0}"
      printf 'XATTR_ORIGIN_URL_B64="%s"\n' "$xattr_origin_b64"
      printf 'XATTR_REFERRER_URL_B64="%s"\n' "$xattr_ref_b64"
      printf 'XATTR_USER_DUMP_B64="%s"\n' "$xattr_dump_b64"
    } > "$meta_path"
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
      chown 0:0 -- "$meta_path" 2>/dev/null || true
    fi
    chmod 0600 -- "$meta_path"
    cg_fsync_file "$meta_path"

    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$local_qid" "$ts_iso" "$owner_uid" "$owner_user" "$origin_type" \
      "$threat_name" "$sha256" "$size_bytes" "$orig_mode" "$orig_path_b64" \
      "$stored_filename" "quarantined" >> "$CG_MANIFEST_PATH"
    chmod 0600 "$CG_MANIFEST_PATH"
    cg_fsync_file "$CG_MANIFEST_PATH"

    printf '%s\n' "$local_qid" > "$qid_tmp"
  ) 9>"$lock_file" || rc=$?

  if [[ "$rc" -ne 0 ]]; then
    rm -f "$qid_tmp"
    return "$rc"
  fi

  qid="$(cat "$qid_tmp")"
  rm -f "$qid_tmp"
  CG_LAST_QID="$qid"

  if declare -F cg_plugins_emit >/dev/null 2>&1; then
    cg_plugins_emit "on_quarantine_change" \
      "SCAN_TYPE=${origin_type}" \
      "TARGET_PATH=${record_path}" \
      "THREAT_NAME=${threat_name}" \
      "SHA256=${sha256}" \
      "QUARANTINE_ID=${qid}" \
      "OWNER_UID=${owner_uid}" \
      "OWNER_USER=${owner_user}" \
      "EXIT_CODE=0"
  fi

  if [[ "$print_qid_only" == "true" ]]; then
    printf '%s\n' "$qid"
  else
    cg_log_ok "Archivo aislado en cuarentena: QID=${qid} (${threat_name})"
  fi
}

# ------------------------------------------------------------------------------
# 2. Listado de elementos en cuarentena (list)
# Uso: cg_quarantine_list [--uid <uid>] [--all-users] [--status <status|all>]
# ------------------------------------------------------------------------------
cg_quarantine_list() {
  local filter_uid=""
  local filter_status="all"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --uid)
        shift
        filter_uid="${1:-}"
        if [[ ! "$filter_uid" =~ ^[0-9]+$ ]]; then
          cg_log_error "UID inválido para listado de cuarentena: '${filter_uid}'"
          return 1
        fi
        ;;
      --all-users)
        filter_uid=""
        ;;
      --status)
        shift
        filter_status="${1:-all}"
        ;;
      *)
        cg_log_error "Opción no reconocida en cg_quarantine_list: $1"
        return 1
        ;;
    esac
    shift
  done

  cg_init_paths
  if [[ ! -r "$CG_MANIFEST_PATH" ]]; then
    cg_log_info "Sin elementos registrados en cuarentena (${CG_MANIFEST_PATH})."
    return 0
  fi

  local _list_rc=0
  _cg_qlist_body() {
    printf '%-25s %-20s %-12s %-8s %-11s %-24s %s\n' \
      "QID" "TIMESTAMP_UTC" "OWNER" "ORIGIN" "STATUS" "THREAT" "ORIG_PATH"
    printf '%-25s %-20s %-12s %-8s %-11s %-24s %s\n' \
      "-------------------------" "--------------------" "------------" "--------" "-----------" "------------------------" "---------"

    local count=0
    local qid ts uid user origin threat sha size mode path_b64 stored status decoded_path display_path
    local line_no=0

    while IFS=$'\t' read -r qid ts uid user origin threat sha size mode path_b64 stored status; do
      line_no=$((line_no + 1))
      [[ "$line_no" -eq 1 ]] && continue
      [[ -z "$qid" ]] && continue

      if [[ -n "$filter_uid" && "$uid" != "$filter_uid" ]]; then
        continue
      fi
      if [[ "$filter_status" != "all" && "$status" != "$filter_status" ]]; then
        continue
      fi

      cg_b64_decode_to_var decoded_path "$path_b64"
      display_path="$(cg_sanitize_display_text "$decoded_path")"
      local display_threat
      display_threat="$(cg_sanitize_display_text "$threat")"

      printf '%-25s %-20s %-12s %-8s %-11s %-24s %s\n' \
        "$qid" "$ts" "${uid}:${user}" "$origin" "$status" "${display_threat:0:24}" "$display_path"
      count=$((count + 1))
    done < "$CG_MANIFEST_PATH"

    if [[ "$count" -eq 0 ]]; then
      cg_log_info "No hay elementos en cuarentena que coincidan con el filtro."
    fi
  }

  if cg_is_root && mkdir -p "$CG_LOCK_DIR" 2>/dev/null; then
    (
      flock -s -w 5 9 2>/dev/null || true
      _cg_qlist_body
    ) 9>"${CG_LOCK_DIR}/clamguard-manifest.lock" || _list_rc=$?
  else
    _cg_qlist_body || _list_rc=$?
  fi
  return "$_list_rc"
}

# ------------------------------------------------------------------------------
# 3. Verificación de integridad SHA-256 (verify)
# Uso: cg_quarantine_verify [QID] [--caller-uid <uid>]
# ------------------------------------------------------------------------------
cg_quarantine_verify() {
  local target_qid=""
  local caller_uid="0"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --caller-uid)
        shift
        caller_uid="${1:-0}"
        ;;
      *)
        if [[ -z "$target_qid" ]]; then
          target_qid="$1"
        else
          cg_log_error "Argumento inesperado en verify: $1"
          return 1
        fi
        ;;
    esac
    shift
  done

  cg_require_root "quarantine verify" || return 1
  cg_init_paths

  if [[ -n "$target_qid" ]] && ! cg_quarantine_validate_qid "$target_qid"; then
    cg_log_error "Formato de QID inválido: '${target_qid}'"
    return 2
  fi

  if [[ ! -r "$CG_MANIFEST_PATH" ]]; then
    if [[ -n "$target_qid" ]]; then
      cg_log_error "Manifiesto de cuarentena no encontrado."
      return 1
    fi
    cg_log_info "Sin elementos en cuarentena para verificar."
    return 0
  fi

  mkdir -p "$CG_LOCK_DIR" 2>/dev/null || true
  local _vrc=0
  (
    flock -s -w 5 9 2>/dev/null || true
    local checked=0
    local errors=0
    local found_target="false"
    local line_no=0
    local qid ts uid user origin threat sha size mode path_b64 stored status blob_path actual_sha

    while IFS=$'\t' read -r qid ts uid user origin threat sha size mode path_b64 stored status; do
      line_no=$((line_no + 1))
      [[ "$line_no" -eq 1 ]] && continue
      [[ -z "$qid" ]] && continue

      if [[ -n "$target_qid" ]]; then
        [[ "$qid" == "$target_qid" ]] || continue
        found_target="true"
      else
        [[ "$status" == "quarantined" ]] || continue
      fi

      if [[ "$caller_uid" != "0" && "$uid" != "$caller_uid" ]]; then
        if [[ -z "$target_qid" ]]; then
          continue
        fi
        cg_log_error "Acceso denegado para verificar ${qid}."
        exit 126
      fi

      checked=$((checked + 1))
      blob_path="${CG_QUARANTINE_DIR}/blobs/${stored}"
      if [[ ! -f "$blob_path" ]]; then
        cg_log_error "Blob faltante para ${qid}: ${blob_path}"
        errors=$((errors + 1))
        continue
      fi

      chmod 0400 -- "$blob_path"
      actual_sha="$(sha256sum -- "$blob_path" | awk '{print $1}')"
      chmod 0000 -- "$blob_path"

      if [[ "$actual_sha" == "$sha" ]]; then
        cg_log_ok "Integridad SHA-256 verificada: ${qid}"
      else
        cg_log_error "Corrupción detectada en ${qid}: esperado=${sha}, actual=${actual_sha}"
        errors=$((errors + 1))
      fi
    done < "$CG_MANIFEST_PATH"

    if [[ -n "$target_qid" && "$found_target" != "true" ]]; then
      cg_log_error "QID no encontrado en el manifiesto: ${target_qid}"
      exit 1
    fi

    if (( errors > 0 )); then
      exit 1
    fi
    if (( checked == 0 )); then
      cg_log_info "No hay elementos activos en cuarentena para verificar."
    fi
    exit 0
  ) 9>"${CG_LOCK_DIR}/clamguard-manifest.lock" || _vrc=$?
  return "$_vrc"
}

# ------------------------------------------------------------------------------
# 4. Restauración segura verificada por SHA-256 (restore)
# Uso: cg_quarantine_restore <QID> [--caller-uid <uid>]
# ------------------------------------------------------------------------------
cg_quarantine_restore() {
  local target_qid=""
  local caller_uid="0"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --caller-uid)
        shift
        caller_uid="${1:-0}"
        ;;
      *)
        if [[ -z "$target_qid" ]]; then
          target_qid="$1"
        else
          cg_log_error "Argumento inesperado en restore: $1"
          return 1
        fi
        ;;
    esac
    shift
  done

  cg_require_root "quarantine restore" || return 1
  if ! cg_quarantine_validate_qid "$target_qid"; then
    cg_log_error "Formato de QID inválido: '${target_qid}'"
    return 2
  fi

  cg_init_paths
  if [[ ! -r "$CG_MANIFEST_PATH" ]]; then
    cg_log_error "Manifiesto de cuarentena no encontrado."
    return 1
  fi

  mkdir -p "$CG_LOCK_DIR"
  local lock_file="${CG_LOCK_DIR}/clamguard-manifest.lock"
  local rc=0

  (
    flock -x -w 10 9 || exit 1

    local row=""
    row="$(awk -F'\t' -v qid="$target_qid" 'NR > 1 && $1 == qid { print; exit }' "$CG_MANIFEST_PATH")"
    if [[ -z "$row" ]]; then
      cg_log_error "QID no encontrado: ${target_qid}"
      exit 1
    fi

    local qid ts uid user origin threat sha size mode path_b64 stored status
    IFS=$'\t' read -r qid ts uid user origin threat sha size mode path_b64 stored status <<< "$row"

    if [[ "$caller_uid" != "0" && "$uid" != "$caller_uid" ]]; then
      cg_log_error "Acceso denegado: ${target_qid} pertenece al UID ${uid} (invocador: ${caller_uid})."
      exit 126
    fi

    if [[ "$status" != "quarantined" ]]; then
      cg_log_error "No se puede restaurar ${target_qid}: estado actual '${status}'."
      exit 1
    fi

    local dest_path=""
    cg_b64_decode_to_var dest_path "$path_b64"
    if [[ -z "$dest_path" || "$dest_path" != /* || "$dest_path" == */ \
       || "$dest_path" == *"/../"* || "$dest_path" == *"/.." \
       || "$dest_path" == *"/./"* || "$dest_path" == *"/." \
       || "$dest_path" == *$'\n'* || "$dest_path" == *$'\r'* ]]; then
      cg_log_error "Ruta original decodificada insegura para ${target_qid}."
      exit 1
    fi

    if [[ -e "$dest_path" || -L "$dest_path" ]]; then
      cg_log_error "El destino ya existe y no se sobrescribirá por seguridad: ${dest_path}"
      exit 1
    fi

    # Anti-LPE (ADR-017 / HotFix 20): ningún ancestro existente puede ser symlink
    if cg_path_has_symlink_ancestor "$dest_path"; then
      cg_log_error "Restauración bloqueada (anti-LPE): enlace simbólico detectado en ruta ancestro de '${dest_path}'."
      if [[ "$caller_uid" != "0" ]]; then
        exit 126
      fi
      exit 1
    fi

    local dest_dir
    dest_dir="$(dirname -- "$dest_path")"

    if [[ "$caller_uid" != "0" ]]; then
      if cg_is_critical_os_path "$dest_path"; then
        cg_log_error "Acceso denegado (anti-LPE): prohibido restaurar en ruta crítica del SO '${dest_path}'."
        exit 126
      fi

      local deepest_dir="$dest_dir"
      while [[ "$deepest_dir" != "/" && ! -e "$deepest_dir" && ! -L "$deepest_dir" ]]; do
        deepest_dir="$(dirname -- "$deepest_dir")"
      done

      if [[ ! -d "$deepest_dir" || -L "$deepest_dir" ]]; then
        cg_log_error "Acceso denegado (anti-LPE): directorio ancestro inválido '${deepest_dir}'."
        exit 126
      fi

      local canon_deepest=""
      canon_deepest="$(cd -- "$deepest_dir" 2>/dev/null && pwd -P || true)"
      if [[ -z "$canon_deepest" || "$canon_deepest" != "$deepest_dir" ]] || cg_is_critical_os_path "$canon_deepest"; then
        cg_log_error "Acceso denegado (anti-LPE): directorio ancestro canónico rechazado ('${deepest_dir}' -> '${canon_deepest}')."
        exit 126
      fi

      local parent_uid
      parent_uid="$(stat -c '%u' -- "$canon_deepest" 2>/dev/null || echo -1)"
      if [[ -n "${CG_ROOT_PREFIX:-}" && "${CG_ALLOW_NONROOT_SANDBOX:-0}" == "1" && "${EUID:-$(id -u)}" -ne 0 ]]; then
        if [[ -n "${CG_SANDBOX_PARENT_OWNER_UID:-}" && "${CG_SANDBOX_PARENT_OWNER_UID}" =~ ^[0-9]+$ ]]; then
          parent_uid="$CG_SANDBOX_PARENT_OWNER_UID"
        elif [[ "$parent_uid" == "${EUID:-$(id -u)}" ]]; then
          local logical_deepest
          logical_deepest="$(cg_path_to_logical "$canon_deepest")"
          if [[ "$logical_deepest" =~ ^/home/([^/]+)(/|$) ]]; then
            local path_home_user="${BASH_REMATCH[1]}"
            if [[ -n "$user" && "$user" != "UNKNOWN" && "$path_home_user" == "$user" ]]; then
              parent_uid="$uid"
            else
              parent_uid="-1"
            fi
          else
            case "$logical_deepest" in
              /|/home|/tmp|/var|/var/tmp|/opt|/srv|/media|/run|/run/media|/mnt)
                parent_uid="0"
                ;;
              *)
                parent_uid="$uid"
                ;;
            esac
          fi
        fi
      fi

      if [[ "$parent_uid" != "$caller_uid" ]]; then
        cg_log_error "Acceso denegado (anti-LPE): el directorio padre '${canon_deepest}' (UID ${parent_uid}) no pertenece al invocador (UID ${caller_uid})."
        exit 126
      fi
    fi

    local blob_path="${CG_QUARANTINE_DIR}/blobs/${stored}"
    if [[ ! -f "$blob_path" ]]; then
      cg_log_error "Blob de cuarentena faltante: ${blob_path}"
      exit 1
    fi

    chmod 0400 -- "$blob_path"
    local actual_sha
    actual_sha="$(sha256sum -- "$blob_path" | awk '{print $1}')"
    if [[ "$actual_sha" != "$sha" ]]; then
      chmod 0000 -- "$blob_path"
      cg_log_error "Integridad SHA-256 fallida al restaurar ${target_qid}; restauración abortada."
      exit 1
    fi

    local owner_gid=""
    if [[ "${EUID:-$(id -u)}" -eq 0 && "$uid" =~ ^[0-9]+$ ]]; then
      owner_gid="$(id -g "$uid" 2>/dev/null || printf '%s' "$uid")"
    fi

    # Crear subdirectorios faltantes paso a paso sin seguir symlinks
    if [[ ! -d "$dest_dir" ]]; then
      local cur_dir="" dir_comp
      local -a dir_parts=()
      IFS='/' read -r -a dir_parts <<< "${dest_dir#/}"
      for dir_comp in "${dir_parts[@]}"; do
        [[ -n "$dir_comp" ]] || continue
        cur_dir="${cur_dir}/${dir_comp}"
        if [[ -L "$cur_dir" ]]; then
          chmod 0000 -- "$blob_path"
          cg_log_error "Restauración abortada: symlink detectado durante creación de '${cur_dir}'."
          exit 126
        fi
        if [[ ! -d "$cur_dir" ]]; then
          if [[ -e "$cur_dir" ]]; then
            chmod 0000 -- "$blob_path"
            cg_log_error "Restauración abortada: componente '${cur_dir}' no es un directorio."
            exit 1
          fi
          if ! mkdir -m 0700 -- "$cur_dir"; then
            chmod 0000 -- "$blob_path"
            cg_log_error "No se pudo crear el directorio '${cur_dir}' de forma segura."
            exit 1
          fi
          if [[ ! -d "$cur_dir" || -L "$cur_dir" ]]; then
            chmod 0000 -- "$blob_path"
            cg_log_error "Restauración abortada: validación post-mkdir fallida en '${cur_dir}'."
            exit 126
          fi
          if [[ "${EUID:-$(id -u)}" -eq 0 && -n "$owner_gid" ]]; then
            chown -h "${uid}:${owner_gid}" -- "$cur_dir" 2>/dev/null || true
          fi
        fi
      done
    fi

    # Aplicar permisos y propietario enmascarando SUID/SGID (solo 0777) DENTRO de blobs/ (0700)
    # antes de mover para eliminar carreras TOCTOU post-mv sobre chown/chmod.
    local safe_mode="0600"
    if [[ "$mode" =~ ^[0-7]{3,4}$ ]]; then
      safe_mode="$(printf '%04o' "$(( 8#${mode} & 8#0777 ))")"
    fi
    chmod "$safe_mode" -- "$blob_path"
    if [[ "${EUID:-$(id -u)}" -eq 0 && -n "$owner_gid" ]]; then
      chown -h "${uid}:${owner_gid}" -- "$blob_path" 2>/dev/null || true
    fi

    # Revalidación final anti-carrera justo antes de mover
    if cg_path_has_symlink_ancestor "$dest_path" || [[ -e "$dest_path" || -L "$dest_path" ]]; then
      if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        chown -h 0:0 -- "$blob_path" 2>/dev/null || true
      fi
      chmod 0000 -- "$blob_path"
      cg_log_error "Restauración abortada: condición insegura o colisión detectada en '${dest_path}'."
      exit 126
    fi

    mv -n -T -- "$blob_path" "$dest_path" || true
    if [[ -e "$blob_path" || -L "$dest_path" || ! -f "$dest_path" ]]; then
      if [[ -e "$blob_path" ]]; then
        if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
          chown -h 0:0 -- "$blob_path" 2>/dev/null || true
        fi
        chmod 0000 -- "$blob_path"
      fi
      cg_log_error "No se pudo mover el archivo de forma atómica a '${dest_path}'."
      exit 1
    fi

    local post_sha
    post_sha="$(sha256sum -- "$dest_path" | awk '{print $1}')"
    if [[ "$post_sha" != "$sha" ]]; then
      cg_log_error "Error de verificación SHA-256 posterior a la restauración en '${dest_path}'."
      exit 1
    fi

    # Restaurar metadatos forenses (MACB mtime/atime y xattrs user.xdg.*) desde sidecar .meta
    local meta_path="${CG_QUARANTINE_DIR}/blobs/${target_qid}.meta"
    if [[ -r "$meta_path" && ! -L "$meta_path" ]]; then
      local _ml _mk _mv _meta_mtime="" _meta_atime="" _meta_orig_url="" _meta_ref_url=""
      while IFS= read -r _ml || [[ -n "$_ml" ]]; do
        _ml="${_ml%$'\r'}"
        [[ "$_ml" == *=* ]] || continue
        _mk="${_ml%%=*}"
        _mv="${_ml#*=}"
        if [[ "$_mv" == \"*\" && ${#_mv} -ge 2 ]]; then
          _mv="${_mv:1:${#_mv}-2}"
        fi
        case "$_mk" in
          MTIME_EPOCH) _meta_mtime="$_mv" ;;
          ATIME_EPOCH) _meta_atime="$_mv" ;;
          XATTR_ORIGIN_URL_B64) _meta_orig_url="$_mv" ;;
          XATTR_REFERRER_URL_B64) _meta_ref_url="$_mv" ;;
        esac
      done < "$meta_path"

      if command -v setfattr >/dev/null 2>&1; then
        local _dec_x=""
        if [[ -n "$_meta_orig_url" ]]; then
          cg_b64_decode_to_var _dec_x "$_meta_orig_url"
          [[ -n "$_dec_x" ]] && setfattr -n user.xdg.origin.url -v "$_dec_x" -- "$dest_path" 2>/dev/null || true
        fi
        if [[ -n "$_meta_ref_url" ]]; then
          cg_b64_decode_to_var _dec_x "$_meta_ref_url"
          [[ -n "$_dec_x" ]] && setfattr -n user.xdg.referrer.url -v "$_dec_x" -- "$dest_path" 2>/dev/null || true
        fi
      fi
      if [[ "$_meta_atime" =~ ^[0-9]+$ ]] && (( _meta_atime > 0 )); then
        touch -h -a -d "@${_meta_atime}" -- "$dest_path" 2>/dev/null || true
      fi
      if [[ "$_meta_mtime" =~ ^[0-9]+$ ]] && (( _meta_mtime > 0 )); then
        touch -h -m -d "@${_meta_mtime}" -- "$dest_path" 2>/dev/null || true
      fi
      rm -f -- "$meta_path" 2>/dev/null || true
    fi

    cg_fsync_file "$dest_path"
    _cg_manifest_update_status_unlocked "$target_qid" "restored"
    cg_log_ok "Elemento ${target_qid} restaurado con integridad SHA-256 verificada en: $(cg_sanitize_display_text "$dest_path")"
  ) 9>"$lock_file" || rc=$?

  if [[ "$rc" -eq 0 ]] && declare -F cg_plugins_emit >/dev/null 2>&1; then
    cg_plugins_emit "on_quarantine_change" "QUARANTINE_ID=${target_qid}" "OWNER_UID=${caller_uid}" "EXIT_CODE=0"
  fi

  return "$rc"
}

# ------------------------------------------------------------------------------
# 5. Eliminación definitiva de elemento en cuarentena (delete)
# Uso: cg_quarantine_delete <QID> [--caller-uid <uid>]
# ------------------------------------------------------------------------------
cg_quarantine_delete() {
  local target_qid=""
  local caller_uid="0"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --caller-uid)
        shift
        caller_uid="${1:-0}"
        ;;
      *)
        if [[ -z "$target_qid" ]]; then
          target_qid="$1"
        else
          cg_log_error "Argumento inesperado en delete: $1"
          return 1
        fi
        ;;
    esac
    shift
  done

  cg_require_root "quarantine delete" || return 1
  if ! cg_quarantine_validate_qid "$target_qid"; then
    cg_log_error "Formato de QID inválido: '${target_qid}'"
    return 2
  fi

  cg_init_paths
  if [[ ! -r "$CG_MANIFEST_PATH" ]]; then
    cg_log_error "Manifiesto de cuarentena no encontrado."
    return 1
  fi

  mkdir -p "$CG_LOCK_DIR"
  local lock_file="${CG_LOCK_DIR}/clamguard-manifest.lock"
  local rc=0

  (
    flock -x -w 10 9 || exit 1

    local row=""
    row="$(awk -F'\t' -v qid="$target_qid" 'NR > 1 && $1 == qid { print; exit }' "$CG_MANIFEST_PATH")"
    if [[ -z "$row" ]]; then
      cg_log_error "QID no encontrado: ${target_qid}"
      exit 1
    fi

    local qid ts uid user origin threat sha size mode path_b64 stored status
    IFS=$'\t' read -r qid ts uid user origin threat sha size mode path_b64 stored status <<< "$row"

    if [[ "$caller_uid" != "0" && "$uid" != "$caller_uid" ]]; then
      cg_log_error "Acceso denegado: ${target_qid} pertenece al UID ${uid} (invocador: ${caller_uid})."
      exit 126
    fi

    if [[ "$status" != "quarantined" ]]; then
      cg_log_error "No se puede eliminar ${target_qid}: estado actual '${status}'."
      exit 1
    fi

    rm -f -- "${CG_QUARANTINE_DIR}/blobs/${stored}" "${CG_QUARANTINE_DIR}/blobs/${target_qid}.meta"
    _cg_manifest_update_status_unlocked "$target_qid" "deleted"
    cg_log_ok "Elemento ${target_qid} eliminado definitivamente de la cuarentena."
  ) 9>"$lock_file" || rc=$?

  if [[ "$rc" -eq 0 ]] && declare -F cg_plugins_emit >/dev/null 2>&1; then
    cg_plugins_emit "on_quarantine_change" "QUARANTINE_ID=${target_qid}" "OWNER_UID=${caller_uid}" "EXIT_CODE=0"
  fi

  return "$rc"
}

# ------------------------------------------------------------------------------
# 6. Purga automática por antigüedad (purge --older-than-days N)
# ------------------------------------------------------------------------------
cg_quarantine_purge() {
  local days=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --older-than-days)
        shift
        days="${1:-}"
        ;;
      --older-than-days=*)
        days="${1#*=}"
        ;;
      *)
        cg_log_error "Opción no reconocida para purge: $1"
        return 1
        ;;
    esac
    shift
  done

  cg_require_root "quarantine purge" || return 1
  cg_load_config

  days="${days:-${CG_QUARANTINE_RETENTION_DAYS:-90}}"
  if [[ ! "$days" =~ ^[0-9]+$ ]]; then
    cg_log_error "Número de días inválido para --older-than-days: '${days}'"
    return 1
  fi

  if [[ ! -r "$CG_MANIFEST_PATH" ]]; then
    cg_log_info "Sin manifiesto de cuarentena para purgar."
    return 0
  fi

  mkdir -p "$CG_LOCK_DIR"
  local lock_file="${CG_LOCK_DIR}/clamguard-manifest.lock"
  local rc=0

  (
    flock -x -w 10 9 || exit 1

    local now_epoch max_age_sec purged_count=0
    now_epoch="$(date -u '+%s')"
    max_age_sec=$(( days * 86400 ))

    local tmp_file
    tmp_file="$(mktemp "${CG_QUARANTINE_DIR}/.manifest_purge.XXXXXX")"

    local line_no=0
    local qid ts uid user origin threat sha size mode path_b64 stored status row_epoch
    while IFS=$'\t' read -r qid ts uid user origin threat sha size mode path_b64 stored status; do
      line_no=$((line_no + 1))
      if [[ "$line_no" -eq 1 ]]; then
        printf '%s\n' "$CG_MANIFEST_HEADER" >> "$tmp_file"
        continue
      fi
      [[ -z "$qid" ]] && continue

      if [[ "$status" == "quarantined" ]]; then
        row_epoch="$(date -u -d "$ts" '+%s' 2>/dev/null || echo 0)"
        if [[ "$row_epoch" =~ ^[0-9]+$ ]] && (( row_epoch > 0 && (now_epoch - row_epoch) >= max_age_sec )); then
          rm -f -- "${CG_QUARANTINE_DIR}/blobs/${stored}" "${CG_QUARANTINE_DIR}/blobs/${qid}.meta"
          status="purged"
          purged_count=$((purged_count + 1))
        fi
      fi

      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$qid" "$ts" "$uid" "$user" "$origin" "$threat" "$sha" "$size" \
        "$mode" "$path_b64" "$stored" "$status" >> "$tmp_file"
    done < "$CG_MANIFEST_PATH"

    chmod 0600 "$tmp_file"
    cg_fsync_file "$tmp_file"
    mv -f "$tmp_file" "$CG_MANIFEST_PATH"
    cg_fsync_file "$CG_MANIFEST_PATH"
    cg_log_ok "Purga de cuarentena completada (>${days} días): ${purged_count} elementos purgados."
  ) 9>"$lock_file" || rc=$?

  if [[ "$rc" -eq 0 ]] && declare -F cg_plugins_emit >/dev/null 2>&1; then
    cg_plugins_emit "on_quarantine_change" "QUARANTINE_ID=purge" "EXIT_CODE=0"
  fi

  return "$rc"
}

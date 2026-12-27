#!/usr/bin/env bash
# ==============================================================================
# lib/whitelist.sh — Lista Blanca Criptográfica Zero-Trust por SHA-256 (.fp)
# ADR-007: /etc/clamguard/whitelist.tsv <-> /var/lib/clamav/clamguard-local.fp
# ==============================================================================

[[ -n "${_CG_WHITELIST_LOADED:-}" ]] && return 0
readonly _CG_WHITELIST_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi

readonly CG_WHITELIST_HEADER=$'SHA256\tSIZE_BYTES\tADDED_ISO\tLABEL\tORIG_QID'

cg_whitelist_init() {
  cg_init_paths
  mkdir -p "$CG_ETC_DIR" "$CG_LOCK_DIR" "$CG_VAR_CLAMAV_DIR"
  if [[ ! -f "$CG_WHITELIST_FILE" ]]; then
    printf '%s\n' "$CG_WHITELIST_HEADER" > "$CG_WHITELIST_FILE"
    chmod 0644 "$CG_WHITELIST_FILE"
  fi
}

_cg_whitelist_sync_fp_unlocked() {
  mkdir -p "$CG_VAR_CLAMAV_DIR" 2>/dev/null || return 0
  local tmp_fp count=0
  tmp_fp="$(mktemp "${CG_VAR_CLAMAV_DIR}/.fp.XXXXXX")"

  local line_no=0 sha size ts label qid safe_label
  while IFS=$'\t' read -r sha size ts label qid; do
    line_no=$((line_no + 1))
    [[ "$line_no" -eq 1 ]] && continue
    [[ "$sha" =~ ^[a-f0-9]{64}$ && "$size" =~ ^[0-9]+$ ]] || continue
    safe_label="$(printf '%s' "${label:-TrustedFP}" | tr -cd 'A-Za-z0-9._-')"
    [[ -n "$safe_label" ]] || safe_label="TrustedFP"
    printf '%s:%s:%s\n' "$sha" "$size" "$safe_label" >> "$tmp_fp"
    count=$((count + 1))
  done < "$CG_WHITELIST_FILE"

  if (( count > 0 )); then
    chmod 0644 "$tmp_fp"
    mv -f "$tmp_fp" "$CG_CLAMAV_FP_FILE"
  else
    rm -f "$tmp_fp" "$CG_CLAMAV_FP_FILE"
  fi

  # Recargar clamd si está activo en perfil realtime
  if command -v systemctl >/dev/null 2>&1 && [[ "$(systemctl is-active clamav-daemon 2>/dev/null || true)" == "active" ]]; then
    if command -v clamdscan >/dev/null 2>&1; then
      clamdscan --reload >/dev/null 2>&1 || true
    fi
  fi
}

cg_whitelist_is_trusted_sha256() {
  local target_sha="${1:-}"
  [[ "$target_sha" =~ ^[a-f0-9]{64}$ ]] || return 1
  cg_init_paths
  [[ -r "$CG_WHITELIST_FILE" ]] || return 1
  awk -F'\t' -v s="$target_sha" 'NR > 1 && $1 == s { found=1; exit } END { exit (found ? 0 : 1) }' "$CG_WHITELIST_FILE"
}

cg_whitelist_is_trusted_file() {
  local filepath="${1:-}"
  [[ -f "$filepath" && ! -L "$filepath" && -r "$filepath" ]] || return 1
  local sha
  sha="$(sha256sum -- "$filepath" 2>/dev/null | awk '{print $1}' || true)"
  cg_whitelist_is_trusted_sha256 "$sha"
}

cg_whitelist_add_hash() {
  local sha="${1:-}"
  local size_bytes="${2:-}"
  local label="${3:-Trusted-FalsePositive}"
  local orig_qid="${4:-manual}"

  cg_require_root "whitelist add" || return 1
  if [[ ! "$sha" =~ ^[a-f0-9]{64}$ ]]; then
    cg_log_error "Hash SHA-256 inválido: '${sha}'"
    return 1
  fi
  if [[ ! "$size_bytes" =~ ^[0-9]+$ ]]; then
    cg_log_error "Tamaño en bytes inválido: '${size_bytes}'"
    return 1
  fi

  label="$(printf '%s' "$label" | tr '\t\r\n' '   ')"
  [[ -n "$label" ]] || label="Trusted-FalsePositive"

  cg_whitelist_init
  local lock_file="${CG_LOCK_DIR}/clamguard-whitelist.lock"
  local ts_iso
  ts_iso="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

  local rc=0
  (
    flock -x -w 10 9 || exit 1
    if ! awk -F'\t' -v s="$sha" 'NR > 1 && $1 == s { f=1; exit } END { exit (f ? 0 : 1) }' "$CG_WHITELIST_FILE"; then
      printf '%s\t%s\t%s\t%s\t%s\n' "$sha" "$size_bytes" "$ts_iso" "$label" "$orig_qid" >> "$CG_WHITELIST_FILE"
      chmod 0644 "$CG_WHITELIST_FILE"
    fi
    _cg_whitelist_sync_fp_unlocked
  ) 9>"$lock_file" || rc=$?

  if (( rc == 0 )); then
    cg_log_ok "SHA-256 añadido a lista blanca criptográfica y .fp nativo: ${sha:0:16}... (${label})"
  fi
  return "$rc"
}

cg_whitelist_add_file() {
  local filepath="${1:-}"
  local label="${2:-}"
  cg_require_root "whitelist add" || return 1

  if [[ -L "$filepath" || ! -f "$filepath" ]]; then
    cg_log_error "Archivo regular no válido para lista blanca: '${filepath}'"
    return 1
  fi

  local sha size_bytes
  sha="$(sha256sum -- "$filepath" | awk '{print $1}')"
  size_bytes="$(stat -c '%s' -- "$filepath")"
  [[ -n "$label" ]] || label="$(basename -- "$filepath")"
  cg_whitelist_add_hash "$sha" "$size_bytes" "$label" "file"
}

cg_whitelist_trust_qid() {
  local qid="${1:-}"
  cg_require_root "whitelist trust-qid ${qid}" || return 1

  if ! declare -F cg_quarantine_validate_qid >/dev/null 2>&1; then
    # shellcheck source=lib/quarantine.sh
    source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/quarantine.sh"
  fi

  if ! cg_quarantine_validate_qid "$qid"; then
    cg_log_error "Formato de QID inválido: '${qid}'"
    return 2
  fi

  cg_init_paths
  if [[ ! -r "$CG_MANIFEST_PATH" ]]; then
    cg_log_error "Manifiesto de cuarentena no encontrado."
    return 1
  fi

  local row=""
  row="$(awk -F'\t' -v q="$qid" 'NR > 1 && $1 == q { print; exit }' "$CG_MANIFEST_PATH")"
  if [[ -z "$row" ]]; then
    cg_log_error "QID no encontrado en manifest.tsv: ${qid}"
    return 1
  fi

  local r_qid r_ts r_uid r_user r_origin r_threat r_sha r_size r_mode r_b64 r_stored r_status
  IFS=$'\t' read -r r_qid r_ts r_uid r_user r_origin r_threat r_sha r_size r_mode r_b64 r_stored r_status <<< "$row"

  local v_job_id=""
  if declare -F cg_job_create >/dev/null 2>&1; then
    cg_job_create "vault_op" "vault" "0" "0" "whitelist" "" "$$" "Confiando falso positivo (.fp)…"
    v_job_id="$CG_CURRENT_JOB_ID"
  fi

  cg_whitelist_add_hash "$r_sha" "$r_size" "${r_threat:-$qid}" "$qid" || {
    [[ -n "$v_job_id" ]] && cg_job_finish "$v_job_id" "0" "0" "error" "true"
    return 1
  }

  if [[ "$r_status" == "quarantined" ]]; then
    cg_quarantine_restore "$qid" --caller-uid 0 || {
      [[ -n "$v_job_id" ]] && cg_job_finish "$v_job_id" "0" "0" "error" "true"
      return 1
    }
  fi

  [[ -n "$v_job_id" ]] && cg_job_finish "$v_job_id" "1" "0" "ok" "true"

  cg_log_ok "Falso positivo ${qid} restaurado y confiado por SHA-256 (${r_sha:0:16}...)."
  return 0
}

cg_whitelist_remove() {
  local target_sha="${1:-}"
  cg_require_root "whitelist remove" || return 1

  if [[ ! "$target_sha" =~ ^[a-f0-9]{64}$ ]]; then
    cg_log_error "Hash SHA-256 inválido: '${target_sha}'"
    return 1
  fi

  cg_init_paths
  if [[ ! -f "$CG_WHITELIST_FILE" ]]; then
    cg_log_error "No existe lista blanca en ${CG_WHITELIST_FILE}."
    return 1
  fi

  mkdir -p "$CG_LOCK_DIR"
  local lock_file="${CG_LOCK_DIR}/clamguard-whitelist.lock"
  local rc=0
  (
    flock -x -w 10 9 || exit 1
    if ! awk -F'\t' -v s="$target_sha" 'NR > 1 && $1 == s { f=1; exit } END { exit (f ? 0 : 1) }' "$CG_WHITELIST_FILE"; then
      cg_log_error "SHA-256 no encontrado en la lista blanca: ${target_sha}"
      exit 1
    fi
    local tmp_w
    tmp_w="$(mktemp "${CG_ETC_DIR}/.wl.XXXXXX")"
    awk -F'\t' -v s="$target_sha" 'NR == 1 || $1 != s { print }' "$CG_WHITELIST_FILE" > "$tmp_w"
    chmod 0644 "$tmp_w"
    mv -f "$tmp_w" "$CG_WHITELIST_FILE"
    _cg_whitelist_sync_fp_unlocked
  ) 9>"$lock_file" || rc=$?

  if (( rc == 0 )); then
    cg_log_ok "Hash revocado de lista blanca y .fp actualizado: ${target_sha:0:16}..."
  fi
  return "$rc"
}

cg_whitelist_list() {
  cg_init_paths
  if [[ ! -r "$CG_WHITELIST_FILE" ]]; then
    cg_log_info "Lista blanca SHA-256 vacía (${CG_WHITELIST_FILE})."
    return 0
  fi

  printf '%-64s %-10s %-20s %-20s %s\n' "SHA256" "BYTES" "ADDED_UTC" "ORIG_QID" "LABEL"
  printf '%-64s %-10s %-20s %-20s %s\n' \
    "----------------------------------------------------------------" "----------" "--------------------" "--------------------" "-----"

  local count=0 line_no=0 sha size ts label qid
  while IFS=$'\t' read -r sha size ts label qid; do
    line_no=$((line_no + 1))
    [[ "$line_no" -eq 1 ]] && continue
    [[ -n "$sha" ]] || continue
    printf '%-64s %-10s %-20s %-20s %s\n' "$sha" "$size" "$ts" "$qid" "$label"
    count=$((count + 1))
  done < "$CG_WHITELIST_FILE"

  if (( count == 0 )); then
    cg_log_info "Sin hashes confiables en la lista blanca."
  fi
}

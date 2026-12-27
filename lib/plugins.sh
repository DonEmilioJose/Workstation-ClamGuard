#!/usr/bin/env bash
# ==============================================================================
# lib/plugins.sh — Bus Seguro de Hooks de Extensión (plugins.d/)
# Contrato: plugins.d/README.md (v1) | ADR-001
# Regla crítica: nunca escribe en stdout del invocador (aisla --print-qid)
# ==============================================================================

[[ -n "${_CG_PLUGINS_LOADED:-}" ]] && return 0
readonly _CG_PLUGINS_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi

# ------------------------------------------------------------------------------
# Emisión segura de eventos hacia /etc/clamguard/plugins.d/[0-9][0-9]-*
# Uso: cg_plugins_emit <event> [KEY=VALUE ...]
# ------------------------------------------------------------------------------
cg_plugins_emit() {
  local event_name="${1:-}"
  shift || true

  case "$event_name" in
    on_threat_detected|on_scan_complete|on_quarantine_change|on_usb_mount|on_profile_switch) ;;
    *) return 0 ;;
  esac

  cg_init_paths
  [[ -d "$CG_PLUGINS_DIR" ]] || return 0

  local p_scan_type="" p_profile="" p_target_path="" p_threat_name=""
  local p_sha256="" p_qid="" p_owner_uid="" p_owner_user="" p_exit_code="0"

  local kv k v
  for kv in "$@"; do
    [[ "$kv" == *=* ]] || continue
    k="${kv%%=*}"
    v="${kv#*=}"
    case "$k" in
      SCAN_TYPE)     p_scan_type="$v" ;;
      PROFILE)       p_profile="$v" ;;
      TARGET_PATH)   p_target_path="$v" ;;
      THREAT_NAME)   p_threat_name="$v" ;;
      SHA256)        p_sha256="$v" ;;
      QUARANTINE_ID) p_qid="$v" ;;
      OWNER_UID)     p_owner_uid="$v" ;;
      OWNER_USER)    p_owner_user="$v" ;;
      EXIT_CODE)     p_exit_code="$v" ;;
    esac
  done

  local plugin_log="/dev/null"
  if mkdir -p "$CG_LOG_DIR" 2>/dev/null && [[ -w "$CG_LOG_DIR" ]]; then
    plugin_log="${CG_LOG_DIR}/plugins.log"
  fi

  # Propietario esperado anti-escalación (siempre 0:0 en producción)
  local expected_uid="0" expected_gid="0"
  if [[ -n "${CG_ROOT_PREFIX:-}" && "${CG_ALLOW_NONROOT_SANDBOX:-0}" == "1" ]]; then
    expected_uid="${CG_SANDBOX_EXPECTED_HOOK_UID:-$(id -u)}"
    expected_gid="${CG_SANDBOX_EXPECTED_HOOK_GID:-$(id -g)}"
  fi

  local timeout_sec="${CG_PLUGIN_TIMEOUT_SEC:-15}"
  [[ "$timeout_sec" =~ ^[0-9]+$ && "$timeout_sec" -gt 0 ]] || timeout_sec="15"

  local ts_iso
  ts_iso="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  local eff_profile="${p_profile:-${CG_EFF_PROFILE:-${CG_ACTIVE_PROFILE:-ligero}}}"

  local hook h_uid h_gid h_mode h_rc
  local -a candidates=()

  # Orden lexicográfico estricto [0-9][0-9]-*
  local old_lc="${LC_ALL:-}"
  LC_ALL=C
  shopt -s nullglob
  candidates=("${CG_PLUGINS_DIR}"/[0-9][0-9]-*)
  shopt -u nullglob
  if [[ -n "$old_lc" ]]; then
    LC_ALL="$old_lc"
  else
    unset LC_ALL
  fi

  (( ${#candidates[@]} > 0 )) || return 0

  for hook in "${candidates[@]}"; do
    # 1. Rechazar enlaces simbólicos
    if [[ -L "$hook" ]]; then
      printf '%s [SECURITY-SKIP] symlink rechazado: %s\n' "$ts_iso" "$hook" >> "$plugin_log" 2>/dev/null || true
      cg_syslog warning "Plugin rechazado (symlink): ${hook}"
      continue
    fi

    # 2. Exigir archivo regular ejecutable
    if [[ ! -f "$hook" || ! -x "$hook" ]]; then
      continue
    fi

    # 3. Validar propiedad root:root (o esperada en sandbox)
    h_uid="$(stat -c '%u' -- "$hook" 2>/dev/null || echo -1)"
    h_gid="$(stat -c '%g' -- "$hook" 2>/dev/null || echo -1)"
    h_mode="$(stat -c '%a' -- "$hook" 2>/dev/null || echo 777)"

    if [[ "$h_uid" != "$expected_uid" || "$h_gid" != "$expected_gid" ]]; then
      printf '%s [SECURITY-SKIP] propietario inseguro (%s:%s != %s:%s): %s\n' \
        "$ts_iso" "$h_uid" "$h_gid" "$expected_uid" "$expected_gid" "$hook" >> "$plugin_log" 2>/dev/null || true
      cg_syslog warning "Plugin rechazado (propietario ${h_uid}:${h_gid}): ${hook}"
      continue
    fi

    # 4. Prohibir permiso de escritura para grupo u otros (mode & 0022 == 0)
    if [[ ! "$h_mode" =~ ^[0-7]{3,4}$ ]] || (( (8#${h_mode} & 8#0022) != 0 )); then
      printf '%s [SECURITY-SKIP] permisos escribibles por grupo/otros (%s): %s\n' \
        "$ts_iso" "$h_mode" "$hook" >> "$plugin_log" 2>/dev/null || true
      cg_syslog warning "Plugin rechazado (permisos inseguros ${h_mode}): ${hook}"
      continue
    fi

    # 5. Ejecutar en entorno limpio v1 con timeout acotado (nunca bloquea ni aborta el core)
    h_rc=0
    env -i \
      PATH="${PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}" \
      HOME="/root" \
      LC_ALL="C.UTF-8" \
      CG_SCHEMA_VERSION="1" \
      CG_EVENT="$event_name" \
      CG_TIMESTAMP="$ts_iso" \
      CG_SCAN_TYPE="$p_scan_type" \
      CG_PROFILE="$eff_profile" \
      CG_TARGET_PATH="$p_target_path" \
      CG_THREAT_NAME="$p_threat_name" \
      CG_SHA256="$p_sha256" \
      CG_QUARANTINE_ID="$p_qid" \
      CG_OWNER_UID="$p_owner_uid" \
      CG_OWNER_USER="$p_owner_user" \
      CG_MANIFEST_PATH="$CG_MANIFEST_PATH" \
      CG_EXIT_CODE="$p_exit_code" \
      timeout "${timeout_sec}s" "$hook" >> "$plugin_log" 2>&1 || h_rc=$?

    if (( h_rc == 124 )); then
      printf '%s [PLUGIN-TIMEOUT] %s excedió %ss (event=%s)\n' \
        "$ts_iso" "$hook" "$timeout_sec" "$event_name" >> "$plugin_log" 2>/dev/null || true
      cg_syslog warning "Plugin timeout (${timeout_sec}s): ${hook}"
    elif (( h_rc != 0 )); then
      printf '%s [PLUGIN-ERROR] %s finalizó con rc=%s (event=%s)\n' \
        "$ts_iso" "$hook" "$h_rc" "$event_name" >> "$plugin_log" 2>/dev/null || true
    fi
  done

  return 0
}

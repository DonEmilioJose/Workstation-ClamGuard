#!/usr/bin/env bash
# ==============================================================================
# lib/core.sh — Núcleo de logging, configuración segura, JSON puro y CG_ROOT_PREFIX
# Estándar: 100% Bash nativo (Zero-Dependencies)
# ==============================================================================

[[ -n "${_CG_CORE_LOADED:-}" ]] && return 0
readonly _CG_CORE_LOADED=1

CG_APP_NAME="Workstation-ClamGuard"
CG_VERSION="${CG_VERSION:-1.0.0}"
CG_LICENSE_SPDX="GPL-2.0-or-later"
CG_REPO_URL="${CG_REPO_URL:-https://github.com/DonEmilioJose/Workstation-ClamGuard}"
CG_REPO_GIT_URL="${CG_REPO_GIT_URL:-https://github.com/DonEmilioJose/Workstation-ClamGuard.git}"
CG_REPO_BRANCH="${CG_REPO_BRANCH:-main}"
CG_ROOT_PREFIX="${CG_ROOT_PREFIX:-}"

# ------------------------------------------------------------------------------
# Resolución de raíz del repositorio / plantillas
# ------------------------------------------------------------------------------
cg_repo_root() {
  local self_dir parent_dir prefix
  self_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  parent_dir="$(cd "${self_dir}/.." && pwd)"
  prefix="${CG_ROOT_PREFIX%/}"

  if [[ -f "${parent_dir}/etc/config.conf" ]]; then
    printf '%s\n' "$parent_dir"
  elif [[ -d "${prefix}/usr/local/share/clamguard" ]]; then
    printf '%s\n' "${prefix}/usr/local/share/clamguard"
  else
    printf '%s\n' "$parent_dir"
  fi
}

# ------------------------------------------------------------------------------
# Inicialización dinámica de rutas (soporte universal CG_ROOT_PREFIX)
# ------------------------------------------------------------------------------
cg_init_paths() {
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  CG_ETC_DIR="${prefix}/etc/clamguard"
  CG_CONFIG_FILE="${CG_ETC_DIR}/config.conf"
  CG_ROLES_DIR="${CG_ETC_DIR}/roles"
  CG_PLUGINS_DIR="${CG_ETC_DIR}/plugins.d"

  CG_QUARANTINE_DIR="${prefix}/var/quarantine/clamguard"
  CG_MANIFEST_PATH="${CG_QUARANTINE_DIR}/manifest.tsv"
  CG_LOG_DIR="${prefix}/var/log/clamav"
  CG_STATE_DIR="${prefix}/var/lib/clamguard"
  CG_VAR_CLAMAV_DIR="${prefix}/var/lib/clamav"
  CG_VAR_FANGFRISCH_DIR="${prefix}/var/lib/fangfrisch"
  CG_RUN_DIR="${prefix}/var/tmp/clamguard"
  CG_JOBS_DIR="${CG_RUN_DIR}/jobs"
  CG_RUN_PRIV_TMP_DIR="${CG_RUN_DIR}/.tmp"
  CG_LOCK_DIR="${CG_RUN_DIR}/locks"
  CG_ACTIVITY_STATE_FILE="${CG_RUN_DIR}/activity.state"
  CG_PAUSE_RUNTIME_FILE="${CG_RUN_DIR}/pause.state"
  CG_PAUSE_PERSIST_FILE="${CG_ETC_DIR}/pause.conf"
  CG_WHITELIST_FILE="${CG_ETC_DIR}/whitelist.tsv"
  CG_EXCLUSIONS_FILE="${CG_ETC_DIR}/exclusions.tsv"
  CG_CLAMAV_FP_FILE="${CG_VAR_CLAMAV_DIR}/clamguard-local.fp"
  CG_HISTORY_FILE="${CG_STATE_DIR}/history.tsv"

  CG_CLAMAV_ETC_DIR="${prefix}/etc/clamav"
  CG_CLAMD_CONF="${CG_CLAMAV_ETC_DIR}/clamd.conf"
  CG_SYSTEMD_DIR="${prefix}/etc/systemd/system"
  CG_CLAMONACC_DROPIN_DIR="${CG_SYSTEMD_DIR}/clamav-clamonacc.service.d"
  CG_CLAMONACC_DROPIN_FILE="${CG_CLAMONACC_DROPIN_DIR}/clamguard.conf"
  CG_FRESHCLAM_DROPIN_DIR="${CG_SYSTEMD_DIR}/clamav-freshclam.service.d"
  CG_FRESHCLAM_DROPIN_FILE="${CG_FRESHCLAM_DROPIN_DIR}/clamguard.conf"
  CG_TMPFILES_DIR="${prefix}/etc/tmpfiles.d"
  CG_TMPFILES_CONF="${CG_TMPFILES_DIR}/clamguard.conf"
  CG_UDEV_DIR="${prefix}/etc/udev/rules.d"
  CG_POLKIT_DIR="${prefix}/usr/share/polkit-1/actions"
  CG_LOGROTATE_DIR="${prefix}/etc/logrotate.d"
  CG_FANGFRISCH_DIR="${prefix}/etc/fangfrisch"
  CG_FANGFRISCH_CONF="${CG_FANGFRISCH_DIR}/fangfrisch.conf"

  CG_INSTALL_BIN_DIR="${prefix}/usr/local/bin"
  CG_INSTALL_LIB_DIR="${prefix}/usr/local/lib/clamguard"
  CG_INSTALL_LIBEXEC_DIR="${prefix}/usr/local/libexec/clamguard"
  CG_INSTALL_SHARE_DIR="${prefix}/usr/local/share/clamguard"
  CG_BUILD_INFO_FILE="${CG_INSTALL_SHARE_DIR}/BUILD_INFO"
  CG_LICENSE_FILE="${CG_INSTALL_SHARE_DIR}/LICENSE"
  CG_NEMO_ACTIONS_DIR="${prefix}/usr/share/nemo/actions"
  CG_XDG_AUTOSTART_DIR="${prefix}/etc/xdg/autostart"
  CG_APPLICATIONS_DIR="${prefix}/usr/share/applications"
  CG_ICONS_STATUS_DIR="${prefix}/usr/share/icons/hicolor/scalable/status"
  CG_ICONS_APPS_DIR="${prefix}/usr/share/icons/hicolor/scalable/apps"

  if [[ -n "$prefix" ]]; then
    CG_PROC_MEMINFO="${prefix}/proc/meminfo"
    CG_SYS_POWER_DIR="${prefix}/sys/class/power_supply"
    if [[ -f "${prefix}/proc/mounts" ]]; then
      CG_PROC_MOUNTS="${prefix}/proc/mounts"
    else
      CG_PROC_MOUNTS="/proc/mounts"
    fi
  else
    CG_PROC_MEMINFO="/proc/meminfo"
    CG_SYS_POWER_DIR="/sys/class/power_supply"
    CG_PROC_MOUNTS="/proc/mounts"
  fi
}

# ------------------------------------------------------------------------------
# Directorios seguros en disco (/var/tmp/clamguard) y temporales con Fallo Temprano (ADR-012)
# ------------------------------------------------------------------------------
cg_ensure_safe_run_dir() {
  cg_init_paths
  if ! cg_is_root; then
    return 0
  fi

  # Protección anti-symlink / anti-squatting en /var/tmp (sticky-bit 1777)
  if [[ -L "$CG_RUN_DIR" ]]; then
    rm -f "$CG_RUN_DIR" 2>/dev/null || true
  elif [[ -z "${CG_ROOT_PREFIX:-}" && "${EUID:-$(id -u)}" -eq 0 && -e "$CG_RUN_DIR" ]]; then
    local owner_uid
    owner_uid="$(stat -c '%u' "$CG_RUN_DIR" 2>/dev/null || echo 1)"
    if [[ "$owner_uid" != "0" ]]; then
      rm -rf "$CG_RUN_DIR" 2>/dev/null || true
    fi
  fi

  local sub
  for sub in "$CG_JOBS_DIR" "$CG_LOCK_DIR" "$CG_RUN_PRIV_TMP_DIR"; do
    [[ -L "$sub" ]] && rm -f "$sub" 2>/dev/null || true
  done

  if ! mkdir -p "$CG_RUN_DIR" "$CG_JOBS_DIR" "$CG_LOCK_DIR" "$CG_RUN_PRIV_TMP_DIR" 2>/dev/null; then
    cg_log_error "Fallo temprano: imposible inicializar '${CG_RUN_DIR}' (almacenamiento agotado o sin permisos)."
    return 28
  fi

  chmod 0755 "$CG_RUN_DIR" "$CG_JOBS_DIR" "$CG_LOCK_DIR" 2>/dev/null || true
  if [[ -z "${CG_ROOT_PREFIX:-}" && "${EUID:-$(id -u)}" -eq 0 ]] && id -u clamav >/dev/null 2>&1; then
    chown root:clamav "$CG_RUN_PRIV_TMP_DIR" 2>/dev/null || true
    chmod 0750 "$CG_RUN_PRIV_TMP_DIR" 2>/dev/null || true
  else
    chmod 0700 "$CG_RUN_PRIV_TMP_DIR" 2>/dev/null || true
  fi
  return 0
}

cg_mktemp_work() {
  local tag="${1:-work}"
  local target_var="${2:-}"
  cg_init_paths

  local work_dir=""
  if cg_is_root; then
    cg_ensure_safe_run_dir || return $?
    work_dir="$CG_RUN_PRIV_TMP_DIR"
  else
    local uhome="${CG_SANDBOX_USER_HOME:-${HOME:-}}"
    if [[ -z "$uhome" || ! -d "$uhome" ]]; then
      uhome="/tmp"
    fi
    work_dir="${uhome%/}/.cache/clamguard/tmp"
    if ! mkdir -p "$work_dir" 2>/dev/null; then
      cg_log_error "Fallo temprano: no se pudo crear '${work_dir}' (cuota o disco agotado)."
      return 28
    fi
    chmod 0700 "$(dirname "$work_dir")" "$work_dir" 2>/dev/null || true
  fi

  local _tmp_p=""
  if ! _tmp_p="$(mktemp "${work_dir}/${tag}.XXXXXX" 2>/dev/null)"; then
    cg_log_error "Fallo temprano: imposible crear archivo temporal en '${work_dir}' (sin espacio o inodos agotados)."
    return 28
  fi

  if [[ -n "${CG_SIMULATE_ENOSPC_DIR:-}" && "$work_dir" == "${CG_SIMULATE_ENOSPC_DIR}"* ]]; then
    rm -f "$_tmp_p" 2>/dev/null || true
    cg_log_error "Fallo temprano: sin bloques libres en '${work_dir}' (almacenamiento o cuota agotada)."
    return 28
  fi

  # Sonda de 1 byte contra ENOSPC con inodos libres
  if ! printf 'x' > "$_tmp_p" 2>/dev/null; then
    rm -f "$_tmp_p" 2>/dev/null || true
    cg_log_error "Fallo temprano: sin bloques libres en '${work_dir}' (almacenamiento o cuota agotada)."
    return 28
  fi
  : > "$_tmp_p"

  if [[ -n "$target_var" ]]; then
    printf -v "$target_var" '%s' "$_tmp_p"
  else
    printf '%s\n' "$_tmp_p"
  fi
  return 0
}

# ------------------------------------------------------------------------------
# Colores ANSI (respeta TTY, NO_COLOR y TERM=dumb) y helpers de logging
# ------------------------------------------------------------------------------
cg_setup_colors() {
  if [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-}" != "dumb" ]]; then
    CG_CLR_RESET=$'\033[0m'
    CG_CLR_BOLD=$'\033[1m'
    CG_CLR_GREEN=$'\033[32m'
    CG_CLR_YELLOW=$'\033[33m'
    CG_CLR_RED=$'\033[31m'
    CG_CLR_CYAN=$'\033[36m'
    CG_CLR_DIM=$'\033[2m'
  else
    CG_CLR_RESET=""
    CG_CLR_BOLD=""
    CG_CLR_GREEN=""
    CG_CLR_YELLOW=""
    CG_CLR_RED=""
    CG_CLR_CYAN=""
    CG_CLR_DIM=""
  fi
}

cg_syslog() {
  local priority="${1:-info}"
  local message="${2:-}"
  if [[ -z "${CG_ROOT_PREFIX:-}" && "${CG_ENABLE_SYSLOG:-false}" == "true" ]]; then
    if command -v logger >/dev/null 2>&1; then
      logger -t clamguard -p "user.${priority}" -- "$message" 2>/dev/null || true
    fi
  fi
}

cg_log_info() {
  printf '%s[ℹ]%s %s\n' "${CG_CLR_CYAN}" "${CG_CLR_RESET}" "$*"
  cg_syslog info "$*"
}

cg_log_ok() {
  printf '%s[✔]%s %s\n' "${CG_CLR_GREEN}" "${CG_CLR_RESET}" "$*"
  cg_syslog notice "$*"
}

cg_log_warn() {
  printf '%s[⚠]%s %s\n' "${CG_CLR_YELLOW}" "${CG_CLR_RESET}" "$*"
  cg_syslog warning "$*"
}

cg_log_error() {
  printf '%s[❌]%s %s\n' "${CG_CLR_RED}" "${CG_CLR_RESET}" "$*" >&2
  cg_syslog err "$*"
}

cg_log_step() {
  printf '%s[⏳]%s %s\n' "${CG_CLR_BOLD}" "${CG_CLR_RESET}" "$*"
}

# ------------------------------------------------------------------------------
# Validación de privilegios
# ------------------------------------------------------------------------------
cg_is_root() {
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    return 0
  fi
  if [[ -n "${CG_ROOT_PREFIX:-}" && "${CG_ALLOW_NONROOT_SANDBOX:-0}" == "1" ]]; then
    return 0
  fi
  return 1
}

cg_require_root() {
  local action="${1:-esta operación}"
  if ! cg_is_root; then
    cg_log_error "La acción '${action}' requiere privilegios de root. Ejecuta: sudo clamguard ${action}"
    return 1
  fi
  return 0
}

# ------------------------------------------------------------------------------
# Valores por defecto y parser seguro de configuración (sin source ni eval)
# ------------------------------------------------------------------------------
cg_reset_config_defaults() {
  CG_ACTIVE_PROFILE="auto"
  CG_ACTIVE_ROLE="office"
  CG_CPU_QUOTA="auto"
  CG_NICE_LEVEL="auto"
  CG_IO_SCHED_CLASS="idle"
  CG_ON_BATTERY_DEFER="auto"
  CG_MAX_FILE_SIZE_MB="200"
  CG_USB_MAX_FILE_MB="500"
  CG_USB_DIALOG_TIMEOUT_SEC="60"
  CG_FANGFRISCH_FEEDS="auto"
  CG_ALLOW_USER_EXCLUSIONS="false"
  CG_LOG_RETENTION_DAYS="30"
  CG_QUARANTINE_RETENTION_DAYS="90"
  CG_SIGNATURE_MAX_AGE_HOURS="72"
  CG_PLUGIN_TIMEOUT_SEC="15"
  CG_SCAN_TARGETS="/home /tmp"
  CG_REALTIME_WATCH_DIRS="/home /media"
  CG_REALTIME_PRESET="ingress"
  CG_REALTIME_CUSTOM_DIRS=""
  CG_ONACCESS_MAX_FILE_MB="50"
  CG_LIGHT_PARALLEL_SCANS="false"
  CG_JOB_MAX_PAUSE_SEC="3600"
  CG_ROLE_EXCLUDE_PATTERNS="*/.cache/thumbnails/*|*/.cache/mesa_shader_cache/*|*/.local/share/Trash/*"
  CG_ROLE_NAME=""
  CG_ROLE_DESCRIPTION=""
}

cg_parse_kv_file() {
  local filepath="${1:-}"
  [[ -r "$filepath" ]] || return 1

  local line key val
  local allowed_regex='^CG_(ACTIVE_PROFILE|ACTIVE_ROLE|CPU_QUOTA|NICE_LEVEL|IO_SCHED_CLASS|ON_BATTERY_DEFER|USB_MAX_FILE_MB|USB_DIALOG_TIMEOUT_SEC|MAX_FILE_SIZE_MB|FANGFRISCH_FEEDS|ALLOW_USER_EXCLUSIONS|LOG_RETENTION_DAYS|QUARANTINE_RETENTION_DAYS|SIGNATURE_MAX_AGE_HOURS|PLUGIN_TIMEOUT_SEC|SCAN_TARGETS|REALTIME_WATCH_DIRS|REALTIME_PRESET|REALTIME_CUSTOM_DIRS|ONACCESS_MAX_FILE_MB|LIGHT_PARALLEL_SCANS|JOB_MAX_PAUSE_SEC|ROLE_EXCLUDE_PATTERNS|ROLE_NAME|ROLE_DESCRIPTION)$'

  while IFS= read -r line || [[ -n "$line" ]]; do
    # Eliminar retorno de carro CR y espacios iniciales/finales
    line="${line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    [[ -z "$line" || "$line" == \#* ]] && continue
    [[ "$line" == *=* ]] || continue

    key="${line%%=*}"
    val="${line#*=}"

    # Limpiar espacios en clave y valor
    key="${key%"${key##*[![:space:]]}"}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"

    [[ "$key" =~ $allowed_regex ]] || continue

    # Retirar comillas simples o dobles envolventes sin eval
    if [[ "$val" == \"*\" && ${#val} -ge 2 ]]; then
      val="${val:1:${#val}-2}"
    elif [[ "$val" == \'*\' && ${#val} -ge 2 ]]; then
      val="${val:1:${#val}-2}"
    fi

    printf -v "$key" '%s' "$val"
  done < "$filepath"
}

cg_load_config() {
  cg_init_paths
  cg_reset_config_defaults

  local repo_root template_cfg
  repo_root="$(cg_repo_root)"
  template_cfg="${repo_root}/etc/config.conf"
  if [[ -r "$template_cfg" ]]; then
    cg_parse_kv_file "$template_cfg" || true
  fi

  if [[ -r "$CG_CONFIG_FILE" ]]; then
    cg_parse_kv_file "$CG_CONFIG_FILE" || true
  fi
}

cg_set_config_key() {
  local filepath="${1:-}"
  local key="${2:-}"
  local value="${3:-}"

  if [[ -z "$filepath" || -z "$key" ]]; then
    cg_log_error "cg_set_config_key: archivo y clave requeridos"
    return 1
  fi

  local parent_dir tmp_file
  parent_dir="$(dirname "$filepath")"
  mkdir -p "$parent_dir"

  # Escapar dobles comillas dentro del valor si existieran
  local safe_val="${value//\"/\\\"}"

  if [[ ! -f "$filepath" ]]; then
    printf '%s="%s"\n' "$key" "$safe_val" > "$filepath"
    return 0
  fi

  tmp_file="$(mktemp "${parent_dir}/.cg_cfg.XXXXXX")"
  awk -v k="$key" -v v="$safe_val" '
    BEGIN { updated = 0 }
    $0 ~ ("^[[:space:]]*" k "=") {
      print k "=\"" v "\""
      updated = 1
      next
    }
    { print }
    END {
      if (!updated) {
        print k "=\"" v "\""
      }
    }
  ' "$filepath" > "$tmp_file"

  if [[ -f "$filepath" ]]; then
    chmod --reference="$filepath" "$tmp_file" 2>/dev/null || true
  fi
  mv -f "$tmp_file" "$filepath"
}

# ------------------------------------------------------------------------------
# Serialización JSON en Bash puro (Zero-Dependencies)
# ------------------------------------------------------------------------------
cg_json_escape() {
  local s="${1:-}"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

cg_json_bool() {
  local val="${1:-false}"
  case "$val" in
    true|TRUE|1|yes|YES) printf 'true' ;;
    *) printf 'false' ;;
  esac
}

# ------------------------------------------------------------------------------
# Codificación Base64URL sin padding (segura para argumentos estrictos Polkit)
# ------------------------------------------------------------------------------
cg_b64url_encode() {
  printf '%s' "${1:-}" | base64 -w0 | tr '+/' '-_' | tr -d '='
}

cg_b64url_decode_to_var() {
  local out_var="${1:-}"
  local b64u="${2:-}"
  local b64="${b64u//-/+}"
  b64="${b64//_//}"
  case $(( ${#b64} % 4 )) in
    2) b64="${b64}==" ;;
    3) b64="${b64}=" ;;
  esac
  local decoded=""
  IFS= read -r -d '' decoded < <(printf '%s' "$b64" | base64 -d 2>/dev/null; printf '\0') || true
  printf -v "$out_var" '%s' "$decoded"
}

# Inicializar rutas y colores al cargar el módulo
cg_setup_colors
cg_init_paths
cg_reset_config_defaults

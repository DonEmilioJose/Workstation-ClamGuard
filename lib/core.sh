#!/usr/bin/env bash
# ==============================================================================
# lib/core.sh — Núcleo de logging, configuración segura, JSON puro y CG_ROOT_PREFIX
# Estándar: 100% Bash nativo (Zero-Dependencies)
# ==============================================================================

[[ -n "${_CG_CORE_LOADED:-}" ]] && return 0
readonly _CG_CORE_LOADED=1

CG_APP_NAME="Workstation-ClamGuard"
CG_VERSION="${CG_VERSION:-1.0.2}"
CG_LICENSE_SPDX="GPL-2.0-or-later"
CG_REPO_URL="${CG_REPO_URL:-https://github.com/DonEmilioJose/Workstation-ClamGuard}"
CG_ISSUES_URL="${CG_ISSUES_URL:-${CG_REPO_URL}/issues}"
CG_REPO_GIT_URL="${CG_REPO_GIT_URL:-https://github.com/DonEmilioJose/Workstation-ClamGuard.git}"
CG_REPO_BRANCH="${CG_REPO_BRANCH:-main}"
CG_RELEASE_BASE_URL="${CG_RELEASE_BASE_URL:-}"
CG_TREE_RAW_BASE_URL="${CG_TREE_RAW_BASE_URL:-}"
CG_TREE_ARCHIVE_URL="${CG_TREE_ARCHIVE_URL:-}"
CG_OFFICIAL_SIGNER_PRINCIPAL="ercasteran@gmail.com"
CG_OFFICIAL_SIGNER_KEY_TYPE="ssh-ed25519"
CG_OFFICIAL_SIGNER_PUBKEY="AAAAC3NzaC1lZDI1NTE5AAAAIC62UFzftpHFy/kHVi2xm4R+w4IUXNpp+TwTA+9jMIHM"
CG_OFFICIAL_SIGNER_FINGERPRINT="SHA256:0oCgy6BZDlFENxXA3WXUBJ3Bd42svFrKPJ0OtD0dfk0"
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
  CG_MILESTONES_FILE="${CG_STATE_DIR}/milestones.tsv"
  CG_THREATS_LEDGER_FILE="${CG_STATE_DIR}/threats.tsv"
  CG_ALLOWED_SIGNERS_ETC="${CG_ETC_DIR}/allowed_signers"
  CG_UPDATE_CACHE_FILE="${CG_RUN_DIR}/update-check.state"
  CG_UPDATE_LOCK_FILE="${CG_LOCK_DIR}/self-update.lock"
  CG_UPDATE_NOTIFIED_FILE="${CG_STATE_DIR}/last_notified_update.sha"
  CG_EPHEMERAL_STATE_FILE="${CG_RUN_DIR}/ephemeral-clamd.state"
  CG_EPHEMERAL_LOCK_FILE="${CG_LOCK_DIR}/ephemeral-clamd.lock"
  CG_DIVERTS_DIR="${CG_STATE_DIR}/diverts"
  CG_DIVERTS_MANIFEST="${CG_DIVERTS_DIR}/manifest.tsv"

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
  CG_ALLOWED_SIGNERS_SHARE="${CG_INSTALL_SHARE_DIR}/allowed_signers"
  CG_BUILD_INFO_FILE="${CG_INSTALL_SHARE_DIR}/BUILD_INFO"
  CG_LICENSE_FILE="${CG_INSTALL_SHARE_DIR}/LICENSE"
  CG_NEMO_ACTIONS_DIR="${prefix}/usr/share/nemo/actions"
  CG_THUNAR_XDG_DIR="${prefix}/etc/xdg/Thunar"
  CG_THUNAR_SENDTO_DIR="${prefix}/usr/share/Thunar/sendto"
  CG_KIO_SERVICEMENUS_DIR="${prefix}/usr/share/kio/servicemenus"
  CG_KSERVICES5_DIR="${prefix}/usr/share/kservices5/ServiceMenus"
  CG_KSERVICES5_ROOT_DIR="${prefix}/usr/share/kservices5"
  CG_SYSTEMD_SLEEP_DIR="${prefix}/lib/systemd/system-sleep"
  CG_SKEL_DIR="${prefix}/etc/skel"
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
# Elevación resiliente Polkit/sudo y canalización de errores a GitHub (ADR-015)
# ------------------------------------------------------------------------------
cg_sanitize_error_msg() {
  local raw="${1:-}"
  [[ -n "$raw" ]] || return 0

  local home_dir="${HOME:-}"
  printf '%s\n' "$raw" | awk -v h="$home_dir" '
    {
      line = $0
      sub(/\r$/, "", line)
      low = tolower(line)
      if (low ~ /this incident (has been|will be) reported\.?/) next
      if (low ~ /este incidente (ha sido|será|sera) reportado\.?/) next
      if (line ~ /^==== AUTHENTICATING FOR .* ====$/) next
      if (line ~ /^==== AUTHENTICATION FAILED ====$/) next
      if (line ~ /^Authenticating as: /) next
      if (length(h) > 1) {
        idx = index(line, h)
        while (idx > 0) {
          line = substr(line, 1, idx - 1) "~" substr(line, idx + length(h))
          idx = index(line, h)
        }
      }
      gsub(/\/home\/[^\/[:space:]:"'\'']+/, "~", line)
      if (line ~ /^[[:space:]]*$/) {
        if (!prev_blank && seen_any) {
          print ""
          prev_blank = 1
        }
        next
      }
      print line
      seen_any = 1
      prev_blank = 0
    }
  ' | sed -e 's/[[:space:]]*$//' | awk 'NF{p=1} p'
}

cg_format_short_commit() {
  local raw="${1:-unknown}"
  [[ -n "$raw" ]] || raw="unknown"
  if [[ "$raw" =~ ^[0-9a-fA-F]{13,}$ ]]; then
    printf '%s\n' "${raw:0:12}"
  else
    printf '%s\n' "$raw"
  fi
}

# Cierra descriptores de archivo heredados (3 <= fd < 250) antes de lanzar
# demonios desacoplados para evitar fugas de flock/locks (ADR-026).
cg_close_extra_fds() {
  local fd_path fd_num
  local -a extra_fds=()
  if [[ -d /proc/self/fd ]]; then
    for fd_path in /proc/self/fd/*; do
      fd_num="${fd_path##*/}"
      if [[ "$fd_num" =~ ^[0-9]+$ ]] && (( fd_num >= 3 && fd_num < 250 )); then
        extra_fds+=("$fd_num")
      fi
    done
    for fd_num in "${extra_fds[@]}"; do
      eval "exec ${fd_num}>&-" 2>/dev/null || true
    done
  fi
}

cg_recommend_github_issue() {
  local action_label="${1:-operación}"
  local rc="${2:-1}"
  local raw_detail="${3:-}"
  local ver="${CG_VERSION:-1.0.2}"
  local commit="unknown"
  local de="${CG_HW_DESKTOP:-${XDG_CURRENT_DESKTOP:-unknown}}"

  if [[ -r "${CG_BUILD_INFO_FILE:-}" ]]; then
    local b_ver="" b_com=""
    b_ver="$(awk -F= '$1=="CG_BUILD_VERSION"{gsub(/"/,"",$2); print $2; exit}' "$CG_BUILD_INFO_FILE" 2>/dev/null || true)"
    b_com="$(awk -F= '$1=="CG_BUILD_COMMIT"{gsub(/"/,"",$2); print $2; exit}' "$CG_BUILD_INFO_FILE" 2>/dev/null || true)"
    [[ -n "$b_ver" ]] && ver="$b_ver"
    [[ -n "$b_com" ]] && commit="$(cg_format_short_commit "$b_com")"
  fi

  local detail_one=""
  if [[ -n "$raw_detail" ]]; then
    detail_one="$(cg_sanitize_error_msg "$raw_detail" | tr '\n' ' ' | sed -e 's/[[:space:]]\+/ /g' -e 's/^ //; s/ $//')"
    if (( ${#detail_one} > 180 )); then
      detail_one="${detail_one:0:177}..."
    fi
  fi

  printf '%s[ℹ]%s Si el problema persiste, te recomendamos dejar un comentario en el repositorio oficial:\n' "${CG_CLR_CYAN}" "${CG_CLR_RESET}" >&2
  printf '    %s\n' "${CG_ISSUES_URL}" >&2
  if [[ -n "$detail_one" ]]; then
    printf '    Diagnóstico: %s v%s (%s) | DE=%s | acción=%s | rc=%s | detalle=%s\n' \
      "${CG_APP_NAME}" "$ver" "$commit" "$de" "$action_label" "$rc" "$detail_one" >&2
  else
    printf '    Diagnóstico: %s v%s (%s) | DE=%s | acción=%s | rc=%s\n' \
      "${CG_APP_NAME}" "$ver" "$commit" "$de" "$action_label" "$rc" >&2
  fi
}

cg_has_polkit_login_session() {
  local cgroup_file="${CG_TEST_CGROUP_FILE:-/proc/self/cgroup}"
  [[ -r "$cgroup_file" ]] || return 1
  grep -Eq '/session-[^/]+\.scope([[:space:]]|$)' "$cgroup_file" 2>/dev/null
}

_cg_mktemp_err() {
  local err_dir=""
  if [[ -n "${HOME:-}" && -d "${HOME}" ]]; then
    err_dir="${HOME%/}/.cache/clamguard/tmp"
    mkdir -p "$err_dir" 2>/dev/null && chmod 0700 "$err_dir" 2>/dev/null || err_dir="/tmp"
  else
    err_dir="/tmp"
  fi
  mktemp "${err_dir}/pkerr.XXXXXX" 2>/dev/null || mktemp "/tmp/cg_pkerr.XXXXXX" 2>/dev/null || true
}

_cg_handle_elevated_failure() {
  local tier="${1:-admin}"
  local quiet_126="${2:-false}"
  local action_name="${3:-operación}"
  local rc="${4:-1}"
  local raw_err="${5:-}"

  if [[ "$quiet_126" == "true" && "$rc" -eq 126 ]]; then
    return 126
  fi

  local clean_err=""
  clean_err="$(cg_sanitize_error_msg "$raw_err")"

  local is_polkit_session_bug="false"
  if printf '%s' "$raw_err" | grep -qiE 'No session for cookie|No authentication agent found|polkit-agent-helper-1'; then
    is_polkit_session_bug="true"
  fi

  local is_internal_helper_err="false"
  if [[ "$clean_err" == *"[❌]"* ]]; then
    is_internal_helper_err="true"
  fi

  if [[ "$is_polkit_session_bug" != "true" && "$is_internal_helper_err" != "true" ]]; then
    if [[ "$rc" -eq 130 ]] \
       || printf '%s' "$raw_err" | grep -qiE 'dismissed|cancelled|canceled|not authorized|authentication failed|authentication failure|incorrect password|not in the sudoers file|no está en el archivo sudoers|a password is required|sorry, try again' \
       || [[ "$rc" -eq 126 ]]; then
      cg_log_warn "Autenticación cancelada o no autorizada. No se aplicaron cambios."
      return "$rc"
    fi
  fi

  if [[ "$rc" -eq 29 || "$rc" -eq 65 ]]; then
    if [[ -n "$clean_err" ]]; then
      if [[ "$clean_err" == *"[❌]"* ]]; then
        printf '%s\n' "$clean_err" >&2
      else
        cg_log_error "$clean_err"
      fi
    fi
    return "$rc"
  fi

  if [[ -n "$clean_err" ]]; then
    if [[ "$clean_err" == *"[❌]"* ]]; then
      printf '%s\n' "$clean_err" >&2
    else
      cg_log_error "$clean_err"
    fi
  fi
  cg_recommend_github_issue "$action_name" "$rc" "$clean_err"
  return "$rc"
}

_cg_run_sudo_helper() {
  local quiet_126="${1:-false}"
  local allow_rc1="${2:-false}"
  local helper_path="${3:-}"
  local action_name="${4:-}"
  shift 4 || true

  local -a env_args=("PKEXEC_UID=${EUID:-$(id -u)}")
  [[ -n "${CG_ROOT_PREFIX:-}" ]] && env_args+=("CG_ROOT_PREFIX=${CG_ROOT_PREFIX}")
  [[ -n "${CG_ALLOW_NONROOT_SANDBOX:-}" ]] && env_args+=("CG_ALLOW_NONROOT_SANDBOX=${CG_ALLOW_NONROOT_SANDBOX}")

  local err_tmp="" rc=0 raw_err=""
  err_tmp="$(_cg_mktemp_err)"
  if [[ -n "$err_tmp" ]]; then
    sudo env "${env_args[@]}" "$helper_path" "$action_name" "$@" 2>"$err_tmp" || rc=$?
    raw_err="$(cat "$err_tmp" 2>/dev/null || true)"
    rm -f "$err_tmp" 2>/dev/null || true
  else
    sudo env "${env_args[@]}" "$helper_path" "$action_name" "$@" || rc=$?
  fi

  if [[ "$rc" -eq 0 || ( "$allow_rc1" == "true" && "$rc" -eq 1 ) ]]; then
    if [[ -n "$raw_err" ]]; then
      local clean_ok_err=""
      clean_ok_err="$(cg_sanitize_error_msg "$raw_err")"
      [[ -n "$clean_ok_err" ]] && printf '%s\n' "$clean_ok_err" >&2
    fi
    return "$rc"
  fi

  _cg_handle_elevated_failure "sudo" "$quiet_126" "$action_name" "$rc" "$raw_err"
  return "$rc"
}

cg_exec_elevated() {
  local quiet_126="false"
  local allow_rc1="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --quiet-126) quiet_126="true"; shift ;;
      --allow-rc1) allow_rc1="true"; shift ;;
      *) break ;;
    esac
  done

  local tier="${1:-admin}"
  local helper_path="${2:-}"
  local action_name="${3:-}"
  shift 3 || true

  local is_tty="false"
  if [[ ( -t 0 && -t 1 ) || "${CG_TEST_FORCE_TTY:-0}" == "1" ]]; then
    is_tty="true"
  fi

  # Detección preventiva: en terminales interactivas sin session-*.scope (ej. gnome-terminal/VTE),
  # evitar doble contraseña pasando directamente a sudo para acciones que requieren autenticación.
  if [[ "$tier" == "admin" || "$tier" == "user" ]] \
     && [[ "$is_tty" == "true" ]] \
     && command -v sudo >/dev/null 2>&1 \
     && [[ -z "${CG_ROOT_PREFIX:-}" || "${CG_TEST_POLKIT_SESSION_MODE:-0}" == "1" ]] \
     && ! cg_has_polkit_login_session; then
    _cg_run_sudo_helper "$quiet_126" "$allow_rc1" "$helper_path" "$action_name" "$@"
    return $?
  fi

  if ! command -v pkexec >/dev/null 2>&1; then
    if [[ "$is_tty" == "true" || "${CG_TEST_ALLOW_SUDO_FALLBACK:-0}" == "1" ]] && command -v sudo >/dev/null 2>&1; then
      _cg_run_sudo_helper "$quiet_126" "$allow_rc1" "$helper_path" "$action_name" "$@"
      return $?
    fi
    cg_log_error "No se encontró 'pkexec' en PATH para ejecutar '${action_name}'."
    cg_recommend_github_issue "$action_name" "127" "pkexec no disponible en PATH"
    return 127
  fi

  local err_tmp="" rc=0 raw_err=""
  err_tmp="$(_cg_mktemp_err)"
  if [[ -n "$err_tmp" ]]; then
    pkexec "$helper_path" "$action_name" "$@" 2>"$err_tmp" || rc=$?
    raw_err="$(cat "$err_tmp" 2>/dev/null || true)"
    rm -f "$err_tmp" 2>/dev/null || true
  else
    pkexec "$helper_path" "$action_name" "$@" || rc=$?
  fi

  if [[ "$rc" -eq 0 || ( "$allow_rc1" == "true" && "$rc" -eq 1 ) ]]; then
    if [[ -n "$raw_err" ]]; then
      local clean_ok_err=""
      clean_ok_err="$(cg_sanitize_error_msg "$raw_err")"
      [[ -n "$clean_ok_err" ]] && printf '%s\n' "$clean_ok_err" >&2
    fi
    return "$rc"
  fi

  # Fallback reactivo a sudo si Polkit falla por falta de sesión o agente
  if printf '%s' "$raw_err" | grep -qiE 'No session for cookie|No authentication agent found|polkit-agent-helper-1'; then
    if [[ "$is_tty" == "true" || "${CG_TEST_ALLOW_SUDO_FALLBACK:-0}" == "1" ]] && command -v sudo >/dev/null 2>&1; then
      cg_log_info "Sesión Polkit no disponible en esta terminal; autenticando mediante sudo..."
      _cg_run_sudo_helper "$quiet_126" "$allow_rc1" "$helper_path" "$action_name" "$@"
      return $?
    fi
  fi

  _cg_handle_elevated_failure "$tier" "$quiet_126" "$action_name" "$rc" "$raw_err"
  return "$rc"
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
  CG_MAX_JOBS_PER_UID="4"
  CG_QUARANTINE_MIN_FREE_MB="64"
  CG_AUTO_UPDATE_MODE="notify"
  CG_UPDATE_CHECK_TTL_HOURS="6"
  CG_EPHEMERAL_CLAMD_ENABLED="true"
  CG_EPHEMERAL_CLAMD_MIN_MEM_MB="1843"
  CG_EPHEMERAL_CLAMD_EVICT_MEM_MB="512"
  CG_EPHEMERAL_CLAMD_IDLE_MIN="10"
  CG_UPDATE_CHANNEL="stable"
  CG_CLAMTK_COEXIST_MODE="keep_both"
  CG_ROLE_EXCLUDE_PATTERNS="*/.cache/thumbnails/*|*/.cache/mesa_shader_cache/*|*/.local/share/Trash/*"
  CG_ROLE_NAME=""
  CG_ROLE_DESCRIPTION=""
}

cg_parse_kv_file() {
  local filepath="${1:-}"
  [[ -r "$filepath" ]] || return 1

  local line key val
  local allowed_regex='^CG_(ACTIVE_PROFILE|ACTIVE_ROLE|CPU_QUOTA|NICE_LEVEL|IO_SCHED_CLASS|ON_BATTERY_DEFER|USB_MAX_FILE_MB|USB_DIALOG_TIMEOUT_SEC|MAX_FILE_SIZE_MB|FANGFRISCH_FEEDS|ALLOW_USER_EXCLUSIONS|LOG_RETENTION_DAYS|QUARANTINE_RETENTION_DAYS|SIGNATURE_MAX_AGE_HOURS|PLUGIN_TIMEOUT_SEC|SCAN_TARGETS|REALTIME_WATCH_DIRS|REALTIME_PRESET|REALTIME_CUSTOM_DIRS|ONACCESS_MAX_FILE_MB|LIGHT_PARALLEL_SCANS|JOB_MAX_PAUSE_SEC|MAX_JOBS_PER_UID|QUARANTINE_MIN_FREE_MB|AUTO_UPDATE_MODE|UPDATE_CHECK_TTL_HOURS|EPHEMERAL_CLAMD_ENABLED|EPHEMERAL_CLAMD_MIN_MEM_MB|EPHEMERAL_CLAMD_EVICT_MEM_MB|EPHEMERAL_CLAMD_IDLE_MIN|UPDATE_CHANNEL|CLAMTK_COEXIST_MODE|ROLE_EXCLUDE_PATTERNS|ROLE_NAME|ROLE_DESCRIPTION)$'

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

# ------------------------------------------------------------------------------
# Sanitización Unicode Bidi (RTLO) y controles de visualización (ADR-017 / HotFix 20)
# ------------------------------------------------------------------------------
cg_strip_bidi() {
  local s="${1:-}"
  local b
  for b in \
    $'\xe2\x80\x8e' $'\xe2\x80\x8f' \
    $'\xe2\x80\xaa' $'\xe2\x80\xab' $'\xe2\x80\xac' $'\xe2\x80\xad' $'\xe2\x80\xae' \
    $'\xe2\x81\xa6' $'\xe2\x81\xa7' $'\xe2\x81\xa8' $'\xe2\x81\xa9' \
    $'\xd8\x9c'; do
    s="${s//"$b"/}"
  done
  printf '%s' "$s"
}

cg_sanitize_display_text() {
  local s
  s="$(cg_strip_bidi "${1:-}")"
  s="$(printf '%s' "$s" | tr '\t\r\n' '   ' | LC_ALL=C tr -d '\001-\010\013\014\016-\037\177')"
  printf '%s' "$s"
}

cg_sanitize_multiline_text() {
  local s
  s="$(cg_strip_bidi "${1:-}")"
  s="$(printf '%s' "$s" | LC_ALL=C tr -d '\001-\010\013\014\015\016-\037\177')"
  printf '%s' "$s"
}

# ------------------------------------------------------------------------------
# Validación canónica anti-symlink y rutas críticas del SO (ADR-017 / HotFix 20)
# ------------------------------------------------------------------------------
cg_path_to_logical() {
  local raw="${1:-}"
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  if [[ -n "$prefix" && "$raw" == "${prefix}"/* ]]; then
    raw="${raw#"$prefix"}"
  elif [[ -n "$prefix" && "$raw" == "$prefix" ]]; then
    raw="/"
  fi

  while [[ "$raw" == *"//"* ]]; do
    raw="${raw//\/\//\/}"
  done
  if [[ "$raw" != "/" ]]; then
    raw="${raw%/}"
  fi
  printf '%s\n' "$raw"
}

cg_is_critical_os_path() {
  local raw="${1:-}"
  [[ -n "$raw" ]] || return 0

  local norm="$raw"
  while [[ "$norm" == *"//"* ]]; do
    norm="${norm//\/\//\/}"
  done
  [[ "$norm" != "/" ]] && norm="${norm%/}"

  local logical
  logical="$(cg_path_to_logical "$norm")"

  local p
  for p in "$norm" "$logical"; do
    [[ -n "$p" ]] || continue
    # Permitir explícitamente montajes extraíbles de usuario en /run/media/<user>/<vol>
    if [[ "$p" == /run/media/*/* ]]; then
      continue
    fi
    case "$p" in
      /|/etc|/etc/*|/usr|/usr/*|/bin|/bin/*|/sbin|/sbin/*|/lib|/lib/*|/lib32|/lib32/*|/lib64|/lib64/*|/libx32|/libx32/*|/boot|/boot/*|/root|/root/*|/var/spool/cron|/var/spool/cron/*|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*|/var/quarantine|/var/quarantine/*|/var/lib/clamav|/var/lib/clamav/*|/var/lib/clamguard|/var/lib/clamguard/*|/var/tmp/clamguard|/var/tmp/clamguard/*)
        return 0
        ;;
    esac
  done
  return 1
}

cg_path_has_symlink_ancestor() {
  local target="${1:-}"
  [[ "$target" == /* ]] || return 0

  local cur="" comp
  local -a parts=()
  IFS='/' read -r -a parts <<< "${target#/}"
  local idx last_idx=$(( ${#parts[@]} - 1 ))
  for (( idx = 0; idx <= last_idx; idx++ )); do
    comp="${parts[$idx]}"
    [[ -n "$comp" ]] || continue
    cur="${cur}/${comp}"
    if [[ -L "$cur" ]]; then
      return 0
    fi
    if (( idx < last_idx )) && [[ -e "$cur" && ! -d "$cur" ]]; then
      return 0
    fi
  done
  return 1
}

# ------------------------------------------------------------------------------
# Durabilidad fsync nativa y detección de montajes de red (ADR-017 / Fase 21)
# ------------------------------------------------------------------------------
cg_fsync_file() {
  local target="${1:-}"
  [[ -n "$target" && -e "$target" ]] || return 0
  if command -v sync >/dev/null 2>&1; then
    sync -- "$target" 2>/dev/null || true
  fi
  return 0
}

cg_list_network_mountpoints() {
  cg_init_paths
  local mounts_file="${CG_PROC_MOUNTS:-/proc/mounts}"
  [[ -r "$mounts_file" ]] || return 0

  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  awk -v pref="$prefix" '
    $3 ~ /^(nfs|nfs4|cifs|smb3|smbfs|ncpfs|afs|9p|ceph|glusterfs|davfs|fuse\.(sshfs|rclone|s3fs|gcsfuse|gvfsd-fuse|curlftpfs))$/ {
      mp = $2
      gsub(/\\040/, " ", mp)
      gsub(/\\011/, "\t", mp)
      gsub(/\\134/, "\\", mp)
      if (length(pref) > 0 && index(mp, pref) != 1) {
        if (mp == "/") mp = pref
        else mp = pref mp
      }
      if (!seen[mp]++) print mp
    }
  ' "$mounts_file" 2>/dev/null || true
}

cg_is_network_mount_path() {
  local target="${1:-}"
  [[ -n "$target" ]] || return 1

  local norm="$target"
  while [[ "$norm" == *"//"* ]]; do
    norm="${norm//\/\//\/}"
  done
  [[ "$norm" != "/" ]] && norm="${norm%/}"

  local logical
  logical="$(cg_path_to_logical "$norm")"

  local mp mp_logical
  while IFS= read -r mp; do
    [[ -n "$mp" ]] || continue
    [[ "$mp" != "/" ]] && mp="${mp%/}"
    mp_logical="$(cg_path_to_logical "$mp")"
    if [[ "$norm" == "$mp" || "$norm" == "${mp}/"* || "$logical" == "$mp_logical" || "$logical" == "${mp_logical}/"* ]]; then
      return 0
    fi
  done < <(cg_list_network_mountpoints)
  return 1
}

# Inicializar rutas y colores al cargar el módulo
cg_setup_colors
cg_init_paths
cg_reset_config_defaults

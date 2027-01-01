#!/usr/bin/env bash
# ==============================================================================
# lib/profiles.sh — Perfiles adaptativos (ligero/realtime) y roles globales
# ADR-002, ADR-003, ADR-004
# ==============================================================================

[[ -n "${_CG_PROFILES_LOADED:-}" ]] && return 0
readonly _CG_PROFILES_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi
if [[ -z "${_CG_HW_DETECT_LOADED:-}" ]]; then
  # shellcheck source=lib/hw_detect.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/hw_detect.sh"
fi

# ------------------------------------------------------------------------------
# Recomendación de perfil por hardware (umbral >= 15360 MiB [clase 16 GiB] y AC)
# ------------------------------------------------------------------------------
cg_recommend_profile() {
  if [[ -z "${CG_HW_RAM_MIB:-}" ]]; then
    cg_detect_hardware
  fi

  if (( CG_HW_RAM_MIB >= 15360 )) && [[ "${CG_HW_ON_AC:-true}" == "true" ]]; then
    printf 'realtime\n'
  else
    printf 'ligero\n'
  fi
}

# ------------------------------------------------------------------------------
# Cálculo dinámico de cuotas y parámetros efectivos (respetando overrides)
# ------------------------------------------------------------------------------
cg_compute_adaptive_quotas() {
  local requested_profile="${1:-}"

  if [[ -z "${CG_HW_RAM_MIB:-}" ]]; then
    cg_detect_hardware
  fi

  CG_RECOMMENDED_PROFILE="$(cg_recommend_profile)"

  if [[ "$requested_profile" == "ligero" || "$requested_profile" == "realtime" ]]; then
    CG_EFF_PROFILE="$requested_profile"
  elif [[ "${CG_ACTIVE_PROFILE:-auto}" == "ligero" || "${CG_ACTIVE_PROFILE:-auto}" == "realtime" ]]; then
    CG_EFF_PROFILE="$CG_ACTIVE_PROFILE"
  else
    CG_EFF_PROFILE="$CG_RECOMMENDED_PROFILE"
  fi

  # Cuota CPU adaptativa por número de núcleos
  if [[ -n "${CG_CPU_QUOTA:-}" && "${CG_CPU_QUOTA}" != "auto" ]]; then
    CG_EFF_CPU_QUOTA="$CG_CPU_QUOTA"
  else
    if (( CG_HW_CPU_CORES <= 2 )); then
      CG_EFF_CPU_QUOTA="25%"
    elif (( CG_HW_CPU_CORES <= 4 )); then
      CG_EFF_CPU_QUOTA="40%"
    elif (( CG_HW_CPU_CORES <= 8 )); then
      CG_EFF_CPU_QUOTA="80%"
    else
      CG_EFF_CPU_QUOTA="150%"
    fi
  fi

  # Nivel Nice adaptativo
  if [[ -n "${CG_NICE_LEVEL:-}" && "${CG_NICE_LEVEL}" != "auto" ]]; then
    CG_EFF_NICE_LEVEL="$CG_NICE_LEVEL"
  else
    if [[ "$CG_EFF_PROFILE" == "realtime" ]] && (( CG_HW_CPU_CORES > 4 )); then
      CG_EFF_NICE_LEVEL="15"
    else
      CG_EFF_NICE_LEVEL="19"
    fi
  fi

  # Clase de planificación de E/S
  if [[ -n "${CG_IO_SCHED_CLASS:-}" && "${CG_IO_SCHED_CLASS}" != "auto" ]]; then
    CG_EFF_IO_SCHED_CLASS="$CG_IO_SCHED_CLASS"
  else
    CG_EFF_IO_SCHED_CLASS="idle"
  fi

  # Aplazamiento en batería
  if [[ "${CG_ON_BATTERY_DEFER:-auto}" == "true" || "${CG_ON_BATTERY_DEFER:-auto}" == "false" ]]; then
    CG_EFF_ON_BATTERY_DEFER="$CG_ON_BATTERY_DEFER"
  else
    if [[ "${CG_HW_HAS_BATTERY:-false}" == "true" ]]; then
      CG_EFF_ON_BATTERY_DEFER="true"
    else
      CG_EFF_ON_BATTERY_DEFER="false"
    fi
  fi

  # Feeds gratuitos de Fangfrisch según RAM
  if [[ -n "${CG_FANGFRISCH_FEEDS:-}" && "${CG_FANGFRISCH_FEEDS}" != "auto" ]]; then
    CG_EFF_FANGFRISCH_FEEDS="$CG_FANGFRISCH_FEEDS"
  else
    if (( CG_HW_RAM_MIB >= 15360 )); then
      CG_EFF_FANGFRISCH_FEEDS="urlhaus,sanesecurity"
    else
      CG_EFF_FANGFRISCH_FEEDS="urlhaus"
    fi
  fi

  CG_EFF_USB_MAX_FILE_MB="${CG_USB_MAX_FILE_MB:-500}"
}

# ------------------------------------------------------------------------------
# Inicialización de configuración y localización de plantillas de rol
# ------------------------------------------------------------------------------
cg_merge_missing_config_keys() {
  cg_init_paths
  [[ -f "$CG_CONFIG_FILE" && ! -L "$CG_CONFIG_FILE" ]] || return 0

  local repo_root tpl=""
  repo_root="$(cg_repo_root)"
  if [[ -r "${repo_root}/etc/config.conf" ]]; then
    tpl="${repo_root}/etc/config.conf"
  elif [[ -r "${CG_INSTALL_SHARE_DIR}/etc/config.conf" ]]; then
    tpl="${CG_INSTALL_SHARE_DIR}/etc/config.conf"
  else
    return 0
  fi

  local line trimmed key added=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    trimmed="${line#"${line%%[![:space:]]*}"}"
    [[ "$trimmed" =~ ^(CG_[A-Z0-9_]+)= ]] || continue
    key="${BASH_REMATCH[1]}"
    if ! grep -Eq "^[[:space:]]*${key}=" "$CG_CONFIG_FILE" 2>/dev/null; then
      if (( added == 0 )); then
        printf '\n# --- Claves añadidas automáticamente por actualización Upgrade-Safe ---\n' >> "$CG_CONFIG_FILE"
      fi
      printf '%s\n' "$trimmed" >> "$CG_CONFIG_FILE"
      added=$(( added + 1 ))
    fi
  done < "$tpl"
  return 0
}

cg_ensure_config_initialized() {
  cg_init_paths
  mkdir -p "$CG_ETC_DIR" "$CG_ROLES_DIR" "$CG_PLUGINS_DIR"

  if [[ ! -f "$CG_CONFIG_FILE" ]]; then
    local repo_root tpl
    repo_root="$(cg_repo_root)"
    tpl="${repo_root}/etc/config.conf"
    if [[ -r "$tpl" ]]; then
      cp "$tpl" "$CG_CONFIG_FILE"
      chmod 0644 "$CG_CONFIG_FILE"
    else
      touch "$CG_CONFIG_FILE"
      chmod 0644 "$CG_CONFIG_FILE"
    fi
  else
    cg_merge_missing_config_keys
  fi
}

cg_find_role_template() {
  local role="${1:-}"
  local repo_root
  repo_root="$(cg_repo_root)"

  if [[ -r "${CG_ROLES_DIR}/${role}.conf" ]]; then
    printf '%s\n' "${CG_ROLES_DIR}/${role}.conf"
  elif [[ -r "${CG_INSTALL_SHARE_DIR}/etc/roles/${role}.conf" ]]; then
    printf '%s\n' "${CG_INSTALL_SHARE_DIR}/etc/roles/${role}.conf"
  elif [[ -r "${repo_root}/etc/roles/${role}.conf" ]]; then
    printf '%s\n' "${repo_root}/etc/roles/${role}.conf"
  else
    return 1
  fi
}

# ------------------------------------------------------------------------------
# Operaciones de Perfiles (list / apply)
# ------------------------------------------------------------------------------
cg_profile_list() {
  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas

  printf '%sPerfiles de Motor — Workstation-ClamGuard%s\n' "${CG_CLR_BOLD}" "${CG_CLR_RESET}"
  printf 'Hardware detectado: %s MiB RAM (~%s GiB) | %s cores | Batería: %s | Escritorio: %s (%s)\n\n' \
    "$CG_HW_RAM_MIB" "$CG_HW_RAM_GIB" "$CG_HW_CPU_CORES" "$CG_HW_HAS_BATTERY" "$CG_HW_DESKTOP" "$CG_HW_FILE_MANAGER"

  local p desc marks
  for p in ligero realtime; do
    marks=""
    if [[ "$p" == "$CG_EFF_PROFILE" ]]; then
      marks="${marks} [ACTIVO]"
    fi
    if [[ "$p" == "$CG_RECOMMENDED_PROFILE" ]]; then
      marks="${marks} [RECOMENDADO]"
    fi

    if [[ "$p" == "ligero" ]]; then
      desc="0 MB RAM en reposo (clamd y clamonacc detenidos/deshabilitados; clamscan bajo demanda y timers)"
    else
      desc="Protección residente en tiempo real (clamav-daemon + clamonacc activos; recomendado >= 16 GiB RAM)"
    fi

    printf '  - %-10s%s\n    %s\n' "$p" "$marks" "$desc"
  done

  printf '\nCuotas adaptativas efectivas (%s):\n' "$CG_EFF_PROFILE"
  printf '  CPUQuota=%s | Nice=%s | IOClass=%s | OnBatteryDefer=%s | Fangfrisch=%s | USBMax=%s MiB\n' \
    "$CG_EFF_CPU_QUOTA" "$CG_EFF_NICE_LEVEL" "$CG_EFF_IO_SCHED_CLASS" "$CG_EFF_ON_BATTERY_DEFER" "$CG_EFF_FANGFRISCH_FEEDS" "$CG_EFF_USB_MAX_FILE_MB"
}

cg_profile_apply() {
  local target="${1:-}"
  case "$target" in
    ligero|realtime|auto) ;;
    *)
      cg_log_error "Perfil no válido: '${target}'. Valores permitidos: ligero | realtime | auto"
      return 1
      ;;
  esac

  cg_require_root "profile apply ${target}" || return 1

  cg_load_config
  cg_detect_hardware

  local resolved="$target"
  if [[ "$target" == "auto" ]]; then
    resolved="$(cg_recommend_profile)"
    cg_log_info "Perfil recalculado automáticamente por hardware: ${resolved}"
  fi

  cg_compute_adaptive_quotas "$resolved"
  cg_ensure_config_initialized
  cg_set_config_key "$CG_CONFIG_FILE" "CG_ACTIVE_PROFILE" "$resolved"
  CG_ACTIVE_PROFILE="$resolved"

  # Re-renderizar fangfrisch si la función del gestor de paquetes está cargada
  if declare -F cg_pkg_configure_fangfrisch >/dev/null 2>&1; then
    cg_pkg_configure_fangfrisch "$CG_EFF_FANGFRISCH_FEEDS"
  fi

  # Gobernar demonios systemd según perfil elegido
  if declare -F cg_pkg_govern_daemons >/dev/null 2>&1; then
    cg_pkg_govern_daemons "$resolved"
  fi

  if declare -F cg_plugins_emit >/dev/null 2>&1; then
    cg_plugins_emit "on_profile_switch" "PROFILE=${resolved}" "TARGET_PATH=${CG_CONFIG_FILE}" "EXIT_CODE=0"
  fi

  cg_log_ok "Perfil '${resolved}' aplicado correctamente (CPUQuota=${CG_EFF_CPU_QUOTA}, Nice=${CG_EFF_NICE_LEVEL}, Fangfrisch=${CG_EFF_FANGFRISCH_FEEDS})."
}

# ------------------------------------------------------------------------------
# Operaciones de Roles Globales (list / apply)
# ------------------------------------------------------------------------------
cg_role_list() {
  cg_load_config
  printf '%sRoles Globales de Seguridad — Workstation-ClamGuard%s\n\n' "${CG_CLR_BOLD}" "${CG_CLR_RESET}"

  local r tpl marks desc
  for r in dev office strict; do
    marks=""
    if [[ "$r" == "${CG_ACTIVE_ROLE:-office}" ]]; then
      marks=" [ACTIVO]"
    fi
    desc=""
    if tpl="$(cg_find_role_template "$r" 2>/dev/null)"; then
      desc="$(awk -F'=' '/^CG_ROLE_DESCRIPTION=/{sub(/^[^=]*=/,""); gsub(/^["'\'']|["'\'']$/,""); print; exit}' "$tpl")"
    fi
    printf '  - %-8s%s\n    %s\n' "$r" "$marks" "${desc:-Sin descripción}"
  done
}

cg_role_apply() {
  local role="${1:-}"
  case "$role" in
    dev|office|strict) ;;
    *)
      cg_log_error "Rol no válido: '${role}'. Valores permitidos: dev | office | strict"
      return 1
      ;;
  esac

  cg_require_root "role apply ${role}" || return 1

  cg_load_config
  local tpl
  if ! tpl="$(cg_find_role_template "$role")"; then
    cg_log_error "No se encontró la plantilla para el rol '${role}'."
    return 1
  fi

  cg_ensure_config_initialized

  # Sincronizar copia de la plantilla en /etc/clamguard/roles/ si no es el mismo archivo
  local dest_tpl="${CG_ROLES_DIR}/${role}.conf"
  if [[ "$tpl" != "$dest_tpl" ]]; then
    cp "$tpl" "$dest_tpl"
    chmod 0644 "$dest_tpl"
  fi

  # Cargar valores de la plantilla de rol de forma segura
  cg_parse_kv_file "$dest_tpl"

  cg_set_config_key "$CG_CONFIG_FILE" "CG_ACTIVE_ROLE" "$role"
  cg_set_config_key "$CG_CONFIG_FILE" "CG_ROLE_EXCLUDE_PATTERNS" "${CG_ROLE_EXCLUDE_PATTERNS:-}"
  cg_set_config_key "$CG_CONFIG_FILE" "CG_MAX_FILE_SIZE_MB" "${CG_MAX_FILE_SIZE_MB:-200}"
  cg_set_config_key "$CG_CONFIG_FILE" "CG_USB_MAX_FILE_MB" "${CG_USB_MAX_FILE_MB:-500}"
  cg_set_config_key "$CG_CONFIG_FILE" "CG_ALLOW_USER_EXCLUSIONS" "${CG_ALLOW_USER_EXCLUSIONS:-false}"
  CG_ACTIVE_ROLE="$role"

  if declare -F cg_realtime_sync_clamd_config >/dev/null 2>&1; then
    cg_realtime_sync_clamd_config
  fi

  if declare -F cg_plugins_emit >/dev/null 2>&1; then
    cg_plugins_emit "on_profile_switch" "PROFILE=${CG_ACTIVE_PROFILE:-auto}" "TARGET_PATH=${CG_CONFIG_FILE}" "EXIT_CODE=0"
  fi

  cg_log_ok "Rol global '${role}' aplicado en ${CG_CONFIG_FILE} (ALLOW_USER_EXCLUSIONS=${CG_ALLOW_USER_EXCLUSIONS:-false})."
}

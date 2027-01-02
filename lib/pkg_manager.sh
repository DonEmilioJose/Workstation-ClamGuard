#!/usr/bin/env bash
# ==============================================================================
# lib/pkg_manager.sh — Instalación APT integral, Fangfrisch y gobierno systemd
# ADR-002: Suite ClamAV completa + control estricto de demonios por perfil
# ==============================================================================

[[ -n "${_CG_PKG_MANAGER_LOADED:-}" ]] && return 0
readonly _CG_PKG_MANAGER_LOADED=1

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
if [[ -z "${_CG_PATHS_EXCLUSIONS_LOADED:-}" ]]; then
  # shellcheck source=lib/paths_exclusions.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/paths_exclusions.sh"
fi

# Paquetes APT del ecosistema ClamAV y utilidades de estación de trabajo (sin clamtk — ADR-022)
readonly -a CG_APT_CLAMAV_PACKAGES=(
  clamav
  clamav-freshclam
  clamav-daemon
  clamdscan
  libclamunrar
  fangfrisch
  clamav-testfiles
  libnotify-bin
  zenity
)

readonly -a CG_APT_CLAMAV_FALLBACK_PACKAGES=(
  clamav
  clamav-freshclam
  clamav-daemon
  clamdscan
  fangfrisch
  clamav-testfiles
  libnotify-bin
  zenity
)

# ------------------------------------------------------------------------------
# Verificación rápida de paquetes base instalados (fast-path equipos legados — ADR-021)
# ------------------------------------------------------------------------------
_cg_pkg_all_base_installed() {
  command -v dpkg-query >/dev/null 2>&1 || return 1

  local pkg status
  for pkg in "${CG_APT_CLAMAV_FALLBACK_PACKAGES[@]}"; do
    status="$(dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null || true)"
    [[ "$status" == "install ok installed" ]] || return 1
  done

  if [[ -z "${CG_ROOT_PREFIX:-}" ]] && ! command -v pkexec >/dev/null 2>&1; then
    return 1
  fi
  return 0
}

# ------------------------------------------------------------------------------
# Instalación integral vía APT (con degradación segura si falta libclamunrar)
# ------------------------------------------------------------------------------
cg_pkg_install_apt() {
  cg_log_step "Actualizando índices APT e instalando ecosistema completo ClamAV + fangfrisch..."

  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  if ! DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${CG_APT_CLAMAV_PACKAGES[@]}"; then
    cg_log_warn "No se pudo instalar la suite con 'libclamunrar' (requiere repositorio multiverse/non-free). Reintentando sin libclamunrar..."
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${CG_APT_CLAMAV_FALLBACK_PACKAGES[@]}"
  fi

  # Asegurar pkexec en hosts reales donde no esté preinstalado
  if [[ -z "${CG_ROOT_PREFIX:-}" ]] && ! command -v pkexec >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq pkexec \
      || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq policykit-1 \
      || cg_log_warn "No se pudo instalar pkexec/policykit-1 automáticamente."
  fi

  cg_log_ok "Paquetes del ecosistema ClamAV instalados."
}

# ------------------------------------------------------------------------------
# Gobierno estricto de demonios systemd según perfil (ADR-002)
# ------------------------------------------------------------------------------
cg_pkg_govern_daemons() {
  local profile="${1:-ligero}"
  local pause_all="false" pause_rt="false"
  if declare -F cg_pause_is_active >/dev/null 2>&1; then
    cg_pause_is_active "all" && pause_all="true" || true
    cg_pause_is_active "realtime" && pause_rt="true" || true
  fi

  case "$profile" in
    ligero)
      cg_log_step "Aplicando gobierno de servicios para perfil 'ligero' (0 MB RAM en reposo)..."
      systemctl disable --now clamav-daemon clamav-daemon.socket clamav-clamonacc >/dev/null 2>&1 || true
      systemctl stop clamguard-ephemeral-clamd.timer >/dev/null 2>&1 || true
      if [[ -f "${CG_EPHEMERAL_STATE_FILE:-}" ]]; then
        rm -f "$CG_EPHEMERAL_STATE_FILE" 2>/dev/null || true
      fi
      if [[ "$pause_all" == "true" ]]; then
        cg_log_info "Pausa global activa: se omite el arranque de clamav-freshclam."
      else
        systemctl enable --now clamav-freshclam >/dev/null 2>&1 || true
      fi
      cg_log_ok "Servicios gobernados: clamav-daemon y clamav-clamonacc detenidos/deshabilitados; clamav-freshclam activo."
      ;;
    realtime)
      cg_log_step "Aplicando gobierno de servicios para perfil 'realtime' (protección residente)..."
      local rt_job_id=""
      if declare -F cg_job_create >/dev/null 2>&1; then
        cg_job_create "activating_realtime" "realtime_ctrl" "0" "0" "realtime" "" "$$" "Activando Tiempo Real (clamd + clamonacc)…"
        rt_job_id="$CG_CURRENT_JOB_ID"
      fi
      if declare -F cg_realtime_sync_clamd_config >/dev/null 2>&1; then
        cg_realtime_sync_clamd_config --no-reload
      fi
      if [[ "$pause_all" == "true" ]]; then
        cg_log_info "Pausa global activa: se omite el arranque de clamav-freshclam, clamav-daemon y clamav-clamonacc."
      else
        systemctl enable --now clamav-freshclam >/dev/null 2>&1 || true
        if [[ "$pause_rt" == "true" ]]; then
          cg_log_info "Pausa de Tiempo Real activa: se mantienen detenidos clamav-daemon y clamav-clamonacc."
        else
          systemctl enable --now clamav-daemon >/dev/null 2>&1 || true
          systemctl enable --now clamav-clamonacc >/dev/null 2>&1 || true
        fi
      fi
      if [[ -n "$rt_job_id" ]] && declare -F cg_job_finish >/dev/null 2>&1; then
        cg_job_finish "$rt_job_id" "0" "0" "ok" "true"
      fi
      cg_log_ok "Servicios gobernados: clamav-freshclam, clamav-daemon y clamav-clamonacc configurados."
      ;;
    *)
      cg_log_error "cg_pkg_govern_daemons: perfil desconocido '${profile}'"
      return 1
      ;;
  esac

  if [[ -f "${CG_SYSTEMD_DIR}/clamguard-incremental.service" ]] && declare -F cg_pkg_configure_systemd_units >/dev/null 2>&1; then
    cg_pkg_configure_systemd_units
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
}

# ------------------------------------------------------------------------------
# Renderizado adaptativo de unidades y timers systemd (ADR-006)
# ------------------------------------------------------------------------------
cg_pkg_configure_systemd_units() {
  cg_init_paths
  if [[ -z "${CG_EFF_CPU_QUOTA:-}" ]]; then
    cg_compute_adaptive_quotas "${CG_ACTIVE_PROFILE:-auto}"
  fi

  local repo_root tpl_dir
  repo_root="$(cg_repo_root)"
  if [[ -d "${CG_INSTALL_SHARE_DIR}/etc/systemd" ]]; then
    tpl_dir="${CG_INSTALL_SHARE_DIR}/etc/systemd"
  elif [[ -d "${repo_root}/etc/systemd" ]]; then
    tpl_dir="${repo_root}/etc/systemd"
  else
    cg_log_warn "Plantillas etc/systemd no encontradas; se omite renderizado systemd."
    return 0
  fi

  mkdir -p "$CG_SYSTEMD_DIR"

  local unit
  for unit in clamguard-incremental clamguard-weekly; do
    if [[ -r "${tpl_dir}/${unit}.service.tpl" ]]; then
      sed \
        -e "s/{{CG_NICE_LEVEL}}/${CG_EFF_NICE_LEVEL}/g" \
        -e "s/{{CG_IO_SCHED_CLASS}}/${CG_EFF_IO_SCHED_CLASS}/g" \
        -e "s/{{CG_CPU_QUOTA}}/${CG_EFF_CPU_QUOTA}/g" \
        "${tpl_dir}/${unit}.service.tpl" > "${CG_SYSTEMD_DIR}/${unit}.service"
      chmod 0644 "${CG_SYSTEMD_DIR}/${unit}.service"
    fi
    if [[ -r "${tpl_dir}/${unit}.timer" ]]; then
      cp "${tpl_dir}/${unit}.timer" "${CG_SYSTEMD_DIR}/${unit}.timer"
      chmod 0644 "${CG_SYSTEMD_DIR}/${unit}.timer"
    fi
  done

  if [[ -r "${tpl_dir}/clamguard-usb@.service.tpl" ]]; then
    sed \
      -e "s/{{CG_NICE_LEVEL}}/${CG_EFF_NICE_LEVEL}/g" \
      -e "s/{{CG_CPU_QUOTA}}/${CG_EFF_CPU_QUOTA}/g" \
      "${tpl_dir}/clamguard-usb@.service.tpl" > "${CG_SYSTEMD_DIR}/clamguard-usb@.service"
    chmod 0644 "${CG_SYSTEMD_DIR}/clamguard-usb@.service"
  fi

  if [[ -r "${tpl_dir}/clamguard-update.service.tpl" ]]; then
    cp "${tpl_dir}/clamguard-update.service.tpl" "${CG_SYSTEMD_DIR}/clamguard-update.service"
    chmod 0644 "${CG_SYSTEMD_DIR}/clamguard-update.service"
  fi
  if [[ -r "${tpl_dir}/clamguard-update.timer" ]]; then
    cp "${tpl_dir}/clamguard-update.timer" "${CG_SYSTEMD_DIR}/clamguard-update.timer"
    chmod 0644 "${CG_SYSTEMD_DIR}/clamguard-update.timer"
  fi
  if [[ -r "${tpl_dir}/clamguard-ephemeral-clamd.service.tpl" ]]; then
    cp "${tpl_dir}/clamguard-ephemeral-clamd.service.tpl" "${CG_SYSTEMD_DIR}/clamguard-ephemeral-clamd.service"
    chmod 0644 "${CG_SYSTEMD_DIR}/clamguard-ephemeral-clamd.service"
  fi
  if [[ -r "${tpl_dir}/clamguard-ephemeral-clamd.timer" ]]; then
    cp "${tpl_dir}/clamguard-ephemeral-clamd.timer" "${CG_SYSTEMD_DIR}/clamguard-ephemeral-clamd.timer"
    chmod 0644 "${CG_SYSTEMD_DIR}/clamguard-ephemeral-clamd.timer"
  fi
  if [[ -r "${tpl_dir}/clamguard-ephemeral-sleep.sh" ]]; then
    mkdir -p "$CG_SYSTEMD_SLEEP_DIR"
    cp "${tpl_dir}/clamguard-ephemeral-sleep.sh" "${CG_SYSTEMD_SLEEP_DIR}/clamguard-ephemeral-clamd"
    chmod 0755 "${CG_SYSTEMD_SLEEP_DIR}/clamguard-ephemeral-clamd"
  fi

  cg_log_ok "Unidades systemd adaptativas renderizadas en ${CG_SYSTEMD_DIR} (CPUQuota=${CG_EFF_CPU_QUOTA}, Nice=${CG_EFF_NICE_LEVEL}, IOClass=${CG_EFF_IO_SCHED_CLASS})."
}

# ------------------------------------------------------------------------------
# Despliegue de reglas udev USB/LUKS y acción de escritorio condicional (ADR-003/005)
# ------------------------------------------------------------------------------
cg_pkg_configure_udev_and_desktop() {
  cg_init_paths
  if [[ -z "${CG_HW_DESKTOP:-}" ]]; then
    cg_detect_hardware
  fi

  local repo_root udev_tpl nemo_tpl
  repo_root="$(cg_repo_root)"

  if [[ -r "${CG_INSTALL_SHARE_DIR}/etc/udev/99-clamguard-usb.rules" ]]; then
    udev_tpl="${CG_INSTALL_SHARE_DIR}/etc/udev/99-clamguard-usb.rules"
  elif [[ -r "${repo_root}/etc/udev/99-clamguard-usb.rules" ]]; then
    udev_tpl="${repo_root}/etc/udev/99-clamguard-usb.rules"
  else
    udev_tpl=""
  fi

  if [[ -n "$udev_tpl" ]]; then
    mkdir -p "$CG_UDEV_DIR"
    cp "$udev_tpl" "${CG_UDEV_DIR}/99-clamguard-usb.rules"
    chmod 0644 "${CG_UDEV_DIR}/99-clamguard-usb.rules"
    udevadm control --reload-rules >/dev/null 2>&1 || true
    cg_log_ok "Regla udev USB/LUKS instalada en ${CG_UDEV_DIR}/99-clamguard-usb.rules."
  fi

  if [[ -r "${CG_INSTALL_SHARE_DIR}/desktop/clamguard.nemo_action" ]]; then
    nemo_tpl="${CG_INSTALL_SHARE_DIR}/desktop/clamguard.nemo_action"
  elif [[ -r "${repo_root}/desktop/clamguard.nemo_action" ]]; then
    nemo_tpl="${repo_root}/desktop/clamguard.nemo_action"
  else
    nemo_tpl=""
  fi

  if declare -F cg_desktop_menus_install >/dev/null 2>&1; then
    cg_desktop_menus_install
  elif [[ "${CG_HW_SUPPORTS_NEMO_ACTION:-false}" == "true" && -n "$nemo_tpl" ]]; then
    mkdir -p "$CG_NEMO_ACTIONS_DIR"
    cp "$nemo_tpl" "${CG_NEMO_ACTIONS_DIR}/clamguard.nemo_action"
    chmod 0644 "${CG_NEMO_ACTIONS_DIR}/clamguard.nemo_action"
    cg_log_ok "Acción contextual Nemo instalada en ${CG_NEMO_ACTIONS_DIR}/clamguard.nemo_action."
  else
    cg_log_info "Entorno '${CG_HW_DESKTOP:-headless}' (${CG_HW_FILE_MANAGER:-none}): se omite instalación de .nemo_action (degradación limpia)."
  fi

  # Iconos SVG semánticos (color + simbólicos)
  local icons_src=""
  if [[ -d "${CG_INSTALL_SHARE_DIR}/desktop/icons" ]]; then
    icons_src="${CG_INSTALL_SHARE_DIR}/desktop/icons"
  elif [[ -d "${repo_root}/desktop/icons" ]]; then
    icons_src="${repo_root}/desktop/icons"
  fi

  if [[ -n "$icons_src" ]]; then
    mkdir -p "$CG_ICONS_STATUS_DIR" "$CG_ICONS_APPS_DIR"
    local svg_f svg_base
    for svg_f in "${icons_src}"/clamguard-*.svg; do
      [[ -f "$svg_f" ]] || continue
      svg_base="$(basename "$svg_f")"
      cp "$svg_f" "${CG_ICONS_STATUS_DIR}/${svg_base}"
      chmod 0644 "${CG_ICONS_STATUS_DIR}/${svg_base}"
    done
    if [[ -f "${icons_src}/clamguard-active.svg" ]]; then
      cp "${icons_src}/clamguard-active.svg" "${CG_ICONS_APPS_DIR}/clamguard-active.svg"
      chmod 0644 "${CG_ICONS_APPS_DIR}/clamguard-active.svg"
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
      gtk-update-icon-cache -f -t "${CG_ROOT_PREFIX%/}/usr/share/icons/hicolor" >/dev/null 2>&1 || true
    fi
    cg_log_ok "Iconos SVG semánticos instalados en ${CG_ICONS_STATUS_DIR}."
  fi

  # Lanzadores .desktop y XDG autostart (degradación limpia en headless)
  local app_desktop_tpl="" auto_desktop_tpl=""
  if [[ -r "${CG_INSTALL_SHARE_DIR}/desktop/clamguard-tray.desktop" ]]; then
    app_desktop_tpl="${CG_INSTALL_SHARE_DIR}/desktop/clamguard-tray.desktop"
  elif [[ -r "${repo_root}/desktop/clamguard-tray.desktop" ]]; then
    app_desktop_tpl="${repo_root}/desktop/clamguard-tray.desktop"
  fi
  if [[ -r "${CG_INSTALL_SHARE_DIR}/desktop/clamguard-tray-autostart.desktop" ]]; then
    auto_desktop_tpl="${CG_INSTALL_SHARE_DIR}/desktop/clamguard-tray-autostart.desktop"
  elif [[ -r "${repo_root}/desktop/clamguard-tray-autostart.desktop" ]]; then
    auto_desktop_tpl="${repo_root}/desktop/clamguard-tray-autostart.desktop"
  fi

  if [[ "${CG_HW_DESKTOP:-headless}" != "headless" ]]; then
    if [[ -n "$app_desktop_tpl" ]]; then
      mkdir -p "$CG_APPLICATIONS_DIR"
      cp "$app_desktop_tpl" "${CG_APPLICATIONS_DIR}/clamguard-tray.desktop"
      chmod 0644 "${CG_APPLICATIONS_DIR}/clamguard-tray.desktop"
    fi
    if [[ -n "$auto_desktop_tpl" ]]; then
      mkdir -p "$CG_XDG_AUTOSTART_DIR"
      cp "$auto_desktop_tpl" "${CG_XDG_AUTOSTART_DIR}/clamguard-tray.desktop"
      chmod 0644 "${CG_XDG_AUTOSTART_DIR}/clamguard-tray.desktop"
    fi
    cg_log_ok "Lanzadores de escritorio y autostart XDG instalados (${CG_HW_DESKTOP})."
  else
    cg_log_info "Entorno headless: se omite autostart XDG de bandeja del sistema (degradación limpia)."
  fi
}

# ------------------------------------------------------------------------------
# Configuración adaptativa de Fangfrisch (feeds gratuitos + plantillas API key)
# ------------------------------------------------------------------------------
cg_pkg_configure_fangfrisch() {
  local feeds_csv="${1:-urlhaus}"
  local force_reset="false"
  [[ "${2:-}" == "--force-reset" ]] && force_reset="true"
  local urlhaus_enabled="no"
  local sanesecurity_enabled="no"

  case ",${feeds_csv}," in
    *,urlhaus,*) urlhaus_enabled="yes" ;;
  esac
  case ",${feeds_csv}," in
    *,sanesecurity,*) sanesecurity_enabled="yes" ;;
  esac

  mkdir -p "$CG_FANGFRISCH_DIR" "$CG_VAR_FANGFRISCH_DIR"

  if [[ "$force_reset" != "true" && -f "$CG_FANGFRISCH_CONF" && ! -L "$CG_FANGFRISCH_CONF" ]]; then
    local tmp_ff=""
    tmp_ff="$(mktemp "${CG_FANGFRISCH_DIR}/.fangfrisch.XXXXXX" 2>/dev/null)" || return 1
    awk -v u_val="$urlhaus_enabled" -v s_val="$sanesecurity_enabled" '
      BEGIN { sec = ""; u_done = 0; s_done = 0 }
      /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
        if (sec == "urlhaus" && !u_done) { print "enabled = " u_val; u_done = 1 }
        if (sec == "sanesecurity" && !s_done) { print "enabled = " s_val; s_done = 1 }
        line = $0
        sub(/^[[:space:]]*\[/, "", line)
        sub(/\][[:space:]]*$/, "", line)
        sec = tolower(line)
        print $0
        next
      }
      (sec == "urlhaus" || sec == "sanesecurity") && /^[[:space:]]*enabled[[:space:]]*=/ {
        if (sec == "urlhaus") { print "enabled = " u_val; u_done = 1 }
        else { print "enabled = " s_val; s_done = 1 }
        next
      }
      { print }
      END {
        if (sec == "urlhaus" && !u_done) { print "enabled = " u_val }
        if (sec == "sanesecurity" && !s_done) { print "enabled = " s_val }
      }
    ' "$CG_FANGFRISCH_CONF" > "$tmp_ff"
    chmod 0640 "$tmp_ff"
    mv -f "$tmp_ff" "$CG_FANGFRISCH_CONF"
  else
    local repo_root tpl
    repo_root="$(cg_repo_root)"
    if [[ -r "${CG_INSTALL_SHARE_DIR}/etc/fangfrisch/fangfrisch.conf.tpl" ]]; then
      tpl="${CG_INSTALL_SHARE_DIR}/etc/fangfrisch/fangfrisch.conf.tpl"
    elif [[ -r "${repo_root}/etc/fangfrisch/fangfrisch.conf.tpl" ]]; then
      tpl="${repo_root}/etc/fangfrisch/fangfrisch.conf.tpl"
    else
      cg_log_warn "Plantilla fangfrisch.conf.tpl no encontrada; se omite renderizado."
      return 0
    fi

    sed \
      -e "s/{{URLHAUS_ENABLED}}/${urlhaus_enabled}/g" \
      -e "s/{{SANESECURITY_ENABLED}}/${sanesecurity_enabled}/g" \
      "$tpl" > "$CG_FANGFRISCH_CONF"
    chmod 0640 "$CG_FANGFRISCH_CONF"
  fi

  if command -v fangfrisch >/dev/null 2>&1 && [[ ! -f "${CG_VAR_FANGFRISCH_DIR}/db.sqlite" ]]; then
    fangfrisch --conf "$CG_FANGFRISCH_CONF" initdb >/dev/null 2>&1 || true
  fi

  cg_log_ok "Fangfrisch configurado en ${CG_FANGFRISCH_CONF} (urlhaus=${urlhaus_enabled}, sanesecurity=${sanesecurity_enabled})."
}

# ------------------------------------------------------------------------------
# Instalación completa (CLI: clamguard install)
# ------------------------------------------------------------------------------
_CG_PKG_REOPEN_CC_UIDS=" "

_cg_pkg_list_graphical_sessions() {
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"
  local seen_uids=" "
  local sid uid user rest stype sstate sdisp line k v bus_path

  if command -v loginctl >/dev/null 2>&1; then
    while read -r sid uid user rest; do
      [[ -n "$sid" && -n "$uid" && -n "$user" ]] || continue
      [[ "$uid" =~ ^[0-9]+$ ]] || continue
      [[ "$uid" == "0" ]] && continue
      [[ "$seen_uids" == *" ${uid} "* ]] && continue

      stype=""
      sstate=""
      sdisp=""
      while IFS= read -r line; do
        line="${line%$'\r'}"
        k="${line%%=*}"
        v="${line#*=}"
        case "$k" in
          Type)    stype="$v" ;;
          State)   sstate="$v" ;;
          Display) sdisp="$v" ;;
        esac
      done < <(loginctl show-session "$sid" -p Type -p State -p Display 2>/dev/null || true)

      [[ "$stype" == "x11" || "$stype" == "wayland" ]] || continue
      [[ "$sstate" == "active" || "$sstate" == "online" ]] || continue

      bus_path="${prefix}/run/user/${uid}/bus"
      if [[ -z "$prefix" ]]; then
        [[ -S "$bus_path" ]] || continue
      else
        [[ -S "$bus_path" || -f "$bus_path" ]] || continue
      fi

      seen_uids="${seen_uids}${uid} "
      printf '%s\t%s\t%s\t%s\t%s\n' "$uid" "$user" "$sdisp" "$stype" "$sid"
    done < <(loginctl list-sessions --no-legend 2>/dev/null || true)
  fi

  # Fallback para sudo o pkexec en sesión gráfica local cuando loginctl no reporta Display/sesión (ADR-016)
  local fb_uid="${SUDO_UID:-${PKEXEC_UID:-}}"
  local fb_user="${SUDO_USER:-}"
  if [[ -n "$fb_uid" && "$fb_uid" =~ ^[0-9]+$ && "$fb_uid" != "0" && "$seen_uids" != *" ${fb_uid} "* ]]; then
    if [[ -z "$fb_user" ]]; then
      if command -v getent >/dev/null 2>&1; then
        fb_user="$(getent passwd "$fb_uid" 2>/dev/null | cut -d: -f1 || true)"
      fi
      if [[ -z "$fb_user" ]] && command -v id >/dev/null 2>&1; then
        fb_user="$(id -nu "$fb_uid" 2>/dev/null || true)"
      fi
    fi
    bus_path="${prefix}/run/user/${fb_uid}/bus"
    local bus_ok="false"
    if [[ -z "$prefix" ]]; then
      [[ -S "$bus_path" ]] && bus_ok="true"
    else
      [[ -S "$bus_path" || -f "$bus_path" ]] && bus_ok="true"
    fi
    if [[ -n "$fb_user" && "$bus_ok" == "true" ]]; then
      local has_disp="false"
      if [[ -n "$prefix" || -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" || -S "/run/user/${fb_uid}/wayland-0" || -S "/tmp/.X11-unix/X0" ]]; then
        has_disp="true"
      fi
      if [[ "$has_disp" == "true" ]]; then
        local fb_type="x11"
        [[ -n "${WAYLAND_DISPLAY:-}" || -S "${prefix}/run/user/${fb_uid}/wayland-0" ]] && fb_type="wayland"
        local fb_sid="${XDG_SESSION_ID:-}"
        if [[ -z "$fb_sid" ]] && command -v loginctl >/dev/null 2>&1; then
          fb_sid="$(loginctl list-sessions --no-legend 2>/dev/null | awk -v u="$fb_uid" '$2==u {print $1; exit}' || true)"
        fi
        printf '%s\t%s\t%s\t%s\t%s\n' "$fb_uid" "$fb_user" "${DISPLAY:-:0}" "$fb_type" "$fb_sid"
      fi
    fi
  fi
}

_cg_pkg_stop_active_trays() {
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"
  _CG_PKG_REOPEN_CC_UIDS=" "

  if [[ -n "$prefix" && "${CG_TEST_ENABLE_TRAY_LIFECYCLE:-0}" != "1" ]]; then
    return 0
  fi

  local uid user sdisp stype sid rt_dir lock_f cc_flag tpid
  while IFS=$'\t' read -r uid user sdisp stype sid; do
    [[ -n "$uid" && -n "$user" ]] || continue
    rt_dir="${prefix}/run/user/${uid}"
    lock_f="${rt_dir}/clamguard-tray-${uid}.lock"
    cc_flag="${rt_dir}/clamguard-cc-open-${uid}.flag"

    if [[ -f "$cc_flag" ]]; then
      _CG_PKG_REOPEN_CC_UIDS="${_CG_PKG_REOPEN_CC_UIDS}${uid} "
      rm -f "$cc_flag" 2>/dev/null || true
    fi

    if [[ -r "$lock_f" ]]; then
      tpid="$(tr -cd '0-9' < "$lock_f" 2>/dev/null || true)"
      if [[ -n "$tpid" ]] && kill -0 "$tpid" 2>/dev/null; then
        if [[ -r "/proc/${tpid}/cmdline" ]] && tr '\0' ' ' < "/proc/${tpid}/cmdline" 2>/dev/null | grep -Fq -- "--control-center"; then
          if [[ "$_CG_PKG_REOPEN_CC_UIDS" != *" ${uid} "* ]]; then
            _CG_PKG_REOPEN_CC_UIDS="${_CG_PKG_REOPEN_CC_UIDS}${uid} "
          fi
        fi
        kill -TERM "$tpid" 2>/dev/null || true
      fi
    fi

    if [[ -z "$prefix" ]] && command -v pkill >/dev/null 2>&1; then
      pkill -TERM -u "$uid" -f "clamguard-tray" 2>/dev/null || true
    fi

    # Esperar activamente la liberación del PID/flock (hasta 1.5s) antes de borrar lock_f (ADR-016)
    if [[ -n "${tpid:-}" ]]; then
      local _stop_i=0
      while (( _stop_i < 15 )) && kill -0 "$tpid" 2>/dev/null; do
        sleep 0.1
        _stop_i=$((_stop_i + 1))
      done
      if kill -0 "$tpid" 2>/dev/null; then
        kill -KILL "$tpid" 2>/dev/null || true
        sleep 0.05
      fi
    fi
    rm -f "$lock_f" 2>/dev/null || true
  done < <(_cg_pkg_list_graphical_sessions)
}

_cg_pkg_start_active_trays() {
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  if [[ -n "$prefix" && "${CG_TEST_ENABLE_TRAY_LIFECYCLE:-0}" != "1" ]]; then
    return 0
  fi

  if [[ "${CG_HW_DESKTOP:-headless}" == "headless" ]]; then
    cg_log_info "Entorno headless: se omite arranque automático de clamguard-tray."
    return 0
  fi

  local uid user sdisp stype sid reopen_cc uhome xdg_rt dbus_addr disp wdisp xauth spid env_dump xdg_de d_sess
  while IFS=$'\t' read -r uid user sdisp stype sid; do
    [[ -n "$uid" && -n "$user" ]] || continue

    reopen_cc=""
    if [[ "$_CG_PKG_REOPEN_CC_UIDS" == *" ${uid} "* ]]; then
      reopen_cc="true"
    fi

    if declare -F cg_user_policy_load >/dev/null 2>&1; then
      cg_user_policy_load "$user" >/dev/null 2>&1 || true
    fi
    if [[ "${CG_EFF_USER_TRAY_MODE:-always}" == "disabled" && -z "$reopen_cc" ]]; then
      cg_log_info "Usuario '${user}' tiene tray mode 'disabled'; se omite arranque de bandeja."
      continue
    fi

    uhome=""
    if [[ -n "$prefix" ]]; then
      uhome="${prefix}/home/${user}"
    elif command -v getent >/dev/null 2>&1; then
      uhome="$(getent passwd "$user" 2>/dev/null | cut -d: -f6 || true)"
    fi
    [[ -n "$uhome" ]] || uhome="/home/${user}"

    xdg_rt="${prefix}/run/user/${uid}"
    dbus_addr="unix:path=${xdg_rt}/bus"
    disp="$sdisp"
    wdisp=""
    xauth=""
    xdg_de=""
    d_sess=""

    if [[ -z "$prefix" ]]; then
      # Leer variables reales de la sesión gráfica del usuario si están disponibles
      if command -v pgrep >/dev/null 2>&1; then
        spid="$(pgrep -u "$uid" -n -f 'cinnamon|mate-session|xfce4-session|gnome-shell|plasma' 2>/dev/null || true)"
        if [[ -n "$spid" && -r "/proc/${spid}/environ" ]]; then
          env_dump="$(tr '\0' '\n' < "/proc/${spid}/environ" 2>/dev/null || true)"
          [[ -z "$disp" ]] && disp="$(printf '%s\n' "$env_dump" | awk -F= '$1=="DISPLAY"{sub(/^[^=]*=/,""); print; exit}')"
          wdisp="$(printf '%s\n' "$env_dump" | awk -F= '$1=="WAYLAND_DISPLAY"{sub(/^[^=]*=/,""); print; exit}')"
          xauth="$(printf '%s\n' "$env_dump" | awk -F= '$1=="XAUTHORITY"{sub(/^[^=]*=/,""); print; exit}')"
          xdg_de="$(printf '%s\n' "$env_dump" | awk -F= '$1=="XDG_CURRENT_DESKTOP"{sub(/^[^=]*=/,""); print; exit}')"
          d_sess="$(printf '%s\n' "$env_dump" | awk -F= '$1=="DESKTOP_SESSION"{sub(/^[^=]*=/,""); print; exit}')"
          [[ -z "$stype" ]] && stype="$(printf '%s\n' "$env_dump" | awk -F= '$1=="XDG_SESSION_TYPE"{sub(/^[^=]*=/,""); print; exit}')"
        fi
      fi
      if [[ -n "$sid" ]] && command -v loginctl >/dev/null 2>&1; then
        [[ -z "$xdg_de" ]] && xdg_de="$(loginctl show-session "$sid" -p Desktop --value 2>/dev/null || true)"
        [[ -z "$stype" ]] && stype="$(loginctl show-session "$sid" -p Type --value 2>/dev/null || true)"
      fi
      [[ -z "$d_sess" && -n "$xdg_de" ]] && d_sess="${xdg_de,,}"
      if [[ -z "$wdisp" && "$stype" == "wayland" && -S "${xdg_rt}/wayland-0" ]]; then
        wdisp="wayland-0"
      fi
      if [[ -z "$disp" && -z "$wdisp" ]]; then
        disp=":0"
      fi
      if [[ -z "$xauth" && -r "${uhome}/.Xauthority" ]]; then
        xauth="${uhome}/.Xauthority"
      fi
    else
      [[ -n "$disp" ]] || disp=":0"
    fi

    local -a tray_cmd=("${CG_INSTALL_BIN_DIR}/clamguard" tray start)
    [[ -n "$reopen_cc" ]] && tray_cmd+=(--control-center)

    if command -v runuser >/dev/null 2>&1; then
      (
        declare -F cg_close_extra_fds >/dev/null 2>&1 && cg_close_extra_fds
        runuser -u "$user" -- env \
          HOME="$uhome" USER="$user" LOGNAME="$user" \
          XDG_RUNTIME_DIR="$xdg_rt" \
          DBUS_SESSION_BUS_ADDRESS="$dbus_addr" \
          ${sid:+XDG_SESSION_ID="$sid"} \
          ${stype:+XDG_SESSION_TYPE="$stype"} \
          ${xdg_de:+XDG_CURRENT_DESKTOP="$xdg_de"} \
          ${d_sess:+DESKTOP_SESSION="$d_sess"} \
          ${disp:+DISPLAY="$disp"} \
          ${wdisp:+WAYLAND_DISPLAY="$wdisp"} \
          ${xauth:+XAUTHORITY="$xauth"} \
          "${tray_cmd[@]}" >/dev/null 2>&1 || true
      )

      # Asociar el demonio de bandeja al cgroup session-<sid>.scope para que polkitd
      # reconozca al agente gráfico nativo de la sesión (Cinnamon/MATE/XFCE/GNOME).
      if [[ -z "$prefix" && "${EUID:-$(id -u)}" -eq 0 && -n "$sid" ]]; then
        local cg_procs="/sys/fs/cgroup/user.slice/user-${uid}.slice/session-${sid}.scope/cgroup.procs"
        local tray_lock="${xdg_rt}/clamguard-tray-${uid}.lock"
        if [[ -w "$cg_procs" ]]; then
          local _wait_i=0 new_tpid=""
          while (( _wait_i < 12 )); do
            if [[ -r "$tray_lock" ]]; then
              new_tpid="$(tr -cd '0-9' < "$tray_lock" 2>/dev/null || true)"
              [[ -n "$new_tpid" ]] && break
            fi
            sleep 0.08
            _wait_i=$((_wait_i + 1))
          done
          if [[ -n "$new_tpid" ]] && kill -0 "$new_tpid" 2>/dev/null; then
            printf '%s\n' "$new_tpid" > "$cg_procs" 2>/dev/null || true
          fi
        fi
      fi
      cg_log_ok "Aplicación gráfica iniciada para sesión '${user}'${reopen_cc:+ (Centro de Control reabierto)}."
    fi
  done < <(_cg_pkg_list_graphical_sessions)
}

_cg_pkg_migrate_legacy_clamav_guard() {
  cg_init_paths
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  local leg_bin="${prefix}/usr/local/bin/clamav-guard"
  local leg_etc="${prefix}/etc/clamav-guard"
  local leg_state="${prefix}/var/lib/clamav-guard"
  local leg_quar="${prefix}/var/quarantine/clamav"
  local leg_timer="${prefix}/etc/systemd/system/clamav-guard-incremental.timer"

  if [[ ! -e "$leg_bin" && ! -d "$leg_etc" && ! -d "$leg_state" && ! -f "${leg_quar}/manifest.tsv" && ! -f "$leg_timer" ]]; then
    return 0
  fi

  cg_log_step "Detectada instalación previa 'clamav-guard'; migrando datos y limpiando artefactos antiguos hacia 'clamguard'..."

  # 1. Detener instancias gráficas antiguas clamav-guard-tray preservando estado de Centro de Control
  if [[ -z "$prefix" || "${CG_TEST_ENABLE_TRAY_LIFECYCLE:-0}" == "1" ]]; then
    local uid user sdisp stype rt_dir leg_lock leg_cc tpid
    while IFS=$'\t' read -r uid user sdisp stype; do
      [[ -n "$uid" && -n "$user" ]] || continue
      rt_dir="${prefix}/run/user/${uid}"
      leg_lock="${rt_dir}/clamav-guard-tray-${uid}.lock"
      leg_cc="${rt_dir}/clamav-guard-cc-open-${uid}.flag"
      if [[ -f "$leg_cc" ]]; then
        [[ "$_CG_PKG_REOPEN_CC_UIDS" == *" ${uid} "* ]] || _CG_PKG_REOPEN_CC_UIDS="${_CG_PKG_REOPEN_CC_UIDS}${uid} "
        rm -f "$leg_cc" 2>/dev/null || true
      fi
      if [[ -r "$leg_lock" ]]; then
        tpid="$(tr -cd '0-9' < "$leg_lock" 2>/dev/null || true)"
        if [[ -n "$tpid" ]] && kill -0 "$tpid" 2>/dev/null; then
          if [[ -r "/proc/${tpid}/cmdline" ]] && tr '\0' ' ' < "/proc/${tpid}/cmdline" 2>/dev/null | grep -Fq -- "--control-center"; then
            [[ "$_CG_PKG_REOPEN_CC_UIDS" == *" ${uid} "* ]] || _CG_PKG_REOPEN_CC_UIDS="${_CG_PKG_REOPEN_CC_UIDS}${uid} "
          fi
          kill -TERM "$tpid" 2>/dev/null || true
          sleep 0.2
        fi
        rm -f "$leg_lock" 2>/dev/null || true
      fi
      if [[ -z "$prefix" ]] && command -v pkill >/dev/null 2>&1; then
        pkill -TERM -u "$uid" -f "clamav-guard-tray" 2>/dev/null || true
      fi
    done < <(_cg_pkg_list_graphical_sessions)
  fi

  # 2. Detener y deshabilitar unidades systemd antiguas clamav-guard-*
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now clamav-guard-incremental.timer clamav-guard-weekly.timer >/dev/null 2>&1 || true
    systemctl stop clamav-guard-incremental.service clamav-guard-weekly.service >/dev/null 2>&1 || true
  fi

  # 3. Restaurar bloque legado # BEGIN CLAMAV-GUARD MANAGED BLOCK en clamd.conf si existe
  if [[ -f "$CG_CLAMD_CONF" ]] && grep -Fq "# BEGIN CLAMAV-GUARD MANAGED BLOCK" "$CG_CLAMD_CONF" 2>/dev/null; then
    local tmp_c=""
    if tmp_c="$(mktemp "${CG_CLAMAV_ETC_DIR}/.clamd.leg.XXXXXX" 2>/dev/null)"; then
      awk '
        $0 == "# BEGIN CLAMAV-GUARD MANAGED BLOCK" { in_blk = 1; next }
        $0 == "# END CLAMAV-GUARD MANAGED BLOCK" { in_blk = 0; next }
        in_blk { next }
        index($0, "# [CG-ORIG] ") == 1 { print substr($0, 13); next }
        { print }
      ' "$CG_CLAMD_CONF" > "$tmp_c"
      chmod 0644 "$tmp_c"
      mv -f "$tmp_c" "$CG_CLAMD_CONF"
    fi
  fi

  # 4. Migrar datos de configuración, exclusiones, lista blanca, plugins, historial y cuarentena
  mkdir -p "$CG_ETC_DIR" "$CG_PLUGINS_DIR" "$CG_STATE_DIR" "$CG_QUARANTINE_DIR" "${CG_QUARANTINE_DIR}/blobs"
  chmod 0700 "$CG_QUARANTINE_DIR" "${CG_QUARANTINE_DIR}/blobs"

  local f
  for f in config.conf exclusions.tsv whitelist.tsv pause.conf; do
    if [[ -f "${leg_etc}/${f}" && ! -f "${CG_ETC_DIR}/${f}" ]]; then
      cp -p "${leg_etc}/${f}" "${CG_ETC_DIR}/${f}"
    fi
  done

  if [[ -d "${leg_etc}/plugins.d" ]]; then
    local pf pbase
    shopt -s nullglob
    for pf in "${leg_etc}/plugins.d"/*; do
      [[ -f "$pf" ]] || continue
      pbase="$(basename "$pf")"
      [[ "$pbase" == "README.md" ]] && continue
      [[ -e "${CG_PLUGINS_DIR}/${pbase}" ]] || cp -a "$pf" "${CG_PLUGINS_DIR}/${pbase}"
    done
    shopt -u nullglob
  fi

  for f in history.tsv last_incremental.ts last_scan.ts; do
    if [[ -f "${leg_state}/${f}" && ! -f "${CG_STATE_DIR}/${f}" ]]; then
      cp -p "${leg_state}/${f}" "${CG_STATE_DIR}/${f}"
    fi
  done

  if [[ -f "${leg_quar}/manifest.tsv" && ! -f "$CG_MANIFEST_PATH" ]]; then
    cp -p "${leg_quar}/manifest.tsv" "$CG_MANIFEST_PATH"
    chmod 0600 "$CG_MANIFEST_PATH"
  fi
  if [[ -d "${leg_quar}/blobs" ]]; then
    local bf bbase
    shopt -s nullglob
    for bf in "${leg_quar}/blobs"/*; do
      [[ -f "$bf" ]] || continue
      bbase="$(basename "$bf")"
      if [[ ! -e "${CG_QUARANTINE_DIR}/blobs/${bbase}" ]]; then
        chmod 0400 "$bf" 2>/dev/null || true
        cp -p "$bf" "${CG_QUARANTINE_DIR}/blobs/${bbase}"
        chmod 0000 "${CG_QUARANTINE_DIR}/blobs/${bbase}"
      fi
    done
    shopt -u nullglob
  fi

  # Migrar ~/.config/clamav-guard/user.conf -> ~/.config/clamguard/user.conf
  local home_root="${prefix}/home"
  if [[ -d "$home_root" ]]; then
    local uhome u_old u_new owner_ug
    shopt -s nullglob
    for uhome in "${home_root}"/*; do
      [[ -d "$uhome" ]] || continue
      u_old="${uhome}/.config/clamav-guard/user.conf"
      u_new="${uhome}/.config/clamguard/user.conf"
      if [[ -f "$u_old" && ! -f "$u_new" ]]; then
        mkdir -p "$(dirname "$u_new")"
        cp -p "$u_old" "$u_new"
        chmod 0600 "$u_new"
        if [[ -z "$prefix" && "${EUID:-$(id -u)}" -eq 0 ]]; then
          owner_ug="$(stat -c '%u:%g' "$uhome" 2>/dev/null || true)"
          [[ -n "$owner_ug" ]] && chown -R "$owner_ug" "$(dirname "$u_new")" 2>/dev/null || true
        fi
      fi
      rm -rf "${uhome}/.config/clamav-guard" "${uhome}/.cache/clamav-guard" 2>/dev/null || true
    done
    shopt -u nullglob
  fi

  # 5. Eliminar artefactos antiguos de clamav-guard y regenerar .fp si hay whitelist migrada
  rm -f "${prefix}/usr/local/bin/clamav-guard"
  rm -rf "${prefix}/usr/local/lib/clamav-guard" "${prefix}/usr/local/libexec/clamav-guard" "${prefix}/usr/local/share/clamav-guard"
  rm -f "${prefix}/etc/systemd/system"/clamav-guard*
  rm -f "${prefix}/etc/systemd/system/clamav-clamonacc.service.d/clamav-guard.conf" \
        "${prefix}/etc/systemd/system/clamav-freshclam.service.d/clamav-guard.conf"
  rm -f "${prefix}/etc/tmpfiles.d/clamav-guard.conf"
  rm -rf "${prefix}/var/tmp/clamav-guard" "${prefix}/run/clamav-guard"
  rm -f "${prefix}/etc/udev/rules.d/99-clamav-guard-usb.rules"
  rm -f "${prefix}/usr/share/polkit-1/actions/org.clamav-guard.policy"
  rm -f "${prefix}/etc/logrotate.d/clamav-guard"
  rm -f "${prefix}/usr/share/nemo/actions/clamav-guard.nemo_action"
  rm -f "${prefix}/usr/share/applications/clamav-guard-tray.desktop" "${prefix}/etc/xdg/autostart/clamav-guard-tray.desktop"
  rm -f "${prefix}/usr/share/icons/hicolor/scalable/status"/clamav-guard-*.svg \
        "${prefix}/usr/share/icons/hicolor/scalable/apps/clamav-guard-active.svg"
  rm -f "${prefix}/var/lib/clamav/clamav-guard-local.fp"
  rm -rf "$leg_etc" "$leg_state" "$leg_quar" 2>/dev/null || true

  if [[ -f "$CG_WHITELIST_FILE" ]] && declare -F _cg_whitelist_sync_fp_unlocked >/dev/null 2>&1; then
    _cg_whitelist_sync_fp_unlocked >/dev/null 2>&1 || true
  fi

  cg_log_ok "Migración desde instalación anterior 'clamav-guard' completada limpiamente."
}

_cg_pkg_cleanup_legacy_runtime() {
  cg_init_paths
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  # 0. Migrar instalación previa 'clamav-guard' si existe (ADR-014)
  _cg_pkg_migrate_legacy_clamav_guard

  # 1. Cancelar limpiamente cualquier job/escaneo activo previo antes de reemplazar binarios
  if declare -F cg_job_cancel >/dev/null 2>&1; then
    cg_job_cancel all --admin >/dev/null 2>&1 || true
  fi

  # 2. Detener instancias previas del applet de bandeja / Centro de Control
  _cg_pkg_stop_active_trays

  # 3. Detener servicios y timers previos de la suite antes de desplegar nuevos archivos
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop \
      clamguard-incremental.timer \
      clamguard-weekly.timer \
      clamguard-update.timer \
      clamguard-incremental.service \
      clamguard-weekly.service \
      clamguard-update.service \
      clamav-clamonacc \
      clamav-daemon \
      clamav-daemon.socket \
      clamav-freshclam >/dev/null 2>&1 || true
  fi

  # Eliminar directorio legado /run/clamguard (ADR-012: cero uso de /run)
  local legacy_run="${prefix}/run/clamguard"
  if [[ -e "$legacy_run" || -L "$legacy_run" ]]; then
    rm -rf "$legacy_run" 2>/dev/null || true
    cg_log_info "Directorio legado '${legacy_run}' eliminado."
  fi

  # En host real, limpiar archivos /tmp/tmp.* huérfanos (>10 MiB, root, sin procesos abiertos) de escaneos abortados
  if [[ -z "$prefix" && "${EUID:-$(id -u)}" -eq 0 ]]; then
    local orphan="" first_line=""
    while IFS= read -r orphan; do
      [[ -f "$orphan" ]] || continue
      if command -v fuser >/dev/null 2>&1 && fuser "$orphan" >/dev/null 2>&1; then
        continue
      fi
      IFS= read -r first_line < "$orphan" 2>/dev/null || first_line=""
      if [[ "$first_line" =~ ^/(home|tmp)/ || "$first_line" =~ ^/.*:\ (OK|.*FOUND)$ ]]; then
        rm -f "$orphan" 2>/dev/null || true
        cg_log_info "Temporal huérfano de escaneo anterior eliminado: ${orphan}"
      fi
    done < <(find /tmp -maxdepth 1 -uid 0 -type f -name 'tmp.*' -size +10M 2>/dev/null || true)
  fi

  cg_ensure_safe_run_dir || return $?
  return 0
}

cg_pkg_install() {
  local req_profile=""
  local req_role=""
  local req_clamtk_coexist=""
  local explicit_profile="false"
  local explicit_role="false"
  local explicit_clamtk_coexist="false"
  local reset_defaults="false"
  local assume_yes="false"
  local skip_apt_if_present="false"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --profile)
        shift
        req_profile="${1:-}"
        explicit_profile="true"
        ;;
      --profile=*)
        req_profile="${1#*=}"
        explicit_profile="true"
        ;;
      --role)
        shift
        req_role="${1:-}"
        explicit_role="true"
        ;;
      --role=*)
        req_role="${1#*=}"
        explicit_role="true"
        ;;
      --clamtk-coexist)
        shift
        req_clamtk_coexist="${1:-}"
        explicit_clamtk_coexist="true"
        ;;
      --clamtk-coexist=*)
        req_clamtk_coexist="${1#*=}"
        explicit_clamtk_coexist="true"
        ;;
      --reset-defaults)
        reset_defaults="true"
        ;;
      --yes|-y)
        assume_yes="true"
        ;;
      --skip-apt-if-present)
        skip_apt_if_present="true"
        ;;
      *)
        cg_log_error "Opción no reconocida para 'install': $1"
        return 1
        ;;
    esac
    shift
  done

  if [[ -n "$req_clamtk_coexist" ]]; then
    case "$req_clamtk_coexist" in
      keep_both|unify_menu) ;;
      *)
        cg_log_error "Valor inválido para --clamtk-coexist: '${req_clamtk_coexist}'. Usa keep_both | unify_menu."
        return 1
        ;;
    esac
  fi

  if [[ -n "$req_profile" ]]; then
    case "$req_profile" in
      ligero|realtime|auto) ;;
      *)
        cg_log_error "Valor inválido para --profile: '${req_profile}'. Usa ligero | realtime | auto."
        return 1
        ;;
    esac
  fi

  if [[ -n "$req_role" ]]; then
    case "$req_role" in
      dev|office|strict) ;;
      *)
        cg_log_error "Valor inválido para --role: '${req_role}'. Usa dev | office | strict."
        return 1
        ;;
    esac
  fi

  cg_require_root "install" || return 1
  trap '' PIPE
  _cg_pkg_cleanup_legacy_runtime || return $?

  local had_existing_config="false"
  if [[ -f "$CG_CONFIG_FILE" && ! -L "$CG_CONFIG_FILE" ]]; then
    had_existing_config="true"
  fi

  if [[ "$reset_defaults" == "true" ]]; then
    if [[ -f "$CG_CONFIG_FILE" && ! -L "$CG_CONFIG_FILE" ]]; then
      cp -p "$CG_CONFIG_FILE" "${CG_CONFIG_FILE}.bak"
      rm -f "$CG_CONFIG_FILE"
      cg_log_info "Respaldo creado antes de restaurar valores de fábrica: ${CG_CONFIG_FILE}.bak"
    fi
    if [[ -f "$CG_FANGFRISCH_CONF" && ! -L "$CG_FANGFRISCH_CONF" ]]; then
      cp -p "$CG_FANGFRISCH_CONF" "${CG_FANGFRISCH_CONF}.bak"
      cg_log_info "Respaldo creado antes de restaurar Fangfrisch: ${CG_FANGFRISCH_CONF}.bak"
    fi
    had_existing_config="false"
  fi

  cg_load_config
  cg_detect_hardware

  if [[ "$explicit_profile" != "true" ]]; then
    if [[ "$had_existing_config" == "true" ]]; then
      req_profile="${CG_ACTIVE_PROFILE:-auto}"
    else
      req_profile="auto"
    fi
  fi

  if [[ "$explicit_role" != "true" ]]; then
    if [[ "$had_existing_config" == "true" ]]; then
      req_role="${CG_ACTIVE_ROLE:-office}"
    else
      req_role="office"
    fi
  fi

  local resolved_profile="$req_profile"
  if [[ "$req_profile" == "auto" ]]; then
    resolved_profile="$(cg_recommend_profile)"
  fi
  cg_compute_adaptive_quotas "$resolved_profile"

  if [[ "$explicit_clamtk_coexist" != "true" ]]; then
    if [[ "$had_existing_config" == "true" ]]; then
      req_clamtk_coexist="${CG_CLAMTK_COEXIST_MODE:-keep_both}"
    else
      req_clamtk_coexist="keep_both"
      if declare -F cg_clamtk_detect_status >/dev/null 2>&1; then
        cg_clamtk_detect_status
        if [[ "$CG_CLAMTK_INSTALLED" == "true" && ( -t 0 || "${CG_TEST_FORCE_INTERACTIVE:-0}" == "1" ) && "$assume_yes" != "true" ]]; then
          cg_clamtk_print_comparison
          printf 'Opciones de convivencia en el escritorio:\n'
          printf '  [1] Mantener ambas aplicaciones y ambos menús contextuales visibles (por defecto)\n'
          printf '  [2] Mantener ClamTk en el menú de aplicaciones y unificar solo el clic derecho\n'
          local coexist_reply=""
          read -r -p "Elige una opción [1/2] (Enter = 1): " coexist_reply || true
          case "${coexist_reply}" in
            2) req_clamtk_coexist="unify_menu" ;;
            *) req_clamtk_coexist="keep_both" ;;
          esac
        fi
      fi
    fi
  fi

  if [[ ( -t 0 || "${CG_TEST_FORCE_INTERACTIVE:-0}" == "1" ) && "$assume_yes" != "true" ]]; then
    printf '\nResumen de instalación de Workstation-ClamGuard:\n'
    printf '  Hardware: %s MiB RAM (~%s GiB) | %s cores | Batería: %s | Escritorio: %s (%s)\n' \
      "$CG_HW_RAM_MIB" "$CG_HW_RAM_GIB" "$CG_HW_CPU_CORES" "$CG_HW_HAS_BATTERY" "$CG_HW_DESKTOP" "$CG_HW_FILE_MANAGER"
    printf '  Perfil:   %s (solicitado: %s)\n' "$resolved_profile" "$req_profile"
    printf '  Rol:      %s\n' "$req_role"
    printf '  Cuotas:   CPUQuota=%s | Nice=%s | Fangfrisch=%s\n\n' \
      "$CG_EFF_CPU_QUOTA" "$CG_EFF_NICE_LEVEL" "$CG_EFF_FANGFRISCH_FEEDS"
    local reply=""
    read -r -p "¿Continuar con la instalación? [s/N]: " reply
    case "${reply,,}" in
      s|si|sí|y|yes) ;;
      *)
        cg_log_warn "Instalación cancelada por el usuario."
        return 0
        ;;
    esac
  fi

  if [[ "$skip_apt_if_present" == "true" ]] && _cg_pkg_all_base_installed; then
    cg_log_info "Paquetes base ya instalados; se omite apt-get (--skip-apt-if-present) para actualización ultraligera."
  else
    cg_pkg_install_apt
  fi

  cg_log_step "Creando estructura de directorios y desplegando módulos..."
  mkdir -p \
    "$CG_ETC_DIR" \
    "$CG_ROLES_DIR" \
    "$CG_PLUGINS_DIR" \
    "$CG_QUARANTINE_DIR" \
    "${CG_QUARANTINE_DIR}/blobs" \
    "$CG_LOG_DIR" \
    "$CG_STATE_DIR" \
    "$CG_INSTALL_BIN_DIR" \
    "$CG_INSTALL_LIB_DIR" \
    "$CG_INSTALL_LIBEXEC_DIR" \
    "$CG_POLKIT_DIR" \
    "$CG_SYSTEMD_DIR" \
    "$CG_UDEV_DIR" \
    "$CG_LOGROTATE_DIR" \
    "${CG_INSTALL_SHARE_DIR}/etc/roles" \
    "${CG_INSTALL_SHARE_DIR}/etc/fangfrisch" \
    "${CG_INSTALL_SHARE_DIR}/etc/polkit" \
    "${CG_INSTALL_SHARE_DIR}/etc/systemd" \
    "${CG_INSTALL_SHARE_DIR}/etc/udev" \
    "${CG_INSTALL_SHARE_DIR}/etc/logrotate" \
    "${CG_INSTALL_SHARE_DIR}/desktop" \
    "${CG_INSTALL_SHARE_DIR}/desktop/icons"

  chmod 0700 "$CG_QUARANTINE_DIR" "${CG_QUARANTINE_DIR}/blobs"
  chmod 0755 \
    "$CG_ETC_DIR" "$CG_ROLES_DIR" "$CG_PLUGINS_DIR" "$CG_LOG_DIR" "$CG_STATE_DIR" \
    "$CG_INSTALL_BIN_DIR" "$CG_INSTALL_LIB_DIR" "$CG_INSTALL_LIBEXEC_DIR" \
    "$CG_INSTALL_SHARE_DIR" "$CG_POLKIT_DIR"

  local repo_root
  repo_root="$(cg_repo_root)"

  # Copiar librerías, plantillas y binario CLI evitando copiar un archivo sobre sí mismo
  local f base
  if [[ -d "${repo_root}/lib" ]]; then
    for f in "${repo_root}/lib"/*.sh; do
      [[ -f "$f" ]] || continue
      base="$(basename "$f")"
      if [[ "$f" != "${CG_INSTALL_LIB_DIR}/${base}" ]]; then
        cp "$f" "${CG_INSTALL_LIB_DIR}/${base}"
        chmod 0644 "${CG_INSTALL_LIB_DIR}/${base}"
      fi
    done
  fi

  if [[ -f "${repo_root}/etc/config.conf" && "${repo_root}/etc/config.conf" != "${CG_INSTALL_SHARE_DIR}/etc/config.conf" ]]; then
    cp "${repo_root}/etc/config.conf" "${CG_INSTALL_SHARE_DIR}/etc/config.conf"
    chmod 0644 "${CG_INSTALL_SHARE_DIR}/etc/config.conf"
  fi

  if [[ -d "${repo_root}/etc/roles" ]]; then
    local share_role etc_role old_share_sha new_tpl_sha cur_etc_sha
    for f in "${repo_root}/etc/roles"/*.conf; do
      [[ -f "$f" ]] || continue
      base="$(basename "$f")"
      share_role="${CG_INSTALL_SHARE_DIR}/etc/roles/${base}"
      etc_role="${CG_ROLES_DIR}/${base}"
      old_share_sha=""
      [[ -f "$share_role" && ! -L "$share_role" ]] && old_share_sha="$(sha256sum -- "$share_role" 2>/dev/null | awk '{print $1}' || true)"
      new_tpl_sha="$(sha256sum -- "$f" 2>/dev/null | awk '{print $1}' || true)"

      if [[ "$f" != "$share_role" ]]; then
        cp "$f" "$share_role"
        chmod 0644 "$share_role"
      fi

      if [[ "$f" != "$etc_role" ]]; then
        if [[ ! -f "$etc_role" ]]; then
          cp "$f" "$etc_role"
          chmod 0644 "$etc_role"
        elif [[ "$reset_defaults" == "true" ]]; then
          cur_etc_sha="$(sha256sum -- "$etc_role" 2>/dev/null | awk '{print $1}' || true)"
          if [[ -n "$cur_etc_sha" && "$cur_etc_sha" != "$new_tpl_sha" && ( -z "$old_share_sha" || "$cur_etc_sha" != "$old_share_sha" ) ]]; then
            cp -p "$etc_role" "${etc_role}.bak"
            cg_log_info "Respaldo de plantilla de rol personalizada: ${etc_role}.bak"
          fi
          cp "$f" "$etc_role"
          chmod 0644 "$etc_role"
        else
          cur_etc_sha="$(sha256sum -- "$etc_role" 2>/dev/null | awk '{print $1}' || true)"
          if [[ -n "$old_share_sha" && "$cur_etc_sha" == "$old_share_sha" ]]; then
            cp "$f" "$etc_role"
            chmod 0644 "$etc_role"
          elif [[ "$cur_etc_sha" != "$new_tpl_sha" ]]; then
            cg_log_info "Plantilla de rol personalizada conservada: ${etc_role}"
          fi
        fi
      fi
    done
  fi

  if [[ -f "${repo_root}/etc/fangfrisch/fangfrisch.conf.tpl" && "${repo_root}/etc/fangfrisch/fangfrisch.conf.tpl" != "${CG_INSTALL_SHARE_DIR}/etc/fangfrisch/fangfrisch.conf.tpl" ]]; then
    cp "${repo_root}/etc/fangfrisch/fangfrisch.conf.tpl" "${CG_INSTALL_SHARE_DIR}/etc/fangfrisch/fangfrisch.conf.tpl"
    chmod 0644 "${CG_INSTALL_SHARE_DIR}/etc/fangfrisch/fangfrisch.conf.tpl"
  fi

  if [[ -f "${repo_root}/bin/clamguard" && "${repo_root}/bin/clamguard" != "${CG_INSTALL_BIN_DIR}/clamguard" ]]; then
    cp "${repo_root}/bin/clamguard" "${CG_INSTALL_BIN_DIR}/clamguard"
    chmod 0755 "${CG_INSTALL_BIN_DIR}/clamguard"
  fi

  if [[ -f "${repo_root}/bin/clamguard-pkexec" && "${repo_root}/bin/clamguard-pkexec" != "${CG_INSTALL_LIBEXEC_DIR}/clamguard-pkexec" ]]; then
    cp "${repo_root}/bin/clamguard-pkexec" "${CG_INSTALL_LIBEXEC_DIR}/clamguard-pkexec"
    chmod 0755 "${CG_INSTALL_LIBEXEC_DIR}/clamguard-pkexec"
  fi

  if [[ -f "${repo_root}/bin/clamguard-admin-pkexec" && "${repo_root}/bin/clamguard-admin-pkexec" != "${CG_INSTALL_LIBEXEC_DIR}/clamguard-admin-pkexec" ]]; then
    cp "${repo_root}/bin/clamguard-admin-pkexec" "${CG_INSTALL_LIBEXEC_DIR}/clamguard-admin-pkexec"
    chmod 0755 "${CG_INSTALL_LIBEXEC_DIR}/clamguard-admin-pkexec"
  fi

  if [[ -f "${repo_root}/bin/clamguard-ops-pkexec" && "${repo_root}/bin/clamguard-ops-pkexec" != "${CG_INSTALL_LIBEXEC_DIR}/clamguard-ops-pkexec" ]]; then
    cp "${repo_root}/bin/clamguard-ops-pkexec" "${CG_INSTALL_LIBEXEC_DIR}/clamguard-ops-pkexec"
    chmod 0755 "${CG_INSTALL_LIBEXEC_DIR}/clamguard-ops-pkexec"
  fi

  if [[ -f "${repo_root}/bin/clamguard-freshclam-mon" && "${repo_root}/bin/clamguard-freshclam-mon" != "${CG_INSTALL_LIBEXEC_DIR}/clamguard-freshclam-mon" ]]; then
    cp "${repo_root}/bin/clamguard-freshclam-mon" "${CG_INSTALL_LIBEXEC_DIR}/clamguard-freshclam-mon"
    chmod 0755 "${CG_INSTALL_LIBEXEC_DIR}/clamguard-freshclam-mon"
  fi

  if [[ -f "${repo_root}/etc/tmpfiles.d/clamguard.conf" ]]; then
    mkdir -p "$CG_TMPFILES_DIR" "${CG_INSTALL_SHARE_DIR}/etc/tmpfiles.d" "$CG_JOBS_DIR"
    chmod 0755 "$CG_RUN_DIR" "$CG_JOBS_DIR" 2>/dev/null || true
    if [[ "${repo_root}/etc/tmpfiles.d/clamguard.conf" != "${CG_INSTALL_SHARE_DIR}/etc/tmpfiles.d/clamguard.conf" ]]; then
      cp "${repo_root}/etc/tmpfiles.d/clamguard.conf" "${CG_INSTALL_SHARE_DIR}/etc/tmpfiles.d/clamguard.conf"
      chmod 0644 "${CG_INSTALL_SHARE_DIR}/etc/tmpfiles.d/clamguard.conf"
    fi
    if [[ "${repo_root}/etc/tmpfiles.d/clamguard.conf" != "$CG_TMPFILES_CONF" ]]; then
      cp "${repo_root}/etc/tmpfiles.d/clamguard.conf" "$CG_TMPFILES_CONF"
      chmod 0644 "$CG_TMPFILES_CONF"
    fi
    if [[ -z "${CG_ROOT_PREFIX:-}" ]] && command -v systemd-tmpfiles >/dev/null 2>&1; then
      systemd-tmpfiles --create "$CG_TMPFILES_CONF" >/dev/null 2>&1 || true
    fi
  fi

  # Drop-in reversible para monitorizar actualizaciones automáticas de clamav-freshclam.service (ADR-009)
  mkdir -p "$CG_FRESHCLAM_DROPIN_DIR" 2>/dev/null || true
  if [[ -w "$CG_FRESHCLAM_DROPIN_DIR" ]]; then
    cat > "$CG_FRESHCLAM_DROPIN_FILE" <<'EOF'
# Generado automáticamente por Workstation-ClamGuard (ADR-009)
[Service]
ExecStart=
ExecStart=/usr/local/libexec/clamguard/clamguard-freshclam-mon
EOF
    chmod 0644 "$CG_FRESHCLAM_DROPIN_FILE"
  fi

  if [[ -f "${repo_root}/bin/clamguard-onaccess" && "${repo_root}/bin/clamguard-onaccess" != "${CG_INSTALL_LIBEXEC_DIR}/clamguard-onaccess" ]]; then
    cp "${repo_root}/bin/clamguard-onaccess" "${CG_INSTALL_LIBEXEC_DIR}/clamguard-onaccess"
    chmod 0755 "${CG_INSTALL_LIBEXEC_DIR}/clamguard-onaccess"
  fi

  if [[ -f "${repo_root}/etc/polkit/org.clamguard.policy" ]]; then
    if [[ "${repo_root}/etc/polkit/org.clamguard.policy" != "${CG_INSTALL_SHARE_DIR}/etc/polkit/org.clamguard.policy" ]]; then
      cp "${repo_root}/etc/polkit/org.clamguard.policy" "${CG_INSTALL_SHARE_DIR}/etc/polkit/org.clamguard.policy"
      chmod 0644 "${CG_INSTALL_SHARE_DIR}/etc/polkit/org.clamguard.policy"
    fi
    if [[ "${repo_root}/etc/polkit/org.clamguard.policy" != "${CG_POLKIT_DIR}/org.clamguard.policy" ]]; then
      local _pol_tmp
      _pol_tmp="$(mktemp "${CG_POLKIT_DIR}/.org.clamguard.policy.XXXXXX")"
      cp "${repo_root}/etc/polkit/org.clamguard.policy" "$_pol_tmp"
      chmod 0644 "$_pol_tmp"
      mv -f "$_pol_tmp" "${CG_POLKIT_DIR}/org.clamguard.policy"
    fi
  fi

  if [[ -d "${repo_root}/etc/systemd" ]]; then
    for f in "${repo_root}/etc/systemd"/clamguard-*; do
      [[ -f "$f" ]] || continue
      base="$(basename "$f")"
      if [[ "$f" != "${CG_INSTALL_SHARE_DIR}/etc/systemd/${base}" ]]; then
        cp "$f" "${CG_INSTALL_SHARE_DIR}/etc/systemd/${base}"
        chmod 0644 "${CG_INSTALL_SHARE_DIR}/etc/systemd/${base}"
      fi
    done
  fi

  if [[ -f "${repo_root}/etc/udev/99-clamguard-usb.rules" && "${repo_root}/etc/udev/99-clamguard-usb.rules" != "${CG_INSTALL_SHARE_DIR}/etc/udev/99-clamguard-usb.rules" ]]; then
    cp "${repo_root}/etc/udev/99-clamguard-usb.rules" "${CG_INSTALL_SHARE_DIR}/etc/udev/99-clamguard-usb.rules"
    chmod 0644 "${CG_INSTALL_SHARE_DIR}/etc/udev/99-clamguard-usb.rules"
  fi

  if [[ -f "${repo_root}/desktop/clamguard.nemo_action" && "${repo_root}/desktop/clamguard.nemo_action" != "${CG_INSTALL_SHARE_DIR}/desktop/clamguard.nemo_action" ]]; then
    cp "${repo_root}/desktop/clamguard.nemo_action" "${CG_INSTALL_SHARE_DIR}/desktop/clamguard.nemo_action"
    chmod 0644 "${CG_INSTALL_SHARE_DIR}/desktop/clamguard.nemo_action"
  fi

  if [[ -f "${repo_root}/desktop/clamguard-dolphin.desktop" && "${repo_root}/desktop/clamguard-dolphin.desktop" != "${CG_INSTALL_SHARE_DIR}/desktop/clamguard-dolphin.desktop" ]]; then
    cp "${repo_root}/desktop/clamguard-dolphin.desktop" "${CG_INSTALL_SHARE_DIR}/desktop/clamguard-dolphin.desktop"
    chmod 0644 "${CG_INSTALL_SHARE_DIR}/desktop/clamguard-dolphin.desktop"
  fi

  if [[ -f "${repo_root}/desktop/clamguard-tray" ]]; then
    if [[ "${repo_root}/desktop/clamguard-tray" != "${CG_INSTALL_LIBEXEC_DIR}/clamguard-tray" ]]; then
      cp "${repo_root}/desktop/clamguard-tray" "${CG_INSTALL_LIBEXEC_DIR}/clamguard-tray"
      chmod 0755 "${CG_INSTALL_LIBEXEC_DIR}/clamguard-tray"
    fi
    if [[ "${repo_root}/desktop/clamguard-tray" != "${CG_INSTALL_SHARE_DIR}/desktop/clamguard-tray" ]]; then
      cp "${repo_root}/desktop/clamguard-tray" "${CG_INSTALL_SHARE_DIR}/desktop/clamguard-tray"
      chmod 0755 "${CG_INSTALL_SHARE_DIR}/desktop/clamguard-tray"
    fi
  fi

  for f in clamguard-tray.desktop clamguard-tray-autostart.desktop; do
    if [[ -f "${repo_root}/desktop/${f}" && "${repo_root}/desktop/${f}" != "${CG_INSTALL_SHARE_DIR}/desktop/${f}" ]]; then
      cp "${repo_root}/desktop/${f}" "${CG_INSTALL_SHARE_DIR}/desktop/${f}"
      chmod 0644 "${CG_INSTALL_SHARE_DIR}/desktop/${f}"
    fi
  done

  if [[ -d "${repo_root}/desktop/icons" ]]; then
    for f in "${repo_root}/desktop/icons"/clamguard-*.svg; do
      [[ -f "$f" ]] || continue
      base="$(basename "$f")"
      if [[ "$f" != "${CG_INSTALL_SHARE_DIR}/desktop/icons/${base}" ]]; then
        cp "$f" "${CG_INSTALL_SHARE_DIR}/desktop/icons/${base}"
        chmod 0644 "${CG_INSTALL_SHARE_DIR}/desktop/icons/${base}"
      fi
    done
  fi

  if [[ -f "${repo_root}/etc/logrotate/clamguard" ]]; then
    if [[ "${repo_root}/etc/logrotate/clamguard" != "${CG_INSTALL_SHARE_DIR}/etc/logrotate/clamguard" ]]; then
      cp "${repo_root}/etc/logrotate/clamguard" "${CG_INSTALL_SHARE_DIR}/etc/logrotate/clamguard"
      chmod 0644 "${CG_INSTALL_SHARE_DIR}/etc/logrotate/clamguard"
    fi
    if [[ "${repo_root}/etc/logrotate/clamguard" != "${CG_LOGROTATE_DIR}/clamguard" ]]; then
      cp "${repo_root}/etc/logrotate/clamguard" "${CG_LOGROTATE_DIR}/clamguard"
      chmod 0644 "${CG_LOGROTATE_DIR}/clamguard"
    fi
  fi

  if [[ -f "${repo_root}/LICENSE" && "${repo_root}/LICENSE" != "$CG_LICENSE_FILE" ]]; then
    cp "${repo_root}/LICENSE" "$CG_LICENSE_FILE"
    chmod 0644 "$CG_LICENSE_FILE"
  fi

  if [[ -f "${repo_root}/etc/allowed_signers" ]]; then
    if [[ "${repo_root}/etc/allowed_signers" != "$CG_ALLOWED_SIGNERS_SHARE" ]]; then
      cp "${repo_root}/etc/allowed_signers" "$CG_ALLOWED_SIGNERS_SHARE"
      chmod 0644 "$CG_ALLOWED_SIGNERS_SHARE"
    fi
    if [[ ! -f "$CG_ALLOWED_SIGNERS_ETC" ]] || ! grep -Eqv '^[[:space:]]*(#|$)' "$CG_ALLOWED_SIGNERS_ETC" 2>/dev/null; then
      if [[ "${repo_root}/etc/allowed_signers" != "$CG_ALLOWED_SIGNERS_ETC" ]]; then
        cp "${repo_root}/etc/allowed_signers" "$CG_ALLOWED_SIGNERS_ETC"
        chmod 0644 "$CG_ALLOWED_SIGNERS_ETC"
      fi
    elif [[ -f "$CG_ALLOWED_SIGNERS_ETC" && ! -L "$CG_ALLOWED_SIGNERS_ETC" ]] \
      && grep -Fq "$CG_OFFICIAL_SIGNER_PUBKEY" "$CG_ALLOWED_SIGNERS_ETC" 2>/dev/null \
      && ! grep -Fq "clamguard-tree@workstation-clamguard" "$CG_ALLOWED_SIGNERS_ETC" 2>/dev/null; then
      printf '%s namespaces="clamguard-release@workstation-clamguard,clamguard-tree@workstation-clamguard" %s %s\n' \
        "$CG_OFFICIAL_SIGNER_PRINCIPAL" "$CG_OFFICIAL_SIGNER_KEY_TYPE" "$CG_OFFICIAL_SIGNER_PUBKEY" \
        >> "$CG_ALLOWED_SIGNERS_ETC"
      chmod 0644 "$CG_ALLOWED_SIGNERS_ETC"
    fi
  fi

  for f in MANIFEST.sha256 MANIFEST.sha256.sshsig RELEASE_INFO; do
    if [[ -f "${repo_root}/etc/${f}" && "${repo_root}/etc/${f}" != "${CG_INSTALL_SHARE_DIR}/etc/${f}" ]]; then
      cp "${repo_root}/etc/${f}" "${CG_INSTALL_SHARE_DIR}/etc/${f}"
      chmod 0644 "${CG_INSTALL_SHARE_DIR}/etc/${f}"
    fi
  done

  local build_commit="release-${CG_VERSION}"
  local build_tree_id=""
  local build_tag=""
  if declare -F cg_compute_productive_tree_id >/dev/null 2>&1 \
     && [[ -f "${repo_root}/README.md" && -f "${repo_root}/.gitattributes" ]]; then
    build_tree_id="$(cg_compute_productive_tree_id "$repo_root" 2>/dev/null || true)"
  fi
  if [[ -z "$build_tree_id" && -f "${repo_root}/etc/RELEASE_INFO" && ! -L "${repo_root}/etc/RELEASE_INFO" ]]; then
    local _rtid=""
    _rtid="$(awk -F= '$1=="CG_REL_TREE_ID"{gsub(/"/,"",$2); print $2; exit}' "${repo_root}/etc/RELEASE_INFO" 2>/dev/null || true)"
    [[ "$_rtid" =~ ^[0-9a-f]{40}$ ]] && build_tree_id="$_rtid"
  fi
  if [[ -z "$build_tree_id" && -f "${repo_root}/BUILD_INFO" && ! -L "${repo_root}/BUILD_INFO" ]]; then
    local _btid=""
    _btid="$(awk -F= '$1=="CG_BUILD_TREE_ID"{gsub(/"/,"",$2); print $2; exit}' "${repo_root}/BUILD_INFO" 2>/dev/null || true)"
    [[ "$_btid" =~ ^[0-9a-f]{40}$ ]] && build_tree_id="$_btid"
  fi

  if command -v git >/dev/null 2>&1 && [[ -d "${repo_root}/.git" ]]; then
    local _gsha=""
    _gsha="$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || true)"
    [[ -n "$_gsha" ]] && build_commit="$_gsha"
  elif [[ -f "${repo_root}/BUILD_INFO" && ! -L "${repo_root}/BUILD_INFO" ]]; then
    local _psha="" _ptag=""
    _psha="$(awk -F= '$1=="CG_BUILD_COMMIT"{gsub(/"/,"",$2); print $2; exit}' "${repo_root}/BUILD_INFO" 2>/dev/null || true)"
    _ptag="$(awk -F= '$1=="CG_BUILD_RELEASE_TAG"{gsub(/"/,"",$2); print $2; exit}' "${repo_root}/BUILD_INFO" 2>/dev/null || true)"
    [[ -n "$_psha" ]] && build_commit="$_psha"
    [[ -n "$_ptag" ]] && build_tag="$_ptag"
  elif [[ -f "${repo_root}/etc/RELEASE_INFO" && ! -L "${repo_root}/etc/RELEASE_INFO" ]]; then
    local _rsha=""
    _rsha="$(awk -F= '$1=="CG_REL_COMMIT"{gsub(/"/,"",$2); print $2; exit}' "${repo_root}/etc/RELEASE_INFO" 2>/dev/null || true)"
    [[ -n "$_rsha" ]] && build_commit="$_rsha"
  fi
  cat > "$CG_BUILD_INFO_FILE" <<EOF
CG_BUILD_VERSION="${CG_VERSION}"
CG_BUILD_COMMIT="${build_commit}"
CG_BUILD_TREE_ID="${build_tree_id}"
CG_BUILD_RELEASE_TAG="${build_tag}"
CG_BUILD_DATE_ISO="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
EOF
  chmod 0644 "$CG_BUILD_INFO_FILE"

  cg_ensure_config_initialized
  cg_load_config
  cg_compute_adaptive_quotas "$resolved_profile"
  cg_exclusions_init

  if declare -F cg_whitelist_init >/dev/null 2>&1; then
    cg_whitelist_init
    if [[ -f "$CG_WHITELIST_FILE" ]] && declare -F _cg_whitelist_sync_fp_unlocked >/dev/null 2>&1; then
      _cg_whitelist_sync_fp_unlocked >/dev/null 2>&1 || true
    fi
  fi

  if [[ "$had_existing_config" != "true" || "$explicit_role" == "true" ]]; then
    cg_role_apply "$req_role"
  else
    cg_log_info "Rol '${req_role}' y parámetros personalizados en ${CG_CONFIG_FILE} conservados."
  fi

  if [[ "$had_existing_config" != "true" || "$explicit_clamtk_coexist" == "true" ]]; then
    cg_set_config_key "$CG_CONFIG_FILE" "CG_CLAMTK_COEXIST_MODE" "${req_clamtk_coexist:-keep_both}"
    CG_CLAMTK_COEXIST_MODE="${req_clamtk_coexist:-keep_both}"
  fi

  cg_pkg_configure_systemd_units
  cg_pkg_configure_udev_and_desktop
  cg_realtime_sync_clamd_config --no-reload

  systemctl daemon-reload >/dev/null 2>&1 || true
  if [[ "$reset_defaults" == "true" ]]; then
    cg_pkg_configure_fangfrisch "$CG_EFF_FANGFRISCH_FEEDS" --force-reset
  fi
  cg_profile_apply "$resolved_profile"
  if [[ "$req_profile" == "auto" && "$had_existing_config" == "true" && "$explicit_profile" != "true" ]]; then
    cg_set_config_key "$CG_CONFIG_FILE" "CG_ACTIVE_PROFILE" "auto"
    CG_ACTIVE_PROFILE="auto"
  fi

  if declare -F cg_pause_is_active >/dev/null 2>&1 && cg_pause_is_active "scheduled"; then
    cg_log_info "Pausa programada activa: se mantienen detenidos los timers de escaneo."
  else
    systemctl enable --now clamguard-incremental.timer clamguard-weekly.timer >/dev/null 2>&1 || true
  fi

  if [[ "${CG_AUTO_UPDATE_MODE:-notify}" == "manual" ]]; then
    systemctl disable --now clamguard-update.timer >/dev/null 2>&1 || true
  elif declare -F cg_pause_is_active >/dev/null 2>&1 && cg_pause_is_active "all"; then
    cg_log_info "Pausa global activa: se omite activación de clamguard-update.timer."
  else
    systemctl enable --now clamguard-update.timer >/dev/null 2>&1 || true
  fi

  _cg_pkg_start_active_trays
  cg_log_ok "Instalación completada (perfil=${resolved_profile}, rol=${req_role})."
}

# ------------------------------------------------------------------------------
# Desinstalación limpia y reversible (CLI: clamguard uninstall)
# ------------------------------------------------------------------------------
cg_pkg_uninstall() {
  local purge_config="false"
  local purge_quarantine="false"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --purge-config)
        purge_config="true"
        ;;
      --purge-quarantine)
        purge_quarantine="true"
        ;;
      *)
        cg_log_error "Opción no reconocida para 'uninstall': $1"
        return 1
        ;;
    esac
    shift
  done

  cg_require_root "uninstall" || return 1
  cg_init_paths

  cg_log_step "Deteniendo timers y eliminando artefactos de Workstation-ClamGuard..."
  _cg_pkg_stop_active_trays
  systemctl disable --now clamguard-incremental.timer clamguard-weekly.timer clamguard-update.timer clamguard-ephemeral-clamd.timer >/dev/null 2>&1 || true
  if declare -F cg_realtime_unsync_clamd_config >/dev/null 2>&1; then
    cg_realtime_unsync_clamd_config
  fi

  rm -f "${CG_INSTALL_BIN_DIR}/clamguard"
  rm -rf "$CG_INSTALL_LIB_DIR" "$CG_INSTALL_LIBEXEC_DIR" "$CG_INSTALL_SHARE_DIR"
  rm -f "${CG_SYSTEMD_DIR}"/clamguard*
  rm -f "${CG_SYSTEMD_SLEEP_DIR}/clamguard-ephemeral-clamd"
  rm -f "${CG_FRESHCLAM_DROPIN_FILE}"
  rmdir "${CG_FRESHCLAM_DROPIN_DIR}" 2>/dev/null || true
  rm -f "${CG_TMPFILES_CONF}"
  rm -rf "$CG_RUN_DIR" "${CG_ROOT_PREFIX%/}/run/clamguard" 2>/dev/null || true
  rm -f "${CG_UDEV_DIR}/99-clamguard-usb.rules"
  udevadm control --reload-rules >/dev/null 2>&1 || true
  rm -f "${CG_POLKIT_DIR}/org.clamguard.policy"
  rm -f "${CG_LOGROTATE_DIR}/clamguard"
  if declare -F cg_desktop_menus_uninstall >/dev/null 2>&1; then
    cg_desktop_menus_uninstall
  else
    rm -f "${CG_NEMO_ACTIONS_DIR}/clamguard.nemo_action"
  fi
  rm -f "${CG_APPLICATIONS_DIR}/clamguard-tray.desktop"
  rm -f "${CG_XDG_AUTOSTART_DIR}/clamguard-tray.desktop"
  rm -f "${CG_ICONS_STATUS_DIR}"/clamguard-*.svg
  rm -f "${CG_ICONS_APPS_DIR}/clamguard-active.svg"

  if [[ "$purge_config" == "true" ]]; then
    rm -rf "$CG_ETC_DIR"
    rm -f "$CG_FANGFRISCH_CONF"
    cg_log_info "Configuración eliminada (--purge-config)."
  else
    cg_log_info "Configuración preservada en ${CG_ETC_DIR} (usa --purge-config para eliminarla)."
  fi

  if [[ "$purge_quarantine" == "true" ]]; then
    rm -rf "$CG_QUARANTINE_DIR"
    cg_log_info "Cuarentena eliminada (--purge-quarantine)."
  else
    cg_log_info "Cuarentena preservada en ${CG_QUARANTINE_DIR} (usa --purge-quarantine para eliminarla)."
  fi

  systemctl daemon-reload >/dev/null 2>&1 || true
  cg_log_ok "Desinstalación completada."
}

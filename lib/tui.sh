#!/usr/bin/env bash
# ==============================================================================
# lib/tui.sh — Menú Interactivo ANSI de Workstation-ClamGuard
# Estándar: 100% Bash nativo (respeta TTY, NO_COLOR y ejecución piped en tests)
# ==============================================================================

[[ -n "${_CG_TUI_LOADED:-}" ]] && return 0
readonly _CG_TUI_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi

_cg_tui_pause() {
  if [[ -t 0 ]]; then
    printf '\n'
    read -r -p "Pulsa [Enter] para volver al menú..." _ || true
  fi
}

_cg_tui_header() {
  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas

  local priv_label="usuario estándar (Polkit)"
  if cg_is_root; then
    priv_label="root (privilegios completos)"
  fi

  if [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-dumb}" != "dumb" ]]; then
    printf '\033[2J\033[H'
  fi

  printf '%s====================================================================%s\n' "${CG_CLR_CYAN}" "${CG_CLR_RESET}"
  printf '%s  Workstation-ClamGuard v%s — Consola Interactiva TUI%s\n' "${CG_CLR_BOLD}" "${CG_VERSION}" "${CG_CLR_RESET}"
  printf '%s====================================================================%s\n' "${CG_CLR_CYAN}" "${CG_CLR_RESET}"
  printf '  Hardware: %s MiB RAM (~%s GiB) | %s cores | %s (%s)\n' \
    "$CG_HW_RAM_MIB" "$CG_HW_RAM_GIB" "$CG_HW_CPU_CORES" "$CG_HW_DESKTOP" "$CG_HW_FILE_MANAGER"
  printf '  Perfil:   %s (recomendado: %s) | Rol: %s | Modo: %s\n' \
    "$CG_EFF_PROFILE" "$CG_RECOMMENDED_PROFILE" "${CG_ACTIVE_ROLE:-office}" "$priv_label"
  if declare -F cg_pause_query >/dev/null 2>&1; then
    cg_pause_query
    if [[ "${CG_PAUSE_IS_ANY_ACTIVE:-false}" == "true" ]]; then
      printf '  %sPausa:    ACTIVA (%s — %s)%s\n' "${CG_CLR_YELLOW}" "$CG_PAUSE_ACTIVE_SCOPES" "$CG_PAUSE_MODE" "${CG_CLR_RESET}"
    fi
  fi
  if declare -F cg_milestones_query >/dev/null 2>&1; then
    cg_milestones_query
    printf '  Firmas:   ClamAV=%s (%s) | Fangfrisch=%s (%s)\n' \
      "${CG_MS_SIGNATURES_TS:-never}" "${CG_MS_SIGNATURES_RESULT:-never}" \
      "${CG_MS_FANGFRISCH_TS:-never}" "${CG_MS_FANGFRISCH_RESULT:-never}"
    printf '  Escaneos: Inc=%s | Semanal=%s | Sistema(/)=%s\n' \
      "${CG_MS_INCREMENTAL_TS:-never}" "${CG_MS_FULL_TS:-never}" "${CG_MS_SYSTEM_TS:-never}"
  fi
  if declare -F cg_ephemeral_clamd_query >/dev/null 2>&1; then
    cg_ephemeral_clamd_query
    if [[ "${CG_EPH_EFFECTIVE_ACTIVE:-false}" == "true" ]]; then
      local _eph_m=$(( (CG_EPH_IDLE_REMAINING_SEC + 59) / 60 ))
      printf '  %sCaché RAM:%s Motor clamd efímero activo (restan ~%sm antes de liberar RAM)\n' \
        "${CG_CLR_GREEN}" "${CG_CLR_RESET}" "$_eph_m"
    fi
  fi
  if declare -F cg_update_cache_read >/dev/null 2>&1; then
    cg_update_cache_read
    if [[ "${CG_UPD_AVAILABLE:-false}" == "true" ]]; then
      printf '  %s[!] Actualización disponible: %s -> %s (Opción 13 para instalar en 1 paso)%s\n' \
        "${CG_CLR_YELLOW}" "$(cg_format_short_commit "$CG_BUILD_COMMIT")" "$(cg_format_short_commit "$CG_UPD_REMOTE_COMMIT")" "${CG_CLR_RESET}"
    fi
    if [[ "${CG_AUTO_UPDATE_MODE:-notify}" != "manual" && "${_CG_TUI_BG_UPD_CHECKED:-0}" != "1" ]]; then
      if ! cg_update_cache_is_fresh; then
        _CG_TUI_BG_UPD_CHECKED=1
        if [[ ( -t 0 && -t 1 ) || "${CG_TUI_FORCE_BG_CHECK:-0}" == "1" ]]; then
          ( cg_update_refresh_cache --quiet --if-stale >/dev/null 2>&1 || true ) &
        fi
      fi
    fi
  fi
  printf '%s--------------------------------------------------------------------%s\n' "${CG_CLR_DIM}" "${CG_CLR_RESET}"
  printf '  1) Ver estado completo del sistema (status)\n'
  printf '  2) Listar perfiles y cuotas adaptativas (profile list)\n'
  printf '  3) Cambiar perfil de motor (ligero / realtime / auto)\n'
  printf '  4) Gestionar rol global de seguridad (dev / office / strict)\n'
  printf '  5) Ejecutar escaneo (incremental / full / path / device / system / jobs)\n'
  printf '  6) Gestionar cuarentena TSV v1 (list / restore / delete / verify / purge)\n'
  printf '  7) Firmas ClamAV y Fangfrisch (status / update / fangfrisch-sync)\n'
  printf '  8) Ejecutar autoprueba E2E segura (self-test EICAR)\n'
  printf '  9) Ayuda rápida CLI (--help)\n'
  printf ' 10) Pausar / Reanudar protección multinivel\n'
  printf ' 11) Lista blanca SHA-256 e Historial reciente\n'
  printf ' 12) Rutas Real-Time, Exclusiones y Verificador de Rutas\n'
  printf ' 13) Actualizar Workstation-ClamGuard desde repositorio (check / apply)\n'
  printf ' 14) Acerca de Workstation-ClamGuard y Licencia (GPL-2.0-or-later)\n'
  printf '  0) Salir\n'
  printf '%s--------------------------------------------------------------------%s\n' "${CG_CLR_DIM}" "${CG_CLR_RESET}"
}

cg_tui_main() {
  local choice="" sub="" arg=""

  while true; do
    _cg_tui_header
    printf 'Selecciona una opción [0-14]: '
    if ! IFS= read -r choice; then
      printf '\n'
      return 0
    fi
    choice="${choice%$'\r'}"
    choice="${choice#"${choice%%[![:space:]]*}"}"
    choice="${choice%"${choice##*[![:space:]]}"}"

    case "$choice" in
      1)
        cg_cmd_status || true
        _cg_tui_pause
        ;;
      2)
        cg_profile_list || true
        _cg_tui_pause
        ;;
      3)
        printf 'Perfil a aplicar (ligero | realtime | auto): '
        IFS= read -r sub || break
        sub="${sub%$'\r'}"
        [[ -n "$sub" ]] && { cg_cmd_profile apply "$sub" || true; }
        _cg_tui_pause
        ;;
      4)
        printf 'Rol — 1) Listar  2) dev  3) office  4) strict : '
        IFS= read -r sub || break
        sub="${sub%$'\r'}"
        case "$sub" in
          1|list)   cg_role_list || true ;;
          2|dev)    cg_cmd_role apply "dev" || true ;;
          3|office) cg_cmd_role apply "office" || true ;;
          4|strict) cg_cmd_role apply "strict" || true ;;
          *)        cg_log_warn "Opción de rol no reconocida." ;;
        esac
        _cg_tui_pause
        ;;
      5)
        printf 'Escaneo — 1) incremental  2) full  3) path  4) device  5) system (/)  6) jobs : '
        IFS= read -r sub || break
        sub="${sub%$'\r'}"
        case "$sub" in
          1|incremental) cg_cmd_scan incremental || true ;;
          2|full)        cg_cmd_scan full || true ;;
          3|path)
            printf 'Ruta objetivo a analizar: '
            IFS= read -r arg || break
            arg="${arg%$'\r'}"
            [[ -n "$arg" ]] && { cg_cmd_scan path "$arg" || true; }
            ;;
          4|device)
            cg_device_list || true
            printf 'Dispositivo o punto de montaje a analizar: '
            IFS= read -r arg || break
            arg="${arg%$'\r'}"
            [[ -n "$arg" ]] && { cg_cmd_scan device "$arg" || true; }
            ;;
          5|system)
            cg_cmd_scan system || true
            ;;
          6|jobs)
            cg_jobs_list || true
            printf 'Acción sobre jobs (pause|resume|cancel) o Enter para salir: '
            local jact="" jid=""
            IFS= read -r jact || break
            jact="${jact%$'\r'}"
            if [[ "$jact" == "pause" || "$jact" == "resume" || "$jact" == "cancel" ]]; then
              printf 'JOB_ID o all: '
              IFS= read -r jid || break
              jid="${jid%$'\r'}"
              [[ -n "$jid" ]] && { cg_cmd_jobs "$jact" "$jid" || true; }
            fi
            ;;
          *) cg_log_warn "Modo de escaneo no reconocido." ;;
        esac
        _cg_tui_pause
        ;;
      6)
        printf 'Cuarentena — 1) list  2) restore  3) delete  4) verify  5) purge : '
        IFS= read -r sub || break
        sub="${sub%$'\r'}"
        case "$sub" in
          1|list)   cg_cmd_quarantine list || true ;;
          2|restore)
            printf 'QID a restaurar: '
            IFS= read -r arg || break
            arg="${arg%$'\r'}"
            [[ -n "$arg" ]] && { cg_cmd_quarantine restore "$arg" || true; }
            ;;
          3|delete)
            printf 'QID a eliminar: '
            IFS= read -r arg || break
            arg="${arg%$'\r'}"
            [[ -n "$arg" ]] && { cg_cmd_quarantine delete "$arg" || true; }
            ;;
          4|verify) cg_cmd_quarantine verify || true ;;
          5|purge)  cg_cmd_quarantine purge || true ;;
          *)        cg_log_warn "Acción de cuarentena no reconocida." ;;
        esac
        _cg_tui_pause
        ;;
      7)
        printf 'Firmas — 1) status  2) update (freshclam)  3) fangfrisch-sync : '
        IFS= read -r sub || break
        sub="${sub%$'\r'}"
        case "$sub" in
          1|status)          cg_cmd_signatures status || true ;;
          2|update)          cg_cmd_signatures update || true ;;
          3|fangfrisch-sync) cg_cmd_signatures fangfrisch-sync || true ;;
          *)                 cg_log_warn "Opción de firmas no reconocida." ;;
        esac
        _cg_tui_pause
        ;;
      8)
        cg_self_test || true
        _cg_tui_pause
        ;;
      9)
        cg_cmd_help || true
        _cg_tui_pause
        ;;
      10)
        printf 'Pausa — 1) status  2) pausar  3) reanudar : '
        IFS= read -r sub || break
        sub="${sub%$'\r'}"
        case "$sub" in
          1|status) cg_cmd_pause status || true ;;
          2|set)
            printf 'Nivel (all|realtime|usb|scheduled): '
            IFS= read -r arg || break
            printf 'Duración (15m|1h|until-reboot|permanent): '
            local dur=""
            IFS= read -r dur || break
            [[ -n "$arg" && -n "$dur" ]] && { cg_cmd_pause set "$arg" "$dur" || true; }
            ;;
          3|resume) cg_cmd_pause resume all || true ;;
          *)        cg_log_warn "Opción de pausa no reconocida." ;;
        esac
        _cg_tui_pause
        ;;
      11)
        printf '1) Lista blanca SHA-256  2) Historial reciente : '
        IFS= read -r sub || break
        sub="${sub%$'\r'}"
        case "$sub" in
          1) cg_cmd_whitelist list || true ;;
          2) cg_history_list --limit 20 || true ;;
          *) cg_log_warn "Opción no reconocida." ;;
        esac
        _cg_tui_pause
        ;;
      12)
        printf 'Rutas/Exclusiones — 1) Ver rutas  2) Ver exclusiones  3) Preset RT  4) Añadir exclusión  5) Verificar ruta : '
        IFS= read -r sub || break
        sub="${sub%$'\r'}"
        case "$sub" in
          1) cg_cmd_paths status || true ;;
          2) cg_cmd_exclusions list || true; cg_cmd_exclusions role-list || true ;;
          3)
            printf 'Preset Real-Time (ingress | full | custom): '
            IFS= read -r arg || break
            [[ -n "$arg" ]] && { cg_cmd_paths rt-preset "$arg" || true; }
            ;;
          4)
            printf 'Ruta o comodín (ej. *.iso o /home/user/VMs): '
            IFS= read -r arg || break
            printf 'Alcance (all | realtime | scheduled | usb) [all]: '
            local sc=""
            IFS= read -r sc || break
            [[ -n "$sc" ]] || sc="all"
            [[ -n "$arg" ]] && { cg_cmd_exclusions add "$arg" --scope "$sc" || true; }
            ;;
          5)
            printf 'Ruta a verificar: '
            IFS= read -r arg || break
            [[ -n "$arg" ]] && { cg_cmd_paths test "$arg" || true; }
            ;;
          *) cg_log_warn "Opción no reconocida." ;;
        esac
        _cg_tui_pause
        ;;
      13)
        printf 'Actualización (modo: %s | canal: %s) — 1) Comprobar  2) Actualizar  3) Modo  4) Verificar llave  5) Canal (stable/beta)  6) Convivencia ClamTk : ' "${CG_AUTO_UPDATE_MODE:-notify}" "${CG_UPDATE_CHANNEL:-stable}"
        IFS= read -r sub || break
        sub="${sub%$'\r'}"
        case "$sub" in
          1|check) cg_cmd_update --check || true ;;
          2|apply) cg_cmd_update --apply || true ;;
          3|mode)
            printf 'Modo de actualización [notify / unattended / manual]: '
            IFS= read -r arg || break
            arg="${arg%$'\r'}"
            [[ -n "$arg" ]] && { cg_cmd_update --mode "$arg" || true; }
            ;;
          4|verify|verify-key)
            cg_cmd_update --verify-key || true
            ;;
          5|channel)
            printf 'Canal de actualizaciones [stable / beta]: '
            IFS= read -r arg || break
            arg="${arg%$'\r'}"
            [[ -n "$arg" ]] && { cg_cmd_update --channel "$arg" || true; }
            ;;
          6|clamtk)
            cg_clamtk_print_comparison || true
            cg_clamtk_coexist_status || true
            printf 'Cambiar convivencia [keep_both / unify_menu] (Enter para mantener): '
            IFS= read -r arg || break
            arg="${arg%$'\r'}"
            [[ -n "$arg" ]] && { cg_clamtk_coexist_set_mode "$arg" || true; }
            ;;
          *)       cg_log_warn "Opción de actualización no reconocida." ;;
        esac
        _cg_tui_pause
        ;;
      14)
        cg_about_show || true
        _cg_tui_pause
        ;;
      0|q|Q|exit)
        cg_log_info "Saliendo de Workstation-ClamGuard TUI."
        return 0
        ;;
      *)
        cg_log_warn "Opción inválida: '${choice}'. Elige un número del 0 al 14."
        _cg_tui_pause
        ;;
    esac
  done
}

#!/usr/bin/env bash
# ==============================================================================
# lib/user_policy.sh — Gobernanza Multi-Usuario Zero-Trust (~/.config/clamguard/user.conf)
# ADR-004: user.conf nunca puede excluir rutas de root salvo ALLOW_USER_EXCLUSIONS=true
# ==============================================================================

[[ -n "${_CG_USER_POLICY_LOADED:-}" ]] && return 0
readonly _CG_USER_POLICY_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi

# ------------------------------------------------------------------------------
# Resolución del directorio HOME del usuario (soporta sandbox CG_ROOT_PREFIX)
# ------------------------------------------------------------------------------
cg_resolve_user_home() {
  local target="${1:-}"
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  if [[ "$target" == /* ]]; then
    printf '%s\n' "${target%/}"
    return 0
  fi

  if [[ -n "$prefix" && -d "${prefix}/home/${target}" ]]; then
    printf '%s\n' "${prefix}/home/${target}"
    return 0
  fi

  if [[ -z "$prefix" ]] && command -v getent >/dev/null 2>&1; then
    local home_dir
    home_dir="$(getent passwd "$target" 2>/dev/null | cut -d: -f6 || true)"
    if [[ -n "$home_dir" ]]; then
      printf '%s\n' "${home_dir%/}"
      return 0
    fi
  fi

  printf '%s\n' "${prefix}/home/${target}"
}

# ------------------------------------------------------------------------------
# Carga segura y aplicación Zero-Trust de ~/.config/clamguard/user.conf
# ------------------------------------------------------------------------------
cg_user_policy_load() {
  local user_or_home="${1:-}"
  if [[ -z "$user_or_home" ]]; then
    cg_log_error "cg_user_policy_load: usuario o directorio HOME requerido."
    return 1
  fi

  # La configuración global de root es siempre la autoridad canónica
  cg_load_config

  CG_EFF_USER_HOME="$(cg_resolve_user_home "$user_or_home")"
  CG_EFF_USER_CONF="${CG_EFF_USER_HOME}/.config/clamguard/user.conf"
  CG_EFF_USER_NOTIFY_LEVEL="all"
  CG_EFF_USER_TRAY_MODE="always"
  CG_EFF_USER_TRAY_ICON_STYLE="color"
  CG_EFF_USER_LIGHT_PARALLEL="false"
  CG_EFF_USER_EXTRA_SCAN_PATHS=""
  CG_EFF_USER_EXCLUDE_PATTERNS=""
  CG_EFF_COMBINED_EXCLUDE_PATTERNS="${CG_ROLE_EXCLUDE_PATTERNS:-}"

  if [[ ! -e "$CG_EFF_USER_CONF" ]]; then
    return 0
  fi

  # Protección contra symlinks y archivos sobredimensionados
  if [[ -L "$CG_EFF_USER_CONF" || ! -f "$CG_EFF_USER_CONF" ]]; then
    cg_log_warn "Zero-Trust: se ignora '${CG_EFF_USER_CONF}' (no es archivo regular o es enlace simbólico)."
    return 0
  fi

  local conf_size
  conf_size="$(stat -c '%s' -- "$CG_EFF_USER_CONF" 2>/dev/null || echo 0)"
  if [[ "$conf_size" =~ ^[0-9]+$ ]] && (( conf_size > 65536 )); then
    cg_log_warn "Zero-Trust: se ignora '${CG_EFF_USER_CONF}' (excede 64 KiB)."
    return 0
  fi

  local raw_notify="" raw_extra="" raw_excludes="" raw_tray_mode="" raw_tray_style="" raw_light_parallel=""
  local line key val

  # Parser estricto sin source ni eval: solo acepta claves de preferencias de usuario
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    [[ -z "$line" || "$line" == \#* ]] && continue
    [[ "$line" == *=* ]] || continue

    key="${line%%=*}"
    val="${line#*=}"
    key="${key%"${key##*[![:space:]]}"}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"

    if [[ "$val" == \"*\" && ${#val} -ge 2 ]]; then
      val="${val:1:${#val}-2}"
    elif [[ "$val" == \'*\' && ${#val} -ge 2 ]]; then
      val="${val:1:${#val}-2}"
    fi

    case "$key" in
      CG_USER_NOTIFY_LEVEL)
        raw_notify="$val"
        ;;
      CG_USER_TRAY_MODE)
        raw_tray_mode="$val"
        ;;
      CG_USER_TRAY_ICON_STYLE)
        raw_tray_style="$val"
        ;;
      CG_USER_LIGHT_PARALLEL)
        raw_light_parallel="$val"
        ;;
      CG_USER_EXTRA_SCAN_PATHS)
        raw_extra="$val"
        ;;
      CG_USER_EXCLUDE_PATTERNS)
        raw_excludes="$val"
        ;;
      *)
        # Cualquier otra clave (ej. intento de sobrescribir CG_ALLOW_USER_EXCLUSIONS) se ignora
        ;;
    esac
  done < "$CG_EFF_USER_CONF"

  # 1. Nivel de notificación y preferencias visuales de bandeja
  case "$raw_notify" in
    all|threats-only|silent)
      CG_EFF_USER_NOTIFY_LEVEL="$raw_notify"
      ;;
  esac
  case "$raw_tray_mode" in
    always|activity-only|disabled)
      CG_EFF_USER_TRAY_MODE="$raw_tray_mode"
      ;;
  esac
  case "$raw_tray_style" in
    color|symbolic)
      CG_EFF_USER_TRAY_ICON_STYLE="$raw_tray_style"
      ;;
  esac
  case "$raw_light_parallel" in
    true|false)
      CG_EFF_USER_LIGHT_PARALLEL="$raw_light_parallel"
      ;;
  esac

  # 2. Rutas extra de escaneo (acotadas estrictamente al HOME del usuario)
  if [[ -n "$raw_extra" ]]; then
    local -a extra_items=()
    local -a valid_extra=()
    local item
    IFS='|' read -r -a extra_items <<< "$raw_extra"
    for item in "${extra_items[@]}"; do
      [[ -z "$item" ]] && continue
      if [[ "$item" == *".."* || "$item" == *$'\n'* || "$item" == *$'\t'* ]]; then
        cg_log_warn "Zero-Trust: ruta extra descartada por traversal/caracteres inseguros: '${item}'"
        continue
      fi
      if [[ "$item" == "${CG_EFF_USER_HOME}" || "$item" == "${CG_EFF_USER_HOME}/"* ]]; then
        valid_extra+=("$item")
      else
        cg_log_warn "Zero-Trust: ruta extra fuera del HOME del usuario descartada: '${item}'"
      fi
    done
    if (( ${#valid_extra[@]} > 0 )); then
      local IFS='|'
      CG_EFF_USER_EXTRA_SCAN_PATHS="${valid_extra[*]}"
    fi
  fi

  # 3. Exclusiones de usuario (Regla Zero-Trust ADR-004)
  if [[ -n "$raw_excludes" ]]; then
    if [[ "${CG_ALLOW_USER_EXCLUSIONS:-false}" != "true" ]]; then
      cg_log_warn "Zero-Trust: exclusiones en '${CG_EFF_USER_CONF}' bloqueadas (CG_ALLOW_USER_EXCLUSIONS=false)."
      CG_EFF_USER_EXCLUDE_PATTERNS=""
    else
      local -a excl_items=()
      local -a valid_excl=()
      local pat scoped
      IFS='|' read -r -a excl_items <<< "$raw_excludes"
      for pat in "${excl_items[@]}"; do
        [[ -z "$pat" ]] && continue
        if [[ "$pat" == *".."* || "$pat" == *$'\n'* || "$pat" == *$'\t'* ]]; then
          cg_log_warn "Zero-Trust: patrón de exclusión inseguro descartado: '${pat}'"
          continue
        fi

        if [[ "$pat" == "${CG_EFF_USER_HOME}/"* ]]; then
          valid_excl+=("$pat")
        elif [[ "$pat" == "~/"* ]]; then
          scoped="${CG_EFF_USER_HOME}/${pat#\~/}"
          valid_excl+=("$scoped")
        elif [[ "$pat" == "*/"* ]]; then
          scoped="${CG_EFF_USER_HOME}/${pat}"
          valid_excl+=("$scoped")
        elif [[ "$pat" == /* ]]; then
          cg_log_warn "Zero-Trust: exclusión fuera del HOME del usuario rechazada: '${pat}'"
        else
          scoped="${CG_EFF_USER_HOME}/${pat}"
          valid_excl+=("$scoped")
        fi
      done

      if (( ${#valid_excl[@]} > 0 )); then
        local IFS='|'
        CG_EFF_USER_EXCLUDE_PATTERNS="${valid_excl[*]}"
        if [[ -n "$CG_EFF_COMBINED_EXCLUDE_PATTERNS" ]]; then
          CG_EFF_COMBINED_EXCLUDE_PATTERNS="${CG_EFF_COMBINED_EXCLUDE_PATTERNS}|${CG_EFF_USER_EXCLUDE_PATTERNS}"
        else
          CG_EFF_COMBINED_EXCLUDE_PATTERNS="$CG_EFF_USER_EXCLUDE_PATTERNS"
        fi
      fi
    fi
  fi

  return 0
}

# ------------------------------------------------------------------------------
# Guardado seguro de preferencias personales en ~/.config/clamguard/user.conf (0600)
# ------------------------------------------------------------------------------
cg_user_policy_save_key() {
  local user_or_home="${1:-}"
  local key="${2:-}"
  local val="${3:-}"

  case "$key" in
    CG_USER_NOTIFY_LEVEL)
      case "$val" in all|threats-only|silent) ;; *) cg_log_error "Valor inválido para ${key}: '${val}'"; return 1 ;; esac
      ;;
    CG_USER_TRAY_MODE)
      case "$val" in always|activity-only|disabled) ;; *) cg_log_error "Valor inválido para ${key}: '${val}'"; return 1 ;; esac
      ;;
    CG_USER_TRAY_ICON_STYLE)
      case "$val" in color|symbolic) ;; *) cg_log_error "Valor inválido para ${key}: '${val}'"; return 1 ;; esac
      ;;
    CG_USER_LIGHT_PARALLEL)
      case "$val" in true|false) ;; *) cg_log_error "Valor inválido para ${key}: '${val}'"; return 1 ;; esac
      ;;
    CG_USER_EXTRA_SCAN_PATHS|CG_USER_EXCLUDE_PATTERNS)
      ;;
    *)
      cg_log_error "Clave no permitida en user.conf: '${key}'"
      return 1
      ;;
  esac

  local uhome udir uconf
  uhome="$(cg_resolve_user_home "$user_or_home")"
  udir="${uhome}/.config/clamguard"
  uconf="${udir}/user.conf"

  if [[ -L "$uconf" ]]; then
    cg_log_error "Zero-Trust: rechazado enlace simbólico en '${uconf}'."
    return 1
  fi

  mkdir -p "$udir"
  chmod 0700 "$udir"
  cg_set_config_key "$uconf" "$key" "$val"
  chmod 0600 "$uconf"
}

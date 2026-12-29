#!/usr/bin/env bash
# ==============================================================================
# lib/notify.sh — Notificaciones D-Bus multi-sesión vía loginctl
# ADR-004, ADR-006: Descubre sesiones X11/Wayland activas y respeta user.conf
# ==============================================================================

[[ -n "${_CG_NOTIFY_LOADED:-}" ]] && return 0
readonly _CG_NOTIFY_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi
if [[ -z "${_CG_USER_POLICY_LOADED:-}" ]]; then
  # shellcheck source=lib/user_policy.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/user_policy.sh"
fi

# ------------------------------------------------------------------------------
# Envío multi-sesión seguro vía loginctl + /run/user/<UID>/bus
# Uso: cg_notify_send <urgency: low|normal|critical> <category: info|threat|error> <title> <body> [target_uid]
# ------------------------------------------------------------------------------
cg_notify_send() {
  local urgency="${1:-normal}"
  local category="${2:-info}"
  local title="${3:-Workstation-ClamGuard}"
  local body="${4:-}"
  local target_uid="${5:-}"

  case "$urgency" in
    low|normal|critical) ;;
    *) urgency="normal" ;;
  esac

  case "$category" in
    info|threat|error) ;;
    *) category="info" ;;
  esac

  # Integridad anti-silencio (ADR-017 / HotFix 20): amenazas siempre con urgencia crítica
  if [[ "$category" == "threat" ]]; then
    urgency="critical"
  fi

  title="$(cg_sanitize_display_text "$title")"
  body="$(cg_sanitize_multiline_text "$body")"

  # Degradación limpia en entornos Headless sin notify-send o loginctl
  if ! command -v notify-send >/dev/null 2>&1 || ! command -v loginctl >/dev/null 2>&1; then
    return 0
  fi

  local icon="security-high"
  case "$category" in
    threat) icon="dialog-warning" ;;
    error)  icon="dialog-error" ;;
    info)   icon="security-high" ;;
  esac

  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  local seen_uids=" "
  local sid uid user rest
  local stype sstate sdisp line k v bus_path

  while read -r sid uid user rest; do
    [[ -n "$sid" && -n "$uid" && -n "$user" ]] || continue
    [[ "$uid" =~ ^[0-9]+$ ]] || continue

    if [[ -n "$target_uid" && "$uid" != "$target_uid" ]]; then
      continue
    fi

    # Deduplicar por UID para evitar notificaciones duplicadas
    if [[ "$seen_uids" == *" ${uid} "* ]]; then
      continue
    fi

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

    if [[ "$stype" != "x11" && "$stype" != "wayland" ]]; then
      continue
    fi
    if [[ "$sstate" != "active" && "$sstate" != "online" ]]; then
      continue
    fi

    bus_path="${prefix}/run/user/${uid}/bus"
    if [[ -z "$prefix" ]]; then
      [[ -S "$bus_path" ]] || continue
    else
      [[ -S "$bus_path" || -f "$bus_path" ]] || continue
    fi

    seen_uids="${seen_uids}${uid} "

    # Respetar preferencias de notificación del usuario (lib/user_policy.sh)
    # Integridad anti-silencio (ADR-017 / HotFix 20): category=threat ignora silent
    cg_user_policy_load "$user" >/dev/null 2>&1 || true
    if [[ "$category" != "threat" ]]; then
      case "${CG_EFF_USER_NOTIFY_LEVEL:-all}" in
        silent)
          continue
          ;;
        threats-only)
          if [[ "$category" == "info" ]]; then
            continue
          fi
          ;;
        all|*)
          ;;
      esac
    fi

    if [[ -z "$prefix" && "${EUID:-$(id -u)}" -eq 0 && "$uid" != "0" ]]; then
      if command -v runuser >/dev/null 2>&1; then
        runuser -u "$user" -- env \
          DBUS_SESSION_BUS_ADDRESS="unix:path=${bus_path}" \
          ${sdisp:+DISPLAY="$sdisp"} \
          notify-send -u "$urgency" -a "Workstation-ClamGuard" -i "$icon" -- "$title" "$body" \
          >/dev/null 2>&1 || true
      elif command -v sudo >/dev/null 2>&1; then
        sudo -u "$user" env \
          DBUS_SESSION_BUS_ADDRESS="unix:path=${bus_path}" \
          ${sdisp:+DISPLAY="$sdisp"} \
          notify-send -u "$urgency" -a "Workstation-ClamGuard" -i "$icon" -- "$title" "$body" \
          >/dev/null 2>&1 || true
      fi
    else
      env \
        CG_NOTIFY_USER="$user" \
        CG_NOTIFY_UID="$uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=${bus_path}" \
        ${sdisp:+DISPLAY="$sdisp"} \
        notify-send -u "$urgency" -a "Workstation-ClamGuard" -i "$icon" -- "$title" "$body" \
        >/dev/null 2>&1 || true
    fi
  done < <(loginctl list-sessions --no-legend 2>/dev/null || true)

  return 0
}

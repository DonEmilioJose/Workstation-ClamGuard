#!/usr/bin/env bash
# ==============================================================================
# lib/hw_detect.sh — Autodetección agnóstica de hardware, energía y escritorio
# ADR-003: Sin parámetros acoplados a un chasis o portátil específico
# ==============================================================================

[[ -n "${_CG_HW_DETECT_LOADED:-}" ]] && return 0
readonly _CG_HW_DETECT_LOADED=1

# Asegurar que lib/core.sh esté cargado
if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi

# ------------------------------------------------------------------------------
# Detección de RAM total (MiB) desde /proc/meminfo (o sandbox CG_ROOT_PREFIX)
# ------------------------------------------------------------------------------
cg_detect_ram_mib() {
  local meminfo="${CG_PROC_MEMINFO:-/proc/meminfo}"
  local ram_mib=""

  if [[ -r "$meminfo" ]]; then
    ram_mib="$(awk '/^MemTotal:/ { printf "%d\n", int($2 / 1024); exit }' "$meminfo" 2>/dev/null || true)"
  fi

  if [[ -z "$ram_mib" || ! "$ram_mib" =~ ^[0-9]+$ || "$ram_mib" -le 0 ]]; then
    ram_mib="4096"
  fi
  printf '%s\n' "$ram_mib"
}

# ------------------------------------------------------------------------------
# Detección de núcleos de CPU (permite mock de nproc en PATH)
# ------------------------------------------------------------------------------
cg_detect_cpu_cores() {
  local cores=""
  if command -v nproc >/dev/null 2>&1; then
    cores="$(nproc 2>/dev/null || true)"
  fi

  if [[ -z "$cores" || ! "$cores" =~ ^[0-9]+$ || "$cores" -lt 1 ]]; then
    local prefix="${CG_ROOT_PREFIX:-}"
    prefix="${prefix%/}"
    local cpuinfo="${prefix}/proc/cpuinfo"
    if [[ -r "$cpuinfo" ]]; then
      cores="$(awk '/^processor[[:space:]]*:/ { c++ } END { print c+0 }' "$cpuinfo" 2>/dev/null || true)"
    fi
  fi

  if [[ -z "$cores" || ! "$cores" =~ ^[0-9]+$ || "$cores" -lt 1 ]]; then
    cores="1"
  fi
  printf '%s\n' "$cores"
}

# ------------------------------------------------------------------------------
# Detección de arquitectura
# ------------------------------------------------------------------------------
cg_detect_arch() {
  uname -m 2>/dev/null || printf 'unknown\n'
}

# ------------------------------------------------------------------------------
# Detección de chasis energético (batería BAT* y estado AC)
# En modo CG_ROOT_PREFIX, inspecciona EXCLUSIVAMENTE ${CG_ROOT_PREFIX}/sys/class/power_supply
# ------------------------------------------------------------------------------
cg_detect_power_chassis() {
  local power_dir="${CG_SYS_POWER_DIR:-/sys/class/power_supply}"
  CG_HW_HAS_BATTERY="false"
  CG_HW_ON_AC="true"

  if [[ ! -d "$power_dir" ]]; then
    return 0
  fi

  local entry entry_name entry_type
  local mains_found="false"
  local mains_online="false"
  local bat_discharging="false"

  shopt -s nullglob
  for entry in "$power_dir"/*; do
    [[ -d "$entry" ]] || continue
    entry_name="$(basename "$entry")"
    entry_type=""
    if [[ -r "${entry}/type" ]]; then
      IFS= read -r entry_type < "${entry}/type" || true
      entry_type="${entry_type%$'\r'}"
    fi

    if [[ "$entry_name" == BAT* || "$entry_type" == "Battery" ]]; then
      CG_HW_HAS_BATTERY="true"
      if [[ -r "${entry}/status" ]]; then
        local bat_status=""
        IFS= read -r bat_status < "${entry}/status" || true
        bat_status="${bat_status%$'\r'}"
        if [[ "$bat_status" == "Discharging" ]]; then
          bat_discharging="true"
        fi
      fi
    elif [[ "$entry_type" == "Mains" || "$entry_name" == AC* || "$entry_name" == ADP* || "$entry_name" == ACAD* ]]; then
      mains_found="true"
      if [[ -r "${entry}/online" ]]; then
        local online_val=""
        IFS= read -r online_val < "${entry}/online" || true
        online_val="${online_val%$'\r'}"
        if [[ "$online_val" == "1" ]]; then
          mains_online="true"
        fi
      fi
    fi
  done
  shopt -u nullglob

  if [[ "$CG_HW_HAS_BATTERY" == "false" ]]; then
    CG_HW_ON_AC="true"
  else
    if [[ "$mains_found" == "true" ]]; then
      if [[ "$mains_online" == "true" ]]; then
        CG_HW_ON_AC="true"
      else
        CG_HW_ON_AC="false"
      fi
    elif [[ "$bat_discharging" == "true" ]]; then
      CG_HW_ON_AC="false"
    else
      CG_HW_ON_AC="true"
    fi
  fi
}

# ------------------------------------------------------------------------------
# Detección agnóstica de entorno de escritorio y gestor de archivos
# Soporta Cinnamon/Nemo, MATE/Caja, XFCE/Thunar, GNOME/Nautilus y Headless
# ------------------------------------------------------------------------------
cg_detect_desktop() {
  local raw_de="${XDG_CURRENT_DESKTOP:-}:${DESKTOP_SESSION:-}"
  local lower_de="${raw_de,,}"
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  CG_HW_DESKTOP="headless"
  CG_HW_FILE_MANAGER="none"
  CG_HW_SUPPORTS_NEMO_ACTION="false"

  if [[ "$lower_de" == *cinnamon* ]]; then
    CG_HW_DESKTOP="cinnamon"
    CG_HW_FILE_MANAGER="nemo"
  elif [[ "$lower_de" == *mate* ]]; then
    CG_HW_DESKTOP="mate"
    CG_HW_FILE_MANAGER="caja"
  elif [[ "$lower_de" == *xfce* ]]; then
    CG_HW_DESKTOP="xfce"
    CG_HW_FILE_MANAGER="thunar"
  elif [[ "$lower_de" == *gnome* || "$lower_de" == *ubuntu* ]]; then
    CG_HW_DESKTOP="gnome"
    CG_HW_FILE_MANAGER="nautilus"
  elif [[ -n "${XDG_CURRENT_DESKTOP:-}${DESKTOP_SESSION:-}" ]]; then
    CG_HW_DESKTOP="other"
    CG_HW_FILE_MANAGER="none"
  else
    # Variables XDG vacías: distinguir sandbox aislado vs host real
    if [[ -n "$prefix" ]]; then
      if [[ -x "${prefix}/usr/bin/nemo" ]]; then
        CG_HW_DESKTOP="cinnamon"
        CG_HW_FILE_MANAGER="nemo"
      elif [[ -x "${prefix}/usr/bin/caja" ]]; then
        CG_HW_DESKTOP="mate"
        CG_HW_FILE_MANAGER="caja"
      elif [[ -x "${prefix}/usr/bin/thunar" ]]; then
        CG_HW_DESKTOP="xfce"
        CG_HW_FILE_MANAGER="thunar"
      elif [[ -x "${prefix}/usr/bin/nautilus" ]]; then
        CG_HW_DESKTOP="gnome"
        CG_HW_FILE_MANAGER="nautilus"
      else
        CG_HW_DESKTOP="headless"
        CG_HW_FILE_MANAGER="none"
      fi
    else
      local has_gui="false"
      if [[ -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ]]; then
        has_gui="true"
      elif command -v loginctl >/dev/null 2>&1; then
        local sid stype
        while read -r sid _; do
          [[ -n "$sid" ]] || continue
          stype="$(loginctl show-session "$sid" -p Type --value 2>/dev/null || true)"
          if [[ "$stype" == "x11" || "$stype" == "wayland" ]]; then
            has_gui="true"
            break
          fi
        done < <(loginctl list-sessions --no-legend 2>/dev/null || true)
      fi

      if [[ "$has_gui" == "true" ]]; then
        if command -v nemo >/dev/null 2>&1; then
          CG_HW_DESKTOP="cinnamon"
          CG_HW_FILE_MANAGER="nemo"
        elif command -v caja >/dev/null 2>&1; then
          CG_HW_DESKTOP="mate"
          CG_HW_FILE_MANAGER="caja"
        elif command -v thunar >/dev/null 2>&1; then
          CG_HW_DESKTOP="xfce"
          CG_HW_FILE_MANAGER="thunar"
        elif command -v nautilus >/dev/null 2>&1; then
          CG_HW_DESKTOP="gnome"
          CG_HW_FILE_MANAGER="nautilus"
        else
          CG_HW_DESKTOP="other"
          CG_HW_FILE_MANAGER="none"
        fi
      else
        CG_HW_DESKTOP="headless"
        CG_HW_FILE_MANAGER="none"
      fi
    fi
  fi

  if [[ "$CG_HW_FILE_MANAGER" == "nemo" ]]; then
    CG_HW_SUPPORTS_NEMO_ACTION="true"
  else
    CG_HW_SUPPORTS_NEMO_ACTION="false"
  fi
}

# ------------------------------------------------------------------------------
# Sondeo consolidado de hardware
# ------------------------------------------------------------------------------
cg_detect_hardware() {
  cg_init_paths
  CG_HW_RAM_MIB="$(cg_detect_ram_mib)"
  CG_HW_RAM_GIB="$(( (CG_HW_RAM_MIB + 512) / 1024 ))"
  CG_HW_CPU_CORES="$(cg_detect_cpu_cores)"
  CG_HW_ARCH="$(cg_detect_arch)"
  cg_detect_power_chassis
  cg_detect_desktop
}

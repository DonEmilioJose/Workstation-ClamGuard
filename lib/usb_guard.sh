#!/usr/bin/env bash
# ==============================================================================
# lib/usb_guard.sh — Guardián Hotplug USB/LUKS con Diálogo Zenity y Aborto Limpio
# ADR-003, ADR-005: Límite 500 MB, watchdog de desmontaje y degradación solo-alerta
# ==============================================================================

[[ -n "${_CG_USB_GUARD_LOADED:-}" ]] && return 0
readonly _CG_USB_GUARD_LOADED=1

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
if [[ -z "${_CG_QUARANTINE_LOADED:-}" ]]; then
  # shellcheck source=lib/quarantine.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/quarantine.sh"
fi
if [[ -z "${_CG_USER_POLICY_LOADED:-}" ]]; then
  # shellcheck source=lib/user_policy.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/user_policy.sh"
fi
if [[ -z "${_CG_NOTIFY_LOADED:-}" ]]; then
  # shellcheck source=lib/notify.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/notify.sh"
fi
if [[ -z "${_CG_ACTIVITY_LOADED:-}" ]]; then
  # shellcheck source=lib/activity.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/activity.sh"
fi
if [[ -z "${_CG_JOBS_LOADED:-}" ]]; then
  # shellcheck source=lib/jobs.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/jobs.sh"
fi
if [[ -z "${_CG_PAUSE_LOADED:-}" ]]; then
  # shellcheck source=lib/pause.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pause.sh"
fi
if [[ -z "${_CG_WHITELIST_LOADED:-}" ]]; then
  # shellcheck source=lib/whitelist.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/whitelist.sh"
fi
if [[ -z "${_CG_PATHS_EXCLUSIONS_LOADED:-}" ]]; then
  # shellcheck source=lib/paths_exclusions.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/paths_exclusions.sh"
fi

# ------------------------------------------------------------------------------
# Verificación de permanencia del punto de montaje (evita bloqueos en Nemo)
# ------------------------------------------------------------------------------
_cg_usb_is_mounted() {
  local mp="${1:-}"
  [[ -n "$mp" && -d "$mp" ]] || return 1

  if [[ -n "${CG_ROOT_PREFIX:-}" ]]; then
    [[ ! -e "${mp}/.cg_unmounted" ]] || return 1
    return 0
  fi

  if command -v mountpoint >/dev/null 2>&1; then
    mountpoint -q "$mp" 2>/dev/null
    return $?
  fi
  return 0
}

# ------------------------------------------------------------------------------
# Resolución de dispositivo (/dev/sdX1, /dev/sdX, /dev/dm-X LUKS) o directorio
# ------------------------------------------------------------------------------
cg_usb_resolve_mountpoint() {
  local target="${1:-}"
  [[ -n "$target" ]] || return 1

  # Caso A: ruta de directorio / punto de montaje explícito
  if [[ -d "$target" ]]; then
    printf '%s\n' "${target%/}"
    return 0
  fi

  # Caso B: nombre de dispositivo (sdb1, sdb, dm-0) o ruta /dev/...
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"
  local dev_path=""

  if [[ "$target" == /dev/* ]]; then
    if [[ -n "$prefix" ]]; then
      dev_path="${prefix}${target}"
    else
      dev_path="$target"
    fi
  elif [[ -n "$prefix" && "$target" == "${prefix}/dev/"* ]]; then
    dev_path="$target"
  else
    dev_path="${prefix}/dev/${target}"
  fi

  if [[ -z "$prefix" ]]; then
    [[ -b "$dev_path" ]] || return 1
  else
    [[ -b "$dev_path" || -e "$dev_path" ]] || return 1
  fi

  command -v lsblk >/dev/null 2>&1 || return 1

  local max_tries="${CG_USB_MOUNT_WAIT_TRIES:-15}"
  local poll_sec="${CG_USB_MOUNT_POLL_SEC:-1}"
  local i mp=""

  for (( i = 1; i <= max_tries; i++ )); do
    mp="$(lsblk -nr -o MOUNTPOINT "$dev_path" 2>/dev/null | awk 'NF { print; exit }' || true)"
    if [[ -n "$mp" && -d "$mp" ]]; then
      printf '%s\n' "${mp%/}"
      return 0
    fi
    (( i < max_tries )) && sleep "$poll_sec"
  done

  return 1
}

# ------------------------------------------------------------------------------
# Diálogo Zenity en sesión gráfica activa con timeout seguro -> solo-alerta
# ------------------------------------------------------------------------------
_cg_usb_prompt_zenity() {
  local mount_point="$1"
  local threat_count="$2"
  local threat_summary="$3"

  if ! command -v zenity >/dev/null 2>&1 || ! command -v loginctl >/dev/null 2>&1; then
    printf 'alert-only\n'
    return 0
  fi

  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  # Detectar usuario propietario esperado si está montado en /media/<usuario>/...
  local preferred_user=""
  if [[ "$mount_point" =~ /media/([^/]+)/ ]]; then
    preferred_user="${BASH_REMATCH[1]}"
  fi

  local chosen_user="" chosen_uid="" chosen_disp="" chosen_bus=""
  local sid uid user rest stype sstate sdisp line k v bus_path

  while read -r sid uid user rest; do
    [[ -n "$sid" && -n "$uid" && -n "$user" ]] || continue
    [[ "$uid" =~ ^[0-9]+$ ]] || continue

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

    if [[ -z "$chosen_user" || ( -n "$preferred_user" && "$user" == "$preferred_user" ) ]]; then
      chosen_user="$user"
      chosen_uid="$uid"
      chosen_disp="$sdisp"
      chosen_bus="$bus_path"
      if [[ -n "$preferred_user" && "$user" == "$preferred_user" ]]; then
        break
      fi
    fi
  done < <(loginctl list-sessions --no-legend 2>/dev/null || true)

  if [[ -z "$chosen_user" ]]; then
    printf 'alert-only\n'
    return 0
  fi

  local timeout_sec="${CG_USB_DIALOG_TIMEOUT_SEC:-60}"
  local safe_mp safe_summary dialog_text
  safe_mp="$(cg_sanitize_display_text "$mount_point")"
  safe_summary="$(cg_sanitize_multiline_text "$threat_summary")"
  dialog_text="Se detectaron ${threat_count} amenaza(s) en la unidad extraíble:\n${safe_mp}\n\n${safe_summary}\n\n¿Deseas aislar los archivos infectados en la cuarentena local?\n(Si ignoras o expira el tiempo de ${timeout_sec}s, permanecerán en modo Solo Alerta)."

  local zrc=0
  if [[ -z "$prefix" && "${EUID:-$(id -u)}" -eq 0 && "$chosen_uid" != "0" ]]; then
    if command -v runuser >/dev/null 2>&1; then
      runuser -u "$chosen_user" -- env \
        DBUS_SESSION_BUS_ADDRESS="unix:path=${chosen_bus}" \
        ${chosen_disp:+DISPLAY="$chosen_disp"} \
        zenity --question --no-markup \
          --title="Workstation-ClamGuard — ¡Amenaza en USB!" \
          --text="$dialog_text" \
          --ok-label="Aislar en Cuarentena" \
          --cancel-label="Ignorar (Solo Alerta)" \
          --timeout="$timeout_sec" >/dev/null 2>&1 || zrc=$?
    else
      zrc=1
    fi
  else
    env \
      CG_ZENITY_USER="$chosen_user" \
      CG_ZENITY_UID="$chosen_uid" \
      DBUS_SESSION_BUS_ADDRESS="unix:path=${chosen_bus}" \
      ${chosen_disp:+DISPLAY="$chosen_disp"} \
      zenity --question --no-markup \
        --title="Workstation-ClamGuard — ¡Amenaza en USB!" \
        --text="$dialog_text" \
        --ok-label="Aislar en Cuarentena" \
        --cancel-label="Ignorar (Solo Alerta)" \
        --timeout="$timeout_sec" >/dev/null 2>&1 || zrc=$?
  fi

  if (( zrc == 0 )); then
    printf 'quarantine\n'
  else
    # rc=1 (cancelado), rc=5 (timeout Zenity) o error -> degradación segura solo-alerta
    printf 'alert-only\n'
  fi
}

# ------------------------------------------------------------------------------
# Descubrimiento de volúmenes/dispositivos montados (/media, /run/media, /mnt)
# ------------------------------------------------------------------------------
cg_device_list() {
  local as_json="false"
  [[ "${1:-}" == "--json" ]] && as_json="true"

  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  local -a dev_mps=()
  local -a dev_names=()
  local -a dev_labels=()
  local -a dev_sizes=()
  local -a dev_fstypes=()
  local -a dev_removables=()

  _cg_dev_seen() {
    local cand="$1" item
    for item in "${dev_mps[@]+"${dev_mps[@]}"}"; do
      [[ "$item" == "$cand" ]] && return 0
    done
    return 1
  }

  # 1. Consultar lsblk en host real (sin jq, parseo seguro KEY="VAL")
  if [[ -z "$prefix" ]] && command -v lsblk >/dev/null 2>&1; then
    local line NAME LABEL SIZE FSTYPE MOUNTPOINT RM
    while IFS= read -r line || [[ -n "$line" ]]; do
      NAME=""; LABEL=""; SIZE=""; FSTYPE=""; MOUNTPOINT=""; RM=""
      local tok k v
      while [[ "$line" =~ ([A-Z]+)=\"([^\"]*)\"(.*) ]]; do
        k="${BASH_REMATCH[1]}"
        v="${BASH_REMATCH[2]}"
        line="${BASH_REMATCH[3]}"
        case "$k" in
          NAME|LABEL|SIZE|FSTYPE|MOUNTPOINT|RM) printf -v "$k" '%s' "$v" ;;
        esac
      done
      [[ -n "$MOUNTPOINT" ]] || continue
      case "$MOUNTPOINT" in
        /media/*/*|/run/media/*/*|/mnt/*)
          if [[ -d "$MOUNTPOINT" ]] && ! _cg_dev_seen "$MOUNTPOINT"; then
            dev_mps+=("$MOUNTPOINT")
            dev_names+=("/dev/${NAME}")
            dev_labels+=("$(cg_sanitize_display_text "${LABEL:-$(basename -- "$MOUNTPOINT")}")")
            dev_sizes+=("${SIZE:-?}")
            dev_fstypes+=("${FSTYPE:-unknown}")
            dev_removables+=("$( [[ "$RM" == "1" ]] && echo true || echo false )")
          fi
          ;;
      esac
    done < <(lsblk -P -o NAME,LABEL,SIZE,FSTYPE,MOUNTPOINT,RM 2>/dev/null || true)
  fi

  # 2. Descubrimiento de directorios montados en /media/*/*, /run/media/*/* y /mnt/* (también sandbox)
  local base child
  shopt -s nullglob
  for base in "${prefix}/media"/* "${prefix}/run/media"/*; do
    [[ -d "$base" && ! -L "$base" ]] || continue
    for child in "${base}"/*; do
      [[ -d "$child" && ! -L "$child" ]] || continue
      if ! _cg_dev_seen "$child"; then
        dev_mps+=("$child")
        dev_names+=("mounted")
        dev_labels+=("$(cg_sanitize_display_text "$(basename -- "$child")")")
        dev_sizes+=("?")
        dev_fstypes+=("mounted")
        dev_removables+=("true")
      fi
    done
  done
  for child in "${prefix}/mnt"/*; do
    [[ -d "$child" && ! -L "$child" ]] || continue
    if ! _cg_dev_seen "$child"; then
      dev_mps+=("$child")
      dev_names+=("mounted")
      dev_labels+=("$(cg_sanitize_display_text "$(basename -- "$child")")")
      dev_sizes+=("?")
      dev_fstypes+=("mounted")
      dev_removables+=("false")
    fi
  done
  shopt -u nullglob

  if [[ "$as_json" == "true" ]]; then
    printf '[\n'
    local i
    for (( i = 0; i < ${#dev_mps[@]}; i++ )); do
      (( i > 0 )) && printf ',\n'
      printf '  {"device": "%s", "label": "%s", "size": "%s", "fstype": "%s", "mountpoint": "%s", "removable": %s}' \
        "$(cg_json_escape "${dev_names[$i]}")" \
        "$(cg_json_escape "${dev_labels[$i]}")" \
        "$(cg_json_escape "${dev_sizes[$i]}")" \
        "$(cg_json_escape "${dev_fstypes[$i]}")" \
        "$(cg_json_escape "${dev_mps[$i]}")" \
        "${dev_removables[$i]}"
    done
    printf '\n]\n'
    return 0
  fi

  if (( ${#dev_mps[@]} == 0 )); then
    cg_log_info "No se detectaron dispositivos o volúmenes montados en /media, /run/media o /mnt."
    return 0
  fi

  printf '%-14s %-18s %-8s %-10s %s\n' "DISPOSITIVO" "ETIQUETA" "TAMAÑO" "FS" "PUNTO DE MONTAJE"
  printf '%-14s %-18s %-8s %-10s %s\n' "--------------" "------------------" "--------" "----------" "----------------"
  local i
  for (( i = 0; i < ${#dev_mps[@]}; i++ )); do
    printf '%-14s %-18s %-8s %-10s %s\n' \
      "${dev_names[$i]}" "${dev_labels[$i]:0:18}" "${dev_sizes[$i]}" "${dev_fstypes[$i]}" "$(cg_sanitize_display_text "${dev_mps[$i]}")"
  done
}

# ------------------------------------------------------------------------------
# Flujo principal: Guardián USB/LUKS y Dispositivos (`scan usb` / `scan device`)
# ------------------------------------------------------------------------------
cg_usb_scan() {
  local target=""
  local scan_type="usb"
  local no_excludes="false"
  local light_parallel="false"
  local owner_uid="0"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --scan-type)      shift; scan_type="${1:-usb}" ;;
      --no-excludes)    no_excludes="true" ;;
      --light-parallel) light_parallel="true" ;;
      --caller-uid)     shift; owner_uid="${1:-0}" ;;
      *)                target="$1" ;;
    esac
    shift
  done

  if [[ -z "$target" ]]; then
    cg_log_error "Uso: clamguard scan ${scan_type} <DISPOSITIVO_O_MONTAJE>"
    return 1
  fi

  if ! cg_is_root; then
    local ops_helper=""
    if declare -F _cg_scanner_resolve_ops_helper >/dev/null 2>&1 \
       && ops_helper="$(_cg_scanner_resolve_ops_helper 2>/dev/null)" \
       && command -v pkexec >/dev/null 2>&1; then
      local -a ops_args=("scan-${scan_type}")
      [[ "$no_excludes" == "true" ]] && ops_args+=(--no-excludes)
      [[ "$light_parallel" == "true" ]] && ops_args+=(--light-parallel)
      ops_args+=("$(cg_b64url_encode "$target")")
      cg_exec_elevated --allow-rc1 ops "$ops_helper" "${ops_args[@]}"
      return $?
    fi
    cg_require_root "scan ${scan_type}" || return 1
  fi

  cg_load_config
  cg_detect_hardware
  cg_compute_adaptive_quotas

  if [[ "$scan_type" == "usb" ]] && cg_pause_is_active "usb"; then
    cg_log_info "Análisis USB omitido: el Guardián USB/LUKS está en pausa."
    return 0
  fi

  local mount_point=""
  if ! mount_point="$(cg_usb_resolve_mountpoint "$target")"; then
    cg_log_info "Dispositivo '${target}' sin punto de montaje activo; se omite análisis."
    return 0
  fi

  # Nunca retener cwd dentro del dispositivo para no bloquear expulsión en Nemo (EBUSY)
  cd /

  if declare -F cg_plugins_emit >/dev/null 2>&1; then
    cg_plugins_emit "on_usb_mount" "SCAN_TYPE=${scan_type}" "TARGET_PATH=${mount_point}" "EXIT_CODE=0"
  fi

  mkdir -p "$CG_LOG_DIR" "$CG_STATE_DIR"
  local log_file="${CG_LOG_DIR}/${scan_type}-$(date -u '+%Y-%m-%d').log"
  local usb_max_mb="${CG_EFF_USB_MAX_FILE_MB:-500}"
  local watchdog_interval="${CG_USB_WATCHDOG_INTERVAL_SEC:-0.2}"

  local usb_scope session_user=""
  usb_scope="$(cg_activity_sanitize_scope "$scan_type" "$mount_point")"
  if [[ "$mount_point" =~ /media/([^/]+)/ ]]; then
    session_user="${BASH_REMATCH[1]}"
  fi

  # Crear job multi-tarea ANTES de enumerar archivos (find) para visibilidad inmediata en GUI
  cg_job_create "preparing" "$scan_type" "0" "$owner_uid" "$usb_scope" "$mount_point" "$$" "Enumerando dispositivo…" "$session_user" || return $?
  local job_id="$CG_CURRENT_JOB_ID"
  local -a slot_args=(--owner-uid "$owner_uid")
  [[ "$light_parallel" == "true" ]] && slot_args+=(--light-parallel)
  local max_slots
  max_slots="$(cg_job_max_slots "${slot_args[@]}")"
  if ! cg_job_acquire_slot "$job_id" "$max_slots"; then
    return 130
  fi
  cg_job_update "$job_id" --state "preparing" --phase "Enumerando dispositivo…"

  cg_notify_send "low" "info" "Workstation-ClamGuard: Escaneando dispositivo" "Analizando unidad en ${mount_point} (límite ${usb_max_mb} MiB/archivo)..."

  local filelist="" out_tmp="" count_tmp=""
  cg_mktemp_work "usbfl" filelist || { cg_job_finish "$job_id" "0" "0" "error"; return 28; }
  cg_mktemp_work "usbout" out_tmp || { rm -f "$filelist"; cg_job_finish "$job_id" "0" "0" "error"; return 28; }
  cg_mktemp_work "usbcnt" count_tmp || { rm -f "$filelist" "$out_tmp"; cg_job_finish "$job_id" "0" "0" "error"; return 28; }

  # Construir lista de candidatos con límite exacto en bytes y exclusiones USB (ADR-008)
  local max_bytes=$(( usb_max_mb * 1048576 + 1 ))
  local -a usb_find_args=("$mount_point" -not -path "${CG_QUARANTINE_DIR}/*")
  if [[ "$no_excludes" != "true" ]]; then
    cg_exclusions_collect_for_scope "usb"
    local _uep _ueg _uphys
    for _uep in "${CG_EFF_EXCL_PATHS[@]}"; do
      [[ -n "$_uep" ]] || continue
      _uphys="$(_cg_paths_to_physical "$_uep")"
      usb_find_args+=( -not -path "$_uphys" -not -path "${_uphys}/*" )
    done
    for _ueg in "${CG_EFF_EXCL_GLOBS[@]}"; do
      [[ -n "$_ueg" ]] && usb_find_args+=( -not -path "$_ueg" )
    done
  fi
  usb_find_args+=( -type f -size "-${max_bytes}c" )
  find "${usb_find_args[@]}" 2>/dev/null | sort -u > "$filelist" || true

  if [[ ! -s "$filelist" ]]; then
    if ! _cg_usb_is_mounted "$mount_point"; then
      printf '%s [ABORTED-UNMOUNT] Unidad desmontada/extraída durante enumeración: %s\n' \
        "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$mount_point" >> "$log_file"
      rm -f "$filelist" "$out_tmp" "$count_tmp" "${count_tmp}.done"
      cg_job_finish "$job_id" "0" "0" "unmounted"
      cg_log_warn "Unidad desmontada/extraída durante la enumeración (${mount_point}); escaneo abortado limpiamente."
      return 0
    fi
    printf '%s [%s] Sin archivos candidatos dentro del límite (%s MiB) en %s.\n' \
      "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$scan_type" "$usb_max_mb" "$mount_point" >> "$log_file"
    rm -f "$filelist" "$out_tmp" "$count_tmp" "${count_tmp}.done"
    cg_job_finish "$job_id" "0" "0" "clean"
    cg_notify_send "low" "info" "Workstation-ClamGuard: Dispositivo limpio" "Sin archivos analizables en ${mount_point}."
    cg_log_ok "Dispositivo limpio (sin archivos candidatos): ${mount_point}"
    return 0
  fi

  if ! command -v clamscan >/dev/null 2>&1; then
    rm -f "$filelist" "$out_tmp" "$count_tmp" "${count_tmp}.done"
    cg_job_finish "$job_id" "0" "0" "error"
    cg_log_error "No se encontró el binario 'clamscan' en PATH."
    return 2
  fi

  local files_total engine_filelist
  files_total="$(wc -l < "$filelist" | tr -d ' ')"

  local use_clamd_usb="false"
  local used_ephemeral_usb="false"
  if [[ "${CG_EFF_PROFILE:-ligero}" == "realtime" ]] && command -v clamdscan >/dev/null 2>&1; then
    if command -v systemctl >/dev/null 2>&1 && [[ "$(systemctl is-active clamav-daemon 2>/dev/null || true)" == "active" ]]; then
      use_clamd_usb="true"
    fi
  elif [[ "${CG_EFF_PROFILE:-ligero}" == "ligero" ]] && declare -F cg_ephemeral_clamd_ensure >/dev/null 2>&1; then
    if cg_ephemeral_clamd_ensure "$job_id"; then
      use_clamd_usb="true"
      used_ephemeral_usb="true"
    fi
  fi

  engine_filelist="$filelist"
  if [[ "$use_clamd_usb" == "true" ]]; then
    cg_spawn_clamdscan_engine "$out_tmp" "$count_tmp" --fdpass --no-summary --file-list="$filelist"
  else
    engine_filelist="$(cg_prepare_engine_filelist "$filelist")" || { rm -f "$filelist" "$out_tmp" "$count_tmp" "${count_tmp}.done"; cg_job_finish "$job_id" "0" "0" "error"; return 28; }
    cg_spawn_clamscan_engine "$out_tmp" "$count_tmp" --no-summary --max-filesize="${usb_max_mb}M" --file-list="$engine_filelist"
  fi
  local clam_pid="$CG_SPAWNED_ENGINE_PID"
  local clam_starttime
  clam_starttime="$(_cg_job_proc_starttime "$clam_pid")"
  cg_job_update "$job_id" --state "scanning" --phase "Cargando firmas en RAM (local, sin red)…" --current 0 --total "$files_total" --engine-pid "$clam_pid" --engine-starttime "$clam_starttime"

  local aborted_by_unmount="false"
  local aborted_by_cancel="false"
  local aborted_by_pause_timeout="false"
  local max_pause="${CG_JOB_MAX_PAUSE_SEC_OVERRIDE:-${CG_JOB_MAX_PAUSE_SEC:-3600}}"
  [[ "$max_pause" =~ ^[0-9]+$ && "$max_pause" -gt 0 ]] || max_pause=3600

  while kill -0 "$clam_pid" 2>/dev/null; do
    if cg_job_is_cancelled "$job_id"; then
      aborted_by_cancel="true"
      cg_job_signal_engine TERM "$clam_pid" "$clam_starttime" || true
      cg_job_signal_engine CONT "$clam_pid" "$clam_starttime" || true
      break
    fi
    if ! _cg_usb_is_mounted "$mount_point"; then
      aborted_by_unmount="true"
      cg_job_signal_engine TERM "$clam_pid" "$clam_starttime" || true
      cg_job_signal_engine CONT "$clam_pid" "$clam_starttime" || true
      break
    fi
    if cg_job_is_paused "$job_id"; then
      local now_ep p_ep
      now_ep="$(date -u '+%s')"
      p_ep="${CG_JOB_PAUSED_EPOCH:-0}"
      if [[ "$p_ep" =~ ^[0-9]+$ ]] && (( p_ep > 0 && (now_ep - p_ep) >= max_pause )); then
        aborted_by_pause_timeout="true"
        cg_job_signal_engine TERM "$clam_pid" "$clam_starttime" || true
        cg_job_signal_engine CONT "$clam_pid" "$clam_starttime" || true
        cg_notify_send "normal" "info" "Workstation-ClamGuard: Análisis USB auto-cancelado" \
          "El análisis pausado en ${mount_point} fue cancelado automáticamente tras superar el límite de pausa."
        break
      fi
      sleep "$watchdog_interval"
      continue
    fi
    local cur_usb=0 ph_usb="Cargando firmas en RAM (local, sin red)…"
    if [[ -r "$count_tmp" ]]; then
      IFS= read -r cur_usb < "$count_tmp" 2>/dev/null || cur_usb=0
    fi
    [[ "$cur_usb" =~ ^[0-9]+$ ]] || cur_usb=0
    (( cur_usb > files_total )) && cur_usb="$files_total"
    (( cur_usb > 0 )) && ph_usb="Escaneando"
    cg_job_update "$job_id" --state "scanning" --phase "$ph_usb" --current "$cur_usb" --total "$files_total" --engine-pid "$clam_pid"
    sleep "$watchdog_interval"
  done

  local clam_rc=0
  wait "$clam_pid" 2>/dev/null || clam_rc=$?
  cg_wait_engine_stream_flush "$count_tmp"
  if [[ "$used_ephemeral_usb" == "true" ]] && (( clam_rc < 2 )) && declare -F cg_ephemeral_clamd_touch >/dev/null 2>&1; then
    cg_ephemeral_clamd_touch "$job_id" || true
  fi
  [[ "$engine_filelist" != "$filelist" ]] && rm -f "$engine_filelist"

  if [[ "$aborted_by_pause_timeout" == "true" ]]; then
    printf '%s [ABORTED-PAUSE-TIMEOUT] Análisis %s auto-cancelado por pausa prolongada: %s\n' \
      "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$scan_type" "$mount_point" >> "$log_file"
    rm -f "$filelist" "$out_tmp" "$count_tmp" "${count_tmp}.done"
    cg_job_finish "$job_id" "$files_total" "0" "auto_cancelled_pause_timeout"
    cg_log_warn "Análisis ${scan_type} auto-cancelado tras exceder tiempo de pausa (${mount_point})."
    return 0
  fi

  if [[ "$aborted_by_cancel" == "true" ]] || cg_job_is_cancelled "$job_id"; then
    printf '%s [ABORTED-CANCEL] Análisis %s cancelado: %s\n' \
      "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$scan_type" "$mount_point" >> "$log_file"
    rm -f "$filelist" "$out_tmp" "$count_tmp" "${count_tmp}.done"
    cg_job_finish "$job_id" "$files_total" "0" "cancelled"
    cg_log_warn "Análisis ${scan_type} cancelado limpiamente (${mount_point})."
    return 0
  fi

  if [[ "$aborted_by_unmount" == "true" ]] || ! _cg_usb_is_mounted "$mount_point"; then
    printf '%s [ABORTED-UNMOUNT] Unidad desmontada/extraída durante escaneo: %s\n' \
      "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$mount_point" >> "$log_file"
    rm -f "$filelist" "$out_tmp" "$count_tmp" "${count_tmp}.done"
    cg_job_finish "$job_id" "$files_total" "0" "unmounted"
    cg_log_warn "Unidad desmontada/extraída durante el análisis (${mount_point}); escaneo abortado limpiamente."
    return 0
  fi

  cg_job_update "$job_id" --state "scanning" --phase "Finalizando…" --current "$files_total" --total "$files_total" --engine-pid 0

  local files_count
  files_count="$(wc -l < "$filelist" | tr -d ' ')"
  {
    printf '=== %s [%s] mount=%s files=%s rc=%s ===\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$scan_type" "$mount_point" "$files_count" "$clam_rc"
    cat "$out_tmp"
  } >> "$log_file"

  if (( clam_rc == 0 )); then
    rm -f "$filelist" "$out_tmp" "$count_tmp" "${count_tmp}.done"
    cg_job_finish "$job_id" "$files_count" "0" "clean"
    cg_notify_send "low" "info" "Workstation-ClamGuard: USB limpio" "No se encontraron amenazas en ${mount_point} (${files_count} archivos)."
    cg_log_ok "USB limpio (${files_count} archivos): ${mount_point}"
    if declare -F cg_plugins_emit >/dev/null 2>&1; then
      cg_plugins_emit "on_scan_complete" "SCAN_TYPE=${scan_type}" "TARGET_PATH=${mount_point}" "EXIT_CODE=0"
    fi
    return 0
  fi

  if (( clam_rc >= 2 )); then
    rm -f "$filelist" "$out_tmp" "$count_tmp" "${count_tmp}.done"
    cg_job_finish "$job_id" "$files_count" "0" "error"
    cg_notify_send "normal" "error" "Workstation-ClamGuard: Error escaneando dispositivo" "clamscan finalizó con código ${clam_rc} en ${mount_point}."
    cg_log_error "Error al escanear ${mount_point} (rc=${clam_rc})."
    return "$clam_rc"
  fi

  # clam_rc == 1: recolectar amenazas detectadas (respetando lista blanca SHA-256)
  local -a threat_paths=()
  local -a threat_names=()
  local line without_found threat infected_path summary=""

  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" == *" FOUND" ]] || continue
    without_found="${line% FOUND}"
    threat="${without_found##*: }"
    infected_path="${without_found%: "${threat}"}"
    [[ -n "$infected_path" && -n "$threat" ]] || continue
    if [[ -f "$infected_path" ]] && cg_whitelist_is_trusted_file "$infected_path"; then
      printf '%s [WHITELIST-SKIP-USB] THREAT=%s PATH=%s\n' \
        "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$threat" "$infected_path" >> "$log_file"
      continue
    fi
    threat_paths+=("$infected_path")
    threat_names+=("$threat")
    summary="${summary}- $(cg_sanitize_display_text "$(basename -- "$infected_path")") ($(cg_sanitize_display_text "$threat"))\n"
  done < "$out_tmp"

  rm -f "$filelist" "$out_tmp" "$count_tmp" "${count_tmp}.done"

  local total_threats="${#threat_paths[@]}"
  if (( total_threats == 0 )); then
    cg_job_finish "$job_id" "$files_count" "0" "clean"
    return 0
  fi

  # Publicar estado awaiting_decision mientras Zenity espera respuesta del usuario
  cg_job_update "$job_id" --state "awaiting_decision" --phase "Esperando confirmación USB…" --current "$files_count" --total "$files_count" --engine-pid 0
  local decision
  decision="$(_cg_usb_prompt_zenity "$mount_point" "$total_threats" "$summary")"

  local idx qid isolated_count=0 alert_count=0
  if [[ "$decision" == "quarantine" ]]; then
    for (( idx = 0; idx < total_threats; idx++ )); do
      if ! _cg_usb_is_mounted "$mount_point"; then
        printf '%s [ABORTED-UNMOUNT] Unidad extraída antes de aislar %s\n' \
          "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "${threat_paths[$idx]}" >> "$log_file"
        break
      fi
      local u_sha u_uid u_rc=0 u_act="alert_only"
      u_sha="$(sha256sum -- "${threat_paths[$idx]}" 2>/dev/null | awk '{print $1}' || echo unknown)"
      u_uid="$(stat -c '%u' -- "${threat_paths[$idx]}" 2>/dev/null || echo "$owner_uid")"
      qid=""
      qid="$(cg_quarantine_isolate --print-qid "${threat_paths[$idx]}" "${threat_names[$idx]}" "usb")" || u_rc=$?
      if (( u_rc == 0 )) && [[ -n "$qid" ]]; then
        CG_LAST_QID="$qid"
        u_act="quarantined"
        isolated_count=$((isolated_count + 1))
        printf '%s [QUARANTINED-USB] QID=%s THREAT=%s PATH=%s\n' \
          "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$qid" "${threat_names[$idx]}" "${threat_paths[$idx]}" >> "$log_file"
      else
        (( u_rc == 28 )) && u_act="alert_no_space"
        alert_count=$((alert_count + 1))
        printf '%s [ALERT-ONLY-USB] (fallo aislamiento rc=%s) THREAT=%s PATH=%s\n' \
          "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$u_rc" "${threat_names[$idx]}" "${threat_paths[$idx]}" >> "$log_file"
      fi
      cg_threats_record "$scan_type" "$u_uid" "$usb_scope" "${threat_names[$idx]}" "$u_sha" "$u_act" "${qid:-}"
      if declare -F cg_plugins_emit >/dev/null 2>&1; then
        cg_plugins_emit "on_threat_detected" "SCAN_TYPE=${scan_type}" "TARGET_PATH=${threat_paths[$idx]}" "THREAT_NAME=${threat_names[$idx]}" "QUARANTINE_ID=${qid:-}" "EXIT_CODE=1"
      fi
    done
    cg_notify_send "critical" "threat" "Workstation-ClamGuard: Amenaza USB aislada" \
      "Se aislaron ${isolated_count} amenaza(s) desde ${mount_point} en cuarentena local."
    cg_log_warn "USB ${mount_point}: ${isolated_count} amenaza(s) aislada(s), ${alert_count} solo-alerta."
  else
    for (( idx = 0; idx < total_threats; idx++ )); do
      local u_sha u_uid
      u_sha="$(sha256sum -- "${threat_paths[$idx]}" 2>/dev/null | awk '{print $1}' || echo unknown)"
      u_uid="$(stat -c '%u' -- "${threat_paths[$idx]}" 2>/dev/null || echo "$owner_uid")"
      printf '%s [ALERT-ONLY-USB] THREAT=%s PATH=%s\n' \
        "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "${threat_names[$idx]}" "${threat_paths[$idx]}" >> "$log_file"
      cg_threats_record "$scan_type" "$u_uid" "$usb_scope" "${threat_names[$idx]}" "$u_sha" "alert_only" ""
      if declare -F cg_plugins_emit >/dev/null 2>&1; then
        cg_plugins_emit "on_threat_detected" "SCAN_TYPE=${scan_type}" "TARGET_PATH=${threat_paths[$idx]}" "THREAT_NAME=${threat_names[$idx]}" "EXIT_CODE=1"
      fi
    done
    cg_notify_send "critical" "threat" "Workstation-ClamGuard: ¡Amenaza en USB (Solo Alerta)!" \
      "Detectadas ${total_threats} amenaza(s) en ${mount_point}. No se movieron archivos (revisa ${log_file})."
    cg_log_warn "USB ${mount_point}: ${total_threats} amenaza(s) en modo solo-alerta (sin modificación del dispositivo)."
  fi

  if [[ "$decision" == "quarantine" ]]; then
    cg_job_finish "$job_id" "$files_count" "$total_threats" "threats_isolated"
  else
    cg_job_finish "$job_id" "$files_count" "$total_threats" "alert_only"
  fi

  if declare -F cg_plugins_emit >/dev/null 2>&1; then
    cg_plugins_emit "on_scan_complete" "SCAN_TYPE=${scan_type}" "TARGET_PATH=${mount_point}" "QUARANTINE_ID=${CG_LAST_QID:-}" "EXIT_CODE=1"
  fi

  return 0
}

cg_scan_device() {
  local list_mode="false"
  local as_json="false"
  local no_excludes="false"
  local light_parallel="false"
  local caller_uid=""
  local target=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --list)           list_mode="true" ;;
      --json)           as_json="true" ;;
      --no-excludes)    no_excludes="true" ;;
      --light-parallel) light_parallel="true" ;;
      --caller-uid)     shift; caller_uid="${1:-}" ;;
      *)                target="$1" ;;
    esac
    shift
  done

  if [[ "$list_mode" == "true" ]]; then
    if [[ "$as_json" == "true" ]]; then
      cg_device_list --json
    else
      cg_device_list
    fi
    return $?
  fi

  if [[ -z "$target" ]]; then
    cg_log_error "Uso: clamguard scan device [--list [--json] | <DISPOSITIVO_O_MONTAJE>] [--no-excludes] [--light-parallel]"
    return 1
  fi

  if ! cg_is_root; then
    local ops_helper=""
    if declare -F _cg_scanner_resolve_ops_helper >/dev/null 2>&1 && ops_helper="$(_cg_scanner_resolve_ops_helper 2>/dev/null)" && command -v pkexec >/dev/null 2>&1; then
      local -a ops_args=(scan-device)
      [[ "$no_excludes" == "true" ]] && ops_args+=(--no-excludes)
      [[ "$light_parallel" == "true" ]] && ops_args+=(--light-parallel)
      ops_args+=("$(cg_b64url_encode "$target")")
      cg_exec_elevated --allow-rc1 ops "$ops_helper" "${ops_args[@]}"
      return $?
    fi
    cg_require_root "scan device" || return 1
  fi

  local -a usb_args=(--scan-type device)
  [[ "$no_excludes" == "true" ]] && usb_args+=(--no-excludes)
  [[ "$light_parallel" == "true" ]] && usb_args+=(--light-parallel)
  [[ -n "$caller_uid" ]] && usb_args+=(--caller-uid "$caller_uid")
  usb_args+=("$target")
  cg_usb_scan "${usb_args[@]}"
}

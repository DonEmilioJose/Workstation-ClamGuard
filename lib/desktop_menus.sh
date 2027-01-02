#!/usr/bin/env bash
# ==============================================================================
# lib/desktop_menus.sh — Menús Contextuales en 5 Escritorios (Nemo, Thunar,
# Caja, Nautilus, Dolphin) y Ocultamiento Reversible de ClamTk (ADR-022 / Fase 24)
# ==============================================================================

[[ -n "${_CG_DESKTOP_MENUS_LOADED:-}" ]] && return 0
readonly _CG_DESKTOP_MENUS_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi
if [[ -z "${_CG_HW_DETECT_LOADED:-}" ]]; then
  # shellcheck source=lib/hw_detect.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/hw_detect.sh"
fi

readonly CG_CONTEXT_SCRIPT_NAME="Escanear con Workstation-ClamGuard"
readonly CG_CONTEXT_SCRIPT_MARKER="# CLAMGUARD-MANAGED-SCRIPT v1"
readonly CG_THUNAR_ACTION_UID="clamguard-scan-path-v1"

# ------------------------------------------------------------------------------
# Detección aislada por prefijo de cada gestor de archivos (sin fugar host en sandbox)
# ------------------------------------------------------------------------------
_cg_dm_has_fm() {
  local fm="$1"
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  if [[ "${CG_HW_FILE_MANAGER:-none}" == "$fm" ]]; then
    return 0
  fi

  if [[ -n "$prefix" ]]; then
    case "$fm" in
      nemo)     [[ -x "${prefix}/usr/bin/nemo" || -d "${prefix}/usr/share/nemo" ]] ;;
      thunar)   [[ -x "${prefix}/usr/bin/thunar" || -d "${prefix}/etc/xdg/Thunar" || -d "${prefix}/usr/share/Thunar" ]] ;;
      caja)     [[ -x "${prefix}/usr/bin/caja" || -d "${prefix}/usr/share/caja" || -d "${prefix}/usr/share/caja-python" ]] ;;
      nautilus) [[ -x "${prefix}/usr/bin/nautilus" || -d "${prefix}/usr/share/nautilus" ]] ;;
      dolphin)  [[ -x "${prefix}/usr/bin/dolphin" || -d "${prefix}/usr/share/kio/servicemenus" || -d "${prefix}/usr/share/kservices5" ]] ;;
      *)        return 1 ;;
    esac
  else
    case "$fm" in
      nemo)     command -v nemo >/dev/null 2>&1 || [[ -d "/usr/share/nemo" ]] ;;
      thunar)   command -v thunar >/dev/null 2>&1 || [[ -d "/etc/xdg/Thunar" || -d "/usr/share/Thunar" ]] ;;
      caja)     command -v caja >/dev/null 2>&1 || [[ -d "/usr/share/caja" || -d "/usr/share/caja-python" ]] ;;
      nautilus) command -v nautilus >/dev/null 2>&1 || [[ -d "/usr/share/nautilus" ]] ;;
      dolphin)  command -v dolphin >/dev/null 2>&1 || [[ -d "/usr/share/kio/servicemenus" || -d "/usr/share/kservices5/ServiceMenus" ]] ;;
      *)        return 1 ;;
    esac
  fi
}

# ------------------------------------------------------------------------------
# Ocultamiento 100% reversible de acciones contextuales duplicadas de ClamTk
# ------------------------------------------------------------------------------
cg_desktop_divert_clamtk() {
  cg_init_paths
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  local -a clamtk_targets=(
    "${prefix}/usr/share/nemo/actions/nemo-sendto-clamtk.nemo_action"
    "${prefix}/usr/share/Thunar/sendto/thunar-sendto-clamtk.desktop"
    "${prefix}/usr/share/kservices5/clamtk-kde.desktop"
    "${prefix}/usr/share/kio/servicemenus/clamtk-kde.desktop"
  )

  local diverted_any="false" orig slug dest
  for orig in "${clamtk_targets[@]}"; do
    [[ -e "$orig" || -L "$orig" ]] || continue
    mkdir -p "$CG_DIVERTS_DIR"
    chmod 0755 "$CG_DIVERTS_DIR" 2>/dev/null || true

    slug="$(basename -- "$orig")"
    dest="${CG_DIVERTS_DIR}/${slug}"

    if [[ -z "$prefix" ]] && command -v dpkg-divert >/dev/null 2>&1; then
      if dpkg-divert --list "$orig" 2>/dev/null | grep -Fq "clamguard"; then
        continue
      fi
      if dpkg-divert --package clamguard --add --rename --divert "$dest" "$orig" >/dev/null 2>&1; then
        printf '%s\t%s\n' "$orig" "$dest" >> "$CG_DIVERTS_MANIFEST"
        diverted_any="true"
      fi
    else
      if mv -f "$orig" "$dest" 2>/dev/null; then
        printf '%s\t%s\n' "$orig" "$dest" >> "$CG_DIVERTS_MANIFEST"
        diverted_any="true"
      fi
    fi
  done

  if [[ "$diverted_any" == "true" ]]; then
    chmod 0644 "$CG_DIVERTS_MANIFEST" 2>/dev/null || true
    cg_log_ok "Entradas contextuales duplicadas de ClamTk ocultadas de forma reversible en ${CG_DIVERTS_DIR}."
  fi
  return 0
}

cg_desktop_undivert_clamtk() {
  cg_init_paths
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  if [[ ! -f "$CG_DIVERTS_MANIFEST" ]]; then
    return 0
  fi

  local orig dest restored=0
  while IFS=$'\t' read -r orig dest; do
    [[ -n "$orig" && -n "$dest" ]] || continue
    if [[ -z "$prefix" ]] && command -v dpkg-divert >/dev/null 2>&1; then
      if dpkg-divert --list "$orig" 2>/dev/null | grep -Fq "clamguard"; then
        dpkg-divert --package clamguard --remove --rename "$orig" >/dev/null 2>&1 || true
        restored=$(( restored + 1 ))
      fi
    else
      if [[ -e "$dest" || -L "$dest" ]]; then
        mkdir -p "$(dirname -- "$orig")" 2>/dev/null || true
        mv -f "$dest" "$orig" 2>/dev/null || true
        restored=$(( restored + 1 ))
      fi
    fi
  done < "$CG_DIVERTS_MANIFEST"

  rm -rf "$CG_DIVERTS_DIR" 2>/dev/null || true
  if (( restored > 0 )); then
    cg_log_ok "Entradas contextuales originales de ClamTk restauradas (${restored})."
  fi
  return 0
}

# ------------------------------------------------------------------------------
# Helper XML seguro para Thunar uca.xml (idempotente, sin dependencias XML)
# ------------------------------------------------------------------------------
_cg_dm_thunar_action_xml() {
  cat <<EOF
<action>
	<icon>clamguard-active</icon>
	<name>Escanear con Workstation-ClamGuard</name>
	<submenu></submenu>
	<unique-id>${CG_THUNAR_ACTION_UID}</unique-id>
	<command>/usr/local/bin/clamguard scan path %F</command>
	<description>Analizar archivos o carpetas seleccionados con Workstation-ClamGuard</description>
	<range>*</range>
	<patterns>*</patterns>
	<directories/>
	<audio-files/>
	<image-files/>
	<other-files/>
	<text-files/>
	<video-files/>
</action>
EOF
}

_cg_dm_thunar_upsert_uca() {
  local uca_file="$1"
  local preserve_owner="${2:-false}"

  [[ -L "$uca_file" ]] && return 0
  local parent_dir
  parent_dir="$(dirname -- "$uca_file")"
  [[ -L "$parent_dir" ]] && return 0

  local orig_uid="" orig_gid="" orig_mode="644"
  if [[ -f "$uca_file" ]]; then
    orig_uid="$(stat -c '%u' -- "$uca_file" 2>/dev/null || true)"
    orig_gid="$(stat -c '%g' -- "$uca_file" 2>/dev/null || true)"
    orig_mode="$(stat -c '%a' -- "$uca_file" 2>/dev/null || echo "644")"
  fi

  mkdir -p "$parent_dir"
  local tmp_uca
  tmp_uca="$(mktemp "${parent_dir}/.uca.XXXXXX" 2>/dev/null)" || return 1

  if [[ ! -f "$uca_file" ]] || ! grep -Fq "</actions>" "$uca_file" 2>/dev/null; then
    {
      printf '<?xml version="1.0" encoding="UTF-8"?>\n<actions>\n'
      _cg_dm_thunar_action_xml
      printf '</actions>\n'
    } > "$tmp_uca"
  else
    local block_file
    block_file="$(mktemp "${parent_dir}/.ucablk.XXXXXX" 2>/dev/null)" || { rm -f "$tmp_uca"; return 1; }
    _cg_dm_thunar_action_xml > "$block_file"

    awk -v uid="$CG_THUNAR_ACTION_UID" -v blk="$block_file" '
      BEGIN { in_act = 0; buf = ""; inserted = 0 }
      /<action([[:space:]]|>|$)/ {
        in_act = 1
        buf = $0 "\n"
        next
      }
      in_act {
        buf = buf $0 "\n"
        if ($0 ~ /<\/action>/) {
          in_act = 0
          if (index(buf, "<unique-id>" uid "</unique-id>") == 0) {
            printf "%s", buf
          }
          buf = ""
        }
        next
      }
      /<\/actions>/ {
        if (!inserted) {
          while ((getline l < blk) > 0) print l
          close(blk)
          inserted = 1
        }
        print
        next
      }
      { print }
    ' "$uca_file" > "$tmp_uca"
    rm -f "$block_file" 2>/dev/null || true
  fi

  chmod "$orig_mode" "$tmp_uca" 2>/dev/null || true
  if [[ "$preserve_owner" == "true" && -z "${CG_ROOT_PREFIX:-}" && "${EUID:-$(id -u)}" -eq 0 && "$orig_uid" =~ ^[0-9]+$ && "$orig_gid" =~ ^[0-9]+$ ]]; then
    chown "${orig_uid}:${orig_gid}" "$tmp_uca" 2>/dev/null || true
  fi
  mv -f "$tmp_uca" "$uca_file"
}

_cg_dm_thunar_remove_uca() {
  local uca_file="$1"
  [[ -f "$uca_file" && ! -L "$uca_file" ]] || return 0
  grep -Fq "<unique-id>${CG_THUNAR_ACTION_UID}</unique-id>" "$uca_file" 2>/dev/null || return 0

  local parent_dir orig_uid orig_gid orig_mode
  parent_dir="$(dirname -- "$uca_file")"
  orig_uid="$(stat -c '%u' -- "$uca_file" 2>/dev/null || true)"
  orig_gid="$(stat -c '%g' -- "$uca_file" 2>/dev/null || true)"
  orig_mode="$(stat -c '%a' -- "$uca_file" 2>/dev/null || echo "644")"

  local tmp_uca
  tmp_uca="$(mktemp "${parent_dir}/.uca.XXXXXX" 2>/dev/null)" || return 0
  awk -v uid="$CG_THUNAR_ACTION_UID" '
    BEGIN { in_act = 0; buf = "" }
    /<action([[:space:]]|>|$)/ {
      in_act = 1
      buf = $0 "\n"
      next
    }
    in_act {
      buf = buf $0 "\n"
      if ($0 ~ /<\/action>/) {
        in_act = 0
        if (index(buf, "<unique-id>" uid "</unique-id>") == 0) {
          printf "%s", buf
        }
        buf = ""
      }
      next
    }
    { print }
  ' "$uca_file" > "$tmp_uca"

  chmod "$orig_mode" "$tmp_uca" 2>/dev/null || true
  if [[ -z "${CG_ROOT_PREFIX:-}" && "${EUID:-$(id -u)}" -eq 0 && "$orig_uid" =~ ^[0-9]+$ && "$orig_gid" =~ ^[0-9]+$ ]]; then
    chown "${orig_uid}:${orig_gid}" "$tmp_uca" 2>/dev/null || true
  fi
  mv -f "$tmp_uca" "$uca_file"
}

# ------------------------------------------------------------------------------
# Helper de scripts nativos para Caja (MATE) y Nautilus (GNOME/Ubuntu)
# ------------------------------------------------------------------------------
_cg_dm_write_fm_script() {
  local dest="$1"
  local env_var="$2"
  local owner_uid="${3:-}"
  local owner_gid="${4:-}"

  local parent_dir
  parent_dir="$(dirname -- "$dest")"
  [[ -L "$parent_dir" || -L "$dest" ]] && return 0

  mkdir -p "$parent_dir"
  cat > "$dest" <<EOF
#!/usr/bin/env bash
${CG_CONTEXT_SCRIPT_MARKER}
set -euo pipefail

declare -a targets=()
if [[ -n "\${${env_var}:-}" ]]; then
  while IFS= read -r _p; do
    [[ -n "\$_p" ]] && targets+=("\$_p")
  done <<< "\${${env_var}}"
fi
if (( \${#targets[@]} == 0 && \$# > 0 )); then
  targets=("\$@")
fi
(( \${#targets[@]} > 0 )) || exit 0
exec /usr/local/bin/clamguard scan path "\${targets[@]}"
EOF
  chmod 0755 "$dest"
  if [[ -z "${CG_ROOT_PREFIX:-}" && "${EUID:-$(id -u)}" -eq 0 && "$owner_uid" =~ ^[0-9]+$ && "$owner_gid" =~ ^[0-9]+$ ]]; then
    chown "${owner_uid}:${owner_gid}" "$parent_dir" "$dest" 2>/dev/null || true
  fi
}

_cg_dm_remove_fm_script() {
  local target="$1"
  if [[ -f "$target" && ! -L "$target" ]] && grep -Fq "$CG_CONTEXT_SCRIPT_MARKER" "$target" 2>/dev/null; then
    rm -f "$target" 2>/dev/null || true
  fi
}

# ------------------------------------------------------------------------------
# Coexistencia Respetuosa con ClamTk (Detección, Crontab Solo-Lectura y Modo) — ADR-025
# ------------------------------------------------------------------------------
_cg_clamtk_scan_crontab_stream() {
  local line
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    [[ -z "$line" ]] && continue
    [[ "$line" == *"# clamtk-scan"* ]] && CG_CLAMTK_HAS_CRON_SCAN="true"
    [[ "$line" == *"# clamtk-defs"* ]] && CG_CLAMTK_HAS_CRON_DEFS="true"
  done
}

cg_clamtk_detect_status() {
  cg_init_paths
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  CG_CLAMTK_INSTALLED="false"
  CG_CLAMTK_COEXIST_EFFECTIVE="${CG_CLAMTK_COEXIST_MODE:-keep_both}"
  case "$CG_CLAMTK_COEXIST_EFFECTIVE" in
    keep_both|unify_menu) ;;
    *) CG_CLAMTK_COEXIST_EFFECTIVE="keep_both" ;;
  esac
  CG_CLAMTK_DIVERTED="false"
  CG_CLAMTK_HAS_USER_VAULT="false"
  CG_CLAMTK_HAS_CRON_SCAN="false"
  CG_CLAMTK_HAS_CRON_DEFS="false"

  local cand
  for cand in \
    "${prefix}/usr/bin/clamtk" \
    "${prefix}/usr/share/applications/clamtk.desktop" \
    "${prefix}/usr/share/nemo/actions/nemo-sendto-clamtk.nemo_action" \
    "${prefix}/usr/share/Thunar/sendto/thunar-sendto-clamtk.desktop" \
    "${prefix}/usr/share/kservices5/clamtk-kde.desktop" \
    "${prefix}/usr/share/kio/servicemenus/clamtk-kde.desktop"; do
    if [[ -e "$cand" || -L "$cand" ]]; then
      CG_CLAMTK_INSTALLED="true"
      break
    fi
  done
  if [[ "$CG_CLAMTK_INSTALLED" != "true" && -s "$CG_DIVERTS_MANIFEST" ]]; then
    CG_CLAMTK_INSTALLED="true"
  fi
  if [[ "$CG_CLAMTK_INSTALLED" != "true" && -z "$prefix" ]] && command -v clamtk >/dev/null 2>&1; then
    CG_CLAMTK_INSTALLED="true"
  fi

  if [[ -s "$CG_DIVERTS_MANIFEST" ]]; then
    CG_CLAMTK_DIVERTED="true"
  elif [[ -z "$prefix" ]] && command -v dpkg-divert >/dev/null 2>&1; then
    if dpkg-divert --list 2>/dev/null | grep -Fq "clamguard"; then
      CG_CLAMTK_DIVERTED="true"
    fi
  fi

  if [[ -d "${prefix}/home" ]]; then
    local uhome
    shopt -s nullglob
    for uhome in "${prefix}/home"/*; do
      if [[ -d "${uhome}/.clamtk/viruses" && ! -L "${uhome}/.clamtk/viruses" ]]; then
        CG_CLAMTK_HAS_USER_VAULT="true"
        break
      fi
    done
    shopt -u nullglob
  fi

  # Inspección 100% solo-lectura de tareas programadas de ClamTk (# clamtk-scan / # clamtk-defs)
  if [[ -n "${CG_TEST_CLAMTK_CRONTAB_FILE:-}" && -r "$CG_TEST_CLAMTK_CRONTAB_FILE" ]]; then
    _cg_clamtk_scan_crontab_stream < "$CG_TEST_CLAMTK_CRONTAB_FILE"
  fi
  if [[ -d "${prefix}/var/spool/cron/crontabs" && -r "${prefix}/var/spool/cron/crontabs" ]]; then
    local cf
    shopt -s nullglob
    for cf in "${prefix}/var/spool/cron/crontabs"/*; do
      [[ -f "$cf" && -r "$cf" && ! -L "$cf" ]] || continue
      _cg_clamtk_scan_crontab_stream < "$cf"
    done
    shopt -u nullglob
  fi
  if [[ -z "$prefix" && -z "${CG_TEST_CLAMTK_CRONTAB_FILE:-}" ]] && command -v crontab >/dev/null 2>&1; then
    local cur_ct=""
    cur_ct="$(crontab -l 2>/dev/null || true)"
    if [[ -n "$cur_ct" ]]; then
      _cg_clamtk_scan_crontab_stream <<< "$cur_ct"
    fi
  fi
  return 0
}

cg_clamtk_print_comparison() {
  cg_clamtk_detect_status
  cat <<'EOF'

==============================================================================
  Convivencia detectada: ClamTk y Workstation-ClamGuard
==============================================================================
  Ambas aplicaciones son software libre y abierto apoyado en el mismo motor
  oficial ClamAV® y pueden convivir perfectamente en tu estación de trabajo:

  [Similitudes]
   • Motor antivirus: ambas utilizan el motor oficial ClamAV® y comparten la
     base de firmas del sistema (/var/lib/clamav) sin duplicar descargas.
   • Análisis bajo demanda: ambas permiten analizar archivos o carpetas
     desde una interfaz gráfica o el menú contextual del gestor de archivos.

  [Diferencias]
   • ClamTk: interfaz gráfica clásica por usuario orientada a análisis
     manuales puntuales, cuarentena local en ~/.clamtk/viruses y tareas
     programadas en crontab de usuario.
   • Workstation-ClamGuard: orquestador de sistema con perfiles adaptativos
     (Ligero con worker RAM efímero / Tiempo Real On-Access), feeds extra
     Fangfrisch, bóveda transaccional aislada (/var/quarantine/clamguard),
     guardián USB/LUKS, indicador de bandeja y CLI/TUI/GUI.

  [Respeto Técnico Mutuo]
   • Workstation-ClamGuard protege automáticamente ~/.clamtk/viruses y
     ~/.clamtk/db en escaneos generales/programados para no alterar el
     índice de restauración (~/.clamtk/restore) de ClamTk.
EOF
  if [[ "$CG_CLAMTK_HAS_CRON_SCAN" == "true" || "$CG_CLAMTK_HAS_CRON_DEFS" == "true" ]]; then
    printf '\n  [Aviso informativo de programación]\n'
    printf '   • Se detectó una tarea programada activa de ClamTk en crontab'
    [[ "$CG_CLAMTK_HAS_CRON_SCAN" == "true" ]] && printf ' (# clamtk-scan)'
    [[ "$CG_CLAMTK_HAS_CRON_DEFS" == "true" ]] && printf ' (# clamtk-defs)'
    printf '.\n'
    printf '   • Workstation-ClamGuard no modifica tu crontab. Si prefieres evitar\n'
    printf '     escaneos duplicados, puedes coordinar los horarios desde el\n'
    printf '     Programador de ClamTk o pausar los timers con "clamguard pause".\n'
  fi
  printf '==============================================================================\n\n'
}

cg_clamtk_coexist_status() {
  local json_mode="false"
  [[ "${1:-}" == "--json" ]] && json_mode="true"
  cg_load_config
  cg_clamtk_detect_status

  if [[ "$json_mode" == "true" ]]; then
    printf '{\n'
    printf '  "installed": %s,\n' "$(cg_json_bool "$CG_CLAMTK_INSTALLED")"
    printf '  "coexist_mode": "%s",\n' "$(cg_json_escape "$CG_CLAMTK_COEXIST_EFFECTIVE")"
    printf '  "diverted": %s,\n' "$(cg_json_bool "$CG_CLAMTK_DIVERTED")"
    printf '  "user_vault": %s,\n' "$(cg_json_bool "$CG_CLAMTK_HAS_USER_VAULT")"
    printf '  "cron_scan": %s,\n' "$(cg_json_bool "$CG_CLAMTK_HAS_CRON_SCAN")"
    printf '  "cron_defs": %s\n' "$(cg_json_bool "$CG_CLAMTK_HAS_CRON_DEFS")"
    printf '}\n'
    return 0
  fi

  printf '%s=== Coexistencia con ClamTk ===%s\n' "${CG_CLR_BOLD}" "${CG_CLR_RESET}"
  printf '  ClamTk detectado:      %s\n' "$CG_CLAMTK_INSTALLED"
  printf '  Modo de convivencia:   %s\n' "$CG_CLAMTK_COEXIST_EFFECTIVE"
  printf '  Menú clic derecho:     %s\n' "$( [[ "$CG_CLAMTK_DIVERTED" == "true" ]] && echo "unificado en Workstation-ClamGuard (ClamTk activo en menú de apps)" || echo "ambos menús visibles" )"
  printf '  Bóveda ~/.clamtk:      %s (protegida automáticamente)\n' "$CG_CLAMTK_HAS_USER_VAULT"
  printf '  Crontab ClamTk:        scan=%s | defs=%s (solo-lectura)\n' "$CG_CLAMTK_HAS_CRON_SCAN" "$CG_CLAMTK_HAS_CRON_DEFS"
}

cg_clamtk_coexist_set_mode() {
  local mode="${1:-}"
  case "$mode" in
    keep_both|unify_menu) ;;
    *)
      cg_log_error "Modo de convivencia inválido: '${mode}'. Usa: keep_both | unify_menu."
      return 64
      ;;
  esac

  if ! cg_is_root; then
    local helper=""
    if declare -F _cg_resolve_admin_pkexec_helper >/dev/null 2>&1 \
       && helper="$(_cg_resolve_admin_pkexec_helper 2>/dev/null)" \
       && { command -v pkexec >/dev/null 2>&1 || command -v sudo >/dev/null 2>&1; }; then
      cg_exec_elevated admin "$helper" clamtk-coexist-mode "$mode"
      return $?
    fi
    cg_require_root "clamtk-coexist mode" || return 1
  fi

  cg_init_paths
  if declare -F cg_ensure_config_initialized >/dev/null 2>&1; then
    cg_ensure_config_initialized
  fi
  cg_set_config_key "$CG_CONFIG_FILE" "CG_CLAMTK_COEXIST_MODE" "$mode"
  CG_CLAMTK_COEXIST_MODE="$mode"

  if [[ "$mode" == "unify_menu" ]]; then
    cg_desktop_divert_clamtk
    cg_log_ok "Convivencia con ClamTk establecida en 'unify_menu' (ClamTk sigue disponible en el menú de aplicaciones)."
  else
    cg_desktop_undivert_clamtk
    cg_log_ok "Convivencia con ClamTk establecida en 'keep_both' (ambas aplicaciones y menús contextuales visibles)."
  fi
  return 0
}

# ------------------------------------------------------------------------------
# Instalación integral de menús contextuales (5 gestores + coexistencia ClamTk)
# ------------------------------------------------------------------------------
cg_desktop_menus_install() {
  cg_init_paths
  if [[ -z "${CG_HW_DESKTOP:-}" ]]; then
    cg_detect_hardware
  fi

  local repo_root prefix
  repo_root="$(cg_repo_root)"
  prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  # 1. Respetar política de coexistencia elegida por el usuario (ADR-025)
  if [[ "${CG_CLAMTK_COEXIST_MODE:-keep_both}" == "unify_menu" ]]; then
    cg_desktop_divert_clamtk
  else
    cg_desktop_undivert_clamtk
  fi

  # 2. Cinnamon / Nemo
  local nemo_tpl=""
  if [[ -r "${CG_INSTALL_SHARE_DIR}/desktop/clamguard.nemo_action" ]]; then
    nemo_tpl="${CG_INSTALL_SHARE_DIR}/desktop/clamguard.nemo_action"
  elif [[ -r "${repo_root}/desktop/clamguard.nemo_action" ]]; then
    nemo_tpl="${repo_root}/desktop/clamguard.nemo_action"
  fi
  if _cg_dm_has_fm nemo && [[ -n "$nemo_tpl" ]]; then
    mkdir -p "$CG_NEMO_ACTIONS_DIR"
    cp "$nemo_tpl" "${CG_NEMO_ACTIONS_DIR}/clamguard.nemo_action"
    chmod 0644 "${CG_NEMO_ACTIONS_DIR}/clamguard.nemo_action"
    cg_log_ok "Menú contextual Nemo instalado en ${CG_NEMO_ACTIONS_DIR}/clamguard.nemo_action."
  fi

  # 3. XFCE / Thunar
  if _cg_dm_has_fm thunar; then
    _cg_dm_thunar_upsert_uca "${CG_THUNAR_XDG_DIR}/uca.xml" "false"
    if [[ -d "${prefix}/home" ]]; then
      local uhome
      shopt -s nullglob
      for uhome in "${prefix}/home"/*; do
        [[ -d "$uhome" && ! -L "$uhome" ]] || continue
        [[ "$(basename "$uhome")" == ".ecryptfs" ]] && continue
        if [[ -f "${uhome}/.config/Thunar/uca.xml" && ! -L "${uhome}/.config/Thunar/uca.xml" ]]; then
          _cg_dm_thunar_upsert_uca "${uhome}/.config/Thunar/uca.xml" "true"
        fi
      done
      shopt -u nullglob
    fi
    cg_log_ok "Menú contextual Thunar instalado en ${CG_THUNAR_XDG_DIR}/uca.xml."
  fi

  # 4. MATE / Caja
  if _cg_dm_has_fm caja; then
    _cg_dm_write_fm_script "${CG_SKEL_DIR}/.config/caja/scripts/${CG_CONTEXT_SCRIPT_NAME}" "CAJA_SCRIPT_SELECTED_FILE_PATHS"
    if [[ -d "${prefix}/home" ]]; then
      local uhome u_uid u_gid
      shopt -s nullglob
      for uhome in "${prefix}/home"/*; do
        [[ -d "$uhome" && ! -L "$uhome" ]] || continue
        [[ "$(basename "$uhome")" == ".ecryptfs" ]] && continue
        u_uid="$(stat -c '%u' -- "$uhome" 2>/dev/null || true)"
        u_gid="$(stat -c '%g' -- "$uhome" 2>/dev/null || true)"
        _cg_dm_write_fm_script "${uhome}/.config/caja/scripts/${CG_CONTEXT_SCRIPT_NAME}" "CAJA_SCRIPT_SELECTED_FILE_PATHS" "$u_uid" "$u_gid"
      done
      shopt -u nullglob
    fi
    cg_log_ok "Menú contextual Caja (MATE) instalado."
  fi

  # 5. GNOME / Ubuntu / Nautilus
  if _cg_dm_has_fm nautilus; then
    _cg_dm_write_fm_script "${CG_SKEL_DIR}/.local/share/nautilus/scripts/${CG_CONTEXT_SCRIPT_NAME}" "NAUTILUS_SCRIPT_SELECTED_FILE_PATHS"
    if [[ -d "${prefix}/home" ]]; then
      local uhome u_uid u_gid
      shopt -s nullglob
      for uhome in "${prefix}/home"/*; do
        [[ -d "$uhome" && ! -L "$uhome" ]] || continue
        [[ "$(basename "$uhome")" == ".ecryptfs" ]] && continue
        u_uid="$(stat -c '%u' -- "$uhome" 2>/dev/null || true)"
        u_gid="$(stat -c '%g' -- "$uhome" 2>/dev/null || true)"
        _cg_dm_write_fm_script "${uhome}/.local/share/nautilus/scripts/${CG_CONTEXT_SCRIPT_NAME}" "NAUTILUS_SCRIPT_SELECTED_FILE_PATHS" "$u_uid" "$u_gid"
      done
      shopt -u nullglob
    fi
    cg_log_ok "Menú contextual Nautilus (GNOME/Ubuntu) instalado."
  fi

  # 6. KDE Plasma 5 & 6 / Dolphin
  local dol_tpl=""
  if [[ -r "${CG_INSTALL_SHARE_DIR}/desktop/clamguard-dolphin.desktop" ]]; then
    dol_tpl="${CG_INSTALL_SHARE_DIR}/desktop/clamguard-dolphin.desktop"
  elif [[ -r "${repo_root}/desktop/clamguard-dolphin.desktop" ]]; then
    dol_tpl="${repo_root}/desktop/clamguard-dolphin.desktop"
  fi
  if _cg_dm_has_fm dolphin && [[ -n "$dol_tpl" ]]; then
    mkdir -p "$CG_KIO_SERVICEMENUS_DIR"
    cp "$dol_tpl" "${CG_KIO_SERVICEMENUS_DIR}/clamguard.desktop"
    chmod 0644 "${CG_KIO_SERVICEMENUS_DIR}/clamguard.desktop"
    if [[ -d "$CG_KSERVICES5_ROOT_DIR" ]]; then
      mkdir -p "$CG_KSERVICES5_DIR"
      cp "$dol_tpl" "${CG_KSERVICES5_DIR}/clamguard.desktop"
      chmod 0644 "${CG_KSERVICES5_DIR}/clamguard.desktop"
    fi
    cg_log_ok "Menú contextual Dolphin (KDE) instalado."
  fi

  return 0
}

# ------------------------------------------------------------------------------
# Desinstalación limpia de los 5 gestores y restauración de diverts de ClamTk
# ------------------------------------------------------------------------------
cg_desktop_menus_uninstall() {
  cg_init_paths
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  rm -f "${CG_NEMO_ACTIONS_DIR}/clamguard.nemo_action" 2>/dev/null || true
  rm -f "${CG_KIO_SERVICEMENUS_DIR}/clamguard.desktop" 2>/dev/null || true
  rm -f "${CG_KSERVICES5_DIR}/clamguard.desktop" 2>/dev/null || true

  _cg_dm_thunar_remove_uca "${CG_THUNAR_XDG_DIR}/uca.xml"
  _cg_dm_remove_fm_script "${CG_SKEL_DIR}/.config/caja/scripts/${CG_CONTEXT_SCRIPT_NAME}"
  _cg_dm_remove_fm_script "${CG_SKEL_DIR}/.local/share/nautilus/scripts/${CG_CONTEXT_SCRIPT_NAME}"

  if [[ -d "${prefix}/home" ]]; then
    local uhome
    shopt -s nullglob
    for uhome in "${prefix}/home"/*; do
      [[ -d "$uhome" && ! -L "$uhome" ]] || continue
      [[ "$(basename "$uhome")" == ".ecryptfs" ]] && continue
      _cg_dm_thunar_remove_uca "${uhome}/.config/Thunar/uca.xml"
      _cg_dm_remove_fm_script "${uhome}/.config/caja/scripts/${CG_CONTEXT_SCRIPT_NAME}"
      _cg_dm_remove_fm_script "${uhome}/.local/share/nautilus/scripts/${CG_CONTEXT_SCRIPT_NAME}"
    done
    shopt -u nullglob
  fi

  cg_desktop_undivert_clamtk
  return 0
}

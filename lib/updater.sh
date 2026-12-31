#!/usr/bin/env bash
# ==============================================================================
# lib/updater.sh — Información "Acerca de" y Actualización desde Repositorio Git
# SPDX-License-Identifier: GPL-2.0-or-later | ADR-014
# ==============================================================================

[[ -n "${_CG_UPDATER_LOADED:-}" ]] && return 0
readonly _CG_UPDATER_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi
if [[ -z "${_CG_NOTIFY_LOADED:-}" && -f "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/notify.sh" ]]; then
  # shellcheck source=lib/notify.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/notify.sh"
fi

cg_read_build_info() {
  cg_init_paths
  CG_BUILD_VERSION="${CG_VERSION}"
  CG_BUILD_COMMIT="unknown"
  CG_BUILD_DATE_ISO="unknown"

  if [[ -r "$CG_BUILD_INFO_FILE" && ! -L "$CG_BUILD_INFO_FILE" ]]; then
    local line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%$'\r'}"
      [[ -z "$line" || "$line" == \#* || "$line" != *=* ]] && continue
      key="${line%%=*}"
      val="${line#*=}"
      if [[ "$val" == \"*\" && ${#val} -ge 2 ]]; then
        val="${val:1:${#val}-2}"
      fi
      case "$key" in
        CG_BUILD_VERSION)  [[ -n "$val" ]] && CG_BUILD_VERSION="$val" ;;
        CG_BUILD_COMMIT)   [[ -n "$val" ]] && CG_BUILD_COMMIT="$val" ;;
        CG_BUILD_DATE_ISO) [[ -n "$val" ]] && CG_BUILD_DATE_ISO="$val" ;;
      esac
    done < "$CG_BUILD_INFO_FILE"
  fi

  if [[ "$CG_BUILD_COMMIT" == "unknown" ]] && command -v git >/dev/null 2>&1; then
    local rroot
    rroot="$(cg_repo_root)"
    if [[ -d "${rroot}/.git" ]]; then
      local git_sha=""
      git_sha="$(git -C "$rroot" rev-parse HEAD 2>/dev/null || true)"
      [[ -n "$git_sha" ]] && CG_BUILD_COMMIT="$git_sha"
    fi
  fi
}

cg_about_show() {
  local json_mode="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json) json_mode="true" ;;
      *)
        cg_log_error "Opción no reconocida para 'about': $1"
        return 1
        ;;
    esac
    shift
  done

  cg_read_build_info
  local short_commit="${CG_BUILD_COMMIT:0:12}"
  local notice="Workstation-ClamGuard es un proyecto independiente de código abierto y no está afiliado, patrocinado ni respaldado oficialmente por Cisco Systems, Inc. ni por Cisco Talos. ClamAV® es una marca registrada de Cisco Systems, Inc."

  if [[ "$json_mode" == "true" ]]; then
    printf '{\n'
    printf '  "name": "%s",\n' "$(cg_json_escape "$CG_APP_NAME")"
    printf '  "version": "%s",\n' "$(cg_json_escape "$CG_BUILD_VERSION")"
    printf '  "commit": "%s",\n' "$(cg_json_escape "$CG_BUILD_COMMIT")"
    printf '  "build_date": "%s",\n' "$(cg_json_escape "$CG_BUILD_DATE_ISO")"
    printf '  "license": "%s",\n' "$(cg_json_escape "$CG_LICENSE_SPDX")"
    printf '  "repo_url": "%s",\n' "$(cg_json_escape "$CG_REPO_URL")"
    printf '  "trademark_notice": "%s"\n' "$(cg_json_escape "$notice")"
    printf '}\n'
    return 0
  fi

  printf '%s=== %s v%s ===%s\n' "${CG_CLR_BOLD}" "$CG_APP_NAME" "$CG_BUILD_VERSION" "${CG_CLR_RESET}"
  printf '  Compilación:  %s (%s)\n' "$short_commit" "$CG_BUILD_DATE_ISO"
  printf '  Licencia:     GNU General Public License v2.0 or later (%s)\n' "$CG_LICENSE_SPDX"
  printf '  Repositorio:  %s\n' "$CG_REPO_URL"
  printf '\n%s[Créditos y Componentes]%s\n' "${CG_CLR_CYAN}" "${CG_CLR_RESET}"
  printf '  - Motor antivirus: ClamAV® (Cisco Talos, GPLv2)\n'
  printf '  - Feeds externos:  Fangfrisch (Ralf Horstmann, GPLv3), URLhaus (abuse.ch, CC0), Sanesecurity\n'
  printf '\n%s[Aviso Legal y Marcas Registradas]%s\n' "${CG_CLR_CYAN}" "${CG_CLR_RESET}"
  printf '  %s\n' "$notice"
}

# ------------------------------------------------------------------------------
# Verificación criptográfica SSH nativa (allowed_signers) — ADR-017 / Fase 21
# ------------------------------------------------------------------------------
cg_resolve_allowed_signers_file() {
  cg_init_paths
  local repo_root cand
  repo_root="$(cg_repo_root)"
  for cand in \
    "${CG_ALLOWED_SIGNERS_FILE:-}" \
    "${CG_ALLOWED_SIGNERS_ETC}" \
    "${CG_ALLOWED_SIGNERS_SHARE}" \
    "${repo_root}/etc/allowed_signers"; do
    [[ -n "$cand" && -f "$cand" && ! -L "$cand" && -r "$cand" ]] || continue
    if grep -Eqv '^[[:space:]]*(#|$)' "$cand" 2>/dev/null; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

cg_update_verify_commit_ssh() {
  local repo_dir="${1:-}"
  [[ -n "$repo_dir" && -d "${repo_dir}/.git" ]] || return 65

  if ! command -v ssh-keygen >/dev/null 2>&1; then
    cg_log_error "Verificación SSH rechazada: 'ssh-keygen' (OpenSSH) no está disponible en PATH."
    return 65
  fi

  local signers_file=""
  if ! signers_file="$(cg_resolve_allowed_signers_file)"; then
    cg_log_error "Verificación SSH rechazada: no hay claves públicas activas en allowed_signers (${CG_ALLOWED_SIGNERS_ETC}). Enrola una clave pública SSH o confirma explícitamente con 'clamguard update --allow-unsigned'."
    return 65
  fi

  if [[ -L "$signers_file" || ! -f "$signers_file" ]]; then
    cg_log_error "Verificación SSH rechazada: archivo allowed_signers inválido ('${signers_file}')."
    return 65
  fi

  # En host real como root, exigir propiedad root y sin escritura grupal/otros sobre allowed_signers
  if [[ -z "${CG_ROOT_PREFIX:-}" && "${EUID:-$(id -u)}" -eq 0 ]]; then
    local s_uid s_mode
    s_uid="$(stat -c '%u' -- "$signers_file" 2>/dev/null || echo 1)"
    s_mode="$(stat -c '%a' -- "$signers_file" 2>/dev/null || echo 777)"
    if [[ "$s_uid" != "0" ]] || (( (8#${s_mode} & 8#0022) != 0 )); then
      cg_log_error "Verificación SSH rechazada: permisos o propietario inseguros en '${signers_file}' (uid=${s_uid}, mode=${s_mode})."
      return 65
    fi
  fi

  if ! git -C "$repo_dir" \
      -c gpg.format=ssh \
      -c "gpg.ssh.allowedSignersFile=${signers_file}" \
      verify-commit HEAD >/dev/null 2>&1; then
    cg_log_error "Verificación criptográfica SSH fallida para el commit remoto HEAD contra '${signers_file}'. Actualización bloqueada (usa '--allow-unsigned' solo bajo responsabilidad de administrador)."
    return 65
  fi

  cg_log_ok "Firma criptográfica SSH del commit remoto verificada contra '${signers_file}'."
  return 0
}

cg_update_check() {
  local json_mode="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json) json_mode="true" ;;
      *)
        cg_log_error "Opción no reconocida para 'update --check': $1"
        return 1
        ;;
    esac
    shift
  done

  cg_read_build_info
  if ! command -v git >/dev/null 2>&1; then
    if [[ "$json_mode" == "true" ]]; then
      printf '{"ok": false, "error": "git no está instalado en el sistema."}\n'
    else
      cg_log_error "No se encontró 'git' en PATH para comprobar actualizaciones."
    fi
    return 1
  fi

  local remote_line="" remote_commit=""
  remote_line="$(GIT_TERMINAL_PROMPT=0 git ls-remote "$CG_REPO_GIT_URL" "refs/heads/${CG_REPO_BRANCH}" 2>/dev/null | head -n1 || true)"
  remote_commit="${remote_line%%[[:space:]]*}"

  if [[ ! "$remote_commit" =~ ^[0-9a-f]{40}$ ]]; then
    if [[ "$json_mode" == "true" ]]; then
      printf '{"ok": false, "error": "No se pudo consultar el repositorio remoto (%s).", "repo_url": "%s"}\n' \
        "$(cg_json_escape "$CG_REPO_GIT_URL")" "$(cg_json_escape "$CG_REPO_URL")"
    else
      cg_log_error "No se pudo consultar el repositorio remoto (${CG_REPO_GIT_URL}). Verifica tu conexión a Internet."
    fi
    return 1
  fi

  local update_avail="true" status_lbl="update_available"
  if [[ "$CG_BUILD_COMMIT" == "$remote_commit" ]]; then
    update_avail="false"
    status_lbl="up_to_date"
  fi

  local ssh_signers_ok="false"
  cg_resolve_allowed_signers_file >/dev/null 2>&1 && ssh_signers_ok="true"

  if [[ "$json_mode" == "true" ]]; then
    printf '{\n'
    printf '  "ok": true,\n'
    printf '  "status": "%s",\n' "$status_lbl"
    printf '  "update_available": %s,\n' "$update_avail"
    printf '  "ssh_signers_configured": %s,\n' "$ssh_signers_ok"
    printf '  "version": "%s",\n' "$(cg_json_escape "$CG_BUILD_VERSION")"
    printf '  "local_commit": "%s",\n' "$(cg_json_escape "$CG_BUILD_COMMIT")"
    printf '  "remote_commit": "%s",\n' "$(cg_json_escape "$remote_commit")"
    printf '  "branch": "%s",\n' "$(cg_json_escape "$CG_REPO_BRANCH")"
    printf '  "repo_url": "%s"\n' "$(cg_json_escape "$CG_REPO_URL")"
    printf '}\n'
    return 0
  fi

  if [[ "$update_avail" == "false" ]]; then
    cg_log_ok "${CG_APP_NAME} v${CG_BUILD_VERSION} está al día (commit ${CG_BUILD_COMMIT:0:12})."
  else
    cg_log_warn "Actualización disponible en ${CG_REPO_URL} (local=${CG_BUILD_COMMIT:0:12}, remoto=${remote_commit:0:12})."
    cg_log_info "Ejecuta 'clamguard update' para descargar, validar e instalar la nueva versión."
  fi
  return 0
}

cg_update_apply() {
  local allow_unsigned="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --allow-unsigned) allow_unsigned="true" ;;
      *)
        cg_log_error "Opción no reconocida para 'cg_update_apply': $1"
        return 1
        ;;
    esac
    shift
  done

  if ! cg_is_root; then
    local helper=""
    if declare -F _cg_resolve_admin_pkexec_helper >/dev/null 2>&1 \
       && helper="$(_cg_resolve_admin_pkexec_helper 2>/dev/null)" \
       && { command -v pkexec >/dev/null 2>&1 || command -v sudo >/dev/null 2>&1; }; then
      if [[ "$allow_unsigned" == "true" ]]; then
        cg_exec_elevated admin "$helper" self-update --allow-unsigned
      else
        cg_exec_elevated admin "$helper" self-update
      fi
      return $?
    fi
    cg_require_root "update" || return 1
  fi

  if ! command -v git >/dev/null 2>&1; then
    cg_log_error "No se encontró 'git' en PATH para actualizar Workstation-ClamGuard."
    return 1
  fi

  # Blindaje contra SIGPIPE/SIGHUP cuando install detiene clamguard-tray (ADR-016)
  trap '' PIPE HUP

  cg_load_config
  cg_ensure_safe_run_dir || return $?

  local upd_job_id=""
  if declare -F cg_job_create >/dev/null 2>&1; then
    cg_job_create "updating" "self-update" "3" "0" "self-update" "" "$$" "Actualizando Workstation-ClamGuard…" || return $?
    upd_job_id="$CG_CURRENT_JOB_ID"
  fi

  local stage_dir=""
  if ! stage_dir="$(mktemp -d "${CG_RUN_PRIV_TMP_DIR}/selfupdate.XXXXXX" 2>/dev/null)"; then
    [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "0" "0" "error"
    cg_log_error "Fallo temprano: no se pudo crear directorio temporal de actualización en '${CG_RUN_PRIV_TMP_DIR}'."
    return 28
  fi
  chmod 0700 "$stage_dir" 2>/dev/null || true

  cg_log_step "Descargando última versión de ${CG_APP_NAME} desde ${CG_REPO_GIT_URL} (${CG_REPO_BRANCH})..."
  [[ -n "$upd_job_id" ]] && cg_job_update "$upd_job_id" --current 1 --phase "Descargando repositorio…"

  if ! GIT_TERMINAL_PROMPT=0 git clone --depth 1 --branch "$CG_REPO_BRANCH" "$CG_REPO_GIT_URL" "${stage_dir}/repo" >/dev/null 2>&1; then
    rm -rf "$stage_dir"
    [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "error"
    cg_log_error "Error al clonar el repositorio remoto (${CG_REPO_GIT_URL})."
    return 1
  fi

  # Verificación criptográfica SSH fail-closed antes de validar/instalar (ADR-017 / Fase 21)
  if [[ "$allow_unsigned" != "true" ]]; then
    local sig_rc=0
    cg_update_verify_commit_ssh "${stage_dir}/repo" || sig_rc=$?
    if (( sig_rc != 0 )); then
      rm -rf "$stage_dir"
      [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "signature_unverified"
      return "$sig_rc"
    fi
  else
    cg_log_warn "Actualización aplicada con --allow-unsigned por confirmación explícita del administrador."
  fi

  # Validación de integridad y sintaxis antes de tocar la instalación activa
  [[ -n "$upd_job_id" ]] && cg_job_update "$upd_job_id" --current 2 --phase "Validando sintaxis…"
  if [[ ! -x "${stage_dir}/repo/bin/clamguard" ]]; then
    rm -rf "$stage_dir"
    [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "2" "0" "error"
    cg_log_error "Actualización abortada: falta 'bin/clamguard' en el repositorio descargado."
    return 1
  fi

  if ! bash -n "${stage_dir}/repo/bin/"* "${stage_dir}/repo/lib/"*.sh 2>/dev/null; then
    rm -rf "$stage_dir"
    [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "2" "0" "error"
    cg_log_error "Actualización abortada: error de sintaxis Bash detectado en la versión descargada."
    return 1
  fi

  if [[ -f "${stage_dir}/repo/desktop/clamguard-tray" ]] && command -v python3 >/dev/null 2>&1; then
    if ! python3 -m py_compile "${stage_dir}/repo/desktop/clamguard-tray" 2>/dev/null; then
      rm -rf "$stage_dir"
      [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "2" "0" "error"
      cg_log_error "Actualización abortada: error de sintaxis Python en desktop/clamguard-tray."
      return 1
    fi
    rm -rf "${stage_dir}/repo/desktop/__pycache__" 2>/dev/null || true
  fi

  local cur_profile="${CG_ACTIVE_PROFILE:-auto}"
  local cur_role="${CG_ACTIVE_ROLE:-office}"
  [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "3" "0" "updated"

  cg_log_step "Instalando nueva versión preservando perfil=${cur_profile} y rol=${cur_role}..."
  local inst_rc=0
  if [[ ! -t 1 ]]; then
    local upd_log=""
    mkdir -p "$CG_LOG_DIR" 2>/dev/null || true
    if [[ -d "$CG_LOG_DIR" && -w "$CG_LOG_DIR" ]]; then
      upd_log="${CG_LOG_DIR}/self-update.log"
    else
      upd_log="${CG_RUN_PRIV_TMP_DIR}/self-update.log"
    fi
    CG_SELF_UPDATE_CALLER_PID="$$" "${stage_dir}/repo/bin/clamguard" install \
      --profile "$cur_profile" --role "$cur_role" --yes </dev/null >"$upd_log" 2>&1 || inst_rc=$?
    if (( inst_rc != 0 )); then
      tail -n 25 "$upd_log" >&2 2>/dev/null || true
      if declare -F cg_notify_send >/dev/null 2>&1; then
        cg_notify_send "critical" "error" \
          "Error al actualizar Workstation-ClamGuard" \
          "La instalación devolvió código ${inst_rc}. Revisa ${upd_log}." || true
      fi
    fi
  else
    CG_SELF_UPDATE_CALLER_PID="$$" "${stage_dir}/repo/bin/clamguard" install \
      --profile "$cur_profile" --role "$cur_role" --yes || inst_rc=$?
  fi
  rm -rf "$stage_dir"

  if (( inst_rc != 0 )); then
    cg_log_error "La instalación de la nueva versión finalizó con código ${inst_rc}."
    return "$inst_rc"
  fi

  cg_read_build_info
  if declare -F cg_notify_send >/dev/null 2>&1; then
    cg_notify_send "normal" "info" \
      "Workstation-ClamGuard actualizado" \
      "Versión activa: v${CG_BUILD_VERSION} (${CG_BUILD_COMMIT:0:12})." || true
  fi

  cg_log_ok "${CG_APP_NAME} actualizado correctamente desde ${CG_REPO_URL}." 2>/dev/null || true
  return 0
}

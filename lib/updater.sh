#!/usr/bin/env bash
# ==============================================================================
# lib/updater.sh — Información "Acerca de", Caché TTL Ultraligera y Auto-Actualización SSH
# SPDX-License-Identifier: GPL-2.0-or-later | ADR-014 / ADR-016 / ADR-017 / ADR-021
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
  CG_BUILD_TREE_ID=""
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
        CG_BUILD_TREE_ID)  [[ -n "$val" ]] && CG_BUILD_TREE_ID="$val" ;;
        CG_BUILD_DATE_ISO) [[ -n "$val" ]] && CG_BUILD_DATE_ISO="$val" ;;
      esac
    done < "$CG_BUILD_INFO_FILE"
  fi

  local rroot=""
  rroot="$(cg_repo_root)"
  if [[ -z "$CG_BUILD_TREE_ID" && -r "${rroot}/etc/RELEASE_INFO" && ! -L "${rroot}/etc/RELEASE_INFO" ]]; then
    local _rtid=""
    _rtid="$(awk -F= '$1=="CG_REL_TREE_ID"{gsub(/"/,"",$2); print $2; exit}' "${rroot}/etc/RELEASE_INFO" 2>/dev/null || true)"
    [[ "$_rtid" =~ ^[0-9a-f]{40}$ ]] && CG_BUILD_TREE_ID="$_rtid"
  fi

  if [[ "$CG_BUILD_COMMIT" == "unknown" ]] && command -v git >/dev/null 2>&1; then
    if [[ -d "${rroot}/.git" ]]; then
      local git_sha=""
      git_sha="$(git -C "$rroot" rev-parse HEAD 2>/dev/null || true)"
      [[ -n "$git_sha" ]] && CG_BUILD_COMMIT="$git_sha"
    fi
  fi
}

_cg_is_commit_installed() {
  local cand="${1:-}"
  [[ "$cand" =~ ^[0-9a-f]{40}$ ]] || return 1
  [[ "$cand" == "${CG_BUILD_COMMIT:-}" ]] && return 0
  [[ -n "${CG_BUILD_TREE_ID:-}" && "$cand" == "$CG_BUILD_TREE_ID" ]] && return 0
  return 1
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

  cg_load_config
  cg_read_build_info
  local short_commit eff_ch
  short_commit="$(cg_format_short_commit "$CG_BUILD_COMMIT")"
  eff_ch="$(_cg_effective_update_channel)"
  local notice="Workstation-ClamGuard es un proyecto independiente de código abierto y no está afiliado, patrocinado ni respaldado oficialmente por Cisco Systems, Inc. ni por Cisco Talos. ClamAV® es una marca registrada de Cisco Systems, Inc."

  if [[ "$json_mode" == "true" ]]; then
    printf '{\n'
    printf '  "name": "%s",\n' "$(cg_json_escape "$CG_APP_NAME")"
    printf '  "version": "%s",\n' "$(cg_json_escape "$CG_BUILD_VERSION")"
    printf '  "commit": "%s",\n' "$(cg_json_escape "$CG_BUILD_COMMIT")"
    printf '  "channel": "%s",\n' "$(cg_json_escape "$eff_ch")"
    printf '  "build_date": "%s",\n' "$(cg_json_escape "$CG_BUILD_DATE_ISO")"
    printf '  "license": "%s",\n' "$(cg_json_escape "$CG_LICENSE_SPDX")"
    printf '  "repo_url": "%s",\n' "$(cg_json_escape "$CG_REPO_URL")"
    printf '  "official_signer": "%s",\n' "$(cg_json_escape "$CG_OFFICIAL_SIGNER_PRINCIPAL")"
    printf '  "official_signer_fingerprint": "%s",\n' "$(cg_json_escape "$CG_OFFICIAL_SIGNER_FINGERPRINT")"
    printf '  "trademark_notice": "%s"\n' "$(cg_json_escape "$notice")"
    printf '}\n'
    return 0
  fi

  printf '%s=== %s v%s ===%s\n' "${CG_CLR_BOLD}" "$CG_APP_NAME" "$CG_BUILD_VERSION" "${CG_CLR_RESET}"
  printf '  Compilación:  %s (%s) [canal: %s]\n' "$short_commit" "$CG_BUILD_DATE_ISO" "$eff_ch"
  printf '  Licencia:     GNU General Public License v2.0 or later (%s)\n' "$CG_LICENSE_SPDX"
  printf '  Repositorio:  %s\n' "$CG_REPO_URL"
  printf '  Firma SSH:    %s (%s)\n' "$CG_OFFICIAL_SIGNER_PRINCIPAL" "$CG_OFFICIAL_SIGNER_FINGERPRINT"
  printf '\n%s[Créditos y Componentes]%s\n' "${CG_CLR_CYAN}" "${CG_CLR_RESET}"
  printf '  - Motor antivirus: ClamAV® (Cisco Talos, GPLv2)\n'
  printf '  - Feeds externos:  Fangfrisch (Ralf Horstmann, GPLv3), URLhaus (abuse.ch, CC0), Sanesecurity\n'
  printf '\n%s[Aviso Legal y Marcas Registradas]%s\n' "${CG_CLR_CYAN}" "${CG_CLR_RESET}"
  printf '  %s\n' "$notice"
}

# ------------------------------------------------------------------------------
# Transporte Universal HTTPS sin git, Release-Pack, Árbol Firmado y ssh-keygen -Y (ADR-022/ADR-023)
# ------------------------------------------------------------------------------
readonly CG_RELEASE_SSH_NAMESPACE="clamguard-release@workstation-clamguard"
readonly CG_TREE_SSH_NAMESPACE="clamguard-tree@workstation-clamguard"

_cg_updater_github_slug() {
  local u=""
  for u in "${CG_REPO_GIT_URL:-}" "${CG_REPO_URL:-}"; do
    if [[ "$u" =~ ^https?://github\.com/([^/]+/[^/.]+)(\.git)?/?$ ]]; then
      printf '%s\n' "${BASH_REMATCH[1]}"
      return 0
    fi
  done
  return 1
}

_cg_updater_use_release_channel() {
  if [[ -n "${CG_RELEASE_BASE_URL:-}" || -n "${CG_TREE_RAW_BASE_URL:-}" || -n "${CG_TREE_ARCHIVE_URL:-}" ]]; then
    return 0
  fi
  if [[ "${CG_REPO_GIT_URL:-}" =~ ^https?:// ]] || ! command -v git >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

_cg_updater_release_base_url() {
  if [[ -n "${CG_RELEASE_BASE_URL:-}" ]]; then
    printf '%s\n' "${CG_RELEASE_BASE_URL%/}"
  else
    printf '%s/releases/latest/download\n' "${CG_REPO_URL%/}"
  fi
}

_cg_effective_update_channel() {
  if [[ "${CG_UPDATE_CHANNEL:-stable}" == "beta" ]]; then
    printf 'beta\n'
  else
    printf 'stable\n'
  fi
}

_cg_effective_target_branch() {
  local eff_ch
  eff_ch="$(_cg_effective_update_channel)"
  if [[ "$eff_ch" == "beta" && "${CG_REPO_BRANCH:-main}" == "main" ]]; then
    printf 'beta\n'
  else
    printf '%s\n' "${CG_REPO_BRANCH:-main}"
  fi
}

_cg_updater_tree_raw_base_url() {
  if [[ -n "${CG_TREE_RAW_BASE_URL:-}" ]]; then
    printf '%s\n' "${CG_TREE_RAW_BASE_URL%/}"
    return 0
  fi
  if [[ -z "${CG_RELEASE_BASE_URL:-}" ]]; then
    local gh_slug="" target_br=""
    target_br="$(_cg_effective_target_branch)"
    if gh_slug="$(_cg_updater_github_slug)"; then
      printf 'https://raw.githubusercontent.com/%s/%s\n' "$gh_slug" "$target_br"
      return 0
    fi
  fi
  return 1
}

_cg_updater_tree_archive_url() {
  if [[ -n "${CG_TREE_ARCHIVE_URL:-}" ]]; then
    printf '%s\n' "${CG_TREE_ARCHIVE_URL}"
    return 0
  fi
  if [[ -z "${CG_RELEASE_BASE_URL:-}" ]]; then
    local gh_slug="" target_br=""
    target_br="$(_cg_effective_target_branch)"
    if gh_slug="$(_cg_updater_github_slug)"; then
      printf 'https://github.com/%s/archive/refs/heads/%s.tar.gz\n' "$gh_slug" "$target_br"
      return 0
    fi
  fi
  return 1
}

_cg_http_fetch_url() {
  local url="${1:-}"
  local dest="${2:-}"
  local max_sec="${3:-10}"
  [[ -n "$url" && -n "$dest" ]] || return 1

  if [[ "$url" == file://* ]]; then
    local local_p="${url#file://}"
    [[ -f "$local_p" && ! -L "$local_p" ]] || return 1
    cp -f "$local_p" "$dest" 2>/dev/null
    return $?
  fi
  if [[ "$url" == /* && -f "$url" && ! -L "$url" ]]; then
    cp -f "$url" "$dest" 2>/dev/null
    return $?
  fi
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --max-time "$max_sec" "$url" -o "$dest" 2>/dev/null
    return $?
  fi
  if command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" --timeout="$max_sec" "$url" 2>/dev/null
    return $?
  fi
  return 1
}

_cg_parse_release_info_file() {
  local filepath="${1:-}"
  local prefix="${2:-_R}"

  printf -v "${prefix}_VERSION" '%s' ""
  printf -v "${prefix}_TAG" '%s' ""
  printf -v "${prefix}_TREE_ID" '%s' ""
  printf -v "${prefix}_COMMIT" '%s' ""
  printf -v "${prefix}_CHANNEL" '%s' ""
  printf -v "${prefix}_DATE_ISO" '%s' ""
  printf -v "${prefix}_TARBALL" '%s' "workstation-clamguard.tar.gz"

  [[ -n "$filepath" && -f "$filepath" && ! -L "$filepath" && -r "$filepath" ]] || return 1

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
      CG_REL_VERSION)  printf -v "${prefix}_VERSION" '%s' "$val" ;;
      CG_REL_TAG)      printf -v "${prefix}_TAG" '%s' "$val" ;;
      CG_REL_TREE_ID)  printf -v "${prefix}_TREE_ID" '%s' "$val" ;;
      CG_REL_COMMIT)   printf -v "${prefix}_COMMIT" '%s' "$val" ;;
      CG_REL_CHANNEL)  printf -v "${prefix}_CHANNEL" '%s' "$val" ;;
      CG_REL_DATE_ISO) printf -v "${prefix}_DATE_ISO" '%s' "$val" ;;
      CG_REL_TARBALL)  [[ -n "$val" && "$val" =~ ^[A-Za-z0-9._-]+$ ]] && printf -v "${prefix}_TARBALL" '%s' "$val" ;;
    esac
  done < "$filepath"

  local _cur_commit="" _cur_tid=""
  eval "_cur_commit=\"\${${prefix}_COMMIT:-}\""
  eval "_cur_tid=\"\${${prefix}_TREE_ID:-}\""
  if [[ -z "$_cur_commit" && "$_cur_tid" =~ ^[0-9a-f]{40}$ ]]; then
    _cur_commit="$_cur_tid"
    printf -v "${prefix}_COMMIT" '%s' "$_cur_commit"
  fi
  [[ "$_cur_commit" =~ ^[0-9a-f]{40}$ ]] || return 1
  return 0
}

_cg_update_fetch_remote_release_info() {
  local max_sec="${1:-4}"
  [[ "$max_sec" =~ ^[0-9]+$ ]] || max_sec=4

  local base_url tree_raw_base="" tmp_rel="" tmp_tree=""
  local rel_ok="false" tree_ok="false" winner=""
  base_url="$(_cg_updater_release_base_url)"

  CG_REMOTE_REL_VERSION=""
  CG_REMOTE_REL_TAG=""
  CG_REMOTE_REL_COMMIT=""
  CG_REMOTE_REL_TREE_ID=""
  CG_REMOTE_REL_CHANNEL=""
  CG_REMOTE_REL_DATE_ISO=""
  CG_REMOTE_REL_TARBALL="workstation-clamguard.tar.gz"
  CG_REMOTE_REL_SELECTED_CHANNEL=""

  local _REL_VERSION="" _REL_TAG="" _REL_TREE_ID="" _REL_COMMIT="" _REL_CHANNEL="" _REL_DATE_ISO="" _REL_TARBALL=""
  local _TREE_VERSION="" _TREE_TAG="" _TREE_TREE_ID="" _TREE_COMMIT="" _TREE_CHANNEL="" _TREE_DATE_ISO="" _TREE_TARBALL=""

  local eff_ch=""
  eff_ch="$(_cg_effective_update_channel)"

  if [[ "$eff_ch" != "beta" || -n "${CG_RELEASE_BASE_URL:-}" ]]; then
    if [[ -n "${CG_RELEASE_BASE_URL:-}" || -z "${CG_TREE_RAW_BASE_URL:-}" ]]; then
      tmp_rel="$(mktemp "${TMPDIR:-/tmp}/cg_relinfo.XXXXXX" 2>/dev/null || true)"
      if [[ -n "$tmp_rel" ]]; then
        if _cg_http_fetch_url "${base_url}/RELEASE_INFO" "$tmp_rel" "$max_sec" \
           && _cg_parse_release_info_file "$tmp_rel" _REL; then
          rel_ok="true"
        fi
        rm -f "$tmp_rel" 2>/dev/null || true
      fi
    fi
  fi

  if tree_raw_base="$(_cg_updater_tree_raw_base_url 2>/dev/null)"; then
    tmp_tree="$(mktemp "${TMPDIR:-/tmp}/cg_treeinfo.XXXXXX" 2>/dev/null || true)"
    if [[ -n "$tmp_tree" ]]; then
      if _cg_http_fetch_url "${tree_raw_base}/etc/RELEASE_INFO" "$tmp_tree" "$max_sec" \
         && _cg_parse_release_info_file "$tmp_tree" _TREE; then
        tree_ok="true"
      fi
      rm -f "$tmp_tree" 2>/dev/null || true
    fi
  fi

  if [[ "$rel_ok" == "true" && "$tree_ok" == "true" ]]; then
    if [[ -n "$_REL_TREE_ID" && "$_REL_TREE_ID" == "$_TREE_TREE_ID" ]]; then
      winner="release"
    elif [[ -n "$_TREE_DATE_ISO" && -n "$_REL_DATE_ISO" && "$_TREE_DATE_ISO" > "$_REL_DATE_ISO" ]]; then
      winner="tree"
    else
      winner="release"
    fi
  elif [[ "$rel_ok" == "true" ]]; then
    winner="release"
  elif [[ "$tree_ok" == "true" ]]; then
    winner="tree"
  else
    return 1
  fi

  CG_REMOTE_REL_SELECTED_CHANNEL="$winner"
  if [[ "$winner" == "release" ]]; then
    CG_REMOTE_REL_VERSION="$_REL_VERSION"
    CG_REMOTE_REL_TAG="$_REL_TAG"
    CG_REMOTE_REL_TREE_ID="$_REL_TREE_ID"
    CG_REMOTE_REL_COMMIT="$_REL_COMMIT"
    CG_REMOTE_REL_CHANNEL="${_REL_CHANNEL:-release}"
    CG_REMOTE_REL_DATE_ISO="$_REL_DATE_ISO"
    CG_REMOTE_REL_TARBALL="${_REL_TARBALL:-workstation-clamguard.tar.gz}"
  else
    CG_REMOTE_REL_VERSION="$_TREE_VERSION"
    CG_REMOTE_REL_TAG="$_TREE_TAG"
    CG_REMOTE_REL_TREE_ID="$_TREE_TREE_ID"
    CG_REMOTE_REL_COMMIT="$_TREE_COMMIT"
    CG_REMOTE_REL_CHANNEL="${_TREE_CHANNEL:-tree}"
    CG_REMOTE_REL_DATE_ISO="$_TREE_DATE_ISO"
    CG_REMOTE_REL_TARBALL="${_TREE_TARBALL:-workstation-clamguard.tar.gz}"
  fi
  return 0
}

cg_update_verify_release_ssh() {
  local sums_file="${1:-}"
  local sig_file="${2:-}"
  local tar_file="${3:-}"
  local rel_file="${4:-}"
  local pinned_signers="${5:-}"

  [[ -f "$sums_file" && -f "$sig_file" && -f "$tar_file" && -f "$rel_file" ]] || return 65

  if ! command -v ssh-keygen >/dev/null 2>&1; then
    cg_log_error "Verificación SSH rechazada: 'ssh-keygen' (OpenSSH) no está disponible en PATH."
    return 65
  fi

  local signers_file="$pinned_signers"
  if [[ -z "$signers_file" ]]; then
    if ! signers_file="$(cg_resolve_allowed_signers_file)"; then
      cg_log_error "Verificación SSH rechazada: no hay claves públicas activas en allowed_signers (${CG_ALLOWED_SIGNERS_ETC})."
      return 65
    fi
  fi

  if [[ -L "$signers_file" || ! -f "$signers_file" || ! -r "$signers_file" ]]; then
    cg_log_error "Verificación SSH rechazada: archivo allowed_signers inválido ('${signers_file}')."
    return 65
  fi

  if ! grep -Eqv '^[[:space:]]*(#|$)' "$signers_file" 2>/dev/null; then
    cg_log_error "Verificación SSH rechazada: archivo allowed_signers sin claves activas ('${signers_file}')."
    return 65
  fi

  if [[ -z "${CG_ROOT_PREFIX:-}" && "${EUID:-$(id -u)}" -eq 0 ]]; then
    local s_uid s_mode
    s_uid="$(stat -c '%u' -- "$signers_file" 2>/dev/null || echo 1)"
    s_mode="$(stat -c '%a' -- "$signers_file" 2>/dev/null || echo 777)"
    if [[ "$s_uid" != "0" ]] || (( (8#${s_mode} & 8#0022) != 0 )); then
      cg_log_error "Verificación SSH rechazada: permisos o propietario inseguros en '${signers_file}' (uid=${s_uid}, mode=${s_mode})."
      return 65
    fi
  fi

  local matched_principal=""
  matched_principal="$(ssh-keygen -Y find-principals -s "$sig_file" -f "$signers_file" 2>/dev/null | head -n1 || true)"
  if [[ -z "$matched_principal" ]]; then
    local _P_COUNT="" _P_PRINCIPAL="" _P_KEY_TYPE="" _P_PUBKEY="" _P_FINGERPRINT="" _P_CANON=""
    _cg_parse_signers_info "$signers_file" _P >/dev/null 2>&1 || true
    matched_principal="$_P_PRINCIPAL"
  fi
  if [[ -z "$matched_principal" ]]; then
    cg_log_error "Verificación SSH fallida: ningún firmante en '${signers_file}' coincide con la firma del release."
    return 65
  fi

  if ! ssh-keygen -Y verify \
      -f "$signers_file" \
      -I "$matched_principal" \
      -n "$CG_RELEASE_SSH_NAMESPACE" \
      -s "$sig_file" < "$sums_file" >/dev/null 2>&1; then
    cg_log_error "Verificación criptográfica SSH fallida para SHA256SUMS.sshsig contra '${signers_file}'. Actualización bloqueada."
    return 65
  fi

  # Verificar SHA-256 exacto de RELEASE_INFO y del tarball descargado
  local tar_name expected_tar actual_tar expected_rel actual_rel
  tar_name="$(basename -- "$tar_file")"
  expected_tar="$(awk -v f="$tar_name" '$2 == f { print $1; exit }' "$sums_file" 2>/dev/null || true)"
  expected_rel="$(awk '$2 == "RELEASE_INFO" { print $1; exit }' "$sums_file" 2>/dev/null || true)"
  actual_tar="$(sha256sum -- "$tar_file" 2>/dev/null | awk '{print $1}' || true)"
  actual_rel="$(sha256sum -- "$rel_file" 2>/dev/null | awk '{print $1}' || true)"

  if [[ ! "$expected_tar" =~ ^[0-9a-f]{64}$ || "$expected_tar" != "$actual_tar" ]]; then
    cg_log_error "Integridad SHA-256 fallida para '${tar_name}' (esperado=${expected_tar:-ausente}, actual=${actual_tar:-error})."
    return 65
  fi
  if [[ ! "$expected_rel" =~ ^[0-9a-f]{64}$ || "$expected_rel" != "$actual_rel" ]]; then
    cg_log_error "Integridad SHA-256 fallida para 'RELEASE_INFO'."
    return 65
  fi

  cg_log_ok "Firma SSH (${matched_principal}) e integridad SHA-256 del paquete verificadas contra '${signers_file}'."
  return 0
}

_cg_verify_safe_tarball() {
  local tar_file="${1:-}"
  [[ -f "$tar_file" ]] || return 65
  local list_out="" verb_out=""
  list_out="$(tar -tzf "$tar_file" 2>/dev/null)" || return 65
  [[ -n "$list_out" ]] || return 65

  if printf '%s\n' "$list_out" | awk '
    /^\// { exit 1 }
    /(^|\/)\.\.(\/|$)/ { exit 1 }
  '; then
    :
  else
    cg_log_error "Paquete rechazado por seguridad: ruta absoluta o traversal (..) detectado en el archivo tar."
    return 65
  fi

  verb_out="$(tar -tvzf "$tar_file" 2>/dev/null || true)"
  if printf '%s\n' "$verb_out" | awk '
    / -> / {
      sub(/^.* -> /, "")
      if ($0 ~ /^\// || $0 ~ /(^|\/)\.\.(\/|$)/) exit 1
    }
  '; then
    return 0
  fi
  cg_log_error "Paquete rechazado por seguridad: enlace simbólico peligroso detectado en el archivo tar."
  return 65
}

cg_release_pack() {
  local ver="${CG_VERSION}"
  local rel_tag=""
  local out_dir="./dist"
  local sign_key="${HOME:-/root}/.ssh/clamguard_signing_ed25519"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version)  shift; ver="${1:-$CG_VERSION}" ;;
      --tag)      shift; rel_tag="${1:-}" ;;
      --out-dir)  shift; out_dir="${1:-./dist}" ;;
      --sign-key) shift; sign_key="${1:-}" ;;
      *)
        cg_log_error "Opción no reconocida para 'release-pack': $1"
        return 64
        ;;
    esac
    shift
  done

  [[ -n "$rel_tag" ]] || rel_tag="v${ver}"

  if ! command -v tar >/dev/null 2>&1 || ! command -v sha256sum >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then
    cg_log_error "release-pack requiere tar, sha256sum y ssh-keygen (OpenSSH)."
    return 1
  fi
  if [[ -z "$sign_key" || ! -r "$sign_key" || -L "$sign_key" ]]; then
    cg_log_error "Clave privada SSH de firma no encontrada o ilegible: '${sign_key}'. Pasa --sign-key <RUTA>."
    return 1
  fi

  local repo_root
  repo_root="$(cg_repo_root)"
  local commit_sha="release-${ver}"
  if command -v git >/dev/null 2>&1 && [[ -d "${repo_root}/.git" ]]; then
    local _gsha=""
    _gsha="$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || true)"
    [[ -n "$_gsha" ]] && commit_sha="$_gsha"
  fi
  local now_iso
  now_iso="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

  mkdir -p "$out_dir"
  local abs_out
  abs_out="$(cd "$out_dir" && pwd -P)"

  local pack_stage=""
  pack_stage="$(mktemp -d "${TMPDIR:-/tmp}/cg_relpack.XXXXXX")"
  local pkg_dir="${pack_stage}/Workstation-ClamGuard"
  mkdir -p "$pkg_dir"

  # Copiar EXCLUSIVAMENTE artefactos productivos (Firewall estricto: jamás .git, .dev_cache ni .agents)
  local item
  for item in bin lib etc desktop plugins.d tests install.sh LICENSE README.md .gitignore .gitattributes; do
    if [[ -e "${repo_root}/${item}" ]]; then
      cp -a "${repo_root}/${item}" "${pkg_dir}/${item}"
    fi
  done
  find "$pkg_dir" -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
  rm -rf "${pkg_dir}/.git" "${pkg_dir}/.dev_cache" "${pkg_dir}/.agents" 2>/dev/null || true

  local pkg_tree_id=""
  pkg_tree_id="$(cg_compute_productive_tree_id "$pkg_dir" 2>/dev/null || true)"

  cat > "${pkg_dir}/BUILD_INFO" <<EOF
CG_BUILD_VERSION="${ver}"
CG_BUILD_COMMIT="${commit_sha}"
CG_BUILD_TREE_ID="${pkg_tree_id}"
CG_BUILD_RELEASE_TAG="${rel_tag}"
CG_BUILD_DATE_ISO="${now_iso}"
EOF
  chmod 0644 "${pkg_dir}/BUILD_INFO"

  local tar_name="workstation-clamguard.tar.gz"
  tar -czf "${abs_out}/${tar_name}" -C "$pack_stage" Workstation-ClamGuard
  rm -rf "$pack_stage"

  cat > "${abs_out}/RELEASE_INFO" <<EOF
CG_REL_VERSION="${ver}"
CG_REL_TAG="${rel_tag}"
CG_REL_COMMIT="${commit_sha}"
CG_REL_TREE_ID="${pkg_tree_id}"
CG_REL_DATE_ISO="${now_iso}"
CG_REL_TARBALL="${tar_name}"
EOF
  chmod 0644 "${abs_out}/RELEASE_INFO"

  local -a sum_targets=(RELEASE_INFO "$tar_name")
  if [[ -f "${repo_root}/install.sh" && ! -L "${repo_root}/install.sh" ]]; then
    cp -f "${repo_root}/install.sh" "${abs_out}/install.sh"
    chmod 0755 "${abs_out}/install.sh"
    sum_targets+=(install.sh)
  fi

  (
    cd "$abs_out"
    sha256sum "${sum_targets[@]}" > SHA256SUMS
  )
  chmod 0644 "${abs_out}/SHA256SUMS"

  rm -f "${abs_out}/SHA256SUMS.sig" "${abs_out}/SHA256SUMS.sshsig"
  if ! ssh-keygen -Y sign -f "$sign_key" -n "$CG_RELEASE_SSH_NAMESPACE" "${abs_out}/SHA256SUMS" >/dev/null 2>&1; then
    cg_log_error "Fallo al firmar SHA256SUMS con ssh-keygen -Y sign."
    return 1
  fi
  mv -f "${abs_out}/SHA256SUMS.sig" "${abs_out}/SHA256SUMS.sshsig"
  chmod 0644 "${abs_out}/SHA256SUMS.sshsig"

  cg_log_ok "Release empaquetado y firmado en ${abs_out} (tag=${rel_tag}, commit=$(cg_format_short_commit "$commit_sha")):"
  printf '  - %s\n  - %s\n  - %s\n  - %s\n' \
    "${abs_out}/${tar_name}" "${abs_out}/RELEASE_INFO" "${abs_out}/SHA256SUMS" "${abs_out}/SHA256SUMS.sshsig"
  return 0
}

# ------------------------------------------------------------------------------
# Manifiesto Determinista de Árbol Productivo y Firma SSH In-Tree (ADR-023)
# ------------------------------------------------------------------------------
cg_generate_tree_manifest() {
  local repo_dir="${1:-}"
  local out_manifest="${2:-}"
  [[ -n "$repo_dir" && -d "$repo_dir" && -n "$out_manifest" ]] || return 1
  command -v sha256sum >/dev/null 2>&1 || return 1

  (
    cd "$repo_dir" || exit 1
    local -a rel_files=()
    local d f
    for d in bin lib etc desktop plugins.d; do
      [[ -d "$d" ]] || continue
      while IFS= read -r -d '' f; do
        f="${f#./}"
        case "$f" in
          etc/MANIFEST.sha256|etc/MANIFEST.sha256.sshsig|etc/RELEASE_INFO) continue ;;
          */__pycache__/*|*.pyc) continue ;;
        esac
        rel_files+=("$f")
      done < <(find "$d" -type f -print0 2>/dev/null)
    done
    for f in install.sh LICENSE README.md .gitignore .gitattributes; do
      [[ -f "$f" && ! -L "$f" ]] && rel_files+=("$f")
    done
    (( ${#rel_files[@]} > 0 )) || exit 1

    local -a sorted_files=()
    mapfile -t sorted_files < <(printf '%s\n' "${rel_files[@]}" | LC_ALL=C sort -u)
    LC_ALL=C sha256sum -- "${sorted_files[@]}"
  ) > "$out_manifest"
}

cg_compute_productive_tree_id() {
  local repo_dir="${1:-}"
  [[ -n "$repo_dir" && -d "$repo_dir" ]] || return 1
  local tmp_m="" full_hash=""
  tmp_m="$(mktemp "${TMPDIR:-/tmp}/cg_tree_m.XXXXXX" 2>/dev/null)" || return 1
  if ! cg_generate_tree_manifest "$repo_dir" "$tmp_m"; then
    rm -f "$tmp_m" 2>/dev/null || true
    return 1
  fi
  full_hash="$(sha256sum -- "$tmp_m" 2>/dev/null | awk '{print $1}' || true)"
  rm -f "$tmp_m" 2>/dev/null || true
  [[ "$full_hash" =~ ^[0-9a-f]{64}$ ]] || return 1
  printf '%s\n' "${full_hash:0:40}"
  return 0
}

cg_sign_tree() {
  local ver="${CG_VERSION}"
  local sign_key="${HOME:-/root}/.ssh/clamguard_signing_ed25519"
  local repo_dir=""
  local install_hook="false"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version)      shift; ver="${1:-$CG_VERSION}" ;;
      --sign-key)     shift; sign_key="${1:-}" ;;
      --repo-dir)     shift; repo_dir="${1:-}" ;;
      --install-hook) install_hook="true" ;;
      *)
        cg_log_error "Opción no reconocida para 'sign-tree': $1"
        return 64
        ;;
    esac
    shift
  done

  [[ -n "$repo_dir" ]] || repo_dir="$(cg_repo_root)"
  if [[ ! -d "${repo_dir}/etc" || ! -d "${repo_dir}/lib" || ! -d "${repo_dir}/bin" ]]; then
    cg_log_error "Directorio de repositorio inválido para 'sign-tree': '${repo_dir}'."
    return 1
  fi
  if ! command -v sha256sum >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then
    cg_log_error "sign-tree requiere sha256sum y ssh-keygen (OpenSSH)."
    return 1
  fi
  if [[ -z "$sign_key" || ! -r "$sign_key" || -L "$sign_key" ]]; then
    cg_log_error "Clave privada SSH de firma no encontrada o ilegible: '${sign_key}'. Pasa --sign-key <RUTA>."
    return 1
  fi

  local manifest_file="${repo_dir}/etc/MANIFEST.sha256"
  local sig_file="${repo_dir}/etc/MANIFEST.sha256.sshsig"
  local rel_file="${repo_dir}/etc/RELEASE_INFO"
  local tmp_m=""
  tmp_m="$(mktemp "${TMPDIR:-/tmp}/cg_manifest.XXXXXX" 2>/dev/null)" || return 1

  if ! cg_generate_tree_manifest "$repo_dir" "$tmp_m"; then
    rm -f "$tmp_m" 2>/dev/null || true
    cg_log_error "Error generando el manifiesto determinista de archivos productivos."
    return 1
  fi
  chmod 0644 "$tmp_m"
  cp -f "$tmp_m" "$manifest_file"
  rm -f "$tmp_m" 2>/dev/null || true
  chmod 0644 "$manifest_file"

  local full_hash="" tree_id=""
  full_hash="$(sha256sum -- "$manifest_file" 2>/dev/null | awk '{print $1}' || true)"
  if [[ ! "$full_hash" =~ ^[0-9a-f]{64}$ ]]; then
    cg_log_error "No se pudo calcular el SHA-256 de '${manifest_file}'."
    return 1
  fi
  tree_id="${full_hash:0:40}"

  rm -f "${manifest_file}.sig" "$sig_file"
  if ! ssh-keygen -Y sign -f "$sign_key" -n "$CG_TREE_SSH_NAMESPACE" "$manifest_file" >/dev/null 2>&1; then
    cg_log_error "Fallo al firmar '${manifest_file}' con ssh-keygen -Y sign."
    return 1
  fi
  mv -f "${manifest_file}.sig" "$sig_file"
  chmod 0644 "$sig_file"

  local now_iso
  now_iso="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  cat > "$rel_file" <<EOF
CG_REL_VERSION="${ver}"
CG_REL_TREE_ID="${tree_id}"
CG_REL_COMMIT="${tree_id}"
CG_REL_CHANNEL="tree"
CG_REL_DATE_ISO="${now_iso}"
EOF
  chmod 0644 "$rel_file"

  if [[ "$install_hook" == "true" ]]; then
    if [[ -d "${repo_dir}/.git/hooks" ]]; then
      local hook_file="${repo_dir}/.git/hooks/pre-commit"
      cat > "$hook_file" <<'HOOK_EOF'
#!/usr/bin/env bash
# Auto-generado por Workstation-ClamGuard `clamguard sign-tree --install-hook` (ADR-023)
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
if git diff --cached --name-only | grep -Eq '^(bin/|lib/|etc/|desktop/|plugins\.d/|install\.sh$|LICENSE$|README\.md$|\.gitignore$|\.gitattributes$)'; then
  "${REPO_ROOT}/bin/clamguard" sign-tree --repo-dir "$REPO_ROOT"
  git add "${REPO_ROOT}/etc/MANIFEST.sha256" "${REPO_ROOT}/etc/MANIFEST.sha256.sshsig" "${REPO_ROOT}/etc/RELEASE_INFO"
fi
HOOK_EOF
      chmod 0755 "$hook_file"
      cg_log_ok "Hook pre-commit instalado en '${hook_file}'."
    else
      cg_log_warn "No se encontró '${repo_dir}/.git/hooks'; se omitió --install-hook."
    fi
  fi

  cg_log_ok "Árbol productivo firmado (TREE_ID=$(cg_format_short_commit "$tree_id"), v${ver}):"
  printf '  - %s\n  - %s\n  - %s\n' "$manifest_file" "$sig_file" "$rel_file"
  return 0
}

cg_update_verify_tree_ssh() {
  local repo_dir="${1:-}"
  local pinned_signers="${2:-}"
  [[ -n "$repo_dir" && -d "$repo_dir" ]] || return 65

  local manifest_file="${repo_dir}/etc/MANIFEST.sha256"
  local sig_file="${repo_dir}/etc/MANIFEST.sha256.sshsig"
  local rel_file="${repo_dir}/etc/RELEASE_INFO"

  if [[ -L "$manifest_file" || ! -f "$manifest_file" || ! -s "$manifest_file" \
     || -L "$sig_file" || ! -f "$sig_file" || ! -s "$sig_file" \
     || -L "$rel_file" || ! -f "$rel_file" || ! -s "$rel_file" ]]; then
    cg_log_error "Verificación de árbol rechazada: faltan etc/MANIFEST.sha256, etc/MANIFEST.sha256.sshsig o etc/RELEASE_INFO."
    return 65
  fi

  if ! command -v ssh-keygen >/dev/null 2>&1 || ! command -v sha256sum >/dev/null 2>&1; then
    cg_log_error "Verificación SSH de árbol rechazada: faltan ssh-keygen o sha256sum en PATH."
    return 65
  fi

  # Rechazar cualquier symlink dentro de directorios productivos del árbol descargado
  local sym_found=""
  local _sdir
  for _sdir in bin lib etc desktop plugins.d; do
    [[ -d "${repo_dir}/${_sdir}" ]] || continue
    sym_found="$(find "${repo_dir}/${_sdir}" -type l -print -quit 2>/dev/null || true)"
    if [[ -n "$sym_found" ]]; then
      cg_log_error "Verificación de árbol rechazada: enlace simbólico no permitido ('${sym_found}')."
      return 65
    fi
  done

  local signers_file="$pinned_signers"
  if [[ -z "$signers_file" ]]; then
    if ! signers_file="$(cg_resolve_allowed_signers_file)"; then
      cg_log_error "Verificación SSH de árbol rechazada: no hay claves públicas activas en allowed_signers (${CG_ALLOWED_SIGNERS_ETC})."
      return 65
    fi
  fi

  if [[ -L "$signers_file" || ! -f "$signers_file" || ! -r "$signers_file" ]]; then
    cg_log_error "Verificación SSH de árbol rechazada: archivo allowed_signers inválido ('${signers_file}')."
    return 65
  fi

  if ! grep -Eqv '^[[:space:]]*(#|$)' "$signers_file" 2>/dev/null; then
    cg_log_error "Verificación SSH de árbol rechazada: allowed_signers sin claves activas ('${signers_file}')."
    return 65
  fi

  if [[ -z "${CG_ROOT_PREFIX:-}" && "${EUID:-$(id -u)}" -eq 0 ]]; then
    local s_uid s_mode
    s_uid="$(stat -c '%u' -- "$signers_file" 2>/dev/null || echo 1)"
    s_mode="$(stat -c '%a' -- "$signers_file" 2>/dev/null || echo 777)"
    if [[ "$s_uid" != "0" ]] || (( (8#${s_mode} & 8#0022) != 0 )); then
      cg_log_error "Verificación SSH de árbol rechazada: permisos o propietario inseguros en '${signers_file}' (uid=${s_uid}, mode=${s_mode})."
      return 65
    fi
  fi

  local matched_principal=""
  matched_principal="$(ssh-keygen -Y find-principals -s "$sig_file" -f "$signers_file" 2>/dev/null | head -n1 || true)"
  if [[ -z "$matched_principal" ]]; then
    local _P_COUNT="" _P_PRINCIPAL="" _P_KEY_TYPE="" _P_PUBKEY="" _P_FINGERPRINT="" _P_CANON=""
    _cg_parse_signers_info "$signers_file" _P >/dev/null 2>&1 || true
    matched_principal="$_P_PRINCIPAL"
  fi
  if [[ -z "$matched_principal" ]]; then
    cg_log_error "Verificación SSH de árbol fallida: ningún firmante en '${signers_file}' coincide con etc/MANIFEST.sha256.sshsig."
    return 65
  fi

  if ! ssh-keygen -Y verify \
      -f "$signers_file" \
      -I "$matched_principal" \
      -n "$CG_TREE_SSH_NAMESPACE" \
      -s "$sig_file" < "$manifest_file" >/dev/null 2>&1; then
    cg_log_error "Verificación criptográfica SSH fallida para etc/MANIFEST.sha256.sshsig contra '${signers_file}'. Actualización bloqueada."
    return 65
  fi

  # Recalcular manifiesto completo del árbol extraído y exigir coincidencia byte a byte
  # (rechaza archivos modificados, faltantes y cualquier archivo extra no inventariado).
  local actual_manifest=""
  actual_manifest="$(mktemp "${TMPDIR:-/tmp}/cg_actual_m.XXXXXX" 2>/dev/null)" || return 65
  if ! cg_generate_tree_manifest "$repo_dir" "$actual_manifest"; then
    rm -f "$actual_manifest" 2>/dev/null || true
    cg_log_error "Error recalculando el manifiesto real del árbol descargado."
    return 65
  fi

  if ! cmp -s "$manifest_file" "$actual_manifest"; then
    rm -f "$actual_manifest" 2>/dev/null || true
    cg_log_error "Integridad del árbol productivo fallida: archivo modificado, faltante o archivo extra no inventariado detectado (fail-closed)."
    return 65
  fi
  rm -f "$actual_manifest" 2>/dev/null || true

  # Verificar coherencia entre etc/MANIFEST.sha256 y CG_REL_TREE_ID en etc/RELEASE_INFO
  local expected_tid="" actual_mhash="" actual_tid=""
  expected_tid="$(awk -F= '$1=="CG_REL_TREE_ID"{gsub(/"/,"",$2); print $2; exit}' "$rel_file" 2>/dev/null || true)"
  actual_mhash="$(sha256sum -- "$manifest_file" 2>/dev/null | awk '{print $1}' || true)"
  actual_tid="${actual_mhash:0:40}"
  if [[ ! "$expected_tid" =~ ^[0-9a-f]{40}$ || "$expected_tid" != "$actual_tid" ]]; then
    cg_log_error "Coherencia fallida entre etc/RELEASE_INFO (TREE_ID=${expected_tid:-ausente}) y etc/MANIFEST.sha256 (${actual_tid:-error})."
    return 65
  fi

  cg_log_ok "Firma SSH de árbol (${matched_principal}) e integridad completa de archivos verificadas contra '${signers_file}'."
  return 0
}

# ------------------------------------------------------------------------------
# Verificación criptográfica SSH nativa (allowed_signers) — ADR-017 / ADR-021
# ------------------------------------------------------------------------------
cg_resolve_allowed_signers_file() {
  cg_init_paths
  if [[ -n "${CG_ALLOWED_SIGNERS_FILE:-}" ]]; then
    if [[ -f "$CG_ALLOWED_SIGNERS_FILE" && ! -L "$CG_ALLOWED_SIGNERS_FILE" && -r "$CG_ALLOWED_SIGNERS_FILE" ]] \
       && grep -Eqv '^[[:space:]]*(#|$)' "$CG_ALLOWED_SIGNERS_FILE" 2>/dev/null; then
      printf '%s\n' "$CG_ALLOWED_SIGNERS_FILE"
      return 0
    fi
    return 1
  fi

  local repo_root cand
  repo_root="$(cg_repo_root)"
  for cand in "${CG_ALLOWED_SIGNERS_ETC}" "${CG_ALLOWED_SIGNERS_SHARE}"; do
    [[ -n "$cand" && -f "$cand" && ! -L "$cand" && -r "$cand" ]] || continue
    if grep -Eqv '^[[:space:]]*(#|$)' "$cand" 2>/dev/null; then
      printf '%s\n' "$cand"
      return 0
    fi
  done

  if [[ -z "${CG_ROOT_PREFIX:-}" || ( ! -f "$CG_ALLOWED_SIGNERS_ETC" && ! -f "$CG_ALLOWED_SIGNERS_SHARE" ) ]]; then
    cand="${repo_root}/etc/allowed_signers"
    if [[ -f "$cand" && ! -L "$cand" && -r "$cand" ]] && grep -Eqv '^[[:space:]]*(#|$)' "$cand" 2>/dev/null; then
      printf '%s\n' "$cand"
      return 0
    fi
  fi
  return 1
}

cg_update_verify_commit_ssh() {
  local repo_dir="${1:-}"
  local pinned_signers="${2:-}"
  [[ -n "$repo_dir" && -d "${repo_dir}/.git" ]] || return 65

  if ! command -v ssh-keygen >/dev/null 2>&1; then
    cg_log_error "Verificación SSH rechazada: 'ssh-keygen' (OpenSSH) no está disponible en PATH."
    return 65
  fi

  local signers_file="$pinned_signers"
  if [[ -z "$signers_file" ]]; then
    if ! signers_file="$(cg_resolve_allowed_signers_file)"; then
      cg_log_error "Verificación SSH rechazada: no hay claves públicas activas en allowed_signers (${CG_ALLOWED_SIGNERS_ETC}). Enrola una clave pública SSH o confirma explícitamente con 'clamguard update --allow-unsigned'."
      return 65
    fi
  fi

  if [[ -L "$signers_file" || ! -f "$signers_file" || ! -r "$signers_file" ]]; then
    cg_log_error "Verificación SSH rechazada: archivo allowed_signers inválido ('${signers_file}')."
    return 65
  fi

  if ! grep -Eqv '^[[:space:]]*(#|$)' "$signers_file" 2>/dev/null; then
    cg_log_error "Verificación SSH rechazada: archivo allowed_signers sin claves activas ('${signers_file}')."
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

# ------------------------------------------------------------------------------
# Verificador manual de llave pública SSH contra el repositorio oficial (ADR-021)
# ------------------------------------------------------------------------------
_cg_parse_signers_info() {
  local filepath="${1:-}"
  local prefix="${2:-LOC}"

  printf -v "${prefix}_COUNT" '%s' "0"
  printf -v "${prefix}_PRINCIPAL" '%s' ""
  printf -v "${prefix}_KEY_TYPE" '%s' ""
  printf -v "${prefix}_PUBKEY" '%s' ""
  printf -v "${prefix}_FINGERPRINT" '%s' ""
  printf -v "${prefix}_CANON" '%s' ""

  [[ -n "$filepath" && -f "$filepath" && ! -L "$filepath" && -r "$filepath" ]] || return 1

  local canon=""
  canon="$(awk '
    /^[[:space:]]*(#|$)/ { next }
    {
      for (i = 2; i <= NF; i++) {
        if ($i ~ /^(ssh-|ecdsa-|sk-)/ && (i + 1) <= NF) {
          print $1 " " $i " " $(i + 1)
          break
        }
      }
    }
  ' "$filepath" 2>/dev/null | LC_ALL=C sort -u)"

  [[ -n "$canon" ]] || return 1

  local cnt first_line princ ktype pubkey fp=""
  cnt="$(printf '%s\n' "$canon" | wc -l | tr -d ' ')"
  first_line="$(printf '%s\n' "$canon" | head -n1)"
  read -r princ ktype pubkey <<< "$first_line"

  if command -v ssh-keygen >/dev/null 2>&1; then
    fp="$(printf '%s %s %s\n' "$ktype" "$pubkey" "$princ" | ssh-keygen -lf - 2>/dev/null | awk '{print $2; exit}' || true)"
  fi

  printf -v "${prefix}_COUNT" '%s' "$cnt"
  printf -v "${prefix}_PRINCIPAL" '%s' "$princ"
  printf -v "${prefix}_KEY_TYPE" '%s' "$ktype"
  printf -v "${prefix}_PUBKEY" '%s' "$pubkey"
  printf -v "${prefix}_FINGERPRINT" '%s' "$fp"
  printf -v "${prefix}_CANON" '%s' "$canon"
  return 0
}

_cg_fetch_remote_allowed_signers() {
  local dest_file="${1:-}"
  [[ -n "$dest_file" ]] || return 1
  CG_VERIFY_REMOTE_SOURCE="${CG_REPO_URL}/blob/${CG_REPO_BRANCH}/etc/allowed_signers"

  if [[ -n "${CG_REPO_SIGNERS_URL:-}" ]]; then
    CG_VERIFY_REMOTE_SOURCE="$CG_REPO_SIGNERS_URL"
    if [[ -f "$CG_REPO_SIGNERS_URL" ]]; then
      cp "$CG_REPO_SIGNERS_URL" "$dest_file" 2>/dev/null && return 0
      return 1
    fi
    if command -v curl >/dev/null 2>&1 && curl -fsSL --max-time 5 "$CG_REPO_SIGNERS_URL" -o "$dest_file" 2>/dev/null; then
      return 0
    fi
    if command -v wget >/dev/null 2>&1 && wget -qO "$dest_file" --timeout=5 "$CG_REPO_SIGNERS_URL" 2>/dev/null; then
      return 0
    fi
    return 1
  fi

  local local_repo="${CG_REPO_GIT_URL#file://}"
  if [[ -d "$local_repo" ]]; then
    CG_VERIFY_REMOTE_SOURCE="${local_repo} (${CG_REPO_BRANCH}:etc/allowed_signers)"
    if command -v git >/dev/null 2>&1 \
       && git -C "$local_repo" show "${CG_REPO_BRANCH}:etc/allowed_signers" > "$dest_file" 2>/dev/null; then
      return 0
    fi
    return 1
  fi

  if [[ "$CG_REPO_GIT_URL" =~ ^https://github\.com/([^/]+/[^/.]+)(\.git)?/?$ ]]; then
    local gh_slug="${BASH_REMATCH[1]}"
    local raw_url="https://raw.githubusercontent.com/${gh_slug}/${CG_REPO_BRANCH}/etc/allowed_signers"
    CG_VERIFY_REMOTE_SOURCE="https://github.com/${gh_slug}/blob/${CG_REPO_BRANCH}/etc/allowed_signers"
    if command -v curl >/dev/null 2>&1 && curl -fsSL --max-time 5 "$raw_url" -o "$dest_file" 2>/dev/null; then
      return 0
    fi
    if command -v wget >/dev/null 2>&1 && wget -qO "$dest_file" --timeout=5 "$raw_url" 2>/dev/null; then
      return 0
    fi
  fi

  if command -v git >/dev/null 2>&1; then
    local tmp_git=""
    tmp_git="$(mktemp -d "${TMPDIR:-/tmp}/cg_verifykey.XXXXXX" 2>/dev/null || true)"
    if [[ -n "$tmp_git" ]]; then
      local fetch_ok="false"
      if command -v timeout >/dev/null 2>&1; then
        if GIT_TERMINAL_PROMPT=0 timeout 8 git clone --depth 1 --filter=blob:none --no-checkout --single-branch --branch "$CG_REPO_BRANCH" "$CG_REPO_GIT_URL" "$tmp_git" >/dev/null 2>&1 \
           && git -C "$tmp_git" show "HEAD:etc/allowed_signers" > "$dest_file" 2>/dev/null; then
          fetch_ok="true"
        fi
      else
        if GIT_TERMINAL_PROMPT=0 git clone --depth 1 --filter=blob:none --no-checkout --single-branch --branch "$CG_REPO_BRANCH" "$CG_REPO_GIT_URL" "$tmp_git" >/dev/null 2>&1 \
           && git -C "$tmp_git" show "HEAD:etc/allowed_signers" > "$dest_file" 2>/dev/null; then
          fetch_ok="true"
        fi
      fi
      rm -rf "$tmp_git" 2>/dev/null || true
      [[ "$fetch_ok" == "true" ]] && return 0
    fi
  fi

  return 1
}

cg_update_verify_key() {
  local json_mode="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json) json_mode="true" ;;
      *)
        cg_log_error "Opción no reconocida para 'update --verify-key': $1"
        return 1
        ;;
    esac
    shift
  done

  cg_load_config
  local local_file=""
  local_file="$(cg_resolve_allowed_signers_file 2>/dev/null || true)"

  local LOC_COUNT="0" LOC_PRINCIPAL="" LOC_KEY_TYPE="" LOC_PUBKEY="" LOC_FINGERPRINT="" LOC_CANON=""
  local REM_COUNT="0" REM_PRINCIPAL="" REM_KEY_TYPE="" REM_PUBKEY="" REM_FINGERPRINT="" REM_CANON=""
  local status="no_local_key" ok_bool="false" matches_remote="false" matches_builtin="false" rc=65
  CG_VERIFY_REMOTE_SOURCE="${CG_REPO_URL}/blob/${CG_REPO_BRANCH}/etc/allowed_signers"

  if [[ -n "$local_file" ]] && _cg_parse_signers_info "$local_file" LOC; then
    local builtin_tuple="${CG_OFFICIAL_SIGNER_PRINCIPAL} ${CG_OFFICIAL_SIGNER_KEY_TYPE} ${CG_OFFICIAL_SIGNER_PUBKEY}"
    if [[ "$LOC_FINGERPRINT" == "$CG_OFFICIAL_SIGNER_FINGERPRINT" && "$LOC_CANON" == *"$builtin_tuple"* ]]; then
      matches_builtin="true"
    fi

    local tmp_rem=""
    tmp_rem="$(mktemp "${TMPDIR:-/tmp}/cg_rem_signers.XXXXXX" 2>/dev/null || true)"
    if [[ -n "$tmp_rem" ]] && _cg_fetch_remote_allowed_signers "$tmp_rem"; then
      if _cg_parse_signers_info "$tmp_rem" REM; then
        if [[ "$LOC_CANON" == "$REM_CANON" && -n "$LOC_FINGERPRINT" && "$LOC_FINGERPRINT" == "$REM_FINGERPRINT" ]]; then
          status="verified_match"
          ok_bool="true"
          matches_remote="true"
          rc=0
        else
          status="mismatch"
          ok_bool="false"
          matches_remote="false"
          rc=65
        fi
      else
        status="remote_key_not_published"
        ok_bool="false"
        matches_remote="false"
        rc=2
      fi
    else
      status="offline_local_only"
      ok_bool="false"
      matches_remote="false"
      rc=2
    fi
    [[ -n "$tmp_rem" ]] && rm -f "$tmp_rem" 2>/dev/null || true
  fi

  if [[ "$json_mode" == "true" ]]; then
    printf '{\n'
    printf '  "ok": %s,\n' "$ok_bool"
    printf '  "status": "%s",\n' "$status"
    printf '  "matches_remote": %s,\n' "$matches_remote"
    printf '  "matches_builtin": %s,\n' "$matches_builtin"
    printf '  "local_file": "%s",\n' "$(cg_json_escape "$local_file")"
    printf '  "local_principal": "%s",\n' "$(cg_json_escape "$LOC_PRINCIPAL")"
    printf '  "local_key_type": "%s",\n' "$(cg_json_escape "$LOC_KEY_TYPE")"
    printf '  "local_fingerprint": "%s",\n' "$(cg_json_escape "$LOC_FINGERPRINT")"
    printf '  "builtin_principal": "%s",\n' "$(cg_json_escape "$CG_OFFICIAL_SIGNER_PRINCIPAL")"
    printf '  "builtin_fingerprint": "%s",\n' "$(cg_json_escape "$CG_OFFICIAL_SIGNER_FINGERPRINT")"
    printf '  "remote_principal": "%s",\n' "$(cg_json_escape "$REM_PRINCIPAL")"
    printf '  "remote_key_type": "%s",\n' "$(cg_json_escape "$REM_KEY_TYPE")"
    printf '  "remote_fingerprint": "%s",\n' "$(cg_json_escape "$REM_FINGERPRINT")"
    printf '  "remote_source": "%s"\n' "$(cg_json_escape "$CG_VERIFY_REMOTE_SOURCE")"
    printf '}\n'
    return "$rc"
  fi

  printf '%s=== Verificación de Llave Pública SSH — %s ===%s\n' "${CG_CLR_BOLD}" "$CG_APP_NAME" "${CG_CLR_RESET}"
  printf '  Archivo local activo:  %s\n' "${local_file:-ninguno}"
  printf '  Huella local (SHA256): %s (%s %s)\n' "${LOC_FINGERPRINT:-no disponible}" "${LOC_PRINCIPAL:-n/a}" "${LOC_KEY_TYPE:-}"
  printf '  Huella integrada app:  %s (%s)\n' "$CG_OFFICIAL_SIGNER_FINGERPRINT" "$CG_OFFICIAL_SIGNER_PRINCIPAL"
  printf '  Fuente repositorio:    %s\n' "$CG_VERIFY_REMOTE_SOURCE"
  if [[ -n "$REM_FINGERPRINT" ]]; then
    printf '  Huella repositorio:    %s (%s %s)\n' "$REM_FINGERPRINT" "${REM_PRINCIPAL:-n/a}" "${REM_KEY_TYPE:-}"
  fi

  case "$status" in
    verified_match)
      cg_log_ok "Llave pública verificada: coincide exactamente con la llave oficial publicada en el repositorio."
      ;;
    mismatch)
      cg_log_error "ALERTA: La llave pública local NO coincide con la llave publicada en el repositorio oficial."
      ;;
    remote_key_not_published)
      cg_log_warn "La llave pública local está activa e integrada, pero la rama remota aún no contiene una llave activa en etc/allowed_signers."
      ;;
    offline_local_only)
      cg_log_warn "No se pudo consultar el repositorio remoto (sin conexión). Se muestra la huella local activa."
      ;;
    *)
      cg_log_error "No se encontró ninguna llave pública SSH activa en el sistema local."
      ;;
  esac
  return "$rc"
}

# ------------------------------------------------------------------------------
# Caché TTL ultraligera (< 300 bytes, 0 ms lectura Bash, < 1 KiB red) — ADR-021
# ------------------------------------------------------------------------------
_cg_update_user_cache_file() {
  local uhome="${CG_SANDBOX_USER_HOME:-${HOME:-}}"
  [[ -n "$uhome" ]] || uhome="/tmp"
  printf '%s/.cache/clamguard/update-check.state\n' "${uhome%/}"
}

_cg_update_parse_cache_file() {
  local filepath="${1:-}"
  local require_root_owner="${2:-false}"
  [[ -n "$filepath" && -f "$filepath" && ! -L "$filepath" && -r "$filepath" ]] || return 1

  if [[ "$require_root_owner" == "true" && -z "${CG_ROOT_PREFIX:-}" ]]; then
    local f_uid
    f_uid="$(stat -c '%u' -- "$filepath" 2>/dev/null || echo 1)"
    [[ "$f_uid" == "0" ]] || return 1
  fi

  _CG_TMP_UPD_EPOCH=0
  _CG_TMP_UPD_ISO="never"
  _CG_TMP_UPD_LOCAL=""
  _CG_TMP_UPD_REMOTE=""
  _CG_TMP_UPD_AVAIL="false"
  _CG_TMP_UPD_SIGNERS="false"

  local line key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ -z "$line" || "$line" == \#* || "$line" != *=* ]] && continue
    key="${line%%=*}"
    val="${line#*=}"
    if [[ "$val" == \"*\" && ${#val} -ge 2 ]]; then
      val="${val:1:${#val}-2}"
    elif [[ "$val" == \'*\' && ${#val} -ge 2 ]]; then
      val="${val:1:${#val}-2}"
    fi
    case "$key" in
      CG_UPD_CHECKED_EPOCH) [[ "$val" =~ ^[0-9]+$ ]] && _CG_TMP_UPD_EPOCH="$val" ;;
      CG_UPD_CHECKED_ISO)   _CG_TMP_UPD_ISO="$val" ;;
      CG_UPD_LOCAL_COMMIT)  _CG_TMP_UPD_LOCAL="$val" ;;
      CG_UPD_REMOTE_COMMIT) _CG_TMP_UPD_REMOTE="$val" ;;
      CG_UPD_AVAILABLE)     _CG_TMP_UPD_AVAIL="$val" ;;
      CG_UPD_SIGNERS_OK)    _CG_TMP_UPD_SIGNERS="$val" ;;
    esac
  done < "$filepath"

  (( _CG_TMP_UPD_EPOCH > 0 )) || return 1
  return 0
}

cg_update_cache_read() {
  cg_init_paths
  cg_read_build_info

  CG_UPD_CHECKED_EPOCH=0
  CG_UPD_CHECKED_ISO="never"
  CG_UPD_LOCAL_COMMIT="$CG_BUILD_COMMIT"
  CG_UPD_REMOTE_COMMIT=""
  CG_UPD_AVAILABLE="false"
  CG_UPD_SIGNERS_OK="false"

  local best_epoch=0
  local best_iso="never"
  local best_remote=""

  if _cg_update_parse_cache_file "$CG_UPDATE_CACHE_FILE" "true"; then
    best_epoch="$_CG_TMP_UPD_EPOCH"
    best_iso="$_CG_TMP_UPD_ISO"
    best_remote="$_CG_TMP_UPD_REMOTE"
  fi

  local ucache
  ucache="$(_cg_update_user_cache_file)"
  if [[ "$ucache" != "$CG_UPDATE_CACHE_FILE" ]] && _cg_update_parse_cache_file "$ucache" "false"; then
    if (( _CG_TMP_UPD_EPOCH > best_epoch )); then
      best_epoch="$_CG_TMP_UPD_EPOCH"
      best_iso="$_CG_TMP_UPD_ISO"
      best_remote="$_CG_TMP_UPD_REMOTE"
    fi
  fi

  CG_UPD_CHECKED_EPOCH="$best_epoch"
  CG_UPD_CHECKED_ISO="$best_iso"
  CG_UPD_REMOTE_COMMIT="$best_remote"
  CG_UPD_LOCAL_COMMIT="$CG_BUILD_COMMIT"
  cg_resolve_allowed_signers_file >/dev/null 2>&1 && CG_UPD_SIGNERS_OK="true"

  if [[ "$CG_UPD_REMOTE_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
    if _cg_is_commit_installed "$CG_UPD_REMOTE_COMMIT"; then
      CG_UPD_AVAILABLE="false"
    else
      CG_UPD_AVAILABLE="true"
    fi
  else
    CG_UPD_AVAILABLE="false"
  fi
  return 0
}

cg_update_cache_is_fresh() {
  local ttl_h="${CG_UPDATE_CHECK_TTL_HOURS:-6}"
  [[ "$ttl_h" =~ ^[0-9]+$ ]] || ttl_h=6
  (( ttl_h > 0 )) || return 1
  [[ "${CG_UPD_CHECKED_EPOCH:-0}" =~ ^[0-9]+$ ]] || return 1
  (( CG_UPD_CHECKED_EPOCH > 0 )) || return 1

  local now_ep age_sec
  now_ep="$(date -u '+%s')"
  age_sec=$(( now_ep - CG_UPD_CHECKED_EPOCH ))
  (( age_sec >= 0 && age_sec < ttl_h * 3600 ))
}

cg_update_cache_write() {
  local remote_commit="${1:-}"
  [[ "$remote_commit" =~ ^[0-9a-f]{40}$ ]] || return 1

  cg_init_paths
  cg_read_build_info

  local now_ep now_iso avail="true" signers_ok="false"
  now_ep="$(date -u '+%s')"
  now_iso="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  _cg_is_commit_installed "$remote_commit" && avail="false"
  cg_resolve_allowed_signers_file >/dev/null 2>&1 && signers_ok="true"

  local target_file="" target_dir="" mode="0600"
  if cg_is_root; then
    cg_ensure_safe_run_dir || return $?
    target_file="$CG_UPDATE_CACHE_FILE"
    target_dir="$CG_RUN_DIR"
    mode="0644"
  else
    target_file="$(_cg_update_user_cache_file)"
    target_dir="$(dirname "$target_file")"
    mkdir -p "$target_dir" 2>/dev/null || return 1
    chmod 0700 "$target_dir" 2>/dev/null || true
    mode="0600"
  fi

  local tmp_f=""
  tmp_f="$(mktemp "${target_dir}/.updcache.XXXXXX" 2>/dev/null)" || return 1
  cat > "$tmp_f" <<EOF
CG_UPD_CHECKED_EPOCH="${now_ep}"
CG_UPD_CHECKED_ISO="${now_iso}"
CG_UPD_LOCAL_COMMIT="${CG_BUILD_COMMIT}"
CG_UPD_LOCAL_TREE_ID="${CG_BUILD_TREE_ID:-}"
CG_UPD_REMOTE_COMMIT="${remote_commit}"
CG_UPD_AVAILABLE="${avail}"
CG_UPD_SIGNERS_OK="${signers_ok}"
EOF
  chmod "$mode" "$tmp_f" 2>/dev/null || true
  mv -f "$tmp_f" "$target_file" 2>/dev/null || { rm -f "$tmp_f" 2>/dev/null || true; return 1; }

  CG_UPD_CHECKED_EPOCH="$now_ep"
  CG_UPD_CHECKED_ISO="$now_iso"
  CG_UPD_LOCAL_COMMIT="$CG_BUILD_COMMIT"
  CG_UPD_REMOTE_COMMIT="$remote_commit"
  CG_UPD_AVAILABLE="$avail"
  CG_UPD_SIGNERS_OK="$signers_ok"
  return 0
}

_cg_update_ls_remote_fast() {
  local max_sec="${1:-4}"
  [[ "$max_sec" =~ ^[0-9]+$ ]] || max_sec=4

  if _cg_updater_use_release_channel; then
    if _cg_update_fetch_remote_release_info "$max_sec"; then
      printf '%s\n' "$CG_REMOTE_REL_COMMIT"
      return 0
    fi
    return 1
  fi
  command -v git >/dev/null 2>&1 || return 1
  local remote_line=""
  if command -v timeout >/dev/null 2>&1; then
    remote_line="$(GIT_TERMINAL_PROMPT=0 timeout "$max_sec" git ls-remote "$CG_REPO_GIT_URL" "refs/heads/${CG_REPO_BRANCH}" 2>/dev/null | head -n1 || true)"
  else
    remote_line="$(GIT_TERMINAL_PROMPT=0 git ls-remote "$CG_REPO_GIT_URL" "refs/heads/${CG_REPO_BRANCH}" 2>/dev/null | head -n1 || true)"
  fi
  local sha="${remote_line%%[[:space:]]*}"
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || return 1
  printf '%s\n' "$sha"
  return 0
}

cg_update_refresh_cache() {
  local quiet="false"
  local if_stale="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --quiet)    quiet="true" ;;
      --if-stale) if_stale="true" ;;
      *)
        cg_log_error "Opción no reconocida para 'update --refresh-cache': $1"
        return 1
        ;;
    esac
    shift
  done

  cg_load_config
  if [[ "$if_stale" == "true" ]]; then
    cg_update_cache_read
    if cg_update_cache_is_fresh && [[ "$CG_UPD_REMOTE_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
      return 0
    fi
  fi

  local remote_commit=""
  if ! remote_commit="$(_cg_update_ls_remote_fast 4)"; then
    if [[ "$quiet" != "true" ]]; then
      cg_log_warn "No se pudo consultar el repositorio remoto (${CG_REPO_GIT_URL})."
    fi
    return 1
  fi

  cg_update_cache_write "$remote_commit" || return 1
  return 0
}

cg_update_check() {
  local json_mode="false"
  local cached_mode="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json)   json_mode="true" ;;
      --cached) cached_mode="true" ;;
      *)
        cg_log_error "Opción no reconocida para 'update --check': $1"
        return 1
        ;;
    esac
    shift
  done

  cg_load_config
  cg_read_build_info

  local remote_commit="" from_cache="false" checked_epoch=0
  if [[ "$cached_mode" == "true" ]]; then
    cg_update_cache_read
    if cg_update_cache_is_fresh && [[ "$CG_UPD_REMOTE_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
      remote_commit="$CG_UPD_REMOTE_COMMIT"
      checked_epoch="$CG_UPD_CHECKED_EPOCH"
      from_cache="true"
    fi
  fi

  if [[ -z "$remote_commit" ]]; then
    if ! _cg_updater_use_release_channel && ! command -v git >/dev/null 2>&1; then
      if [[ "$json_mode" == "true" ]]; then
        printf '{"ok": false, "error": "git no está instalado en el sistema."}\n'
      else
        cg_log_error "No se encontró 'git' en PATH para comprobar actualizaciones."
      fi
      return 1
    fi

    if ! remote_commit="$(_cg_update_ls_remote_fast 15)"; then
      if [[ "$json_mode" == "true" ]]; then
        printf '{"ok": false, "error": "No se pudo consultar el canal de lanzamientos (%s).", "repo_url": "%s"}\n' \
          "$(cg_json_escape "$(_cg_updater_release_base_url)")" "$(cg_json_escape "$CG_REPO_URL")"
      else
        cg_log_error "No se pudo consultar el canal de lanzamientos (${CG_REPO_URL}). Verifica tu conexión a Internet."
      fi
      return 1
    fi

    cg_update_cache_write "$remote_commit" || true
    checked_epoch="${CG_UPD_CHECKED_EPOCH:-$(date -u '+%s')}"
  fi

  local update_avail="true" status_lbl="update_available"
  if _cg_is_commit_installed "$remote_commit"; then
    update_avail="false"
    status_lbl="up_to_date"
  fi

  local ssh_signers_ok="false"
  cg_resolve_allowed_signers_file >/dev/null 2>&1 && ssh_signers_ok="true"

  local ttl_h="${CG_UPDATE_CHECK_TTL_HOURS:-6}"
  [[ "$ttl_h" =~ ^[0-9]+$ ]] || ttl_h=6

  local eff_ch eff_br
  eff_ch="$(_cg_effective_update_channel)"
  eff_br="$(_cg_effective_target_branch)"

  if [[ "$json_mode" == "true" ]]; then
    printf '{\n'
    printf '  "ok": true,\n'
    printf '  "status": "%s",\n' "$status_lbl"
    printf '  "update_available": %s,\n' "$update_avail"
    printf '  "ssh_signers_configured": %s,\n' "$ssh_signers_ok"
    printf '  "auto_update_mode": "%s",\n' "$(cg_json_escape "${CG_AUTO_UPDATE_MODE:-notify}")"
    printf '  "channel": "%s",\n' "$(cg_json_escape "$eff_ch")"
    printf '  "ttl_hours": %s,\n' "$ttl_h"
    printf '  "checked_epoch": %s,\n' "$checked_epoch"
    printf '  "from_cache": %s,\n' "$from_cache"
    printf '  "version": "%s",\n' "$(cg_json_escape "$CG_BUILD_VERSION")"
    printf '  "local_commit": "%s",\n' "$(cg_json_escape "$CG_BUILD_COMMIT")"
    printf '  "remote_commit": "%s",\n' "$(cg_json_escape "$remote_commit")"
    printf '  "branch": "%s",\n' "$(cg_json_escape "$eff_br")"
    printf '  "repo_url": "%s"\n' "$(cg_json_escape "$CG_REPO_URL")"
    printf '}\n'
    return 0
  fi

  if [[ "$update_avail" == "false" ]]; then
    cg_log_ok "${CG_APP_NAME} v${CG_BUILD_VERSION} está al día (commit $(cg_format_short_commit "$CG_BUILD_COMMIT"))."
  else
    cg_log_warn "Actualización disponible en ${CG_REPO_URL} (local=$(cg_format_short_commit "$CG_BUILD_COMMIT"), remoto=$(cg_format_short_commit "$remote_commit"))."
    cg_log_info "Ejecuta 'clamguard update' para descargar, validar e instalar la nueva versión."
  fi
  return 0
}

cg_update_apply() {
  local allow_unsigned="false"
  local require_signed="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --allow-unsigned) allow_unsigned="true" ;;
      --require-signed) require_signed="true" ;;
      *)
        cg_log_error "Opción no reconocida para 'cg_update_apply': $1"
        return 1
        ;;
    esac
    shift
  done

  if [[ "$require_signed" == "true" && "$allow_unsigned" == "true" ]]; then
    cg_log_error "Conflicto de seguridad: --allow-unsigned está prohibido bajo --require-signed."
    return 64
  fi

  if ! cg_is_root; then
    local helper=""
    if [[ "$allow_unsigned" != "true" ]] \
       && cg_resolve_allowed_signers_file >/dev/null 2>&1 \
       && declare -F _cg_resolve_ops_pkexec_helper >/dev/null 2>&1 \
       && helper="$(_cg_resolve_ops_pkexec_helper 2>/dev/null)" \
       && { command -v pkexec >/dev/null 2>&1 || command -v sudo >/dev/null 2>&1; }; then
      cg_exec_elevated ops "$helper" self-update-signed
      return $?
    fi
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

  local use_release_ch="false"
  if _cg_updater_use_release_channel; then
    use_release_ch="true"
  elif ! command -v git >/dev/null 2>&1; then
    cg_log_error "No se encontró 'git' en PATH para actualizar Workstation-ClamGuard."
    return 1
  fi

  # Blindaje contra SIGPIPE/SIGHUP cuando install detiene clamguard-tray (ADR-016)
  trap '' PIPE HUP

  cg_load_config
  cg_ensure_safe_run_dir || return $?

  # Pin de raíz de confianza en el host ANTES de descargar (nunca usar allowed_signers del staging)
  local pinned_signers=""
  if [[ "$allow_unsigned" != "true" ]]; then
    if ! command -v ssh-keygen >/dev/null 2>&1; then
      cg_log_error "Verificación SSH rechazada: 'ssh-keygen' (OpenSSH) no está disponible en PATH."
      return 65
    fi
    if ! pinned_signers="$(cg_resolve_allowed_signers_file)"; then
      cg_log_error "Verificación SSH rechazada: no hay claves públicas activas en allowed_signers (${CG_ALLOWED_SIGNERS_ETC}). Enrola una clave pública SSH o confirma explícitamente con 'clamguard update --allow-unsigned'."
      return 65
    fi
  fi

  # Bloqueo exclusivo anti-concurrencia con auto-recuperación de candado huérfano (ADR-021 / ADR-026)
  _cg_upd_proc_starttime() {
    local p="${1:-}" raw="" after=""
    [[ "$p" =~ ^[0-9]+$ && -r "/proc/${p}/stat" ]] || { printf '0\n'; return 0; }
    raw="$(cat "/proc/${p}/stat" 2>/dev/null || true)"
    after="${raw##*) }"
    awk '{print $20}' <<< "$after" 2>/dev/null || printf '0\n'
  }

  local lock_fd=""
  exec {lock_fd}<>"$CG_UPDATE_LOCK_FILE"
  if ! flock -n "$lock_fd"; then
    local rec_pid="" rec_st="" cur_st="" lock_ino="" is_orphan="false"
    if [[ -r "$CG_UPDATE_LOCK_FILE" ]]; then
      rec_pid="$(awk -F= '$1=="CG_UPD_LOCK_PID"{gsub(/"/,"",$2); print $2; exit}' "$CG_UPDATE_LOCK_FILE" 2>/dev/null || true)"
      rec_st="$(awk -F= '$1=="CG_UPD_LOCK_STARTTIME"{gsub(/"/,"",$2); print $2; exit}' "$CG_UPDATE_LOCK_FILE" 2>/dev/null || true)"
    fi
    if [[ -z "$rec_pid" && -r /proc/locks ]]; then
      lock_ino="$(stat -c '%i' "$CG_UPDATE_LOCK_FILE" 2>/dev/null || true)"
      if [[ "$lock_ino" =~ ^[0-9]+$ ]]; then
        rec_pid="$(awk -v ino=":${lock_ino}$" '$2=="FLOCK" && $6 ~ ino { print $5; exit }' /proc/locks 2>/dev/null || true)"
      fi
    fi

    if [[ "$rec_pid" =~ ^[0-9]+$ ]]; then
      if [[ ! -d "/proc/${rec_pid}" ]]; then
        is_orphan="true"
      elif [[ -n "$rec_st" && "$rec_st" != "0" ]]; then
        cur_st="$(_cg_upd_proc_starttime "$rec_pid")"
        [[ -n "$cur_st" && "$cur_st" != "0" && "$cur_st" != "$rec_st" ]] && is_orphan="true"
      fi
    fi

    if [[ "$is_orphan" == "true" ]]; then
      exec {lock_fd}>&-
      cg_log_warn "Detectado candado huérfano en self-update.lock (PID original ${rec_pid} finalizado); regenerando inodo de bloqueo..."
      rm -f "$CG_UPDATE_LOCK_FILE" 2>/dev/null || true
      exec {lock_fd}<>"$CG_UPDATE_LOCK_FILE"
      if ! flock -n "$lock_fd"; then
        exec {lock_fd}>&-
        cg_log_error "Ya existe una actualización de Workstation-ClamGuard en curso. Espera a que finalice antes de iniciar otra."
        return 29
      fi
    else
      exec {lock_fd}>&-
      cg_log_error "Ya existe una actualización de Workstation-ClamGuard en curso${rec_pid:+ (PID ${rec_pid})}. Espera a que finalice antes de iniciar otra."
      return 29
    fi
  fi
  printf 'CG_UPD_LOCK_PID="%s"\nCG_UPD_LOCK_STARTTIME="%s"\n' "$$" "$(_cg_upd_proc_starttime "$$")" > "$CG_UPDATE_LOCK_FILE" 2>/dev/null || true

  local upd_job_id=""
  if declare -F cg_job_create >/dev/null 2>&1; then
    if ! cg_job_create "updating" "self-update" "3" "0" "self-update" "" "$$" "Actualizando Workstation-ClamGuard…"; then
      local jrc=$?
      exec {lock_fd}>&-
      return "$jrc"
    fi
    upd_job_id="$CG_CURRENT_JOB_ID"
  fi

  local stage_dir=""
  if ! stage_dir="$(mktemp -d "${CG_RUN_PRIV_TMP_DIR}/selfupdate.XXXXXX" 2>/dev/null)"; then
    [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "0" "0" "error"
    exec {lock_fd}>&-
    cg_log_error "Fallo temprano: no se pudo crear directorio temporal de actualización en '${CG_RUN_PRIV_TMP_DIR}'."
    return 28
  fi
  chmod 0700 "$stage_dir" 2>/dev/null || true

  local applied_channel="git"
  if [[ "$use_release_ch" == "true" ]]; then
    local base_url dl_dir tar_name="workstation-clamguard.tar.gz"
    local selected_ch="" tree_arch_url=""
    base_url="$(_cg_updater_release_base_url)"
    dl_dir="${stage_dir}/dl"
    mkdir -p "$dl_dir"

    [[ -n "$upd_job_id" ]] && cg_job_update "$upd_job_id" --current 1 --phase "Descargando paquete HTTPS…"

    if _cg_update_fetch_remote_release_info 15; then
      selected_ch="${CG_REMOTE_REL_SELECTED_CHANNEL:-release}"
    elif [[ -n "${CG_TREE_ARCHIVE_URL:-}" ]]; then
      selected_ch="tree"
    fi

    if [[ "$selected_ch" == "release" ]]; then
      if ! _cg_http_fetch_url "${base_url}/RELEASE_INFO" "${dl_dir}/RELEASE_INFO" 15; then
        rm -rf "$stage_dir"
        [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "error"
        exec {lock_fd}>&-
        cg_log_error "No se pudo descargar RELEASE_INFO desde ${base_url}."
        return 1
      fi
      applied_channel="release"
      cg_log_step "Descargando paquete de lanzamiento HTTPS desde ${base_url} (sin git)..."

      local rel_tar_val=""
      rel_tar_val="$(awk -F= '$1=="CG_REL_TARBALL"{gsub(/"/,"",$2); print $2; exit}' "${dl_dir}/RELEASE_INFO" 2>/dev/null || true)"
      [[ -n "$rel_tar_val" && "$rel_tar_val" =~ ^[A-Za-z0-9._-]+$ ]] && tar_name="$rel_tar_val"

      if ! _cg_http_fetch_url "${base_url}/${tar_name}" "${dl_dir}/${tar_name}" 60; then
        rm -rf "$stage_dir"
        [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "error"
        exec {lock_fd}>&-
        cg_log_error "No se pudo descargar el paquete ${tar_name} desde ${base_url}."
        return 1
      fi

      if [[ "$allow_unsigned" != "true" ]]; then
        if ! _cg_http_fetch_url "${base_url}/SHA256SUMS" "${dl_dir}/SHA256SUMS" 15 \
           || ! _cg_http_fetch_url "${base_url}/SHA256SUMS.sshsig" "${dl_dir}/SHA256SUMS.sshsig" 15; then
          rm -rf "$stage_dir"
          [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "signature_unverified"
          exec {lock_fd}>&-
          cg_log_error "Faltan SHA256SUMS o SHA256SUMS.sshsig en ${base_url}; actualización bloqueada (fail-closed)."
          return 65
        fi

        local sig_rc=0
        cg_update_verify_release_ssh \
          "${dl_dir}/SHA256SUMS" "${dl_dir}/SHA256SUMS.sshsig" \
          "${dl_dir}/${tar_name}" "${dl_dir}/RELEASE_INFO" "$pinned_signers" || sig_rc=$?
        if (( sig_rc != 0 )); then
          rm -rf "$stage_dir"
          [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "signature_unverified"
          exec {lock_fd}>&-
          return "$sig_rc"
        fi
      else
        cg_log_warn "Actualización HTTPS aplicada con --allow-unsigned por confirmación explícita del administrador."
      fi

      local tar_rc=0
      _cg_verify_safe_tarball "${dl_dir}/${tar_name}" || tar_rc=$?
      if (( tar_rc != 0 )); then
        rm -rf "$stage_dir"
        [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "error"
        exec {lock_fd}>&-
        return "$tar_rc"
      fi

      local extract_dir="${stage_dir}/extract"
      mkdir -p "$extract_dir"
      if ! tar --no-same-owner --no-same-permissions -xzf "${dl_dir}/${tar_name}" -C "$extract_dir" 2>/dev/null; then
        rm -rf "$stage_dir"
        [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "error"
        exec {lock_fd}>&-
        cg_log_error "Error al extraer el paquete ${tar_name}."
        return 1
      fi

      if [[ -d "${extract_dir}/Workstation-ClamGuard" ]]; then
        mv "${extract_dir}/Workstation-ClamGuard" "${stage_dir}/repo"
      else
        local first_dir=""
        first_dir="$(find "$extract_dir" -mindepth 1 -maxdepth 1 -type d | head -n1 || true)"
        if [[ -n "$first_dir" && -x "${first_dir}/bin/clamguard" ]]; then
          mv "$first_dir" "${stage_dir}/repo"
        else
          mv "$extract_dir" "${stage_dir}/repo"
        fi
      fi
    elif [[ "$selected_ch" == "tree" ]] && tree_arch_url="$(_cg_updater_tree_archive_url 2>/dev/null)"; then
      applied_channel="tree"
      cg_log_step "Descargando árbol firmado HTTPS desde ${tree_arch_url} (sin git)..."

      if ! _cg_http_fetch_url "$tree_arch_url" "${dl_dir}/tree.tar.gz" 60; then
        rm -rf "$stage_dir"
        [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "error"
        exec {lock_fd}>&-
        cg_log_error "No se pudo descargar el tarball de rama desde ${tree_arch_url}."
        return 1
      fi

      local tar_rc=0
      _cg_verify_safe_tarball "${dl_dir}/tree.tar.gz" || tar_rc=$?
      if (( tar_rc != 0 )); then
        rm -rf "$stage_dir"
        [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "error"
        exec {lock_fd}>&-
        return "$tar_rc"
      fi

      local extract_dir="${stage_dir}/extract"
      mkdir -p "$extract_dir"
      if ! tar --no-same-owner --no-same-permissions -xzf "${dl_dir}/tree.tar.gz" -C "$extract_dir" 2>/dev/null; then
        rm -rf "$stage_dir"
        [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "error"
        exec {lock_fd}>&-
        cg_log_error "Error al extraer el tarball de rama desde ${tree_arch_url}."
        return 1
      fi

      local first_dir=""
      first_dir="$(find "$extract_dir" -mindepth 1 -maxdepth 1 -type d | head -n1 || true)"
      if [[ -n "$first_dir" && -x "${first_dir}/bin/clamguard" ]]; then
        mv "$first_dir" "${stage_dir}/repo"
      else
        mv "$extract_dir" "${stage_dir}/repo"
      fi

      if [[ "$allow_unsigned" != "true" ]]; then
        local sig_rc=0
        cg_update_verify_tree_ssh "${stage_dir}/repo" "$pinned_signers" || sig_rc=$?
        if (( sig_rc != 0 )); then
          rm -rf "$stage_dir"
          [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "signature_unverified"
          exec {lock_fd}>&-
          return "$sig_rc"
        fi
      else
        cg_log_warn "Actualización de árbol HTTPS aplicada con --allow-unsigned por confirmación explícita del administrador."
      fi
    else
      rm -rf "$stage_dir"
      [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "error"
      exec {lock_fd}>&-
      cg_log_error "No se pudo descargar RELEASE_INFO desde ${base_url}."
      return 1
    fi
  else
    cg_log_step "Descargando última versión de ${CG_APP_NAME} desde ${CG_REPO_GIT_URL} (${CG_REPO_BRANCH})..."
    [[ -n "$upd_job_id" ]] && cg_job_update "$upd_job_id" --current 1 --phase "Descargando repositorio…"

    if ! GIT_TERMINAL_PROMPT=0 git clone --depth 1 --single-branch --no-tags --branch "$CG_REPO_BRANCH" "$CG_REPO_GIT_URL" "${stage_dir}/repo" >/dev/null 2>&1; then
      rm -rf "$stage_dir"
      [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "error"
      exec {lock_fd}>&-
      cg_log_error "Error al clonar el repositorio remoto (${CG_REPO_GIT_URL})."
      return 1
    fi

    # Verificación criptográfica SSH fail-closed contra allowed_signers anclado en el host (ADR-017/ADR-021)
    if [[ "$allow_unsigned" != "true" ]]; then
      local sig_rc=0
      cg_update_verify_commit_ssh "${stage_dir}/repo" "$pinned_signers" || sig_rc=$?
      if (( sig_rc != 0 )); then
        rm -rf "$stage_dir"
        [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "1" "0" "signature_unverified"
        exec {lock_fd}>&-
        return "$sig_rc"
      fi
    else
      cg_log_warn "Actualización aplicada con --allow-unsigned por confirmación explícita del administrador."
    fi
  fi

  # Validación de integridad y sintaxis antes de tocar la instalación activa
  [[ -n "$upd_job_id" ]] && cg_job_update "$upd_job_id" --current 2 --phase "Validando sintaxis…"
  if [[ ! -x "${stage_dir}/repo/bin/clamguard" ]]; then
    rm -rf "$stage_dir"
    [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "2" "0" "error"
    exec {lock_fd}>&-
    cg_log_error "Actualización abortada: falta 'bin/clamguard' en el repositorio descargado."
    return 1
  fi

  if ! bash -n "${stage_dir}/repo/bin/"* "${stage_dir}/repo/lib/"*.sh 2>/dev/null; then
    rm -rf "$stage_dir"
    [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "2" "0" "error"
    exec {lock_fd}>&-
    cg_log_error "Actualización abortada: error de sintaxis Bash detectado en la versión descargada."
    return 1
  fi

  if [[ -f "${stage_dir}/repo/desktop/clamguard-tray" ]] && command -v python3 >/dev/null 2>&1; then
    if ! python3 -m py_compile "${stage_dir}/repo/desktop/clamguard-tray" 2>/dev/null; then
      rm -rf "$stage_dir"
      [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "2" "0" "error"
      exec {lock_fd}>&-
      cg_log_error "Actualización abortada: error de sintaxis Python en desktop/clamguard-tray."
      return 1
    fi
    rm -rf "${stage_dir}/repo/desktop/__pycache__" 2>/dev/null || true
  fi

  local cur_profile="${CG_ACTIVE_PROFILE:-auto}"
  local cur_role="${CG_ACTIVE_ROLE:-office}"
  local -a install_args=(--yes)
  if [[ -f "${stage_dir}/repo/lib/pkg_manager.sh" ]] \
     && ! grep -Fq -- '--reset-defaults' "${stage_dir}/repo/lib/pkg_manager.sh" 2>/dev/null; then
    install_args=(--profile "$cur_profile" --role "$cur_role" --yes)
  fi
  if [[ -f "${stage_dir}/repo/lib/pkg_manager.sh" ]] \
     && grep -Fq -- '--skip-apt-if-present' "${stage_dir}/repo/lib/pkg_manager.sh" 2>/dev/null; then
    install_args+=(--skip-apt-if-present)
  fi

  [[ -n "$upd_job_id" ]] && cg_job_finish "$upd_job_id" "3" "0" "updated"

  cg_log_step "Instalando nueva versión preservando perfil=${cur_profile} y rol=${cur_role}..."
  local inst_rc=0
  local self_upd_pid="$$"
  if [[ ! -t 1 ]]; then
    local upd_log=""
    mkdir -p "$CG_LOG_DIR" 2>/dev/null || true
    if [[ -d "$CG_LOG_DIR" && -w "$CG_LOG_DIR" ]]; then
      upd_log="${CG_LOG_DIR}/self-update.log"
    else
      upd_log="${CG_RUN_PRIV_TMP_DIR}/self-update.log"
    fi
    # Cerrar {lock_fd} en el subshell hijo para impedir herencia de flock hacia clamguard-tray (ADR-026)
    (
      exec {lock_fd}>&-
      CG_SELF_UPDATE_CALLER_PID="$self_upd_pid" "${stage_dir}/repo/bin/clamguard" install \
        "${install_args[@]}" </dev/null >"$upd_log" 2>&1
    ) || inst_rc=$?
    if (( inst_rc != 0 )); then
      tail -n 25 "$upd_log" >&2 2>/dev/null || true
      if declare -F cg_notify_send >/dev/null 2>&1; then
        cg_notify_send "critical" "error" \
          "Error al actualizar Workstation-ClamGuard" \
          "La instalación devolvió código ${inst_rc}. Revisa ${upd_log}." || true
      fi
    fi
  else
    (
      exec {lock_fd}>&-
      CG_SELF_UPDATE_CALLER_PID="$self_upd_pid" "${stage_dir}/repo/bin/clamguard" install \
        "${install_args[@]}"
    ) || inst_rc=$?
  fi
  rm -rf "$stage_dir"
  exec {lock_fd}>&-

  if (( inst_rc != 0 )); then
    cg_log_error "La instalación de la nueva versión finalizó con código ${inst_rc}."
    return "$inst_rc"
  fi

  cg_read_build_info
  if [[ "$applied_channel" == "tree" && "${CG_BUILD_TREE_ID:-}" =~ ^[0-9a-f]{40}$ ]]; then
    cg_update_cache_write "$CG_BUILD_TREE_ID" || true
  elif [[ "$CG_BUILD_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
    cg_update_cache_write "$CG_BUILD_COMMIT" || true
  fi
  rm -f "$CG_UPDATE_NOTIFIED_FILE" 2>/dev/null || true

  if declare -F cg_notify_send >/dev/null 2>&1; then
    cg_notify_send "normal" "info" \
      "Workstation-ClamGuard actualizado" \
      "Versión activa: v${CG_BUILD_VERSION} ($(cg_format_short_commit "$CG_BUILD_COMMIT"))." || true
  fi

  cg_log_ok "${CG_APP_NAME} actualizado correctamente desde ${CG_REPO_URL}." 2>/dev/null || true
  return 0
}

# ------------------------------------------------------------------------------
# Gestión de modo de auto-actualización y orquestador periódico --cron (ADR-021)
# ------------------------------------------------------------------------------
cg_update_set_channel() {
  local ch="${1:-}"
  case "$ch" in
    stable|beta) ;;
    *)
      cg_log_error "Canal de actualizaciones inválido: '${ch}'. Usa: stable | beta."
      return 64
      ;;
  esac

  if ! cg_is_root; then
    local helper=""
    if declare -F _cg_resolve_admin_pkexec_helper >/dev/null 2>&1 \
       && helper="$(_cg_resolve_admin_pkexec_helper 2>/dev/null)" \
       && { command -v pkexec >/dev/null 2>&1 || command -v sudo >/dev/null 2>&1; }; then
      cg_exec_elevated admin "$helper" update-set-channel "$ch"
      return $?
    fi
    cg_require_root "update --channel" || return 1
  fi

  cg_init_paths
  if declare -F cg_ensure_config_initialized >/dev/null 2>&1; then
    cg_ensure_config_initialized
  fi
  cg_set_config_key "$CG_CONFIG_FILE" "CG_UPDATE_CHANNEL" "$ch"
  CG_UPDATE_CHANNEL="$ch"

  rm -f "$CG_UPDATE_CACHE_FILE" "$(_cg_update_user_cache_file)" "$CG_UPDATE_NOTIFIED_FILE" 2>/dev/null || true
  cg_log_ok "Canal de actualizaciones establecido en '${ch}' (rama objetivo: $(_cg_effective_target_branch))."
  cg_update_refresh_cache --quiet >/dev/null 2>&1 || true
  return 0
}

cg_update_set_mode() {
  local mode="${1:-}"
  case "$mode" in
    notify|unattended|manual) ;;
    *)
      cg_log_error "Modo de auto-actualización inválido: '${mode}'. Usa: notify | unattended | manual."
      return 64
      ;;
  esac

  if ! cg_is_root; then
    local helper=""
    if declare -F _cg_resolve_admin_pkexec_helper >/dev/null 2>&1 \
       && helper="$(_cg_resolve_admin_pkexec_helper 2>/dev/null)" \
       && { command -v pkexec >/dev/null 2>&1 || command -v sudo >/dev/null 2>&1; }; then
      cg_exec_elevated admin "$helper" update-set-mode "$mode"
      return $?
    fi
    cg_require_root "update --mode" || return 1
  fi

  cg_init_paths
  cg_set_config_key "$CG_CONFIG_FILE" "CG_AUTO_UPDATE_MODE" "$mode"

  if command -v systemctl >/dev/null 2>&1; then
    if [[ "$mode" == "manual" ]]; then
      systemctl disable --now clamguard-update.timer >/dev/null 2>&1 || true
    elif [[ -f "${CG_SYSTEMD_DIR}/clamguard-update.timer" ]]; then
      if declare -F cg_pause_is_active >/dev/null 2>&1 && cg_pause_is_active "all"; then
        cg_log_info "Pausa global activa: modo '${mode}' guardado sin arrancar timer."
      else
        systemctl enable --now clamguard-update.timer >/dev/null 2>&1 || true
      fi
    fi
  fi

  cg_log_ok "Modo de auto-actualización establecido en '${mode}'."
  return 0
}

_cg_update_has_active_jobs() {
  cg_init_paths
  if declare -F cg_activity_read >/dev/null 2>&1; then
    cg_activity_read
    if [[ "${CG_ACT_STATE:-idle}" != "idle" && "${CG_ACT_STATE:-idle}" != "completed" ]]; then
      return 0
    fi
  fi

  if [[ -d "$CG_JOBS_DIR" ]]; then
    local jf jstate
    shopt -s nullglob
    for jf in "${CG_JOBS_DIR}"/*.state; do
      [[ -f "$jf" && ! -L "$jf" ]] || continue
      jstate="$(awk -F= '$1=="CG_JOB_STATE"{gsub(/"/,"",$2); print $2; exit}' "$jf" 2>/dev/null || true)"
      case "$jstate" in
        queued|preparing|scanning|scan_paused|awaiting_decision|updating|activating_realtime|self_testing|vault_op)
          shopt -u nullglob
          return 0
          ;;
      esac
    done
    shopt -u nullglob
  fi
  return 1
}

_cg_update_mem_available_kb() {
  cg_init_paths
  [[ -r "$CG_PROC_MEMINFO" ]] || return 1
  local kb=""
  kb="$(awk '$1=="MemAvailable:"{print $2; exit}' "$CG_PROC_MEMINFO" 2>/dev/null || true)"
  [[ "$kb" =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$kb"
  return 0
}

cg_update_cron_run() {
  cg_require_root "update --cron" || return 1
  cg_load_config

  local mode="${CG_AUTO_UPDATE_MODE:-notify}"
  if [[ "$mode" == "manual" ]]; then
    return 0
  fi

  if declare -F cg_pause_is_active >/dev/null 2>&1 && cg_pause_is_active "all"; then
    cg_log_info "Pausa global activa: se omite verificación periódica de actualizaciones."
    return 0
  fi

  if ! cg_update_refresh_cache --quiet; then
    return 0
  fi

  cg_update_cache_read
  if [[ "${CG_UPD_AVAILABLE:-false}" != "true" ]]; then
    return 0
  fi

  if [[ "$mode" == "notify" ]]; then
    local prev_sha=""
    [[ -r "$CG_UPDATE_NOTIFIED_FILE" ]] && IFS= read -r prev_sha < "$CG_UPDATE_NOTIFIED_FILE" || true
    prev_sha="${prev_sha%$'\r'}"
    if [[ "$prev_sha" != "$CG_UPD_REMOTE_COMMIT" ]]; then
      mkdir -p "$CG_STATE_DIR" 2>/dev/null || true
      printf '%s\n' "$CG_UPD_REMOTE_COMMIT" > "$CG_UPDATE_NOTIFIED_FILE" 2>/dev/null || true
      chmod 0644 "$CG_UPDATE_NOTIFIED_FILE" 2>/dev/null || true
      if declare -F cg_notify_send >/dev/null 2>&1; then
        cg_notify_send "normal" "info" \
          "Actualización disponible de Workstation-ClamGuard" \
          "Nueva compilación ($(cg_format_short_commit "$CG_UPD_REMOTE_COMMIT")) lista para instalar en 1 clic sin contraseña." || true
      fi
    fi
    return 0
  fi

  if [[ "$mode" == "unattended" ]]; then
    # Guardrail 1: no interrumpir análisis activos o en pausa
    if _cg_update_has_active_jobs; then
      cg_log_info "Auto-actualización pospuesta: hay tareas activas o en pausa."
      return 0
    fi

    # Guardrail 2: respetar política de batería
    if declare -F cg_detect_hardware >/dev/null 2>&1 && declare -F cg_compute_adaptive_quotas >/dev/null 2>&1; then
      cg_detect_hardware
      cg_compute_adaptive_quotas
      if [[ "${CG_EFF_ON_BATTERY_DEFER:-false}" == "true" && "${CG_HW_HAS_BATTERY:-false}" == "true" && "${CG_HW_ON_AC:-true}" == "false" ]]; then
        cg_log_info "Auto-actualización pospuesta: equipo operando en batería."
        return 0
      fi
    fi

    # Guardrail 3: proteger equipos antiguos/legados bajo presión extrema de RAM (< 256 MiB)
    local mem_avail_kb=""
    if mem_avail_kb="$(_cg_update_mem_available_kb)"; then
      if (( mem_avail_kb < 262144 )); then
        cg_log_info "Auto-actualización pospuesta: memoria libre insuficiente (${mem_avail_kb} KiB < 256 MiB)."
        return 0
      fi
    fi

    # Guardrail 4: firma SSH obligatoria
    if ! cg_resolve_allowed_signers_file >/dev/null 2>&1; then
      cg_log_warn "Auto-actualización omitida: no hay claves públicas activas en allowed_signers."
      return 0
    fi

    CG_UNATTENDED_UPDATE=1 cg_update_apply --require-signed
    return $?
  fi

  return 0
}

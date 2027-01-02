#!/usr/bin/env bash
# ==============================================================================
# Workstation-ClamGuard — Instalador Bootstrap Verificable (curl | bash)
# ADR-025 / Fase 27: Descarga HTTPS sin privilegios, verificación criptográfica
# SSH Ed25519 Fail-Closed (rc=65), soporte de canales stable/beta y elevación
# tardía con reconexión segura de TTY.
#
# Uso recomendado (estable):
#   curl -fsSL https://raw.githubusercontent.com/DonEmilioJose/Workstation-ClamGuard/main/install.sh | bash
# Uso con opciones o canal beta:
#   curl -fsSL https://raw.githubusercontent.com/DonEmilioJose/Workstation-ClamGuard/main/install.sh | bash -s -- --channel beta --profile auto --role office
# ==============================================================================
set -euo pipefail

main() {
  local default_repo_url="https://github.com/DonEmilioJose/Workstation-ClamGuard"
  local official_principal="ercasteran@gmail.com"
  local official_pubkey="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC62UFzftpHFy/kHVi2xm4R+w4IUXNpp+TwTA+9jMIHM"
  local official_fp="SHA256:0oCgy6BZDlFENxXA3WXUBJ3Bd42svFrKPJ0OtD0dfk0"

  local channel="stable"
  local allow_unsigned="false"
  local repo_url="${CG_REPO_URL:-$default_repo_url}"
  local has_yes="false"
  local -a forward_args=()

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --channel)
        channel="${2:-}"
        shift 2
        ;;
      --channel=*)
        channel="${1#--channel=}"
        shift
        ;;
      --allow-unsigned)
        allow_unsigned="true"
        shift
        ;;
      --repo-url)
        repo_url="${2:-}"
        shift 2
        ;;
      --repo-url=*)
        repo_url="${1#--repo-url=}"
        shift
        ;;
      --yes|-y)
        has_yes="true"
        forward_args+=("$1")
        shift
        ;;
      -h|--help)
        cat <<EOF
Workstation-ClamGuard — Instalador Bootstrap Verificable (SSH Ed25519)

Uso:
  curl -fsSL https://raw.githubusercontent.com/DonEmilioJose/Workstation-ClamGuard/main/install.sh | bash
  curl -fsSL https://raw.githubusercontent.com/DonEmilioJose/Workstation-ClamGuard/main/install.sh | bash -s -- [OPCIONES]

Opciones del bootstrap:
  --channel <stable|beta>   Canal de descarga oficial (default: stable)
  --allow-unsigned          Permite instalar sin verificación criptográfica SSH (no recomendado)
  --repo-url <URL>          Repositorio origen HTTPS (default: ${default_repo_url})
  -h, --help                Muestra esta ayuda

Cualquier otra opción (--profile, --role, --yes, --clamtk-coexist, --reset-defaults, etc.)
se reenvía directamente a 'clamguard install'.

Llave pública oficial integrada:
  ${official_principal} (${official_fp})
EOF
        return 0
        ;;
      *)
        forward_args+=("$1")
        shift
        ;;
    esac
  done

  if [[ "$channel" != "stable" && "$channel" != "beta" ]]; then
    printf '[ERROR] Canal inválido: %s (usa stable o beta).\n' "$channel" >&2
    return 1
  fi

  local repo_slug="DonEmilioJose/Workstation-ClamGuard"
  if [[ "$repo_url" =~ github\.com[:/]([^/]+/[^/.]+)(\.git)?$ ]]; then
    repo_slug="${BASH_REMATCH[1]}"
  fi

  local tty_dev="${CG_BOOTSTRAP_TTY_FILE:-/dev/tty}"
  local has_tty="false"
  if [[ -n "${CG_BOOTSTRAP_TTY_FILE:-}" ]]; then
    [[ -r "$tty_dev" ]] && has_tty="true"
  else
    [[ -c "$tty_dev" && -r "$tty_dev" && -w "$tty_dev" ]] && has_tty="true"
  fi

  _bs_log()  { printf '[ClamGuard-Install] %s\n' "$*"; }
  _bs_warn() { printf '[ClamGuard-Install][WARN] %s\n' "$*" >&2; }
  _bs_err()  { printf '[ClamGuard-Install][ERROR] %s\n' "$*" >&2; }

  _bs_run_priv() {
    if [[ -n "${CG_BOOTSTRAP_SUDO_CMD:-}" ]]; then
      "${CG_BOOTSTRAP_SUDO_CMD}" "$@"
    elif [[ "${CG_ALLOW_NONROOT_SANDBOX:-0}" == "1" || "${EUID:-$(id -u)}" -eq 0 ]]; then
      "$@"
    else
      sudo "$@"
    fi
  }

  _bs_fetch() {
    local url="$1" dest="$2"
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL --connect-timeout 6 --max-time 60 -o "$dest" "$url"
    elif command -v wget >/dev/null 2>&1; then
      wget -q --timeout=60 -O "$dest" "$url"
    else
      _bs_err "Se requiere 'curl' o 'wget' para descargar el paquete oficial."
      return 1
    fi
  }

  _bs_check_tar_safe() {
    local tgz="$1"
    local entry
    while IFS= read -r entry; do
      [[ -z "$entry" ]] && continue
      if [[ "$entry" == /* || "$entry" == *".."* ]]; then
        _bs_err "Ruta insegura detectada dentro del archivo tar: ${entry}"
        return 65
      fi
    done < <(tar -tzf "$tgz" 2>/dev/null)
  }

  _bs_parse_kv() {
    local file="$1" key="$2"
    awk -F'=' -v k="$key" '
      $1 == k {
        v = substr($0, length(k) + 2)
        gsub(/^["'\'']|["'\'']$/, "", v)
        print v
        exit
      }
    ' "$file" 2>/dev/null || true
  }

  _bs_verify_ssh_sig() {
    local payload="$1" sig="$2" ns="$3" signers="$4"
    local principal=""
    while IFS= read -r line; do
      [[ -z "$line" || "$line" == \#* ]] && continue
      principal="${line%%[[:space:]]*}"
      [[ -z "$principal" ]] && continue
      if ssh-keygen -Y verify -f "$signers" -I "$principal" -n "$ns" -s "$sig" < "$payload" >/dev/null 2>&1; then
        return 0
      fi
    done < "$signers"
    return 65
  }

  # 1. Validar disponibilidad de ssh-keygen (Fail-Closed rc=65 si falta)
  if [[ "$allow_unsigned" != "true" ]] && ! command -v ssh-keygen >/dev/null 2>&1; then
    _bs_warn "No se encontró 'ssh-keygen' (paquete 'openssh-client'), necesario para verificar la firma oficial SSH Ed25519 (${official_fp})."
    local install_ssh="no"
    if [[ "$has_yes" == "true" ]]; then
      install_ssh="yes"
    elif [[ "$has_tty" == "true" ]]; then
      local ans=""
      printf '¿Deseas instalar openssh-client mediante apt-get para verificar la firma oficial? [S/n]: ' > "$tty_dev" 2>/dev/null || true
      IFS= read -r ans < "$tty_dev" || ans="n"
      case "${ans,,}" in
        ""|s|si|sí|y|yes) install_ssh="yes" ;;
        *) install_ssh="no" ;;
      esac
    fi

    if [[ "$install_ssh" == "yes" ]]; then
      local apt_cmd="${CG_BOOTSTRAP_APT_CMD:-apt-get}"
      _bs_log "Instalando openssh-client para verificación criptográfica..."
      if ! _bs_run_priv "$apt_cmd" update -qq || ! _bs_run_priv "$apt_cmd" install -y -qq openssh-client; then
        _bs_err "No se pudo instalar openssh-client. Abortando en modo fail-closed (rc=65)."
        return 65
      fi
    fi

    if ! command -v ssh-keygen >/dev/null 2>&1; then
      _bs_err "Verificación criptográfica imposible sin 'ssh-keygen'. Abortando en modo fail-closed (rc=65). Usa --allow-unsigned solo si aceptas instalar sin firma."
      return 65
    fi
  fi

  local workdir
  workdir="$(mktemp -d "${TMPDIR:-/tmp}/clamguard-bootstrap.XXXXXX")"
  trap 'rm -rf "${workdir:-}"' EXIT

  local signers_file="${workdir}/allowed_signers"
  if [[ -n "${CG_BOOTSTRAP_SIGNERS_FILE:-}" && -r "${CG_BOOTSTRAP_SIGNERS_FILE}" ]]; then
    cp "${CG_BOOTSTRAP_SIGNERS_FILE}" "$signers_file"
  else
    cat > "$signers_file" <<EOF
${official_principal} namespaces="clamguard-release@workstation-clamguard,clamguard-tree@workstation-clamguard" ${official_pubkey}
EOF
  fi
  chmod 0600 "$signers_file"

  local branch="main"
  [[ "$channel" == "beta" ]] && branch="beta"

  local rel_base="${CG_RELEASE_BASE_URL:-${repo_url%/}/releases/latest/download}"
  local tree_raw_base="${CG_TREE_RAW_BASE_URL:-https://raw.githubusercontent.com/${repo_slug}/${branch}}"
  local tree_archive_url="${CG_TREE_ARCHIVE_URL:-${repo_url%/}/archive/refs/heads/${branch}.tar.gz}"

  local rel_info_file="${workdir}/release.info"
  local tree_info_file="${workdir}/tree.info"
  local rel_ok="false" tree_ok="false"
  local rel_date="" tree_date=""

  _bs_log "Consultando canal oficial '${channel}' (sin privilegios de administrador)..."

  if [[ "$channel" == "stable" ]]; then
    if [[ -n "${CG_RELEASE_BASE_URL:-}" || -z "${CG_TREE_RAW_BASE_URL:-}" ]]; then
      if _bs_fetch "${rel_base%/}/RELEASE_INFO" "$rel_info_file" 2>/dev/null; then
        rel_date="$(_bs_parse_kv "$rel_info_file" "CG_REL_DATE_ISO")"
        [[ -n "$(_bs_parse_kv "$rel_info_file" "CG_REL_TARBALL")" ]] && rel_ok="true"
      fi
    fi
  fi

  if [[ "$channel" == "beta" || -n "${CG_TREE_RAW_BASE_URL:-}" || -z "${CG_RELEASE_BASE_URL:-}" ]]; then
    if _bs_fetch "${tree_raw_base%/}/etc/RELEASE_INFO" "$tree_info_file" 2>/dev/null; then
      tree_date="$(_bs_parse_kv "$tree_info_file" "CG_REL_DATE_ISO")"
      [[ -n "$(_bs_parse_kv "$tree_info_file" "CG_REL_COMMIT")" ]] && tree_ok="true"
    fi
  fi

  local chosen_source=""
  if [[ "$rel_ok" == "true" && "$tree_ok" == "true" ]]; then
    if [[ -n "$tree_date" && ( -z "$rel_date" || "$tree_date" > "$rel_date" ) ]]; then
      chosen_source="tree"
    else
      chosen_source="release"
    fi
  elif [[ "$rel_ok" == "true" ]]; then
    chosen_source="release"
  elif [[ "$tree_ok" == "true" ]]; then
    chosen_source="tree"
  else
    _bs_err "No se pudo consultar el canal '${channel}' desde el repositorio oficial (${repo_url})."
    return 1
  fi

  local extract_dir="${workdir}/src"
  mkdir -p "$extract_dir"
  local repo_dir=""

  if [[ "$chosen_source" == "release" ]]; then
    local tarball_name rel_ver
    tarball_name="$(_bs_parse_kv "$rel_info_file" "CG_REL_TARBALL")"
    rel_ver="$(_bs_parse_kv "$rel_info_file" "CG_REL_VERSION")"
    _bs_log "Descargando paquete oficial Release v${rel_ver:-?} (${tarball_name})..."

    local tgz_path="${workdir}/${tarball_name}"
    local sums_path="${workdir}/SHA256SUMS"
    local sig_path="${workdir}/SHA256SUMS.sshsig"

    _bs_fetch "${rel_base%/}/${tarball_name}" "$tgz_path" || { _bs_err "Error descargando ${tarball_name}."; return 1; }
    _bs_fetch "${rel_base%/}/SHA256SUMS" "$sums_path" || { _bs_err "Error descargando SHA256SUMS."; return 65; }

    if [[ "$allow_unsigned" != "true" ]]; then
      _bs_fetch "${rel_base%/}/SHA256SUMS.sshsig" "$sig_path" || { _bs_err "Falta firma SHA256SUMS.sshsig (fail-closed rc=65)."; return 65; }
      if ! _bs_verify_ssh_sig "$sums_path" "$sig_path" "clamguard-release@workstation-clamguard" "$signers_file"; then
        _bs_err "Firma criptográfica SSH Ed25519 INVÁLIDA en SHA256SUMS.sshsig (rc=65)."
        return 65
      fi
      _bs_log "Firma criptográfica SSH Ed25519 verificada correctamente (Release)."
    else
      _bs_warn "Omitiendo verificación de firma por solicitud explícita (--allow-unsigned)."
    fi

    local expected_sha actual_sha
    expected_sha="$(awk -v f="$tarball_name" '$2 == f || $2 == ("*" f) { print $1; exit }' "$sums_path")"
    actual_sha="$(sha256sum "$tgz_path" | awk '{print $1}')"
    if [[ -z "$expected_sha" || "$expected_sha" != "$actual_sha" ]]; then
      _bs_err "Integridad SHA-256 inválida para ${tarball_name} (rc=65)."
      return 65
    fi

    _bs_check_tar_safe "$tgz_path" || return 65
    tar -xzf "$tgz_path" -C "$extract_dir"
  else
    local tree_ver
    tree_ver="$(_bs_parse_kv "$tree_info_file" "CG_REL_VERSION")"
    _bs_log "Descargando árbol firmado de rama '${branch}' (v${tree_ver:-?})..."
    local tgz_path="${workdir}/tree-${branch}.tar.gz"
    _bs_fetch "$tree_archive_url" "$tgz_path" || { _bs_err "Error descargando ${tree_archive_url}."; return 1; }
    _bs_check_tar_safe "$tgz_path" || return 65
    tar -xzf "$tgz_path" -C "$extract_dir"
  fi

  # Localizar raíz del árbol extraído (tarball directo o con subdirectorio único)
  if [[ -x "${extract_dir}/bin/clamguard" ]]; then
    repo_dir="$extract_dir"
  else
    local first_sub
    first_sub="$(find "$extract_dir" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
    if [[ -n "$first_sub" && -f "${first_sub}/bin/clamguard" ]]; then
      repo_dir="$first_sub"
    fi
  fi

  if [[ -z "$repo_dir" || ! -f "${repo_dir}/bin/clamguard" ]]; then
    _bs_err "El paquete descargado no contiene un árbol válido de Workstation-ClamGuard."
    return 65
  fi

  if [[ "$chosen_source" == "tree" && "$allow_unsigned" != "true" ]]; then
    local manifest_file="${repo_dir}/etc/MANIFEST.sha256"
    local manifest_sig="${repo_dir}/etc/MANIFEST.sha256.sshsig"
    if [[ ! -f "$manifest_file" || ! -f "$manifest_sig" ]]; then
      _bs_err "El árbol de rama '${branch}' no contiene etc/MANIFEST.sha256 firmado (rc=65)."
      return 65
    fi
    if ! _bs_verify_ssh_sig "$manifest_file" "$manifest_sig" "clamguard-tree@workstation-clamguard" "$signers_file"; then
      _bs_err "Firma criptográfica SSH Ed25519 INVÁLIDA en etc/MANIFEST.sha256.sshsig (rc=65)."
      return 65
    fi
    if ! (cd "$repo_dir" && sha256sum -c etc/MANIFEST.sha256 >/dev/null 2>&1); then
      _bs_err "Integridad de archivos alterada frente a etc/MANIFEST.sha256 (rc=65)."
      return 65
    fi
    _bs_log "Firma criptográfica SSH Ed25519 e integridad completa del árbol verificadas (rama ${branch})."
  fi

  chmod +x "${repo_dir}/bin/clamguard" 2>/dev/null || true

  # 2. Preparar elevación tardía y reconexión de TTY para prompts interactivos
  local -a install_cmd=("${repo_dir}/bin/clamguard" "install")
  if [[ ${#forward_args[@]} -gt 0 ]]; then
    install_cmd+=("${forward_args[@]}")
  fi

  local use_tty_redir="false"
  if [[ "$has_yes" != "true" ]]; then
    if [[ "$has_tty" == "true" ]]; then
      use_tty_redir="true"
    else
      _bs_log "Entorno no interactivo detectado: aplicando --yes automáticamente."
      install_cmd+=("--yes")
    fi
  fi

  _bs_log "Iniciando instalación de Workstation-ClamGuard..."
  if [[ "$use_tty_redir" == "true" ]]; then
    _bs_run_priv "${install_cmd[@]}" < "$tty_dev"
  else
    _bs_run_priv "${install_cmd[@]}"
  fi

  # Si el usuario solicitó explícitamente el canal beta, persistirlo en la configuración
  if [[ "$channel" == "beta" ]]; then
    _bs_log "Configurando canal de actualizaciones en 'beta'..."
    _bs_run_priv "${repo_dir}/bin/clamguard" update --channel beta
  fi

  _bs_log "Instalación completada correctamente (canal: ${channel})."
}

main "$@"

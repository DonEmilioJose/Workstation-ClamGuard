#!/usr/bin/env bash
# ==============================================================================
# lib/paths_exclusions.sh — Rutas Real-Time/Programadas, Exclusiones Persistentes
# Multialcance, Guardrails Zero-Trust, Verificador y Sync Reversible clamd.conf
# ADR-008: 100% Bash nativo (Zero-Dependencies) con soporte CG_ROOT_PREFIX
# ==============================================================================

[[ -n "${_CG_PATHS_EXCLUSIONS_LOADED:-}" ]] && return 0
readonly _CG_PATHS_EXCLUSIONS_LOADED=1

if [[ -z "${_CG_CORE_LOADED:-}" ]]; then
  # shellcheck source=lib/core.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/core.sh"
fi

readonly CG_EXCLUSIONS_HEADER=$'RULE_ID\tENABLED\tKIND\tSCOPE\tPATTERN\tCREATED_ISO\tLABEL'
readonly CG_CLAMD_BEGIN_MARKER="# BEGIN CLAMGUARD MANAGED BLOCK"
readonly CG_CLAMD_END_MARKER="# END CLAMGUARD MANAGED BLOCK"
readonly CG_CLAMD_ORIG_PREFIX="# [CG-ORIG] "

# ------------------------------------------------------------------------------
# Helpers de normalización lógica <-> física (soporte universal CG_ROOT_PREFIX)
# ------------------------------------------------------------------------------
_cg_paths_to_logical() {
  local raw="${1:-}"
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"

  if [[ -n "$prefix" && "$raw" == "${prefix}"/* ]]; then
    raw="${raw#"$prefix"}"
  elif [[ -n "$prefix" && "$raw" == "$prefix" ]]; then
    raw="/"
  fi

  # Colapsar barras duplicadas y quitar barra final salvo raíz '/'
  while [[ "$raw" == *"//"* ]]; do
    raw="${raw//\/\//\/}"
  done
  if [[ "$raw" != "/" ]]; then
    raw="${raw%/}"
  fi
  printf '%s\n' "$raw"
}

_cg_paths_to_physical() {
  local logical="$1"
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"
  if [[ -n "$prefix" && "$logical" != "${prefix}"* ]]; then
    printf '%s%s\n' "$prefix" "$logical"
  else
    printf '%s\n' "$logical"
  fi
}

_cg_paths_has_ctrl_chars() {
  local s="${1:-}"
  [[ "$s" == *$'\n'* || "$s" == *$'\r'* || "$s" == *$'\t'* || "$(cg_strip_bidi "$s")" != "$s" ]]
}

# ------------------------------------------------------------------------------
# Guardrails Zero-Trust (ADR-008 D30 + ADR-017 / HotFix 20)
# ------------------------------------------------------------------------------
cg_paths_validate_watch_dir() {
  local raw="${1:-}"
  if [[ -z "$raw" ]] || _cg_paths_has_ctrl_chars "$raw"; then
    cg_log_error "Ruta de vigilancia inválida (vacía o con caracteres de control/Bidi)."
    return 1
  fi
  if [[ "$raw" == *"/../"* || "$raw" == *"/.." || "$raw" == "../"* || "$raw" == ".." ]]; then
    cg_log_error "Ruta de vigilancia rechazada por traversal '..': '${raw}'"
    return 1
  fi

  local logical
  logical="$(_cg_paths_to_logical "$raw")"
  if [[ "$logical" != /* ]]; then
    cg_log_error "La ruta de vigilancia debe ser absoluta (comenzar con '/'): '${raw}'"
    return 1
  fi

  # Permitir explícitamente /run/media y subárboles (montajes udisks2)
  if [[ "$logical" == "/run/media" || "$logical" == /run/media/* ]]; then
    return 0
  fi

  case "$logical" in
    /|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*|/etc|/etc/*|/usr|/usr/*|/bin|/bin/*|/sbin|/sbin/*|/lib|/lib/*|/lib32|/lib32/*|/lib64|/lib64/*|/libx32|/libx32/*|/boot|/boot/*|/root|/root/*|/var/spool/cron|/var/spool/cron/*|/var/tmp/clamguard|/var/tmp/clamguard/*|/var/quarantine|/var/quarantine/*|/var/lib/clamav|/var/lib/clamav/*|/var/lib/clamguard|/var/lib/clamguard/*)
      cg_log_error "Guardrail Zero-Trust: ruta bloqueada para vigilancia ('${logical}')."
      return 1
      ;;
  esac

  local phys
  phys="$(_cg_paths_to_physical "$logical")"
  if [[ -e "$phys" || -L "$phys" ]]; then
    if cg_path_has_symlink_ancestor "$phys"; then
      cg_log_error "Guardrail Zero-Trust: ruta de vigilancia con enlace simbólico rechazada ('${logical}')."
      return 1
    fi
  fi
  if cg_is_network_mount_path "$phys" || cg_is_network_mount_path "$logical"; then
    cg_log_error "Guardrail Zero-Trust: montajes de red no soportados para vigilancia On-Access ('${logical}')."
    return 1
  fi
  return 0
}

cg_exclusions_validate_pattern() {
  local raw="${1:-}"
  CG_VALIDATED_EXCL_KIND=""
  CG_VALIDATED_EXCL_PATTERN=""

  if [[ -z "$raw" ]] || _cg_paths_has_ctrl_chars "$raw"; then
    cg_log_error "Patrón de exclusión inválido (vacío o con caracteres de control)."
    return 1
  fi
  if [[ "$raw" == *"/../"* || "$raw" == *"/.." || "$raw" == "../"* || "$raw" == ".." ]]; then
    cg_log_error "Patrón de exclusión rechazado por traversal '..': '${raw}'"
    return 1
  fi

  if [[ "$raw" == *"*"* || "$raw" == *"?"* || "$raw" == *"["* ]]; then
    local pat="$raw"
    local prefix="${CG_ROOT_PREFIX:-}"
    prefix="${prefix%/}"
    if [[ -n "$prefix" && "$pat" == "${prefix}"/* ]]; then
      pat="${pat#"$prefix"}"
    fi
    case "$pat" in
      "*"|"**"|"/*"|"/home/*"|"/tmp/*"|"/var/*"|"/media/*"|"/run/media/*"|"/etc/*"|"/usr/*")
        cg_log_error "Guardrail Zero-Trust: comodín demasiado amplio que cegaría raíces críticas ('${pat}')."
        return 1
        ;;
    esac
    CG_VALIDATED_EXCL_KIND="glob"
    CG_VALIDATED_EXCL_PATTERN="$pat"
    return 0
  fi

  local logical
  logical="$(_cg_paths_to_logical "$raw")"
  if [[ "$logical" != /* ]]; then
    cg_log_error "Una exclusión exacta sin comodines debe ser ruta absoluta ('/...') o usar comodín (ej. '*.iso'): '${raw}'"
    return 1
  fi

  case "$logical" in
    /|/home|/tmp|/var|/var/tmp|/media|/run|/run/media|/etc|/usr|/bin|/sbin|/root)
      cg_log_error "Guardrail Zero-Trust: prohibido excluir raíz crítica completa ('${logical}')."
      return 1
      ;;
  esac

  CG_VALIDATED_EXCL_KIND="path"
  CG_VALIDATED_EXCL_PATTERN="$logical"
  return 0
}

cg_exclusions_validate_scope() {
  case "${1:-}" in
    all|realtime|scheduled|usb) return 0 ;;
    *)
      cg_log_error "Alcance de exclusión inválido: '${1:-}'. Usa: all | realtime | scheduled | usb"
      return 1
      ;;
  esac
}

cg_exclusions_validate_rule_id() {
  [[ "${1:-}" =~ ^EX-[0-9]{14}-[a-f0-9]{6}$ ]]
}

# ------------------------------------------------------------------------------
# Descubrimiento XDG Descargas/Downloads multi-usuario (ADR-008 D27 + ADR-017)
# ------------------------------------------------------------------------------
cg_paths_discover_xdg_downloads() {
  cg_init_paths
  local prefix="${CG_ROOT_PREFIX:-}"
  prefix="${prefix%/}"
  local home_root="${prefix}/home"

  [[ -d "$home_root" ]] || return 0

  local uhome uname udirs line raw_dl logical_dl phys_dl canon_phys canon_logical item
  shopt -s nullglob
  for uhome in "${home_root}"/*; do
    [[ -d "$uhome" && ! -L "$uhome" ]] || continue
    uname="$(basename "$uhome")"
    local -a user_dls=()
    logical_dl=""

    udirs="${uhome}/.config/user-dirs.dirs"
    if [[ -d "${uhome}/.config" && ! -L "${uhome}/.config" && -f "$udirs" && ! -L "$udirs" && -r "$udirs" ]]; then
      while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        [[ "$line" == XDG_DOWNLOAD_DIR=* ]] || continue
        raw_dl="${line#XDG_DOWNLOAD_DIR=}"
        if [[ "$raw_dl" == \"*\" && ${#raw_dl} -ge 2 ]]; then
          raw_dl="${raw_dl:1:${#raw_dl}-2}"
        fi
        if [[ -z "$raw_dl" || "$raw_dl" == *".."* ]] || _cg_paths_has_ctrl_chars "$raw_dl"; then
          break
        fi
        raw_dl="${raw_dl//\$\{HOME\}/\/home\/${uname}}"
        raw_dl="${raw_dl//\$HOME/\/home\/${uname}}"
        logical_dl="$(_cg_paths_to_logical "$raw_dl")"
        if [[ "$logical_dl" == "/home/${uname}/"* && "$logical_dl" != "/home/${uname}" ]]; then
          phys_dl="$(_cg_paths_to_physical "$logical_dl")"
          if [[ -d "$phys_dl" && ! -L "$phys_dl" ]] && ! cg_path_has_symlink_ancestor "$phys_dl"; then
            canon_phys="$(cd -- "$phys_dl" 2>/dev/null && pwd -P || true)"
            canon_logical="$(_cg_paths_to_logical "$canon_phys")"
            if [[ -n "$canon_phys" && "$canon_logical" == "$logical_dl" && "$canon_logical" == "/home/${uname}/"* ]]; then
              _cg_paths_append_unique user_dls "$logical_dl"
            fi
          fi
        fi
        break
      done < "$udirs"
    fi

    # Anti-señuelo (ADR-017 / HotFix 20): incluir siempre ~/Descargas y ~/Downloads reales si existen
    if [[ -d "${uhome}/Descargas" && ! -L "${uhome}/Descargas" ]]; then
      _cg_paths_append_unique user_dls "/home/${uname}/Descargas"
    fi
    if [[ -d "${uhome}/Downloads" && ! -L "${uhome}/Downloads" ]]; then
      _cg_paths_append_unique user_dls "/home/${uname}/Downloads"
    fi

    for item in "${user_dls[@]}"; do
      printf '%s\n' "$item"
    done
  done
  shopt -u nullglob
}

# ------------------------------------------------------------------------------
# Resolución de listas de rutas Real-Time y Escaneos Programados
# ------------------------------------------------------------------------------
_cg_paths_append_unique() {
  local arr_name="$1"
  local val="$2"
  [[ -n "$val" ]] || return 0
  local -n _arr_ref="$arr_name"
  local existing
  for existing in "${_arr_ref[@]}"; do
    [[ "$existing" == "$val" ]] && return 0
  done
  _arr_ref+=("$val")
}

cg_paths_resolve_realtime_dirs() {
  cg_load_config
  local preset="${CG_REALTIME_PRESET:-ingress}"
  local -a result=()
  local d phys

  case "$preset" in
    ingress)
      while IFS= read -r d; do
        [[ -n "$d" ]] && _cg_paths_append_unique result "$d"
      done < <(cg_paths_discover_xdg_downloads)
      for d in /tmp /var/tmp /media /run/media; do
        phys="$(_cg_paths_to_physical "$d")"
        [[ -d "$phys" ]] && _cg_paths_append_unique result "$d"
      done
      ;;
    full)
      for d in /home /tmp /media /run/media; do
        phys="$(_cg_paths_to_physical "$d")"
        [[ -d "$phys" ]] && _cg_paths_append_unique result "$d"
      done
      ;;
    custom)
      ;;
    *)
      preset="ingress"
      ;;
  esac

  if [[ -n "${CG_REALTIME_CUSTOM_DIRS:-}" ]]; then
    local -a custom_arr=()
    IFS='|' read -r -a custom_arr <<< "$CG_REALTIME_CUSTOM_DIRS"
    for d in "${custom_arr[@]}"; do
      [[ -n "$d" ]] || continue
      d="$(_cg_paths_to_logical "$d")"
      _cg_paths_append_unique result "$d"
    done
  fi

  local item
  for item in "${result[@]}"; do
    printf '%s\n' "$item"
  done
}

cg_paths_resolve_scheduled_dirs() {
  cg_load_config
  local raw="${CG_SCAN_TARGETS:-/home /tmp}"
  local -a result=()
  local d

  if [[ "$raw" == *"|"* ]]; then
    local -a parts=()
    IFS='|' read -r -a parts <<< "$raw"
    for d in "${parts[@]}"; do
      [[ -n "$d" ]] || continue
      d="$(_cg_paths_to_logical "$d")"
      _cg_paths_append_unique result "$d"
    done
  else
    for d in $raw; do
      [[ -n "$d" ]] || continue
      d="$(_cg_paths_to_logical "$d")"
      _cg_paths_append_unique result "$d"
    done
  fi

  local item
  for item in "${result[@]}"; do
    printf '%s\n' "$item"
  done
}

# ------------------------------------------------------------------------------
# Tabla Persistente de Exclusiones (/etc/clamguard/exclusions.tsv)
# ------------------------------------------------------------------------------
cg_exclusions_init() {
  cg_init_paths
  mkdir -p "$CG_ETC_DIR" "$CG_LOCK_DIR"
  if [[ ! -f "$CG_EXCLUSIONS_FILE" ]]; then
    printf '%s\n' "$CG_EXCLUSIONS_HEADER" > "$CG_EXCLUSIONS_FILE"
    chmod 0644 "$CG_EXCLUSIONS_FILE"
  fi
}

cg_exclusions_count_enabled() {
  cg_init_paths
  if [[ ! -r "$CG_EXCLUSIONS_FILE" ]]; then
    printf '0\n'
    return 0
  fi
  awk -F'\t' 'NR > 1 && $2 == "true" { c++ } END { printf "%d\n", c+0 }' "$CG_EXCLUSIONS_FILE"
}

_cg_path_matches_rule() {
  local candidate="$1"
  local kind="$2"
  local pat="$3"

  if [[ "$kind" == "path" ]]; then
    [[ "$candidate" == "$pat" || "$candidate" == "${pat}/"* ]]
  else
    # shellcheck disable=SC2053
    [[ "$candidate" == $pat ]]
  fi
}

cg_exclusions_has_downloads_warning() {
  cg_init_paths
  [[ -r "$CG_EXCLUSIONS_FILE" ]] || return 1

  local -a dl_dirs=()
  local d
  while IFS= read -r d; do
    [[ -n "$d" ]] && dl_dirs+=("$d")
  done < <(cg_paths_discover_xdg_downloads)

  if (( ${#dl_dirs[@]} == 0 )); then
    dl_dirs=("/home/user/Descargas" "/home/user/Downloads")
  fi

  local line_no=0 rid enabled kind scope pat ts lbl
  while IFS=$'\t' read -r rid enabled kind scope pat ts lbl; do
    line_no=$((line_no + 1))
    [[ "$line_no" -eq 1 || -z "$rid" ]] && continue
    [[ "$enabled" == "true" ]] || continue
    case "$scope" in
      all|realtime|scheduled) ;;
      *) continue ;;
    esac
    for d in "${dl_dirs[@]}"; do
      if _cg_path_matches_rule "$d" "$kind" "$pat" || _cg_path_matches_rule "${d}/archivo.bin" "$kind" "$pat"; then
        return 0
      fi
    done
  done < "$CG_EXCLUSIONS_FILE"
  return 1
}

cg_exclusions_add() {
  local print_id="false"
  local scope="all"
  local label="Personalizada"
  local pattern=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --print-id) print_id="true" ;;
      --scope)
        shift
        scope="${1:-all}"
        ;;
      --scope=*)
        scope="${1#*=}"
        ;;
      --label)
        shift
        label="${1:-Personalizada}"
        ;;
      --label=*)
        label="${1#*=}"
        ;;
      *)
        if [[ -z "$pattern" ]]; then
          pattern="$1"
        else
          cg_log_error "Argumento inesperado en exclusions add: '$1'"
          return 1
        fi
        ;;
    esac
    shift
  done

  cg_require_root "exclusions add" || return 1
  cg_exclusions_validate_scope "$scope" || return 1
  cg_exclusions_validate_pattern "$pattern" || return 1

  local kind="$CG_VALIDATED_EXCL_KIND"
  local norm_pat="$CG_VALIDATED_EXCL_PATTERN"
  label="$(printf '%s' "$label" | tr '\t\r\n' '   ')"
  [[ -n "$label" ]] || label="Personalizada"

  cg_exclusions_init
  local lock_file="${CG_LOCK_DIR}/clamguard-exclusions.lock"
  local ts_iso rand_hex rid
  ts_iso="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  rand_hex="$(head -c 3 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  rid="EX-$(date -u '+%Y%m%d%H%M%S')-${rand_hex}"

  local rc=0
  (
    flock -x -w 10 9 || exit 1
    if awk -F'\t' -v s="$scope" -v p="$norm_pat" 'NR > 1 && $4 == s && $5 == p { f=1; exit } END { exit (f ? 0 : 1) }' "$CG_EXCLUSIONS_FILE"; then
      exit 2
    fi
    printf '%s\ttrue\t%s\t%s\t%s\t%s\t%s\n' \
      "$rid" "$kind" "$scope" "$norm_pat" "$ts_iso" "$label" >> "$CG_EXCLUSIONS_FILE"
    chmod 0644 "$CG_EXCLUSIONS_FILE"
  ) 9>"$lock_file" || rc=$?

  if (( rc == 2 )); then
    cg_log_warn "Ya existe una exclusión idéntica para scope='${scope}' y patrón='${norm_pat}'."
    return 0
  elif (( rc != 0 )); then
    cg_log_error "No se pudo registrar la exclusión en ${CG_EXCLUSIONS_FILE}."
    return 1
  fi

  # Aviso si excluye una carpeta Descargas/Downloads de usuario
  local d
  while IFS= read -r d; do
    [[ -n "$d" ]] || continue
    if _cg_path_matches_rule "$d" "$kind" "$norm_pat" || _cg_path_matches_rule "${d}/test.bin" "$kind" "$norm_pat"; then
      cg_log_warn "Advertencia: la regla '${rid}' excluye la carpeta de descargas '${d}'."
      break
    fi
  done < <(cg_paths_discover_xdg_downloads)

  cg_realtime_sync_clamd_config

  if [[ "$print_id" == "true" ]]; then
    printf '%s\n' "$rid"
  else
    cg_log_ok "Exclusión añadida: ${rid} (scope=${scope}, kind=${kind}, pattern=${norm_pat})"
  fi
}

cg_exclusions_remove() {
  local target_id="${1:-}"
  cg_require_root "exclusions remove" || return 1
  if ! cg_exclusions_validate_rule_id "$target_id"; then
    cg_log_error "RULE_ID inválido: '${target_id}'"
    return 1
  fi

  cg_exclusions_init
  local lock_file="${CG_LOCK_DIR}/clamguard-exclusions.lock"
  local rc=0
  (
    flock -x -w 10 9 || exit 1
    if ! awk -F'\t' -v id="$target_id" 'NR > 1 && $1 == id { f=1; exit } END { exit (f ? 0 : 1) }' "$CG_EXCLUSIONS_FILE"; then
      exit 2
    fi
    local tmp_f
    tmp_f="$(mktemp "${CG_ETC_DIR}/.excl.XXXXXX")"
    awk -F'\t' -v id="$target_id" 'NR == 1 || $1 != id { print }' "$CG_EXCLUSIONS_FILE" > "$tmp_f"
    chmod 0644 "$tmp_f"
    mv -f "$tmp_f" "$CG_EXCLUSIONS_FILE"
  ) 9>"$lock_file" || rc=$?

  if (( rc == 2 )); then
    cg_log_error "Regla de exclusión no encontrada: '${target_id}'"
    return 1
  elif (( rc != 0 )); then
    return 1
  fi

  cg_realtime_sync_clamd_config
  cg_log_ok "Exclusión eliminada: ${target_id}"
}

cg_exclusions_toggle() {
  local target_id="${1:-}"
  local new_state="${2:-}"
  cg_require_root "exclusions toggle" || return 1
  if ! cg_exclusions_validate_rule_id "$target_id"; then
    cg_log_error "RULE_ID inválido: '${target_id}'"
    return 1
  fi
  case "$new_state" in
    true|false) ;;
    *)
      cg_log_error "Estado inválido: '${new_state}'. Usa true | false."
      return 1
      ;;
  esac

  cg_exclusions_init
  local lock_file="${CG_LOCK_DIR}/clamguard-exclusions.lock"
  local rc=0
  (
    flock -x -w 10 9 || exit 1
    if ! awk -F'\t' -v id="$target_id" 'NR > 1 && $1 == id { f=1; exit } END { exit (f ? 0 : 1) }' "$CG_EXCLUSIONS_FILE"; then
      exit 2
    fi
    local tmp_f
    tmp_f="$(mktemp "${CG_ETC_DIR}/.excl.XXXXXX")"
    awk -F'\t' -v OFS='\t' -v id="$target_id" -v st="$new_state" '
      NR == 1 { print; next }
      $1 == id { $2 = st }
      { print }
    ' "$CG_EXCLUSIONS_FILE" > "$tmp_f"
    chmod 0644 "$tmp_f"
    mv -f "$tmp_f" "$CG_EXCLUSIONS_FILE"
  ) 9>"$lock_file" || rc=$?

  if (( rc == 2 )); then
    cg_log_error "Regla de exclusión no encontrada: '${target_id}'"
    return 1
  elif (( rc != 0 )); then
    return 1
  fi

  cg_realtime_sync_clamd_config
  cg_log_ok "Exclusión ${target_id} actualizada a ENABLED=${new_state}."
}

cg_exclusions_list() {
  local as_json="false"
  [[ "${1:-}" == "--json" ]] && as_json="true"
  cg_init_paths

  if [[ "$as_json" == "true" ]]; then
    printf '[\n'
    local first="true" line_no=0 rid enabled kind scope pat ts lbl
    if [[ -r "$CG_EXCLUSIONS_FILE" ]]; then
      while IFS=$'\t' read -r rid enabled kind scope pat ts lbl; do
        line_no=$((line_no + 1))
        [[ "$line_no" -eq 1 || -z "$rid" ]] && continue
        [[ "$first" == "true" ]] && first="false" || printf ',\n'
        printf '  {"rule_id": "%s", "enabled": %s, "kind": "%s", "scope": "%s", "pattern": "%s", "created_iso": "%s", "label": "%s"}' \
          "$(cg_json_escape "$rid")" \
          "$( [[ "$enabled" == "true" ]] && echo true || echo false )" \
          "$(cg_json_escape "$kind")" \
          "$(cg_json_escape "$scope")" \
          "$(cg_json_escape "$pat")" \
          "$(cg_json_escape "$ts")" \
          "$(cg_json_escape "$lbl")"
      done < "$CG_EXCLUSIONS_FILE"
    fi
    printf '\n]\n'
    return 0
  fi

  if [[ ! -r "$CG_EXCLUSIONS_FILE" ]] || (( $(wc -l < "$CG_EXCLUSIONS_FILE") <= 1 )); then
    cg_log_info "Sin exclusiones personalizadas registradas (${CG_EXCLUSIONS_FILE})."
    return 0
  fi

  printf '%-25s %-8s %-6s %-10s %-34s %s\n' "RULE_ID" "ENABLED" "KIND" "SCOPE" "PATTERN" "LABEL"
  printf '%-25s %-8s %-6s %-10s %-34s %s\n' "-------------------------" "--------" "------" "----------" "----------------------------------" "-----"
  local line_no=0 rid enabled kind scope pat ts lbl
  while IFS=$'\t' read -r rid enabled kind scope pat ts lbl; do
    line_no=$((line_no + 1))
    [[ "$line_no" -eq 1 || -z "$rid" ]] && continue
    printf '%-25s %-8s %-6s %-10s %-34s %s\n' "$rid" "$enabled" "$kind" "$scope" "$pat" "$lbl"
  done < "$CG_EXCLUSIONS_FILE"
}

cg_exclusions_role_list() {
  local as_json="false"
  [[ "${1:-}" == "--json" ]] && as_json="true"
  cg_load_config

  local -a pats=()
  if [[ -n "${CG_ROLE_EXCLUDE_PATTERNS:-}" ]]; then
    IFS='|' read -r -a pats <<< "$CG_ROLE_EXCLUDE_PATTERNS"
  fi

  if [[ "$as_json" == "true" ]]; then
    printf '{"role": "%s", "patterns": [' "$(cg_json_escape "${CG_ACTIVE_ROLE:-office}")"
    local first="true" p
    for p in "${pats[@]}"; do
      [[ -n "$p" ]] || continue
      [[ "$first" == "true" ]] && first="false" || printf ', '
      printf '"%s"' "$(cg_json_escape "$p")"
    done
    printf ']}\n'
    return 0
  fi

  printf 'Exclusiones heredadas del rol activo (%s):\n' "${CG_ACTIVE_ROLE:-office}"
  if (( ${#pats[@]} == 0 )); then
    printf '  (Ninguna — política estricta)\n'
    return 0
  fi
  local p
  for p in "${pats[@]}"; do
    [[ -n "$p" ]] && printf '  - %s\n' "$p"
  done
}

# ------------------------------------------------------------------------------
# Mutadores de Rutas Real-Time, Límite On-Access y Raíces Programadas
# ------------------------------------------------------------------------------
_cg_join_pipe() {
  local IFS='|'
  printf '%s' "$*"
}

cg_paths_set_rt_preset() {
  local preset="${1:-}"
  cg_require_root "paths rt-preset" || return 1
  case "$preset" in
    ingress|full|custom) ;;
    *)
      cg_log_error "Preset Real-Time inválido: '${preset}'. Usa: ingress | full | custom"
      return 1
      ;;
  esac

  cg_load_config
  mkdir -p "$CG_ETC_DIR"
  [[ -f "$CG_CONFIG_FILE" ]] || cp "$(cg_repo_root)/etc/config.conf" "$CG_CONFIG_FILE"
  cg_set_config_key "$CG_CONFIG_FILE" "CG_REALTIME_PRESET" "$preset"
  CG_REALTIME_PRESET="$preset"

  cg_realtime_sync_clamd_config
  cg_log_ok "Preset de vigilancia en Tiempo Real actualizado a '${preset}'."
}

cg_paths_rt_add() {
  local raw="${1:-}"
  cg_require_root "paths rt-add" || return 1
  cg_paths_validate_watch_dir "$raw" || return 1

  local logical
  logical="$(_cg_paths_to_logical "$raw")"
  cg_load_config
  mkdir -p "$CG_ETC_DIR"
  [[ -f "$CG_CONFIG_FILE" ]] || cp "$(cg_repo_root)/etc/config.conf" "$CG_CONFIG_FILE"

  local -a cur=()
  local d
  if [[ -n "${CG_REALTIME_CUSTOM_DIRS:-}" ]]; then
    IFS='|' read -r -a cur <<< "$CG_REALTIME_CUSTOM_DIRS"
  fi
  _cg_paths_append_unique cur "$logical"

  local joined
  joined="$(_cg_join_pipe "${cur[@]}")"
  cg_set_config_key "$CG_CONFIG_FILE" "CG_REALTIME_CUSTOM_DIRS" "$joined"
  CG_REALTIME_CUSTOM_DIRS="$joined"

  cg_realtime_sync_clamd_config
  cg_log_ok "Carpeta añadida a vigilancia Real-Time: ${logical}"
}

cg_paths_rt_remove() {
  local raw="${1:-}"
  cg_require_root "paths rt-remove" || return 1
  local logical
  logical="$(_cg_paths_to_logical "$raw")"

  cg_load_config
  mkdir -p "$CG_ETC_DIR"
  [[ -f "$CG_CONFIG_FILE" ]] || cp "$(cg_repo_root)/etc/config.conf" "$CG_CONFIG_FILE"

  # Si está en preset ingress/full y quita una carpeta del preset, materializar lista restante en custom
  local -a resolved=()
  local d found_in_custom="false" found_in_resolved="false"
  while IFS= read -r d; do
    [[ -n "$d" ]] || continue
    if [[ "$d" == "$logical" ]]; then
      found_in_resolved="true"
    else
      resolved+=("$d")
    fi
  done < <(cg_paths_resolve_realtime_dirs)

  local -a new_custom=()
  if [[ -n "${CG_REALTIME_CUSTOM_DIRS:-}" ]]; then
    local -a cur_custom=()
    IFS='|' read -r -a cur_custom <<< "$CG_REALTIME_CUSTOM_DIRS"
    for d in "${cur_custom[@]}"; do
      [[ -n "$d" ]] || continue
      if [[ "$(_cg_paths_to_logical "$d")" == "$logical" ]]; then
        found_in_custom="true"
      else
        new_custom+=("$(_cg_paths_to_logical "$d")")
      fi
    done
  fi

  if [[ "$found_in_custom" == "true" && "${CG_REALTIME_PRESET:-ingress}" != "custom" ]]; then
    local joined_c=""
    (( ${#new_custom[@]} > 0 )) && joined_c="$(_cg_join_pipe "${new_custom[@]}")"
    cg_set_config_key "$CG_CONFIG_FILE" "CG_REALTIME_CUSTOM_DIRS" "$joined_c"
    CG_REALTIME_CUSTOM_DIRS="$joined_c"
  elif [[ "$found_in_resolved" == "true" ]]; then
    local joined_r=""
    (( ${#resolved[@]} > 0 )) && joined_r="$(_cg_join_pipe "${resolved[@]}")"
    cg_set_config_key "$CG_CONFIG_FILE" "CG_REALTIME_PRESET" "custom"
    cg_set_config_key "$CG_CONFIG_FILE" "CG_REALTIME_CUSTOM_DIRS" "$joined_r"
    CG_REALTIME_PRESET="custom"
    CG_REALTIME_CUSTOM_DIRS="$joined_r"
  else
    cg_log_warn "La carpeta '${logical}' no estaba en la lista de vigilancia Real-Time."
    return 0
  fi

  cg_realtime_sync_clamd_config
  cg_log_ok "Carpeta eliminada de vigilancia Real-Time: ${logical}"
}

cg_paths_set_onaccess_max_mb() {
  local mb="${1:-}"
  cg_require_root "paths onaccess-max-mb" || return 1
  if [[ ! "$mb" =~ ^[0-9]+$ ]] || (( mb < 1 || mb > 2000 )); then
    cg_log_error "Límite OnAccessMaxFileSize inválido: '${mb}'. Debe estar entre 1 y 2000 MiB."
    return 1
  fi
  cg_load_config
  mkdir -p "$CG_ETC_DIR"
  [[ -f "$CG_CONFIG_FILE" ]] || cp "$(cg_repo_root)/etc/config.conf" "$CG_CONFIG_FILE"
  cg_set_config_key "$CG_CONFIG_FILE" "CG_ONACCESS_MAX_FILE_MB" "$mb"
  CG_ONACCESS_MAX_FILE_MB="$mb"

  cg_realtime_sync_clamd_config
  cg_log_ok "Límite OnAccessMaxFileSize actualizado a ${mb} MiB."
}

cg_paths_sched_add() {
  local raw="${1:-}"
  cg_require_root "paths sched-add" || return 1
  cg_paths_validate_watch_dir "$raw" || return 1
  local logical
  logical="$(_cg_paths_to_logical "$raw")"

  cg_load_config
  mkdir -p "$CG_ETC_DIR"
  [[ -f "$CG_CONFIG_FILE" ]] || cp "$(cg_repo_root)/etc/config.conf" "$CG_CONFIG_FILE"

  local -a cur=()
  local d
  while IFS= read -r d; do
    [[ -n "$d" ]] && _cg_paths_append_unique cur "$d"
  done < <(cg_paths_resolve_scheduled_dirs)
  _cg_paths_append_unique cur "$logical"

  local joined
  joined="$(_cg_join_pipe "${cur[@]}")"
  cg_set_config_key "$CG_CONFIG_FILE" "CG_SCAN_TARGETS" "$joined"
  CG_SCAN_TARGETS="$joined"
  cg_log_ok "Carpeta añadida a escaneos programados: ${logical}"
}

cg_paths_sched_remove() {
  local raw="${1:-}"
  cg_require_root "paths sched-remove" || return 1
  local logical
  logical="$(_cg_paths_to_logical "$raw")"

  cg_load_config
  mkdir -p "$CG_ETC_DIR"
  [[ -f "$CG_CONFIG_FILE" ]] || cp "$(cg_repo_root)/etc/config.conf" "$CG_CONFIG_FILE"

  local -a remaining=()
  local d found="false"
  while IFS= read -r d; do
    [[ -n "$d" ]] || continue
    if [[ "$d" == "$logical" ]]; then
      found="true"
    else
      remaining+=("$d")
    fi
  done < <(cg_paths_resolve_scheduled_dirs)

  if [[ "$found" != "true" ]]; then
    cg_log_warn "La carpeta '${logical}' no estaba en escaneos programados."
    return 0
  fi
  if (( ${#remaining[@]} == 0 )); then
    cg_log_error "Guardrail Zero-Trust: debe quedar al menos una carpeta raíz en escaneos programados."
    return 1
  fi

  local joined
  joined="$(_cg_join_pipe "${remaining[@]}")"
  cg_set_config_key "$CG_CONFIG_FILE" "CG_SCAN_TARGETS" "$joined"
  CG_SCAN_TARGETS="$joined"
  cg_log_ok "Carpeta eliminada de escaneos programados: ${logical}"
}

# ------------------------------------------------------------------------------
# Traductor Glob -> POSIX ERE (para ExcludePath de clamd.conf) y Motor Unificado
# ------------------------------------------------------------------------------
_cg_ere_escape_literal() {
  local s="$1"
  local out="" i ch
  for (( i = 0; i < ${#s}; i++ )); do
    ch="${s:i:1}"
    case "$ch" in
      '\'|'.'|'^'|'$'|'+'|'('|')'|'{'|'}'|'|'|'['|']'|'*'|'?')
        out+="\\${ch}"
        ;;
      *)
        out+="$ch"
        ;;
    esac
  done
  printf '%s' "$out"
}

_cg_glob_to_ere() {
  local g="$1"
  local out="^" i ch
  for (( i = 0; i < ${#g}; i++ )); do
    ch="${g:i:1}"
    case "$ch" in
      '*') out+=".*" ;;
      '?') out+="." ;;
      '\'|'.'|'^'|'$'|'+'|'('|')'|'{'|'}'|'|')
        out+="\\${ch}"
        ;;
      *) out+="$ch" ;;
    esac
  done
  out+="$"
  printf '%s' "$out"
}

cg_exclusions_collect_for_scope() {
  local target_scope="${1:-scheduled}"
  cg_load_config
  CG_EFF_EXCL_PATHS=()
  CG_EFF_EXCL_GLOBS=()

  # 0. Respeto técnico mutuo con ClamTk: proteger bóveda ~/.clamtk/viruses y firmas locales ~/.clamtk/db (ADR-025)
  CG_EFF_EXCL_GLOBS+=(
    "*/.clamtk/viruses"
    "*/.clamtk/viruses/*"
    "*/.clamtk/db"
    "*/.clamtk/db/*"
  )

  # 1. Exclusiones globales del rol activo
  local pat
  if [[ -n "${CG_ROLE_EXCLUDE_PATTERNS:-}" ]]; then
    local -a role_pats=()
    IFS='|' read -r -a role_pats <<< "$CG_ROLE_EXCLUDE_PATTERNS"
    for pat in "${role_pats[@]}"; do
      [[ -n "$pat" ]] && CG_EFF_EXCL_GLOBS+=("$pat")
    done
  fi

  # 2. Exclusiones personalizadas persistentes en /etc/clamguard/exclusions.tsv
  if [[ -r "$CG_EXCLUSIONS_FILE" ]]; then
    local line_no=0 rid enabled kind scope rule_pat ts lbl
    while IFS=$'\t' read -r rid enabled kind scope rule_pat ts lbl; do
      line_no=$((line_no + 1))
      [[ "$line_no" -eq 1 || -z "$rid" ]] && continue
      [[ "$enabled" == "true" ]] || continue
      if [[ "$scope" != "all" && "$scope" != "$target_scope" ]]; then
        continue
      fi
      if [[ "$kind" == "path" ]]; then
        CG_EFF_EXCL_PATHS+=("$rule_pat")
      else
        CG_EFF_EXCL_GLOBS+=("$rule_pat")
      fi
    done < "$CG_EXCLUSIONS_FILE"
  fi
}

# ------------------------------------------------------------------------------
# Verificador de Rutas (`clamguard paths test <RUTA> [--json]`) — ADR-008 D33
# ------------------------------------------------------------------------------
_cg_match_scope_verbose() {
  local logical_candidate="$1"
  local target_scope="$2"
  CG_MATCH_VERDICT="scan"
  CG_MATCH_RULE=""

  # 0. Protección mutua con ClamTk (~/.clamtk/viruses y ~/.clamtk/db — ADR-025)
  case "$logical_candidate" in
    */.clamtk/viruses|*/.clamtk/viruses/*|*/.clamtk/db|*/.clamtk/db/*)
      CG_MATCH_VERDICT="excluded"
      CG_MATCH_RULE="builtin:clamtk-coexist"
      return 0
      ;;
  esac

  # 1. Comprobar rol activo
  if [[ -n "${CG_ROLE_EXCLUDE_PATTERNS:-}" ]]; then
    local -a role_pats=()
    local p
    IFS='|' read -r -a role_pats <<< "$CG_ROLE_EXCLUDE_PATTERNS"
    for p in "${role_pats[@]}"; do
      [[ -n "$p" ]] || continue
      # shellcheck disable=SC2053
      if [[ "$logical_candidate" == $p ]]; then
        CG_MATCH_VERDICT="excluded"
        CG_MATCH_RULE="role:${CG_ACTIVE_ROLE:-office}:${p}"
        return 0
      fi
    done
  fi

  # 2. Comprobar exclusiones personalizadas persistentes
  if [[ -r "$CG_EXCLUSIONS_FILE" ]]; then
    local line_no=0 rid enabled kind scope rule_pat ts lbl
    while IFS=$'\t' read -r rid enabled kind scope rule_pat ts lbl; do
      line_no=$((line_no + 1))
      [[ "$line_no" -eq 1 || -z "$rid" ]] && continue
      [[ "$enabled" == "true" ]] || continue
      if [[ "$scope" != "all" && "$scope" != "$target_scope" ]]; then
        continue
      fi
      if _cg_path_matches_rule "$logical_candidate" "$kind" "$rule_pat"; then
        CG_MATCH_VERDICT="excluded"
        CG_MATCH_RULE="custom:${rid}:${rule_pat}"
        return 0
      fi
    done < "$CG_EXCLUSIONS_FILE"
  fi
  return 0
}

cg_paths_test() {
  local raw_target=""
  local as_json="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --json) as_json="true" ;;
      *) raw_target="$1" ;;
    esac
    shift
  done

  if [[ -z "$raw_target" ]]; then
    cg_log_error "Uso: clamguard paths test <RUTA> [--json]"
    return 1
  fi

  cg_load_config
  local logical
  logical="$(_cg_paths_to_logical "$raw_target")"

  # Real-Time watch coverage
  local rt_watched_by="" d
  while IFS= read -r d; do
    [[ -n "$d" ]] || continue
    if [[ "$logical" == "$d" || "$logical" == "${d}/"* ]]; then
      rt_watched_by="$d"
      break
    fi
  done < <(cg_paths_resolve_realtime_dirs)

  _cg_match_scope_verbose "$logical" "realtime"
  local rt_verdict="$CG_MATCH_VERDICT" rt_rule="$CG_MATCH_RULE"
  if [[ -z "$rt_watched_by" && "$rt_verdict" != "excluded" ]]; then
    rt_verdict="unwatched"
  fi

  # Scheduled coverage
  local sched_covered_by=""
  while IFS= read -r d; do
    [[ -n "$d" ]] || continue
    if [[ "$logical" == "$d" || "$logical" == "${d}/"* ]]; then
      sched_covered_by="$d"
      break
    fi
  done < <(cg_paths_resolve_scheduled_dirs)

  _cg_match_scope_verbose "$logical" "scheduled"
  local sched_verdict="$CG_MATCH_VERDICT" sched_rule="$CG_MATCH_RULE"
  if [[ -z "$sched_covered_by" && "$sched_verdict" != "excluded" ]]; then
    sched_verdict="out_of_scope"
  fi

  # USB
  _cg_match_scope_verbose "$logical" "usb"
  local usb_verdict="$CG_MATCH_VERDICT" usb_rule="$CG_MATCH_RULE"

  # Manual folder (usa alcance scheduled)
  _cg_match_scope_verbose "$logical" "scheduled"
  local man_dir_verdict="$CG_MATCH_VERDICT" man_dir_rule="$CG_MATCH_RULE"

  if [[ "$as_json" == "true" ]]; then
    cat <<EOF
{
  "path": "$(cg_json_escape "$logical")",
  "realtime": {
    "verdict": "$(cg_json_escape "$rt_verdict")",
    "watched_by": "$(cg_json_escape "$rt_watched_by")",
    "matched_rule": "$(cg_json_escape "$rt_rule")"
  },
  "scheduled": {
    "verdict": "$(cg_json_escape "$sched_verdict")",
    "covered_by": "$(cg_json_escape "$sched_covered_by")",
    "matched_rule": "$(cg_json_escape "$sched_rule")"
  },
  "usb": {
    "verdict": "$(cg_json_escape "$usb_verdict")",
    "matched_rule": "$(cg_json_escape "$usb_rule")"
  },
  "manual_folder": {
    "verdict": "$(cg_json_escape "$man_dir_verdict")",
    "matched_rule": "$(cg_json_escape "$man_dir_rule")"
  },
  "manual_file": {
    "verdict": "always_scan",
    "matched_rule": ""
  }
}
EOF
    return 0
  fi

  printf '%sVerificación de ruta: %s%s\n' "${CG_CLR_BOLD}" "$logical" "${CG_CLR_RESET}"
  printf '  - Tiempo Real (clamonacc): %-12s (base=%s | regla=%s)\n' "$rt_verdict" "${rt_watched_by:-ninguna}" "${rt_rule:-ninguna}"
  printf '  - Escaneo Programado:      %-12s (base=%s | regla=%s)\n' "$sched_verdict" "${sched_covered_by:-ninguna}" "${sched_rule:-ninguna}"
  printf '  - Guardián USB:            %-12s (regla=%s)\n' "$usb_verdict" "${usb_rule:-ninguna}"
  printf '  - Carpeta manual:          %-12s (regla=%s; --no-excludes la omite)\n' "$man_dir_verdict" "${man_dir_rule:-ninguna}"
  printf '  - Archivo puntual manual:  always_scan  (siempre se analiza al pedirlo a mano)\n'
}

# ------------------------------------------------------------------------------
# Estado de Rutas (`clamguard paths status [--json]`)
# ------------------------------------------------------------------------------
cg_paths_status() {
  local as_json="false"
  [[ "${1:-}" == "--json" ]] && as_json="true"
  cg_load_config

  local -a rt_dirs=() sched_dirs=()
  local d
  while IFS= read -r d; do
    [[ -n "$d" ]] && rt_dirs+=("$d")
  done < <(cg_paths_resolve_realtime_dirs)
  while IFS= read -r d; do
    [[ -n "$d" ]] && sched_dirs+=("$d")
  done < <(cg_paths_resolve_scheduled_dirs)

  local dl_warn="false"
  if cg_exclusions_has_downloads_warning; then
    dl_warn="true"
  fi
  local excl_cnt
  excl_cnt="$(cg_exclusions_count_enabled)"

  if [[ "$as_json" == "true" ]]; then
    printf '{\n'
    printf '  "realtime_preset": "%s",\n' "$(cg_json_escape "${CG_REALTIME_PRESET:-ingress}")"
    printf '  "onaccess_max_file_mb": %s,\n' "${CG_ONACCESS_MAX_FILE_MB:-50}"
    printf '  "custom_exclusions_count": %s,\n' "${excl_cnt:-0}"
    printf '  "downloads_excluded_warning": %s,\n' "$dl_warn"
    printf '  "realtime_watch_dirs": ['
    local first="true"
    for d in "${rt_dirs[@]}"; do
      [[ "$first" == "true" ]] && first="false" || printf ', '
      printf '"%s"' "$(cg_json_escape "$d")"
    done
    printf '],\n'
    printf '  "scheduled_targets": ['
    first="true"
    for d in "${sched_dirs[@]}"; do
      [[ "$first" == "true" ]] && first="false" || printf ', '
      printf '"%s"' "$(cg_json_escape "$d")"
    done
    printf ']\n}\n'
    return 0
  fi

  printf '%s=== Rutas de Vigilancia y Escaneo ===%s\n' "${CG_CLR_BOLD}" "${CG_CLR_RESET}"
  printf 'Preset Real-Time:          %s\n' "${CG_REALTIME_PRESET:-ingress}"
  printf 'OnAccessMaxFileSize:       %s MiB\n' "${CG_ONACCESS_MAX_FILE_MB:-50}"
  printf 'Exclusiones propias activas: %s\n' "${excl_cnt:-0}"
  if [[ "$dl_warn" == "true" ]]; then
    cg_log_warn "Aviso: existe al menos una exclusión activa que afecta a una carpeta Descargas/Downloads."
  fi
  printf '\nCarpetas vigiladas en Tiempo Real:\n'
  for d in "${rt_dirs[@]}"; do printf '  - %s\n' "$d"; done
  printf '\nCarpetas raíz de Escaneos Programados:\n'
  for d in "${sched_dirs[@]}"; do printf '  - %s\n' "$d"; done
}

# ------------------------------------------------------------------------------
# Sincronización Reversible de /etc/clamav/clamd.conf + Drop-in clamonacc
# ------------------------------------------------------------------------------
cg_realtime_sync_clamd_config() {
  local no_reload="false"
  [[ "${1:-}" == "--no-reload" ]] && no_reload="true"

  cg_init_paths
  cg_load_config
  cg_exclusions_collect_for_scope "realtime"

  # 1. Bloque gestionado reversible en /etc/clamav/clamd.conf (si existe)
  if [[ -f "$CG_CLAMD_CONF" && -w "$CG_CLAMD_CONF" ]]; then
    local tmp_conf
    tmp_conf="$(mktemp "${CG_CLAMAV_ETC_DIR}/.clamd.conf.XXXXXX")"

    # Quitar bloque previo si existe y comentar directivas OnAccess previas de forma reversible
    awk -v beg="$CG_CLAMD_BEGIN_MARKER" -v end="$CG_CLAMD_END_MARKER" -v orig="$CG_CLAMD_ORIG_PREFIX" '
      $0 == beg { in_blk = 1; next }
      $0 == end { in_blk = 0; next }
      in_blk { next }
      /^[[:space:]]*OnAccess(MaxFileSize|IncludePath|ExcludePath|Prevention|ExcludeUname|ExcludeRootUID)[[:space:]]/ {
        print orig $0
        next
      }
      { print }
    ' "$CG_CLAMD_CONF" > "$tmp_conf"

    {
      printf '%s\n' "$CG_CLAMD_BEGIN_MARKER"
      printf 'OnAccessMaxFileSize %sM\n' "${CG_ONACCESS_MAX_FILE_MB:-50}"
      printf 'OnAccessPrevention yes\n'
      printf 'OnAccessDenyOnError no\n'
      printf 'OnAccessExcludeUname clamav\n'
      printf 'OnAccessExcludeRootUID yes\n'

      local d phys
      while IFS= read -r d; do
        [[ -n "$d" ]] || continue
        phys="$(_cg_paths_to_physical "$d")"
        if [[ -d "$phys" ]]; then
          printf 'OnAccessIncludePath %s\n' "$d"
        fi
      done < <(cg_paths_resolve_realtime_dirs)

      # Exclusiones internas obligatorias + rutas exactas de exclusión
      printf 'OnAccessExcludePath /var/quarantine/clamguard\n'
      printf 'OnAccessExcludePath /var/lib/clamav\n'
      printf 'OnAccessExcludePath /var/lib/clamguard\n'
      printf 'OnAccessExcludePath /var/tmp/clamguard\n'
      printf 'OnAccessExcludePath /home/.ecryptfs\n'
      printf 'ExcludePath ^/var/tmp/clamguard(/|$)\n'
      printf 'ExcludePath ^/home/\\.ecryptfs(/|$)\n'
      printf 'ExcludePath /\\.Private(/|$)\n'
      printf 'ExcludePath /\\.clamtk/(viruses|db)(/|$)\n'

      local ep esc
      for ep in "${CG_EFF_EXCL_PATHS[@]}"; do
        [[ -n "$ep" ]] || continue
        printf 'OnAccessExcludePath %s\n' "$ep"
        esc="$(_cg_ere_escape_literal "$ep")"
        printf 'ExcludePath ^%s(/|$)\n' "$esc"
      done

      local eg ere
      for eg in "${CG_EFF_EXCL_GLOBS[@]}"; do
        [[ -n "$eg" ]] || continue
        ere="$(_cg_glob_to_ere "$eg")"
        printf 'ExcludePath %s\n' "$ere"
      done

      printf '%s\n' "$CG_CLAMD_END_MARKER"
    } >> "$tmp_conf"

    chmod 0644 "$tmp_conf"
    mv -f "$tmp_conf" "$CG_CLAMD_CONF"
  fi

  # 2. Drop-in systemd para clamav-clamonacc.service -> bin/clamguard-onaccess
  mkdir -p "$CG_CLAMONACC_DROPIN_DIR" 2>/dev/null || true
  if [[ -w "$CG_CLAMONACC_DROPIN_DIR" ]]; then
    cat > "$CG_CLAMONACC_DROPIN_FILE" <<'EOF'
# Generado automáticamente por Workstation-ClamGuard (ADR-008)
[Service]
ExecStart=
ExecStart=/usr/local/libexec/clamguard/clamguard-onaccess
ExecStop=
ExecStop=/bin/kill -SIGTERM $MAINPID
EOF
    chmod 0644 "$CG_CLAMONACC_DROPIN_FILE"
  fi

  # 3. Recarga en caliente solo si Tiempo Real está activo y no pausado
  if [[ "$no_reload" != "true" ]] && command -v systemctl >/dev/null 2>&1; then
    local paused_rt="false"
    if declare -F cg_pause_is_active >/dev/null 2>&1 && cg_pause_is_active "realtime"; then
      paused_rt="true"
    fi
    if [[ "$paused_rt" != "true" ]]; then
      if [[ "${CG_ACTIVE_PROFILE:-}" == "realtime" ]] || [[ "$(systemctl is-active clamav-daemon 2>/dev/null || true)" == "active" ]]; then
        local reload_job_id=""
        if declare -F cg_job_create >/dev/null 2>&1; then
          cg_job_create "activating_realtime" "realtime_ctrl" "0" "0" "realtime" "" "$$" "Recargando reglas Tiempo Real…"
          reload_job_id="$CG_CURRENT_JOB_ID"
        fi
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl restart clamav-daemon clamav-clamonacc >/dev/null 2>&1 || true
        if [[ -n "$reload_job_id" ]] && declare -F cg_job_finish >/dev/null 2>&1; then
          cg_job_finish "$reload_job_id" "0" "0" "ok" "true"
        fi
      fi
    fi
  fi
}

cg_realtime_unsync_clamd_config() {
  cg_init_paths
  if [[ -f "$CG_CLAMD_CONF" && -w "$CG_CLAMD_CONF" ]]; then
    local tmp_conf
    tmp_conf="$(mktemp "${CG_CLAMAV_ETC_DIR}/.clamd.conf.XXXXXX")"
    awk -v beg="$CG_CLAMD_BEGIN_MARKER" -v end="$CG_CLAMD_END_MARKER" -v orig="$CG_CLAMD_ORIG_PREFIX" '
      $0 == beg { in_blk = 1; next }
      $0 == end { in_blk = 0; next }
      in_blk { next }
      index($0, orig) == 1 {
        print substr($0, length(orig) + 1)
        next
      }
      { print }
    ' "$CG_CLAMD_CONF" > "$tmp_conf"
    chmod 0644 "$tmp_conf"
    mv -f "$tmp_conf" "$CG_CLAMD_CONF"
  fi

  rm -f "$CG_CLAMONACC_DROPIN_FILE"
  rmdir "$CG_CLAMONACC_DROPIN_DIR" 2>/dev/null || true
}

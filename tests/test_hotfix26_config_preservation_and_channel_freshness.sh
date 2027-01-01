#!/usr/bin/env bash
# ==============================================================================
# tests/test_hotfix26_config_preservation_and_channel_freshness.sh
# Validación integral HotFix 26 (ADR-024) en sandbox sin sudo ni red:
#   1. `clamguard install` sin --profile/--role conserva perfil/rol/parámetros
#      personalizados, fusiona claves faltantes y re-sincroniza whitelist -> .fp
#   2. Edición quirúrgica de fangfrisch.conf (preserva API keys) + protección
#      estilo dpkg de /etc/clamguard/roles/*.conf personalizados
#   3. Cambio explícito `role apply` aplica nueva plantilla y `--reset-defaults`
#      crea respaldos .bak antes de restaurar valores de fábrica
#   4. Comparador de frescura HTTPS (`Releases` vs `main` por CG_REL_DATE_ISO):
#      empate -> Releases; main más reciente -> main + self-update-signed
#      conservando configuración personalizada
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/clamguard"
OPS_PK="${REPO_ROOT}/bin/clamguard-ops-pkexec"

PASS_COUNT=0
FAIL_COUNT=0

assert_eq() {
  local expected="$1" actual="$2" msg="$3"
  if [[ "$expected" == "$actual" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$(( PASS_COUNT + 1 ))
  else
    printf '  [FAIL] %s (esperado=%q, actual=%q)\n' "$msg" "$expected" "$actual" >&2
    FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  fi
}

assert_contains() {
  local hay="$1" needle="$2" msg="$3"
  if [[ "$hay" == *"$needle"* ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$(( PASS_COUNT + 1 ))
  else
    printf '  [FAIL] %s (no contiene %q)\n' "$msg" "$needle" >&2
    FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  fi
}

assert_not_contains() {
  local hay="$1" needle="$2" msg="$3"
  if [[ "$hay" != *"$needle"* ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$(( PASS_COUNT + 1 ))
  else
    printf '  [FAIL] %s (contiene indebidamente %q)\n' "$msg" "$needle" >&2
    FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  fi
}

assert_file_exists() {
  local fp="$1" msg="$2"
  if [[ -f "$fp" && ! -L "$fp" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$(( PASS_COUNT + 1 ))
  else
    printf '  [FAIL] %s (no existe archivo regular: %s)\n' "$msg" "$fp" >&2
    FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  fi
}

TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/cg_hf26_test.XXXXXX")"
trap 'rm -rf "$TMP_WORK"' EXIT

SANDBOX="${TMP_WORK}/sandbox"
MOCK_BIN="${TMP_WORK}/mock_bin"
mkdir -p "$SANDBOX" "$MOCK_BIN" \
  "${SANDBOX}/proc" "${SANDBOX}/sys/class/power_supply" \
  "${SANDBOX}/home/alice/Proyectos" \
  "${SANDBOX}/var/lib/clamav"

# Simular equipo con 4 GiB RAM (donde 'auto' recomendaría 'ligero', NO 'realtime')
printf 'MemTotal:       4194304 kB\nMemAvailable:   2048000 kB\n' > "${SANDBOX}/proc/meminfo"

# Mocks inocuos de sistema
for mtool in systemctl apt-get dpkg-divert systemd-tmpfiles udevadm freshclam loginctl runuser pgrep clamdscan; do
  cat > "${MOCK_BIN}/${mtool}" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  chmod +x "${MOCK_BIN}/${mtool}"
done
cat > "${MOCK_BIN}/dpkg-query" <<'EOF'
#!/usr/bin/env bash
echo "install ok installed"
exit 0
EOF
chmod +x "${MOCK_BIN}/dpkg-query"

export PATH="${MOCK_BIN}:${PATH}"
export CG_ROOT_PREFIX="$SANDBOX"
export CG_ALLOW_NONROOT_SANDBOX=1
export HOME="${SANDBOX}/home/alice"
export NO_COLOR=1

# ==============================================================================
# Escenario 1: `clamguard install` sin --profile/--role preserva todo + fusión aditiva + .fp
# ==============================================================================
printf '\n[Escenario 1] install Upgrade-Safe preserva perfil/rol/ajustes, fusiona claves y sincroniza .fp\n'
"$CLI" install --profile realtime --role dev --yes --skip-apt-if-present >/dev/null

# Simular personalizaciones del usuario + archivo config.conf antiguo sin CG_EPHEMERAL_CLAMD_ENABLED
cat > "${SANDBOX}/etc/clamguard/config.conf" <<'EOF'
CG_ACTIVE_PROFILE="realtime"
CG_ACTIVE_ROLE="dev"
CG_ALLOW_USER_EXCLUSIONS="true"
CG_MAX_FILE_SIZE_MB="777"
CG_USB_MAX_FILE_MB="888"
CG_ROLE_EXCLUDE_PATTERNS="*/custom_cache/*"
CG_REALTIME_CUSTOM_DIRS="/home/alice/Proyectos"
CG_SCAN_TARGETS="/home|/tmp|/srv"
EOF

printf 'E-001\t1\tpath\tall\t/home/alice/Proyectos/dist\t2027-01-01T00:00:00Z\tMiExcl\n' \
  >> "${SANDBOX}/etc/clamguard/exclusions.tsv"

DUMMY_SHA="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
{
  printf 'SHA256\tSIZE_BYTES\tADDED_ISO\tLABEL\tORIG_QID\n'
  printf '%s\t1234\t2027-01-01T00:00:00Z\tMiBinario\tmanual\n' "$DUMMY_SHA"
} > "${SANDBOX}/etc/clamguard/whitelist.tsv"
rm -f "${SANDBOX}/var/lib/clamav/clamguard-local.fp"

# Reinstalar SIN --profile ni --role
"$CLI" install --yes --skip-apt-if-present >/dev/null

CFG_TXT="$(cat "${SANDBOX}/etc/clamguard/config.conf")"
assert_contains "$CFG_TXT" 'CG_ACTIVE_PROFILE="realtime"' "install sin --profile conserva realtime incluso en equipo de 4 GiB"
assert_contains "$CFG_TXT" 'CG_ACTIVE_ROLE="dev"' "install sin --role conserva rol dev (no resetea a office)"
assert_contains "$CFG_TXT" 'CG_ALLOW_USER_EXCLUSIONS="true"' "install conserva CG_ALLOW_USER_EXCLUSIONS=true"
assert_contains "$CFG_TXT" 'CG_MAX_FILE_SIZE_MB="777"' "install conserva CG_MAX_FILE_SIZE_MB=777"
assert_contains "$CFG_TXT" 'CG_USB_MAX_FILE_MB="888"' "install conserva CG_USB_MAX_FILE_MB=888"
assert_contains "$CFG_TXT" 'CG_ROLE_EXCLUDE_PATTERNS="*/custom_cache/*"' "install conserva CG_ROLE_EXCLUDE_PATTERNS personalizado"
assert_contains "$CFG_TXT" 'CG_REALTIME_CUSTOM_DIRS="/home/alice/Proyectos"' "install conserva CG_REALTIME_CUSTOM_DIRS"
assert_contains "$CFG_TXT" 'CG_EPHEMERAL_CLAMD_ENABLED="true"' "install fusiona claves nuevas faltantes de etc/config.conf"
assert_contains "$(cat "${SANDBOX}/etc/clamguard/exclusions.tsv")" '/home/alice/Proyectos/dist' "install conserva exclusions.tsv"
assert_file_exists "${SANDBOX}/var/lib/clamav/clamguard-local.fp" "install regenera clamguard-local.fp desde whitelist.tsv"
assert_contains "$(cat "${SANDBOX}/var/lib/clamav/clamguard-local.fp")" "${DUMMY_SHA}:1234:MiBinario" "clamguard-local.fp contiene el hash de whitelist.tsv"

# ==============================================================================
# Escenario 2: Fangfrisch quirúrgico + protección dpkg en /etc/clamguard/roles/*.conf
# ==============================================================================
printf '\n[Escenario 2] Edición quirúrgica fangfrisch.conf + protección dpkg en roles/dev.conf\n'
cat > "${SANDBOX}/etc/fangfrisch/fangfrisch.conf" <<'EOF'
[DEFAULT]
db_url = sqlite:////var/lib/fangfrisch/db.sqlite
local_directory = /var/lib/clamav

[urlhaus]
enabled = no
max_size = 10MB

[sanesecurity]
enabled = yes

[securiteinfo]
enabled = yes
customer_id = SECRET_TOKEN_42
EOF

printf '\n# ADMIN_CUSTOM_ROLE_EDIT\n' >> "${SANDBOX}/etc/clamguard/roles/dev.conf"

# Reinstalar y cambiar perfil: debe actualizar [urlhaus]/[sanesecurity] preservando SECRET_TOKEN_42 y roles/dev.conf
"$CLI" install --yes --skip-apt-if-present >/dev/null
"$CLI" profile apply ligero >/dev/null

FF_TXT="$(cat "${SANDBOX}/etc/fangfrisch/fangfrisch.conf")"
assert_contains "$FF_TXT" "customer_id = SECRET_TOKEN_42" "fangfrisch.conf conserva customer_id personalizado del admin"
assert_contains "$(awk '/^\[urlhaus\]/{f=1;next} /^\[/{f=0} f && /enabled/{print;exit}' "${SANDBOX}/etc/fangfrisch/fangfrisch.conf")" "enabled = yes" "fangfrisch.conf actualiza [urlhaus] enabled = yes quirúrgicamente"
assert_contains "$(awk '/^\[sanesecurity\]/{f=1;next} /^\[/{f=0} f && /enabled/{print;exit}' "${SANDBOX}/etc/fangfrisch/fangfrisch.conf")" "enabled = no" "fangfrisch.conf actualiza [sanesecurity] enabled = no quirúrgicamente en 4 GiB"
assert_contains "$(cat "${SANDBOX}/etc/clamguard/roles/dev.conf")" "ADMIN_CUSTOM_ROLE_EDIT" "roles/dev.conf modificado por admin se preserva (estilo dpkg)"

# ==============================================================================
# Escenario 3: Cambio explícito de rol y --reset-defaults con respaldos .bak
# ==============================================================================
printf '\n[Escenario 3] role apply explícito y install --reset-defaults con respaldos .bak\n'
"$CLI" role apply strict >/dev/null
assert_contains "$(cat "${SANDBOX}/etc/clamguard/config.conf")" 'CG_ACTIVE_ROLE="strict"' "role apply strict cambia explícitamente el rol"
assert_contains "$(cat "${SANDBOX}/etc/clamguard/config.conf")" 'CG_ALLOW_USER_EXCLUSIONS="false"' "role apply strict aplica plantilla del nuevo rol"

"$CLI" install --reset-defaults --yes --skip-apt-if-present >/dev/null
assert_file_exists "${SANDBOX}/etc/clamguard/config.conf.bak" "--reset-defaults crea respaldo config.conf.bak"
assert_file_exists "${SANDBOX}/etc/fangfrisch/fangfrisch.conf.bak" "--reset-defaults crea respaldo fangfrisch.conf.bak"
assert_file_exists "${SANDBOX}/etc/clamguard/roles/dev.conf.bak" "--reset-defaults crea respaldo roles/dev.conf.bak"
assert_contains "$(cat "${SANDBOX}/etc/clamguard/config.conf")" 'CG_ACTIVE_ROLE="office"' "--reset-defaults restaura rol por defecto office"
assert_not_contains "$(cat "${SANDBOX}/etc/clamguard/roles/dev.conf")" "ADMIN_CUSTOM_ROLE_EDIT" "--reset-defaults restaura plantilla oficial de roles/dev.conf"
assert_not_contains "$(cat "${SANDBOX}/etc/fangfrisch/fangfrisch.conf")" "SECRET_TOKEN_42" "--reset-defaults restaura fangfrisch.conf de fábrica"

# ==============================================================================
# Escenario 4: Frescura de canal HTTPS (Releases vs main) + self-update-signed Upgrade-Safe
# ==============================================================================
printf '\n[Escenario 4] Frescura de canal HTTPS (Releases vs main) + self-update-signed conserva config\n'
KEYS_DIR="${TMP_WORK}/keys"
REL_DIR="${TMP_WORK}/rel_channel"
TREE_ROOT="${TMP_WORK}/tree_channel"
SRC_TREE="${TMP_WORK}/Workstation-ClamGuard-main"
mkdir -p "$KEYS_DIR" "$REL_DIR" "$TREE_ROOT/etc" "$SRC_TREE"

ssh-keygen -q -t ed25519 -N "" -C "tester@clamguard.local" -f "${KEYS_DIR}/test_ed25519"
TEST_PUBKEY="$(awk '{print $1 " " $2}' "${KEYS_DIR}/test_ed25519.pub")"
{
  printf 'tester@clamguard.local namespaces="git" %s\n' "$TEST_PUBKEY"
  printf 'tester@clamguard.local namespaces="clamguard-release@workstation-clamguard,clamguard-tree@workstation-clamguard" %s\n' "$TEST_PUBKEY"
} > "${SANDBOX}/etc/clamguard/allowed_signers"
chmod 0644 "${SANDBOX}/etc/clamguard/allowed_signers"

# Preparar copia productiva y generar Release (viejo) + Tree (más nuevo)
for item in bin lib etc desktop plugins.d LICENSE README.md .gitignore .gitattributes; do
  [[ -e "${REPO_ROOT}/${item}" ]] && cp -a "${REPO_ROOT}/${item}" "${SRC_TREE}/${item}"
done
find "$SRC_TREE" -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
rm -f "${SRC_TREE}/etc/MANIFEST.sha256" "${SRC_TREE}/etc/MANIFEST.sha256.sshsig" "${SRC_TREE}/etc/RELEASE_INFO"

# Generar paquete de Release con fecha antigua (2027-01-01T15:00:00Z)
REL_COMMIT="1111111111111111111111111111111111111111"
cat > "${REL_DIR}/RELEASE_INFO" <<EOF
CG_REL_VERSION="1.0.0"
CG_REL_TAG="v1.0.0"
CG_REL_COMMIT="${REL_COMMIT}"
CG_REL_TREE_ID="2222222222222222222222222222222222222222"
CG_REL_DATE_ISO="2027-01-01T15:00:00Z"
CG_REL_TARBALL="workstation-clamguard.tar.gz"
EOF

# Firmar árbol productivo en SRC_TREE y ajustar CG_REL_DATE_ISO para 4a (empate) y 4b (main más nuevo)
"$CLI" sign-tree --version "1.0.0" --sign-key "${KEYS_DIR}/test_ed25519" --repo-dir "$SRC_TREE" >/dev/null
TREE_ID="$(awk -F= '$1=="CG_REL_TREE_ID"{gsub(/"/,"",$2); print $2; exit}' "${SRC_TREE}/etc/RELEASE_INFO")"

# 4a: Empate de fecha -> debe elegir 'release' (REL_COMMIT)
sed 's/^CG_REL_DATE_ISO=.*/CG_REL_DATE_ISO="2027-01-01T15:00:00Z"/' "${SRC_TREE}/etc/RELEASE_INFO" > "${TREE_ROOT}/etc/RELEASE_INFO"
TIE_JSON="$(
  CG_RELEASE_BASE_URL="file://${REL_DIR}" \
  CG_TREE_RAW_BASE_URL="file://${TREE_ROOT}" \
  CG_ALLOWED_SIGNERS_FILE="${SANDBOX}/etc/clamguard/allowed_signers" \
  "$CLI" update --check --json
)"
assert_contains "$TIE_JSON" "\"remote_commit\": \"${REL_COMMIT}\"" "4a: En empate de fecha entre Releases y main, gana Releases"

# 4b: main tiene fecha más reciente (2027-01-05T10:00:00Z > 2027-01-01T15:00:00Z) -> gana 'tree' (main)
sed -i 's/^CG_REL_DATE_ISO=.*/CG_REL_DATE_ISO="2027-01-05T10:00:00Z"/' "${SRC_TREE}/etc/RELEASE_INFO"
cp -f "${SRC_TREE}/etc/RELEASE_INFO" "${TREE_ROOT}/etc/RELEASE_INFO"
tar -czf "${TREE_ROOT}/main.tar.gz" -C "$TMP_WORK" Workstation-ClamGuard-main

NEWER_JSON="$(
  CG_RELEASE_BASE_URL="file://${REL_DIR}" \
  CG_TREE_RAW_BASE_URL="file://${TREE_ROOT}" \
  CG_ALLOWED_SIGNERS_FILE="${SANDBOX}/etc/clamguard/allowed_signers" \
  "$CLI" update --check --json
)"
assert_contains "$NEWER_JSON" "\"remote_commit\": \"${TREE_ID}\"" "4b: Cuando main es más reciente que Releases, gana main (TREE_ID)"

# Restaurar configuración personalizada del usuario antes de self-update-signed
cat > "${SANDBOX}/etc/clamguard/config.conf" <<'EOF'
CG_ACTIVE_PROFILE="realtime"
CG_ACTIVE_ROLE="dev"
CG_ALLOW_USER_EXCLUSIONS="true"
CG_MAX_FILE_SIZE_MB="777"
CG_USB_MAX_FILE_MB="888"
CG_REALTIME_CUSTOM_DIRS="/home/alice/Proyectos"
EOF

UPD_RC=0
PKEXEC_UID="$(id -u)" \
CG_RELEASE_BASE_URL="file://${REL_DIR}" \
CG_TREE_RAW_BASE_URL="file://${TREE_ROOT}" \
CG_TREE_ARCHIVE_URL="file://${TREE_ROOT}/main.tar.gz" \
CG_ALLOWED_SIGNERS_FILE="${SANDBOX}/etc/clamguard/allowed_signers" \
  "$OPS_PK" self-update-signed >/dev/null 2>&1 || UPD_RC=$?

assert_eq "0" "$UPD_RC" "4b: self-update-signed actualiza desde rama main más reciente con rc=0"
POST_UPD_CFG="$(cat "${SANDBOX}/etc/clamguard/config.conf")"
assert_contains "$POST_UPD_CFG" 'CG_ACTIVE_PROFILE="realtime"' "4b: self-update-signed conserva CG_ACTIVE_PROFILE=realtime"
assert_contains "$POST_UPD_CFG" 'CG_ACTIVE_ROLE="dev"' "4b: self-update-signed conserva CG_ACTIVE_ROLE=dev"
assert_contains "$POST_UPD_CFG" 'CG_MAX_FILE_SIZE_MB="777"' "4b: self-update-signed conserva CG_MAX_FILE_SIZE_MB=777"
assert_contains "$POST_UPD_CFG" 'CG_ALLOW_USER_EXCLUSIONS="true"' "4b: self-update-signed conserva CG_ALLOW_USER_EXCLUSIONS=true"

printf '\n=== Resumen HotFix 26: %d PASS, %d FAIL ===\n' "$PASS_COUNT" "$FAIL_COUNT"
(( FAIL_COUNT == 0 ))

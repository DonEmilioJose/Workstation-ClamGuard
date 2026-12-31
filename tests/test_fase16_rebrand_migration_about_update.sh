#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase16_rebrand_migration_about_update.sh
# Validación Fase 16 (ADR-014):
#   1. Licencia GPL-2.0-or-later, aviso de marcas registradas y limpieza de
#      identificadores clamav-guard -> clamguard
#   2. Migración automática no destructiva clamav-guard -> clamguard en install
#      (cuarentena + verificación SHA-256, config/exclusiones/whitelist,
#      history/last_incremental.ts, user.conf, bloque clamd.conf y limpieza de
#      binarios/units/polkit/udev/tmpfiles heredados)
#   3. clamguard about [--json], BUILD_INFO, LICENSE instalado y GUI --self-check
#   4. clamguard update --check [--json], clamguard update (repositorio Git
#      local bare) y delegación Polkit Nivel 3 (clamguard-admin-pkexec self-update)
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS_COUNT=0
FAIL_COUNT=0

assert_eq() {
  local expected="$1" actual="$2" msg="$3"
  if [[ "$expected" == "$actual" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (esperado="%s", actual="%s")\n' "$msg" "$expected" "$actual" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (no contiene "%s")\n' "$msg" "$needle" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" msg="$3"
  if [[ "$haystack" != *"$needle"* ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (contiene indebidamente "%s")\n' "$msg" "$needle" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_file_exists() {
  local f="$1" msg="$2"
  if [[ -e "$f" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (no existe: %s)\n' "$msg" "$f" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_file_not_exists() {
  local f="$1" msg="$2"
  if [[ ! -e "$f" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (sigue existiendo: %s)\n' "$msg" "$f" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

SANDBOX="$(mktemp -d /tmp/cg-test-fase16.XXXXXX)"
trap 'rm -rf "$SANDBOX"' EXIT

export CG_ROOT_PREFIX="${SANDBOX}/root"
export CG_ALLOW_NONROOT_SANDBOX=1
export HOME="${CG_ROOT_PREFIX}/home/alice"
export CG_SANDBOX_USER_HOME="${CG_ROOT_PREFIX}/home/alice"
export XDG_CURRENT_DESKTOP="X-Cinnamon"
export NO_COLOR=1

MOCK_BIN="${SANDBOX}/mock_bin"
PKEXEC_LOG="${SANDBOX}/pkexec.log"
mkdir -p "$MOCK_BIN" \
  "${CG_ROOT_PREFIX}/proc" \
  "${CG_ROOT_PREFIX}/sys/class/power_supply" \
  "${CG_ROOT_PREFIX}/etc/clamav" \
  "${CG_ROOT_PREFIX}/etc/systemd/system" \
  "${CG_ROOT_PREFIX}/etc/polkit-1/rules.d" \
  "${CG_ROOT_PREFIX}/etc/udev/rules.d" \
  "${CG_ROOT_PREFIX}/etc/tmpfiles.d" \
  "${CG_ROOT_PREFIX}/etc/logrotate.d" \
  "${CG_ROOT_PREFIX}/usr/local/bin" \
  "${CG_ROOT_PREFIX}/var/lib/clamav" \
  "${CG_ROOT_PREFIX}/var/log/clamav" \
  "${CG_ROOT_PREFIX}/tmp"

printf 'MemTotal:       8192000 kB\n' > "${CG_ROOT_PREFIX}/proc/meminfo"
printf 'fresh-db\n' > "${CG_ROOT_PREFIX}/var/lib/clamav/daily.cld"

# Mocks básicos de sistema para install en sandbox
for cmd in apt-get systemctl udevadm systemd-tmpfiles update-desktop-database gtk-update-icon-cache loginctl pgrep pkill; do
  cat > "${MOCK_BIN}/${cmd}" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  chmod +x "${MOCK_BIN}/${cmd}"
done

cat > "${MOCK_BIN}/pkexec" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${PKEXEC_LOG}"
exit 0
EOF
chmod +x "${MOCK_BIN}/pkexec"

export PATH="${MOCK_BIN}:${PATH}"

printf '=== [1/4] Licencia GPL-2.0-or-later, aviso legal e higiene de rebranding ===\n'

assert_file_exists "${REPO_ROOT}/LICENSE" "Existe archivo LICENSE en la raíz del repositorio"
LICENSE_TXT="$(cat "${REPO_ROOT}/LICENSE")"
assert_contains "$LICENSE_TXT" "GNU GENERAL PUBLIC LICENSE" "LICENSE contiene encabezado GNU GPL"
assert_contains "$LICENSE_TXT" "Version 2" "LICENSE corresponde a Version 2"

README_TXT="$(cat "${REPO_ROOT}/README.md")"
assert_contains "$README_TXT" "GPL-2.0-or-later" "README.md declara licencia GPL-2.0-or-later"
assert_contains "$README_TXT" "Cisco Systems, Inc." "README.md incluye aviso de no afiliación con Cisco Systems, Inc."
assert_contains "$README_TXT" "ClamAV®" "README.md incluye aviso nominativo de marca ClamAV®"
assert_not_contains "$README_TXT" ".dev_cache" "README.md cumple Firewall Git (sin .dev_cache)"
assert_not_contains "$README_TXT" ".agents" "README.md cumple Firewall Git (sin .agents)"

LEGACY_FILES_COUNT="$(find "${REPO_ROOT}/bin" "${REPO_ROOT}/desktop" "${REPO_ROOT}/etc" -name '*clamav-guard*' | wc -l | tr -d ' ')"
assert_eq "0" "$LEGACY_FILES_COUNT" "Cero archivos con nombre clamav-guard* en bin/, desktop/ y etc/"

printf '\n=== [2/4] Migración automática no destructiva clamav-guard -> clamguard ===\n'

# Sembrar instalación previa clamav-guard en el sandbox
mkdir -p \
  "${CG_ROOT_PREFIX}/etc/clamav-guard" \
  "${CG_ROOT_PREFIX}/var/lib/clamav-guard" \
  "${CG_ROOT_PREFIX}/var/quarantine/clamav/blobs" \
  "${CG_ROOT_PREFIX}/home/alice/.config/clamav-guard"

printf 'CG_ACTIVE_PROFILE="ligero"\nCG_ACTIVE_ROLE="dev"\n' > "${CG_ROOT_PREFIX}/etc/clamav-guard/config.conf"
printf 'E-LEGACY-01\t1\tall\t*.iso\tISOs heredadas\n' > "${CG_ROOT_PREFIX}/etc/clamav-guard/exclusions.tsv"
printf '0000000000000000000000000000000000000000000000000000000000000001\tarchivo.bin\t2026-01-01T00:00:00Z\n' > "${CG_ROOT_PREFIX}/etc/clamav-guard/whitelist.tsv"
printf '2026-01-01T00:00:00Z\tpath\t1000\t/home/alice\t5\t0\t2\tclean\n' > "${CG_ROOT_PREFIX}/var/lib/clamav-guard/history.tsv"
printf '1767225600\n' > "${CG_ROOT_PREFIX}/var/lib/clamav-guard/last_incremental.ts"
printf 'CG_USER_NOTIFY_LEVEL="threats-only"\n' > "${CG_ROOT_PREFIX}/home/alice/.config/clamav-guard/user.conf"

BLOB_FILE="${CG_ROOT_PREFIX}/var/quarantine/clamav/blobs/Q-20260101000000-abcdef.quar"
printf 'migrated-eicar-payload' > "$BLOB_FILE"
BLOB_SHA="$(sha256sum "$BLOB_FILE" | awk '{print $1}')"
BLOB_SIZE="$(stat -c '%s' "$BLOB_FILE")"
ORIG_B64="$(printf '%s' '/home/alice/Descargas/sospechoso.bin' | base64 -w0)"
printf 'QID\tTIMESTAMP_ISO\tOWNER_UID\tOWNER_USER\tORIGIN_TYPE\tTHREAT_NAME\tSHA256\tSIZE_BYTES\tORIG_MODE\tORIG_PATH_B64\tSTORED_FILENAME\tSTATUS\n' > "${CG_ROOT_PREFIX}/var/quarantine/clamav/manifest.tsv"
printf 'Q-20260101000000-abcdef\t2026-01-01T00:00:00Z\t1000\talice\tmanual\tEicar-Test\t%s\t%s\t0644\t%s\tQ-20260101000000-abcdef.quar\tquarantined\n' \
  "$BLOB_SHA" "$BLOB_SIZE" "$ORIG_B64" >> "${CG_ROOT_PREFIX}/var/quarantine/clamav/manifest.tsv"

cat > "${CG_ROOT_PREFIX}/etc/clamav/clamd.conf" <<'EOF'
LocalSocket /run/clamav/clamd.ctl
# BEGIN CLAMAV-GUARD MANAGED BLOCK
OnAccessIncludePath /home/alice/Descargas
# END CLAMAV-GUARD MANAGED BLOCK
EOF

touch \
  "${CG_ROOT_PREFIX}/usr/local/bin/clamav-guard" \
  "${CG_ROOT_PREFIX}/etc/systemd/system/clamav-guard-incremental.timer" \
  "${CG_ROOT_PREFIX}/etc/polkit-1/rules.d/50-clamav-guard.rules" \
  "${CG_ROOT_PREFIX}/etc/udev/rules.d/99-clamav-guard-usb.rules" \
  "${CG_ROOT_PREFIX}/etc/tmpfiles.d/clamav-guard.conf"

# Ejecutar instalación de Workstation-ClamGuard sobre la instalación heredada
INST_RC=0
"${REPO_ROOT}/bin/clamguard" install --profile ligero --role dev --yes >/dev/null 2>&1 || INST_RC=$?
assert_eq "0" "$INST_RC" "clamguard install completa migración desde clamav-guard con rc=0"

assert_file_exists "${CG_ROOT_PREFIX}/var/quarantine/clamguard/manifest.tsv" "Manifiesto de cuarentena migrado a /var/quarantine/clamguard/manifest.tsv"
assert_file_exists "${CG_ROOT_PREFIX}/var/quarantine/clamguard/blobs/Q-20260101000000-abcdef.quar" "Blob de cuarentena migrado intacto"

VERIFY_RC=0
"${REPO_ROOT}/bin/clamguard" quarantine verify Q-20260101000000-abcdef >/dev/null 2>&1 || VERIFY_RC=$?
assert_eq "0" "$VERIFY_RC" "Verificación SHA-256 de cuarentena migrada pasa con rc=0"

assert_contains "$(cat "${CG_ROOT_PREFIX}/etc/clamguard/exclusions.tsv")" "E-LEGACY-01" "Exclusiones migradas preservan regla heredada"
assert_contains "$(cat "${CG_ROOT_PREFIX}/etc/clamguard/whitelist.tsv")" "archivo.bin" "Lista blanca migrada preserva hash heredado"
assert_contains "$(cat "${CG_ROOT_PREFIX}/var/lib/clamguard/history.tsv")" "/home/alice" "Historial migrado preserva eventos previos"
assert_eq "1767225600" "$(cat "${CG_ROOT_PREFIX}/var/lib/clamguard/last_incremental.ts")" "Timestamp incremental migrado intacto"
assert_contains "$(cat "${CG_ROOT_PREFIX}/home/alice/.config/clamguard/user.conf")" "threats-only" "Preferencias de usuario migradas a ~/.config/clamguard/user.conf"
assert_not_contains "$(cat "${CG_ROOT_PREFIX}/etc/clamav/clamd.conf")" "BEGIN CLAMAV-GUARD MANAGED BLOCK" "Bloque heredado CLAMAV-GUARD eliminado de clamd.conf"

assert_file_not_exists "${CG_ROOT_PREFIX}/usr/local/bin/clamav-guard" "Binario heredado /usr/local/bin/clamav-guard retirado"
assert_file_not_exists "${CG_ROOT_PREFIX}/etc/systemd/system/clamav-guard-incremental.timer" "Timer heredado clamav-guard-incremental.timer retirado"
assert_file_not_exists "${CG_ROOT_PREFIX}/etc/udev/rules.d/99-clamav-guard-usb.rules" "Regla udev heredada retirada"
assert_file_exists "${CG_ROOT_PREFIX}/usr/local/share/clamguard/LICENSE" "LICENSE instalado en /usr/local/share/clamguard/LICENSE"
assert_file_exists "${CG_ROOT_PREFIX}/usr/local/share/clamguard/BUILD_INFO" "BUILD_INFO generado en /usr/local/share/clamguard/BUILD_INFO"

printf '\n=== [3/4] clamguard about [--json] y GUI --self-check ===\n'

ABOUT_JSON="$("${REPO_ROOT}/bin/clamguard" about --json)"
assert_contains "$ABOUT_JSON" '"name": "Workstation-ClamGuard"' "about --json reporta nombre Workstation-ClamGuard"
assert_contains "$ABOUT_JSON" '"version": "1.0.0"' "about --json reporta versión 1.0.0"
assert_contains "$ABOUT_JSON" '"license": "GPL-2.0-or-later"' "about --json reporta licencia GPL-2.0-or-later"
assert_contains "$ABOUT_JSON" 'Cisco Systems, Inc.' "about --json incluye aviso de marca Cisco Systems, Inc."

ABOUT_TXT="$("${REPO_ROOT}/bin/clamguard" about)"
assert_contains "$ABOUT_TXT" "Workstation-ClamGuard v1.0.0" "about en texto muestra cabecera v1.0.0"

if command -v python3 >/dev/null 2>&1; then
  TRAY_SELF="$("${REPO_ROOT}/desktop/clamguard-tray" --self-check 2>/dev/null || true)"
  assert_contains "$TRAY_SELF" '"control_center_tabs": 5' "clamguard-tray --self-check mantiene 5 pestañas en el Centro de Control"
fi

printf '\n=== [4/4] clamguard update --check, auto-actualización Git y Polkit Nivel 3 ===\n'

REMOTE_BARE="${SANDBOX}/remote.git"
WORK_SRC="${SANDBOX}/work_src"
git init --bare -b main "$REMOTE_BARE" >/dev/null 2>&1
mkdir -p "$WORK_SRC"
cp -a "${REPO_ROOT}/bin" "${REPO_ROOT}/lib" "${REPO_ROOT}/etc" "${REPO_ROOT}/desktop" "${REPO_ROOT}/plugins.d" "${REPO_ROOT}/LICENSE" "${REPO_ROOT}/README.md" "$WORK_SRC/"
git -C "$WORK_SRC" init -b main >/dev/null 2>&1
git -C "$WORK_SRC" config user.email "test@example.local"
git -C "$WORK_SRC" config user.name "Test Runner"
git -C "$WORK_SRC" add -A >/dev/null 2>&1
git -C "$WORK_SRC" commit -m "chore: release 1.0.0" >/dev/null 2>&1
COMMIT_1="$(git -C "$WORK_SRC" rev-parse HEAD)"
git -C "$WORK_SRC" remote add origin "$REMOTE_BARE"
git -C "$WORK_SRC" push -u origin main >/dev/null 2>&1

# Fijar BUILD_INFO local en COMMIT_1 -> debe reportar up_to_date
cat > "${CG_ROOT_PREFIX}/usr/local/share/clamguard/BUILD_INFO" <<EOF
CG_BUILD_VERSION="1.0.0"
CG_BUILD_COMMIT="${COMMIT_1}"
CG_BUILD_DATE_ISO="2026-12-26T00:00:00Z"
EOF

CHK1_JSON="$(CG_REPO_GIT_URL="$REMOTE_BARE" "${REPO_ROOT}/bin/clamguard" update --check --json)"
assert_contains "$CHK1_JSON" '"status": "up_to_date"' "update --check detecta instalación al día (up_to_date)"
assert_contains "$CHK1_JSON" '"update_available": false' "update --check reporta update_available=false cuando coincide commit"

# Publicar nuevo commit en el repositorio remoto bare
printf '\n# update test marker\n' >> "${WORK_SRC}/README.md"
git -C "$WORK_SRC" add README.md >/dev/null 2>&1
git -C "$WORK_SRC" commit -m "feat: patch 1.0.1" >/dev/null 2>&1
COMMIT_2="$(git -C "$WORK_SRC" rev-parse HEAD)"
git -C "$WORK_SRC" push origin main >/dev/null 2>&1

CHK2_JSON="$(CG_REPO_GIT_URL="$REMOTE_BARE" "${REPO_ROOT}/bin/clamguard" update --check --json)"
assert_contains "$CHK2_JSON" '"status": "update_available"' "update --check detecta actualización disponible (update_available)"
assert_contains "$CHK2_JSON" "\"remote_commit\": \"${COMMIT_2}\"" "update --check reporta hash remoto actualizado"

# Aplicar actualización completa contra el remoto bare (ADR-017: commit sintético local sin firma SSH)
UPD_RC=0
CG_REPO_GIT_URL="$REMOTE_BARE" "${REPO_ROOT}/bin/clamguard" update --allow-unsigned >/dev/null 2>&1 || UPD_RC=$?
assert_eq "0" "$UPD_RC" "clamguard update clona, valida sintaxis e instala con rc=0"
assert_contains "$(cat "${CG_ROOT_PREFIX}/usr/local/share/clamguard/BUILD_INFO")" "CG_BUILD_COMMIT=\"${COMMIT_2}\"" "BUILD_INFO actualizado al nuevo commit remoto"

CHK3_JSON="$(CG_REPO_GIT_URL="$REMOTE_BARE" "${REPO_ROOT}/bin/clamguard" update --check --json)"
assert_contains "$CHK3_JSON" '"status": "up_to_date"' "Tras clamguard update el estado vuelve a up_to_date"

# Verificar delegación Polkit Nivel 3 como usuario estándar (sin CG_ALLOW_NONROOT_SANDBOX)
: > "$PKEXEC_LOG"
DELEG_RC=0
CG_ALLOW_NONROOT_SANDBOX=0 CG_REPO_GIT_URL="$REMOTE_BARE" "${REPO_ROOT}/bin/clamguard" update --allow-unsigned >/dev/null 2>&1 || DELEG_RC=$?
assert_eq "0" "$DELEG_RC" "clamguard update sin root delega vía pkexec con rc=0"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-admin-pkexec self-update" "Delegación Polkit Nivel 3 invoca clamguard-admin-pkexec self-update"

printf '\n==============================================================================\n'
printf 'Resumen Fase 16: PASS=%d | FAIL=%d\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '==============================================================================\n'
(( FAIL_COUNT == 0 ))

#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase2_quarantine_polkit.sh — Suite de pruebas en sandbox (Fase 002)
# Valida Cuarentena TSV v1 (12 columnas, flock, SHA-256, ORIG_PATH_B64, 000),
# aislamiento multi-usuario Polkit (PKEXEC_UID == OWNER_UID), Zero-Trust en
# ~/.config/clamguard/user.conf, purga por antigüedad y despliegue pkg_manager.
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/clamguard"
PKEXEC_HELPER="${REPO_ROOT}/bin/clamguard-pkexec"

TEST_TMP="$(mktemp -d)"
trap 'rm -rf "$TEST_TMP"' EXIT

MOCK_BIN="${TEST_TMP}/mock_bin"
MOCK_LOG_DIR="${TEST_TMP}/mock_logs"
RESULTS_FILE="${TEST_TMP}/results.log"
mkdir -p "$MOCK_BIN" "$MOCK_LOG_DIR"
: > "$RESULTS_FILE"

# ------------------------------------------------------------------------------
# Utilidades de aserción
# ------------------------------------------------------------------------------
pass() {
  printf 'PASS\n' >> "$RESULTS_FILE"
  printf '[✔] %s\n' "$1"
}

fail() {
  printf 'FAIL\n' >> "$RESULTS_FILE"
  printf '[❌] %s\n' "$1" >&2
}

assert_eq() {
  local expected="$1"
  local actual="$2"
  local label="$3"
  if [[ "$expected" == "$actual" ]]; then
    pass "${label} (=${actual})"
  else
    fail "${label}: esperado='${expected}', obtenido='${actual}'"
  fi
}

assert_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    pass "${label}"
  else
    fail "${label}: no se encontró '${needle}'"
  fi
}

assert_not_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if [[ "$haystack" != *"$needle"* ]]; then
    pass "${label}"
  else
    fail "${label}: no debería contener '${needle}'"
  fi
}

assert_file_exists() {
  local filepath="$1"
  local label="$2"
  if [[ -e "$filepath" ]]; then
    pass "${label}"
  else
    fail "${label}: no existe ${filepath}"
  fi
}

assert_file_not_exists() {
  local filepath="$1"
  local label="$2"
  if [[ ! -e "$filepath" ]]; then
    pass "${label}"
  else
    fail "${label}: todavía existe ${filepath}"
  fi
}

# ------------------------------------------------------------------------------
# Mocks aislados (pkexec, apt-get, systemctl, nproc, fangfrisch)
# ------------------------------------------------------------------------------
setup_mocks() {
  cat > "${MOCK_BIN}/pkexec" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${MOCK_LOG_DIR}/pkexec.log"
export PKEXEC_UID="${MOCK_CALLER_UID:-1000}"
export CG_ALLOW_NONROOT_SANDBOX=1
exec "$@"
EOF

  cat > "${MOCK_BIN}/apt-get" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${MOCK_LOG_DIR}/apt-get.log"
exit 0
EOF

  cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${MOCK_LOG_DIR}/systemctl.log"
exit 0
EOF

  cat > "${MOCK_BIN}/nproc" <<'EOF'
#!/usr/bin/env bash
printf '4\n'
EOF

  cat > "${MOCK_BIN}/fangfrisch" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

  chmod +x "${MOCK_BIN}/pkexec" "${MOCK_BIN}/apt-get" "${MOCK_BIN}/systemctl" "${MOCK_BIN}/nproc" "${MOCK_BIN}/fangfrisch"
}

setup_mocks
export PATH="${MOCK_BIN}:${PATH}"
export MOCK_LOG_DIR
export NO_COLOR=1

SB="${TEST_TMP}/sandbox"
mkdir -p "${SB}/home/alice/Mis Documentos" "${SB}/home/bob/Descargas" "${SB}/proc" "${SB}/sys/class/power_supply"
printf 'MemTotal:       8192000 kB\n' > "${SB}/proc/meminfo"

# ------------------------------------------------------------------------------
# [1/7] Aislamiento transaccional TSV v1 con espacios/caracteres especiales, 000 y symlinks
# ------------------------------------------------------------------------------
printf '\n=== [1/7] Aislamiento TSV v1, ORIG_PATH_B64, permisos 000 y rechazo de symlinks ===\n'

SPECIAL_FILE="${SB}/home/alice/Mis Documentos/Factura (2026) #1 & copia.doc.exe"
printf 'EICAR-SIMULATED-PAYLOAD-ALPHA-001\n' > "$SPECIAL_FILE"
chmod 0750 "$SPECIAL_FILE"
ORIG_SHA="$(sha256sum -- "$SPECIAL_FILE" | awk '{print $1}')"

# Crear un symlink para verificar que es rechazado
TARGET_SAFE="${SB}/home/alice/archivo_seguro.txt"
SYMLINK_ATTACK="${SB}/home/alice/enlace_malicioso.txt"
printf 'no-tocar\n' > "$TARGET_SAFE"
ln -s "$TARGET_SAFE" "$SYMLINK_ATTACK"

QID_SPECIAL="$(
  export CG_ROOT_PREFIX="$SB"
  export CG_ALLOW_NONROOT_SANDBOX=1
  export CG_SANDBOX_FORCE_OWNER_UID=1000
  export CG_SANDBOX_FORCE_OWNER_USER=alice
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/quarantine.sh"
  cg_quarantine_isolate --print-qid "$SPECIAL_FILE" "Win.Trojan.Agent-123" "local"
)"

if [[ "$QID_SPECIAL" =~ ^Q-[0-9]{14}-[a-f0-9]{6,12}$ ]]; then
  pass "QID generado cumple regex estricto (${QID_SPECIAL})"
else
  fail "QID generado no cumple regex: '${QID_SPECIAL}'"
fi

assert_file_not_exists "$SPECIAL_FILE" "Archivo original movido fuera de la ruta origen"
BLOB_SPECIAL="${SB}/var/quarantine/clamguard/blobs/${QID_SPECIAL}.quar"
MANIFEST="${SB}/var/quarantine/clamguard/manifest.tsv"

assert_file_exists "$BLOB_SPECIAL" "Blob .quar creado en blobs/"
assert_eq "0" "$(stat -c '%a' -- "$BLOB_SPECIAL")" "Blob .quar tiene permisos inertes 000"
assert_eq "600" "$(stat -c '%a' -- "$MANIFEST")" "manifest.tsv tiene permisos 0600"
assert_eq "12" "$(awk -F'\t' 'NR==1{print NF}' "$MANIFEST")" "Encabezado manifest.tsv tiene exactamente 12 columnas"
assert_eq "12" "$(awk -F'\t' -v q="$QID_SPECIAL" '$1==q{print NF}' "$MANIFEST")" "Fila de datos manifest.tsv tiene exactamente 12 columnas"
assert_eq "1000" "$(awk -F'\t' -v q="$QID_SPECIAL" '$1==q{print $3}' "$MANIFEST")" "OWNER_UID registrado correctamente (1000)"
assert_eq "750" "$(awk -F'\t' -v q="$QID_SPECIAL" '$1==q{print $9}' "$MANIFEST")" "ORIG_MODE preservado (750)"
assert_eq "quarantined" "$(awk -F'\t' -v q="$QID_SPECIAL" '$1==q{print $12}' "$MANIFEST")" "STATUS inicial es quarantined"

B64_COL="$(awk -F'\t' -v q="$QID_SPECIAL" '$1==q{print $10}' "$MANIFEST")"
DECODED_PATH="$(printf '%s' "$B64_COL" | base64 -d)"
assert_eq "$SPECIAL_FILE" "$DECODED_PATH" "ORIG_PATH_B64 decodifica exactamente ruta con espacios y caracteres especiales"

# Rechazo de symlink
set +e
(
  export CG_ROOT_PREFIX="$SB"
  export CG_ALLOW_NONROOT_SANDBOX=1
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/quarantine.sh"
  cg_quarantine_isolate "$SYMLINK_ATTACK" "Symlink.Test" "local" >/dev/null 2>&1
)
rc_sym=$?
set -e
if [[ "$rc_sym" -ne 0 ]]; then
  pass "Rechazo de enlace simbólico al aislar (rc=${rc_sym})"
else
  fail "Symlink debió ser rechazado por cg_quarantine_isolate"
fi
assert_file_exists "$TARGET_SAFE" "Destino del symlink permaneció intacto"

# ------------------------------------------------------------------------------
# [2/7] Verificación SHA-256 (intacto vs manipulado)
# ------------------------------------------------------------------------------
printf '\n=== [2/7] Verificación SHA-256 (verify intacto vs blob corrupto) ===\n'

CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" quarantine verify "$QID_SPECIAL" >/dev/null
pass "quarantine verify exitoso sobre blob intacto"
assert_eq "0" "$(stat -c '%a' -- "$BLOB_SPECIAL")" "Blob .quar conserva permisos 000 tras verify"

CORRUPT_FILE="${SB}/home/alice/corrupto.bin"
printf 'PAYLOAD-ORIGINAL-INTACTO\n' > "$CORRUPT_FILE"
QID_CORRUPT="$(
  export CG_ROOT_PREFIX="$SB"
  export CG_ALLOW_NONROOT_SANDBOX=1
  export CG_SANDBOX_FORCE_OWNER_UID=1000
  export CG_SANDBOX_FORCE_OWNER_USER=alice
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/quarantine.sh"
  cg_quarantine_isolate --print-qid "$CORRUPT_FILE" "Test.Corrupt" "local"
)"
BLOB_CORRUPT="${SB}/var/quarantine/clamguard/blobs/${QID_CORRUPT}.quar"
chmod 0600 "$BLOB_CORRUPT"
printf 'TAMPERED-BYTE\n' >> "$BLOB_CORRUPT"
chmod 0000 "$BLOB_CORRUPT"

set +e
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" quarantine verify "$QID_CORRUPT" >/dev/null 2>&1
rc_verify_bad=$?
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" quarantine restore "$QID_CORRUPT" >/dev/null 2>&1
rc_restore_bad=$?
set -e
if [[ "$rc_verify_bad" -ne 0 ]]; then
  pass "quarantine verify detecta corrupción SHA-256 (rc=${rc_verify_bad})"
else
  fail "quarantine verify debió fallar en blob corrupto"
fi
if [[ "$rc_restore_bad" -ne 0 ]]; then
  pass "quarantine restore aborta restauración de blob corrupto (rc=${rc_restore_bad})"
else
  fail "quarantine restore debió abortar en blob corrupto"
fi
assert_file_not_exists "$CORRUPT_FILE" "Archivo corrupto no fue restaurado al destino"
assert_eq "0" "$(stat -c '%a' -- "$BLOB_CORRUPT")" "Blob corrupto vuelve a permisos 000 tras aborto"

# ------------------------------------------------------------------------------
# [3/7] Restauración segura verificada por SHA-256
# ------------------------------------------------------------------------------
printf '\n=== [3/7] Restauración segura (restore) ===\n'

CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" quarantine restore "$QID_SPECIAL" >/dev/null
assert_file_exists "$SPECIAL_FILE" "Archivo restaurado en ruta original con espacios y símbolos"
assert_eq "$ORIG_SHA" "$(sha256sum -- "$SPECIAL_FILE" | awk '{print $1}')" "Hash SHA-256 restaurado es idéntico"
assert_eq "750" "$(stat -c '%a' -- "$SPECIAL_FILE")" "Permisos octales originales restaurados (750)"
assert_file_not_exists "$BLOB_SPECIAL" "Blob .quar eliminado tras restauración"
assert_eq "restored" "$(awk -F'\t' -v q="$QID_SPECIAL" '$1==q{print $12}' "$MANIFEST")" "STATUS actualizado a restored en manifest.tsv"

# ------------------------------------------------------------------------------
# [4/7] Aislamiento Multi-Usuario Polkit (clamguard-pkexec + delegación CLI)
# ------------------------------------------------------------------------------
printf '\n=== [4/7] Aislamiento Polkit multi-usuario (UID 1000 vs UID 1001) e invariantes pkexec ===\n'

ALICE_FILE="${SB}/home/alice/Mis Documentos/secreto_alice.pdf"
BOB_FILE="${SB}/home/bob/Descargas/archivo_bob.zip"
printf 'ALICE-DATA-1000\n' > "$ALICE_FILE"
printf 'BOB-DATA-1001\n' > "$BOB_FILE"
chmod 0640 "$ALICE_FILE" "$BOB_FILE"

QID_ALICE="$(
  export CG_ROOT_PREFIX="$SB"
  export CG_ALLOW_NONROOT_SANDBOX=1
  export CG_SANDBOX_FORCE_OWNER_UID=1000
  export CG_SANDBOX_FORCE_OWNER_USER=alice
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/quarantine.sh"
  cg_quarantine_isolate --print-qid "$ALICE_FILE" "PDF.Malware.Alice" "local"
)"

QID_BOB="$(
  export CG_ROOT_PREFIX="$SB"
  export CG_ALLOW_NONROOT_SANDBOX=1
  export CG_SANDBOX_FORCE_OWNER_UID=1001
  export CG_SANDBOX_FORCE_OWNER_USER=bob
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/quarantine.sh"
  cg_quarantine_isolate --print-qid "$BOB_FILE" "Zip.Malware.Bob" "usb"
)"

# Invariante 1: sin PKEXEC_UID o no numérico -> exit 126
set +e
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 env -u PKEXEC_UID "$PKEXEC_HELPER" quarantine-list >/dev/null 2>&1
rc_nouid=$?
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID="notanumber" "$PKEXEC_HELPER" quarantine-list >/dev/null 2>&1
rc_baduid=$?
# Invariante 2: QID malformado / traversal / metacaracteres -> exit != 0
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID=1001 "$PKEXEC_HELPER" quarantine-restore "../etc/passwd" >/dev/null 2>&1
rc_trav=$?
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID=1001 "$PKEXEC_HELPER" quarantine-restore "Q-123;id" >/dev/null 2>&1
rc_meta=$?
set -e

assert_eq "126" "$rc_nouid" "Invariante 1: sin PKEXEC_UID aborta con 126"
assert_eq "126" "$rc_baduid" "Invariante 1: PKEXEC_UID no numérico aborta con 126"
if [[ "$rc_trav" -ne 0 ]]; then pass "Invariante 2: rechaza path traversal (rc=${rc_trav})"; else fail "Invariante 2: debió rechazar traversal"; fi
if [[ "$rc_meta" -ne 0 ]]; then pass "Invariante 2: rechaza metacaracteres en QID (rc=${rc_meta})"; else fail "Invariante 2: debió rechazar metacaracteres"; fi

# Invariante 3: Bob (UID 1001) no ve, no restaura y no borra elementos de Alice (UID 1000)
BOB_LIST="$(CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID=1001 "$PKEXEC_HELPER" quarantine-list)"
assert_contains "$BOB_LIST" "$QID_BOB" "Polkit list (UID 1001) muestra elemento propio de Bob"
assert_not_contains "$BOB_LIST" "$QID_ALICE" "Polkit list (UID 1001) oculta QID de Alice (UID 1000)"
assert_not_contains "$BOB_LIST" "secreto_alice.pdf" "Polkit list (UID 1001) no filtra rutas de Alice"

set +e
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID=1001 "$PKEXEC_HELPER" quarantine-restore "$QID_ALICE" >/dev/null 2>&1
rc_cross_restore=$?
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID=1001 "$PKEXEC_HELPER" quarantine-delete "$QID_ALICE" >/dev/null 2>&1
rc_cross_delete=$?
set -e
assert_eq "126" "$rc_cross_restore" "Invariante 3: UID 1001 bloqueado al restaurar QID de UID 1000"
assert_eq "126" "$rc_cross_delete" "Invariante 3: UID 1001 bloqueado al borrar QID de UID 1000"
assert_eq "quarantined" "$(awk -F'\t' -v q="$QID_ALICE" '$1==q{print $12}' "$MANIFEST")" "QID de Alice sigue quarantined tras intentos de Bob"

# Delegación automática CLI sin root vía mock pkexec
if [[ $EUID -ne 0 ]]; then
  : > "${MOCK_LOG_DIR}/pkexec.log"
  CG_ROOT_PREFIX="$SB" MOCK_CALLER_UID=1000 "$CLI" quarantine restore "$QID_ALICE" >/dev/null
  assert_file_exists "$ALICE_FILE" "Delegación CLI->pkexec permite a Alice (UID 1000) restaurar su propio archivo"
  assert_contains "$(cat "${MOCK_LOG_DIR}/pkexec.log")" "quarantine-restore ${QID_ALICE}" "CLI invocó pkexec clamguard-pkexec quarantine-restore"

  CG_ROOT_PREFIX="$SB" MOCK_CALLER_UID=1001 "$CLI" quarantine delete "$QID_BOB" >/dev/null
  assert_eq "deleted" "$(awk -F'\t' -v q="$QID_BOB" '$1==q{print $12}' "$MANIFEST")" "Delegación CLI->pkexec permite a Bob (UID 1001) borrar su propio archivo"
fi

# ------------------------------------------------------------------------------
# [5/7] Gobernanza Multi-Usuario Zero-Trust (lib/user_policy.sh)
# ------------------------------------------------------------------------------
printf '\n=== [5/7] Gobernanza Zero-Trust en ~/.config/clamguard/user.conf ===\n'

mkdir -p "${SB}/etc/clamguard" "${SB}/home/alice/.config/clamguard"
cp "${REPO_ROOT}/etc/config.conf" "${SB}/etc/clamguard/config.conf"
cat > "${SB}/home/alice/.config/clamguard/user.conf" <<EOF
# Intento malicioso de elevar política global desde user.conf (debe ignorarse)
CG_ALLOW_USER_EXCLUSIONS="true"
CG_USER_NOTIFY_LEVEL="threats-only"
CG_USER_EXTRA_SCAN_PATHS="${SB}/home/alice/Mis Documentos|/etc/shadow"
CG_USER_EXCLUDE_PATTERNS="*/mis_vms/*|/etc/*|${SB}/home/bob/*"
EOF

# Caso A: CG_ALLOW_USER_EXCLUSIONS="false" (default Zero-Trust)
(
  export CG_ROOT_PREFIX="$SB"
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/user_policy.sh"
  cg_user_policy_load "alice" >/dev/null 2>&1

  assert_eq "false" "$CG_ALLOW_USER_EXCLUSIONS" "Zero-Trust: user.conf no puede alterar CG_ALLOW_USER_EXCLUSIONS"
  assert_eq "" "$CG_EFF_USER_EXCLUDE_PATTERNS" "Zero-Trust: exclusiones de usuario bloqueadas con ALLOW_USER_EXCLUSIONS=false"
  assert_eq "threats-only" "$CG_EFF_USER_NOTIFY_LEVEL" "Preferencia CG_USER_NOTIFY_LEVEL aceptada"
  assert_eq "${SB}/home/alice/Mis Documentos" "$CG_EFF_USER_EXTRA_SCAN_PATHS" "Ruta extra dentro de HOME aceptada y /etc/shadow descartada"
)

# Caso B: Admin habilita explícitamente CG_ALLOW_USER_EXCLUSIONS="true" en /etc/clamguard/config.conf
(
  export CG_ROOT_PREFIX="$SB"
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/user_policy.sh"
  cg_set_config_key "${SB}/etc/clamguard/config.conf" "CG_ALLOW_USER_EXCLUSIONS" "true"
  cg_user_policy_load "alice" >/dev/null 2>&1

  assert_eq "true" "$CG_ALLOW_USER_EXCLUSIONS" "Admin habilita CG_ALLOW_USER_EXCLUSIONS=true"
  assert_contains "$CG_EFF_USER_EXCLUDE_PATTERNS" "${SB}/home/alice/*/mis_vms/*" "Exclusión de usuario acotada a HOME aceptada"
  assert_not_contains "$CG_EFF_USER_EXCLUDE_PATTERNS" "/etc/*" "Exclusión sobre /etc/* rechazada incluso con ALLOW_USER_EXCLUSIONS=true"
  assert_not_contains "$CG_EFF_USER_EXCLUDE_PATTERNS" "/home/bob/*" "Exclusión sobre HOME de otro usuario rechazada"
)

# ------------------------------------------------------------------------------
# [6/7] Purga automática por antigüedad (purge --older-than-days 90)
# ------------------------------------------------------------------------------
printf '\n=== [6/7] Purga de cuarentena por antigüedad (purge --older-than-days 90) ===\n'

OLD_FILE="${SB}/home/alice/antiguo.exe"
NEW_FILE="${SB}/home/alice/reciente.exe"
printf 'OLD-MALWARE\n' > "$OLD_FILE"
printf 'NEW-MALWARE\n' > "$NEW_FILE"

QID_OLD="$(
  export CG_ROOT_PREFIX="$SB"
  export CG_ALLOW_NONROOT_SANDBOX=1
  export CG_QUARANTINE_NOW_ISO="2026-08-01T00:00:00Z"
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/quarantine.sh"
  cg_quarantine_isolate --print-qid "$OLD_FILE" "Old.Trojan" "local"
)"

QID_NEW="$(
  export CG_ROOT_PREFIX="$SB"
  export CG_ALLOW_NONROOT_SANDBOX=1
  source "${REPO_ROOT}/lib/core.sh"
  source "${REPO_ROOT}/lib/quarantine.sh"
  cg_quarantine_isolate --print-qid "$NEW_FILE" "New.Trojan" "local"
)"

CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" quarantine purge --older-than-days 90 >/dev/null
assert_file_not_exists "${SB}/var/quarantine/clamguard/blobs/${QID_OLD}.quar" "Blob expirado (>90 días) eliminado por purge"
assert_eq "purged" "$(awk -F'\t' -v q="$QID_OLD" '$1==q{print $12}' "$MANIFEST")" "STATUS de elemento expirado actualizado a purged"
assert_file_exists "${SB}/var/quarantine/clamguard/blobs/${QID_NEW}.quar" "Blob reciente preservado por purge"
assert_eq "quarantined" "$(awk -F'\t' -v q="$QID_NEW" '$1==q{print $12}' "$MANIFEST")" "STATUS de elemento reciente sigue quarantined"

# ------------------------------------------------------------------------------
# [7/7] Concurrencia flock + despliegue Polkit en pkg_manager
# ------------------------------------------------------------------------------
printf '\n=== [7/7] Concurrencia flock (5 aislamientos paralelos) y despliegue Polkit ===\n'

SB_CONC="${TEST_TMP}/sb_conc"
mkdir -p "${SB_CONC}/tmp" "${SB_CONC}/proc" "${SB_CONC}/sys/class/power_supply"
printf 'MemTotal:       8192000 kB\n' > "${SB_CONC}/proc/meminfo"

pids=()
for i in 1 2 3 4 5; do
  f="${SB_CONC}/tmp/concurrent_${i}.bin"
  printf 'CONCURRENT-PAYLOAD-%s\n' "$i" > "$f"
  (
    export CG_ROOT_PREFIX="$SB_CONC"
    export CG_ALLOW_NONROOT_SANDBOX=1
    source "${REPO_ROOT}/lib/core.sh"
    source "${REPO_ROOT}/lib/quarantine.sh"
    cg_quarantine_isolate --print-qid "$f" "Concurrent.Test.${i}" "local" >/dev/null
  ) &
  pids+=("$!")
done
for pid in "${pids[@]}"; do
  wait "$pid"
done

CONC_MANIFEST="${SB_CONC}/var/quarantine/clamguard/manifest.tsv"
CONC_ROWS="$(awk -F'\t' 'NR > 1 && NF == 12 { c++ } END { print c+0 }' "$CONC_MANIFEST")"
CONC_BAD="$(awk -F'\t' 'NF != 12 { c++ } END { print c+0 }' "$CONC_MANIFEST")"
assert_eq "5" "$CONC_ROWS" "flock: 5 aislamientos paralelos producen 5 filas íntegras"
assert_eq "0" "$CONC_BAD" "flock: 0 filas corruptas en manifest.tsv"

# Verificar instalación y desinstalación del helper Polkit y política XML vía pkg_manager
CG_ROOT_PREFIX="$SB_CONC" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" install --profile ligero --role office --yes >/dev/null
assert_file_exists "${SB_CONC}/usr/local/libexec/clamguard/clamguard-pkexec" "pkg_manager instala clamguard-pkexec"
assert_eq "755" "$(stat -c '%a' -- "${SB_CONC}/usr/local/libexec/clamguard/clamguard-pkexec")" "clamguard-pkexec instalado con 0755"
assert_file_exists "${SB_CONC}/usr/share/polkit-1/actions/org.clamguard.policy" "pkg_manager instala org.clamguard.policy"

CG_ROOT_PREFIX="$SB_CONC" CG_ALLOW_NONROOT_SANDBOX=1 "$CLI" uninstall >/dev/null
assert_file_not_exists "${SB_CONC}/usr/local/libexec/clamguard/clamguard-pkexec" "uninstall elimina clamguard-pkexec"
assert_file_not_exists "${SB_CONC}/usr/share/polkit-1/actions/org.clamguard.policy" "uninstall elimina org.clamguard.policy"

TESTS_RUN="$(wc -l < "$RESULTS_FILE" | tr -d ' ')"
TESTS_FAILED="$(grep -c '^FAIL$' "$RESULTS_FILE" || true)"

printf '\n------------------------------------------------------------\n'
printf 'Resumen Fase 002 Sandbox Tests: %d ejecutados, %d fallidos\n' "$TESTS_RUN" "$TESTS_FAILED"
printf -- '------------------------------------------------------------\n'

if (( TESTS_FAILED > 0 )); then
  exit 1
fi
exit 0

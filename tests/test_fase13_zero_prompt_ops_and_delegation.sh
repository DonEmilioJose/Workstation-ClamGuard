#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase13_zero_prompt_ops_and_delegation.sh
# Validación Fase 13 (ADR-011):
#   1. Aislamiento de resolución de helpers en sandbox (CG_ROOT_PREFIX) vs host
#   2. Delegación Nivel 1 (clamguard-ops-pkexec, 0 contraseñas) para:
#      signatures update/fangfrisch-sync, pause resume, scan usb,
#      quarantine list/verify/restore/delete propios + aislamiento UID (126)
#   3. Delegación Nivel 3 (clamguard-admin-pkexec, auth_admin_keep) para:
#      pause set, whitelist add, quarantine list --all-users, quarantine purge,
#      paths sync (sin errores 'requiere privilegios de root')
#   4. Enrutamiento TUI y controles GUI GTK3 (ops vs admin) + --self-check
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

SANDBOX="$(mktemp -d /tmp/cg-test-fase13.XXXXXX)"
trap 'rm -rf "$SANDBOX"' EXIT

export CG_ROOT_PREFIX="${SANDBOX}/root"
export CG_ALLOW_NONROOT_SANDBOX=1
export HOME="${SANDBOX}/home_alice"
export NO_COLOR=1

MOCK_BIN="${SANDBOX}/mock_bin"
PKEXEC_LOG="${SANDBOX}/pkexec.log"
mkdir -p "$MOCK_BIN" "$HOME" \
  "${CG_ROOT_PREFIX}/etc/clamguard" \
  "${CG_ROOT_PREFIX}/etc/clamav" \
  "${CG_ROOT_PREFIX}/var/lib/clamav" \
  "${CG_ROOT_PREFIX}/var/lib/clamguard" \
  "${CG_ROOT_PREFIX}/var/quarantine/clamguard/blobs" \
  "${CG_ROOT_PREFIX}/var/log/clamguard" \
  "${CG_ROOT_PREFIX}/var/tmp/clamguard/jobs" \
  "${CG_ROOT_PREFIX}/run/lock" \
  "${CG_ROOT_PREFIX}/media/alice/USB1"

cp "${REPO_ROOT}/etc/config.conf" "${CG_ROOT_PREFIX}/etc/clamguard/config.conf"
cat > "${CG_ROOT_PREFIX}/etc/clamav/clamd.conf" <<'EOF'
LocalSocket /run/clamav/clamd.ctl
User clamav
EOF

# Mocks mínimos para ejecución aislada en sandbox
cat > "${MOCK_BIN}/pkexec" <<EOF
#!/usr/bin/env bash
set -euo pipefail
helper="\$1"
shift
printf '%s %s\n' "\$(basename "\$helper")" "\$*" >> "${PKEXEC_LOG}"
CG_ALLOW_NONROOT_SANDBOX=1 PKEXEC_UID="\${MOCK_PKEXEC_UID:-1001}" exec "\$helper" "\$@"
EOF
chmod +x "${MOCK_BIN}/pkexec"

cat > "${MOCK_BIN}/freshclam" <<'EOF'
#!/usr/bin/env bash
echo "freshclam mock ok"
exit 0
EOF
chmod +x "${MOCK_BIN}/freshclam"

cat > "${MOCK_BIN}/fangfrisch" <<'EOF'
#!/usr/bin/env bash
echo "fangfrisch mock ok"
exit 0
EOF
chmod +x "${MOCK_BIN}/fangfrisch"

cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "is-active" ]]; then
  echo "inactive"
  exit 3
fi
exit 0
EOF
chmod +x "${MOCK_BIN}/systemctl"

cat > "${MOCK_BIN}/clamscan" <<'EOF'
#!/usr/bin/env bash
echo "mock clamscan clean"
exit 0
EOF
chmod +x "${MOCK_BIN}/clamscan"

cat > "${MOCK_BIN}/findmnt" <<EOF
#!/usr/bin/env bash
echo "${CG_ROOT_PREFIX}/media/alice/USB1"
exit 0
EOF
chmod +x "${MOCK_BIN}/findmnt"

cat > "${MOCK_BIN}/mountpoint" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${MOCK_BIN}/mountpoint"

export PATH="${MOCK_BIN}:${PATH}"

# ------------------------------------------------------------------------------
# 1. Aislamiento de resolución de helpers en sandbox (nunca /usr/local/libexec)
# ------------------------------------------------------------------------------
printf '=== [1/4] Aislamiento de resolución de helpers en sandbox ===\n'
RESOLVED_OPS="$(bash -c 'source "'"${REPO_ROOT}/lib/scanner.sh"'"; _cg_scanner_resolve_ops_helper')"
assert_contains "$RESOLVED_OPS" "${REPO_ROOT}/bin/clamguard-ops-pkexec" "scanner.sh resuelve ops-pkexec dentro del repo en modo sandbox"
assert_not_contains "$RESOLVED_OPS" "/usr/local/libexec/" "scanner.sh nunca resuelve /usr/local/libexec/ con CG_ROOT_PREFIX"

# ------------------------------------------------------------------------------
# 2. Preparar cuarentena con blobs de Alice (UID 1001) y Bob (UID 1002)
# ------------------------------------------------------------------------------
printf '\n=== [2/4] Nivel 1 (ops-pkexec, 0 contraseñas) + aislamiento UID en cuarentena ===\n'

ALICE_FILE_1="${SANDBOX}/alice_doc1.txt"
ALICE_FILE_2="${SANDBOX}/alice_doc2.txt"
BOB_FILE="${SANDBOX}/bob_secret.txt"
printf 'archivo-alice-1\n' > "$ALICE_FILE_1"
printf 'archivo-alice-2\n' > "$ALICE_FILE_2"
printf 'archivo-bob-1\n' > "$BOB_FILE"

# Aislar usando lib/quarantine.sh con CG_ALLOW_NONROOT_SANDBOX=1 y luego ajustar OWNER_UID en manifest
QID_ALICE_1="$(bash -c 'source "'"${REPO_ROOT}/lib/quarantine.sh"'"; cg_quarantine_isolate --print-qid "'"$ALICE_FILE_1"'" "Test.Alice1" "local"')"
QID_ALICE_2="$(bash -c 'source "'"${REPO_ROOT}/lib/quarantine.sh"'"; cg_quarantine_isolate --print-qid "'"$ALICE_FILE_2"'" "Test.Alice2" "local"')"
QID_BOB="$(bash -c 'source "'"${REPO_ROOT}/lib/quarantine.sh"'"; cg_quarantine_isolate --print-qid "'"$BOB_FILE"'" "Test.Bob1" "local"')"

MANIFEST="${CG_ROOT_PREFIX}/var/quarantine/clamguard/manifest.tsv"
awk -F'\t' -v OFS='\t' -v qa1="$QID_ALICE_1" -v qa2="$QID_ALICE_2" -v qb="$QID_BOB" '
  NR==1 { print; next }
  $1==qa1 || $1==qa2 { $3="1001"; $4="alice" }
  $1==qb { $3="1002"; $4="bob" }
  { print }
' "$MANIFEST" > "${MANIFEST}.tmp" && mv -f "${MANIFEST}.tmp" "$MANIFEST"

# Ejecutar CLI simulando usuario estándar (CG_ALLOW_NONROOT_SANDBOX=0 en el caller; pkexec mock lo activa en el helper)
run_as_user() {
  env -u CG_ALLOW_NONROOT_SANDBOX MOCK_PKEXEC_UID="${1:-1001}" "${REPO_ROOT}/bin/clamguard" "${@:2}"
}

: > "$PKEXEC_LOG"

OUT="$(run_as_user 1001 signatures update 2>&1)"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-ops-pkexec signatures-update" "signatures update delega en ops-pkexec"
assert_not_contains "$OUT" "requiere privilegios de root" "signatures update no pide sudo"

OUT="$(run_as_user 1001 signatures fangfrisch-sync 2>&1)"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-ops-pkexec fangfrisch-sync" "fangfrisch-sync delega en ops-pkexec"

OUT="$(run_as_user 1001 pause resume all 2>&1)"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-ops-pkexec pause-resume all" "pause resume delega en ops-pkexec (Nivel 1, 0 contraseñas)"

OUT="$(run_as_user 1001 scan usb "${CG_ROOT_PREFIX}/media/alice/USB1" 2>&1)"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-ops-pkexec scan-usb " "scan usb delega en ops-pkexec"
assert_not_contains "$OUT" "requiere privilegios de root" "scan usb no pide sudo"

OUT="$(run_as_user 1001 quarantine list 2>&1)"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-ops-pkexec quarantine-list" "quarantine list delega en ops-pkexec"
assert_contains "$OUT" "$QID_ALICE_1" "quarantine list muestra QID propio de Alice"
assert_not_contains "$OUT" "$QID_BOB" "quarantine list oculta QID ajeno de Bob"

OUT="$(run_as_user 1001 quarantine verify 2>&1)"
RC_VER_ALL=$?
assert_eq "0" "$RC_VER_ALL" "quarantine verify sin QID verifica propios y omite ajenos (rc=0)"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-ops-pkexec quarantine-verify" "quarantine verify delega en ops-pkexec"
assert_contains "$OUT" "$QID_ALICE_1" "quarantine verify verifica QID de Alice"
assert_not_contains "$OUT" "$QID_BOB" "quarantine verify no expone QID de Bob"

set +e
run_as_user 1001 quarantine verify "$QID_BOB" >/dev/null 2>&1
RC_VER_BOB=$?
run_as_user 1001 quarantine restore "$QID_BOB" >/dev/null 2>&1
RC_RES_BOB=$?
run_as_user 1001 quarantine delete "$QID_BOB" >/dev/null 2>&1
RC_DEL_BOB=$?
set -e
assert_eq "126" "$RC_VER_BOB" "quarantine verify sobre QID ajeno devuelve 126"
assert_eq "126" "$RC_RES_BOB" "quarantine restore sobre QID ajeno devuelve 126"
assert_eq "126" "$RC_DEL_BOB" "quarantine delete sobre QID ajeno devuelve 126"

OUT="$(run_as_user 1001 quarantine restore "$QID_ALICE_1" 2>&1)"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-ops-pkexec quarantine-restore ${QID_ALICE_1}" "quarantine restore propio delega en ops-pkexec"
assert_eq "yes" "$( [[ -f "$ALICE_FILE_1" ]] && echo yes || echo no )" "archivo propio de Alice restaurado en disco"

OUT="$(run_as_user 1001 quarantine delete "$QID_ALICE_2" 2>&1)"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-ops-pkexec quarantine-delete ${QID_ALICE_2}" "quarantine delete propio delega en ops-pkexec"

# ------------------------------------------------------------------------------
# 3. Nivel 3 (admin-pkexec, auth_admin_keep) — cero bloqueos 'requiere root'
# ------------------------------------------------------------------------------
printf '\n=== [3/4] Nivel 3 (admin-pkexec, anti-tampering) y delegación total ===\n'

: > "$PKEXEC_LOG"

OUT="$(run_as_user 1001 pause set all 15m 2>&1)"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-admin-pkexec pause-set all 15m" "pause set delega en admin-pkexec"
assert_not_contains "$OUT" "requiere privilegios de root" "pause set no exige sudo manual"

WL_SAMPLE="${SANDBOX}/herramienta_legitima.bin"
printf 'contenido-legitimo-fase13\n' > "$WL_SAMPLE"
OUT="$(run_as_user 1001 whitelist add "$WL_SAMPLE" "MiHerramienta" 2>&1)"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-admin-pkexec whitelist-add " "whitelist add delega en admin-pkexec"
assert_not_contains "$OUT" "requiere privilegios de root" "whitelist add no exige sudo manual"
assert_contains "$(cat "${CG_ROOT_PREFIX}/etc/clamguard/whitelist.tsv")" "MiHerramienta" "whitelist.tsv registra la entrada añadida vía admin-pkexec"
assert_contains "$(cat "${CG_ROOT_PREFIX}/var/lib/clamav/clamguard-local.fp")" "MiHerramienta" "clamguard-local.fp sincronizado"

OUT="$(run_as_user 1001 quarantine list --all-users 2>&1)"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-admin-pkexec quarantine-list-all" "quarantine list --all-users delega en admin-pkexec"
assert_contains "$OUT" "$QID_BOB" "quarantine list --all-users incluye elementos de otros usuarios"

OUT="$(run_as_user 1001 quarantine purge --older-than-days 30 2>&1)"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-admin-pkexec quarantine-purge 30" "quarantine purge delega en admin-pkexec"
assert_not_contains "$OUT" "requiere privilegios de root" "quarantine purge no exige sudo manual"

OUT="$(run_as_user 1001 paths sync 2>&1)"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-admin-pkexec paths-sync" "paths sync delega en admin-pkexec"
assert_not_contains "$OUT" "requiere privilegios de root" "paths sync no exige sudo manual"

# ------------------------------------------------------------------------------
# 4. Verificación TUI y GUI GTK3 (--self-check y builders ops/admin)
# ------------------------------------------------------------------------------
printf '\n=== [4/4] Enrutamiento TUI y controles GUI GTK3 ===\n'

TUI_OUT="$(printf '11\n1\n0\n' | run_as_user 1001 tui 2>&1)"
assert_contains "$TUI_OUT" "MiHerramienta" "TUI opción 11 lista whitelist vía cg_cmd_whitelist"
assert_not_contains "$TUI_OUT" "requiere privilegios de root" "TUI opción 11 no exige root"

TRAY_SELF="$("${REPO_ROOT}/desktop/clamguard-tray" --self-check 2>&1)"
assert_contains "$TRAY_SELF" '"ok": true' "desktop/clamguard-tray --self-check OK"

TRAY_SRC="$(cat "${REPO_ROOT}/desktop/clamguard-tray")"
assert_contains "$TRAY_SRC" 'run_ops_action("pause-resume", "all"' "GUI: Reanudar protección usa ops-pkexec (Nivel 1)"
assert_contains "$TRAY_SRC" 'build_ops_command(self.app.paths, "quarantine-restore", qid)' "GUI: Restaurar cuarentena propia usa ops-pkexec"
assert_contains "$TRAY_SRC" 'build_ops_command(self.app.paths, "quarantine-delete", qid)' "GUI: Eliminar cuarentena propia usa ops-pkexec"
assert_contains "$TRAY_SRC" 'build_ops_command(self.app.paths, "quarantine-verify"' "GUI: Verificar SHA-256 usa ops-pkexec"
assert_contains "$TRAY_SRC" '"whitelist-trust-qid",' "GUI: Confiar falso positivo (.fp) permanece en admin-pkexec"

printf '\n============================================================\n'
printf 'Resultado Fase 13: %d PASS | %d FAIL\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '============================================================\n'
(( FAIL_COUNT == 0 ))

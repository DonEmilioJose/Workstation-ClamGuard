#!/usr/bin/env bash
# ==============================================================================
# tests/test_fase22_autoupdate_signed_ttl_unattended.sh
# Validación Fase 22 (ADR-021) — 100% Sandbox (cero sudo real, cero Internet):
#   1. Clave pública SSH activa en etc/allowed_signers (cero clave privada en repo)
#      y siembra inteligente de /etc/clamguard/allowed_signers en install
#   2. Fast-path --skip-apt-if-present para equipos legados (dpkg-query omite apt-get)
#      y despliegue de unidades systemd ligeras (Nice=19, idle, CPUQuota=25%)
#   3. Caché TTL ultraligera (< 300 B, --check --cached, --refresh-cache --quiet)
#      y degradación silenciosa offline
#   4. Polkit Nivel 1 (clamguard-ops-pkexec self-update-signed): rechazo --allow-unsigned
#      (rc=64), rechazo sin firma y atacante con Root-of-Trust Pinning (rc=65),
#      actualización firmada sin contraseña (rc=0) y delegación no-root hacia ops-pkexec
#   5. Polkit Nivel 3 (clamguard-admin-pkexec update-set-mode) y gobierno del timer
#   6. Orquestador --cron: manual, notify (notificación única por SHA) y unattended
#      con guardrails (job activo, batería, MemAvailable < 256 MiB, y aplicación limpia)
#   7. UX TUI (banner amarillo 0 ms) y GUI GTK3 (--self-check + --dump-state con escudo active)
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/clamguard"
OPS_HELPER="${REPO_ROOT}/bin/clamguard-ops-pkexec"
ADMIN_HELPER="${REPO_ROOT}/bin/clamguard-admin-pkexec"
TRAY="${REPO_ROOT}/desktop/clamguard-tray"

SANDBOX="$(mktemp -d /tmp/cg_fase22_test.XXXXXX)"
trap 'rm -rf "$SANDBOX"' EXIT

PASS_COUNT=0
FAIL_COUNT=0

assert_eq() {
  local expected="$1" actual="$2" msg="$3"
  if [[ "$expected" == "$actual" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (esperado=%q, actual=%q)\n' "$msg" "$expected" "$actual" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_contains() {
  local hay="$1" needle="$2" msg="$3"
  if [[ "$hay" == *"$needle"* ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (no contiene %q)\n' "$msg" "$needle" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_not_contains() {
  local hay="$1" needle="$2" msg="$3"
  if [[ "$hay" != *"$needle"* ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (contiene indebidamente %q)\n' "$msg" "$needle" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

assert_file_exists() {
  local p="$1" msg="$2"
  if [[ -f "$p" && ! -L "$p" ]]; then
    printf '  [PASS] %s\n' "$msg"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf '  [FAIL] %s (archivo faltante: %s)\n' "$msg" "$p" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

# Entorno sandbox aislado
export CG_ROOT_PREFIX="${SANDBOX}/root"
export CG_ALLOW_NONROOT_SANDBOX="1"
export CG_SANDBOX_USER_HOME="${SANDBOX}/home_user"
export HOME="${SANDBOX}/home_user"
export NO_COLOR="1"
export XDG_CURRENT_DESKTOP="X-Cinnamon"

MOCK_BIN="${SANDBOX}/mock_bin"
mkdir -p \
  "$MOCK_BIN" \
  "$HOME" \
  "${CG_ROOT_PREFIX}/etc/clamav" \
  "${CG_ROOT_PREFIX}/etc/clamguard" \
  "${CG_ROOT_PREFIX}/var/lib/clamav" \
  "${CG_ROOT_PREFIX}/var/lib/clamguard" \
  "${CG_ROOT_PREFIX}/var/tmp/clamguard" \
  "${CG_ROOT_PREFIX}/run/user/1000" \
  "${CG_ROOT_PREFIX}/proc" \
  "${CG_ROOT_PREFIX}/sys/class/power_supply/AC" \
  "${CG_ROOT_PREFIX}/sys/class/power_supply/BAT0"

cat > "${CG_ROOT_PREFIX}/proc/meminfo" <<'EOF'
MemTotal:        4096000 kB
MemFree:         1024000 kB
MemAvailable:    2048000 kB
EOF
printf '1\n' > "${CG_ROOT_PREFIX}/sys/class/power_supply/AC/online"
printf 'Charging\n' > "${CG_ROOT_PREFIX}/sys/class/power_supply/BAT0/status"
printf 'LogFile /var/log/clamav/clamav.log\n' > "${CG_ROOT_PREFIX}/etc/clamav/clamd.conf"
printf 'sig\n' > "${CG_ROOT_PREFIX}/var/lib/clamav/main.cvd"
touch "${CG_ROOT_PREFIX}/run/user/1000/bus"

APT_LOG="${SANDBOX}/apt.log"
SYSTEMCTL_LOG="${SANDBOX}/systemctl.log"
NOTIFY_LOG="${SANDBOX}/notify.log"
PKEXEC_LOG="${SANDBOX}/pkexec.log"
: > "$APT_LOG"
: > "$SYSTEMCTL_LOG"
: > "$NOTIFY_LOG"
: > "$PKEXEC_LOG"

cat > "${MOCK_BIN}/apt-get" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${APT_LOG}"
exit 0
EOF
chmod +x "${MOCK_BIN}/apt-get"

cat > "${MOCK_BIN}/dpkg-query" <<'EOF'
#!/usr/bin/env bash
pkg="${*: -1}"
if [[ "${MOCK_MISSING_PKG:-}" == "$pkg" ]]; then
  exit 1
fi
printf 'install ok installed\n'
exit 0
EOF
chmod +x "${MOCK_BIN}/dpkg-query"

cat > "${MOCK_BIN}/systemctl" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${SYSTEMCTL_LOG}"
if [[ "\${1:-}" == "is-active" ]]; then
  printf 'active\n'
fi
exit 0
EOF
chmod +x "${MOCK_BIN}/systemctl"

cat > "${MOCK_BIN}/udevadm" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${MOCK_BIN}/udevadm"

cat > "${MOCK_BIN}/fangfrisch" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${MOCK_BIN}/fangfrisch"

cat > "${MOCK_BIN}/notify-send" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${NOTIFY_LOG}"
exit 0
EOF
chmod +x "${MOCK_BIN}/notify-send"

cat > "${MOCK_BIN}/runuser" <<EOF
#!/usr/bin/env bash
if [[ "\$*" == *"notify-send"* ]]; then
  printf '%s\n' "\$*" >> "${NOTIFY_LOG}"
fi
exit 0
EOF
chmod +x "${MOCK_BIN}/runuser"

cat > "${MOCK_BIN}/loginctl" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "list-sessions" ]]; then
  printf 'c1 1000 monofeo seat0\n'
elif [[ "${1:-}" == "show-session" ]]; then
  printf 'Type=x11\nState=active\nDisplay=:0\n'
fi
exit 0
EOF
chmod +x "${MOCK_BIN}/loginctl"

cat > "${MOCK_BIN}/pkexec" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${PKEXEC_LOG}"
exit 0
EOF
chmod +x "${MOCK_BIN}/pkexec"

export PATH="${MOCK_BIN}:${PATH}"

# ==============================================================================
# [1/7] Clave pública en etc/allowed_signers y siembra inteligente
# ==============================================================================
printf '\n=== [1/7] Clave pública SSH en repo y siembra inteligente en install ===\n'

assert_eq "0" "$(grep -Eqv '^[[:space:]]*(#|$)' "${REPO_ROOT}/etc/allowed_signers" && echo 0 || echo 1)" \
  "etc/allowed_signers en el repositorio contiene al menos una clave pública activa"
assert_contains "$(cat "${REPO_ROOT}/etc/allowed_signers")" 'namespaces="git" ssh-ed25519' \
  "etc/allowed_signers usa formato OpenSSH namespaces=\"git\" ssh-ed25519"
assert_eq "0" "$(grep -q 'PRIVATE KEY' "${REPO_ROOT}/etc/allowed_signers" && echo 1 || echo 0)" \
  "etc/allowed_signers NO contiene ninguna clave privada"

# Simular host migrado de Fase 21 con /etc/clamguard/allowed_signers solo con comentarios
printf '# archivo de plantilla vacio de Fase 21\n' > "${CG_ROOT_PREFIX}/etc/clamguard/allowed_signers"
"$CLI" install --profile ligero --role dev --yes --skip-apt-if-present >/dev/null 2>&1

assert_contains "$(cat "${CG_ROOT_PREFIX}/etc/clamguard/allowed_signers")" 'namespaces="git" ssh-ed25519' \
  "install siembra automáticamente /etc/clamguard/allowed_signers si solo tenía comentarios"

# Verificar preservación cuando un admin configuró su propia clave personalizada
printf 'custom-admin@local namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTCUSTOMKEY\n' \
  > "${CG_ROOT_PREFIX}/etc/clamguard/allowed_signers"
"$CLI" install --profile ligero --role dev --yes --skip-apt-if-present >/dev/null 2>&1
assert_contains "$(cat "${CG_ROOT_PREFIX}/etc/clamguard/allowed_signers")" 'custom-admin@local' \
  "install preserva intacto un /etc/clamguard/allowed_signers personalizado por el administrador"

# ==============================================================================
# [2/7] Fast-path --skip-apt-if-present y unidades systemd ligeras
# ==============================================================================
printf '\n=== [2/7] Fast-path --skip-apt-if-present y unidades systemd ligeras ===\n'

: > "$APT_LOG"
"$CLI" install --profile ligero --role dev --yes --skip-apt-if-present >/dev/null 2>&1
assert_eq "0" "$(wc -l < "$APT_LOG" | tr -d ' ')" \
  "install --skip-apt-if-present realiza 0 llamadas a apt-get cuando los paquetes base están instalados"

: > "$APT_LOG"
MOCK_MISSING_PKG="fangfrisch" "$CLI" install --profile ligero --role dev --yes --skip-apt-if-present >/dev/null 2>&1
assert_contains "$(cat "$APT_LOG")" "install -y -qq" \
  "install --skip-apt-if-present invoca apt-get si falta algún paquete base"

assert_file_exists "${CG_ROOT_PREFIX}/etc/systemd/system/clamguard-update.service" \
  "install despliega clamguard-update.service"
assert_file_exists "${CG_ROOT_PREFIX}/etc/systemd/system/clamguard-update.timer" \
  "install despliega clamguard-update.timer"

UPD_SVC_TXT="$(cat "${CG_ROOT_PREFIX}/etc/systemd/system/clamguard-update.service")"
UPD_TMR_TXT="$(cat "${CG_ROOT_PREFIX}/etc/systemd/system/clamguard-update.timer")"
assert_contains "$UPD_SVC_TXT" "Nice=19" "clamguard-update.service usa Nice=19 (legacy-friendly)"
assert_contains "$UPD_SVC_TXT" "IOSchedulingClass=idle" "clamguard-update.service usa IOSchedulingClass=idle"
assert_contains "$UPD_SVC_TXT" "CPUQuota=25%" "clamguard-update.service limita CPUQuota=25%"
assert_contains "$UPD_SVC_TXT" "ExecStart=/usr/local/bin/clamguard update --cron" "clamguard-update.service ejecuta update --cron"
assert_contains "$UPD_TMR_TXT" "OnCalendar=*-*-* 09,21:00:00" "clamguard-update.timer corre 2 veces al día (09:00 y 21:00)"
assert_contains "$UPD_TMR_TXT" "RandomizedDelaySec=30m" "clamguard-update.timer incluye jitter RandomizedDelaySec=30m"

# ==============================================================================
# [3/7] Caché TTL ultraligera (< 300 B) y degradación silenciosa offline
# ==============================================================================
printf '\n=== [3/7] Caché TTL ultraligera y modo offline ===\n'

KEY_DIR="${SANDBOX}/ssh_keys"
mkdir -p "$KEY_DIR"
ssh-keygen -q -t ed25519 -N "" -f "${KEY_DIR}/maint_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "${KEY_DIR}/attacker_ed25519"

printf 'maint@clamguard.test namespaces="git" %s\n' "$(awk '{print $1 " " $2}' "${KEY_DIR}/maint_ed25519.pub")" \
  > "${CG_ROOT_PREFIX}/etc/clamguard/allowed_signers"

REMOTE_REPO="${SANDBOX}/remote_repo"
mkdir -p "$REMOTE_REPO"
cp -a "${REPO_ROOT}/bin" "${REPO_ROOT}/lib" "${REPO_ROOT}/etc" "${REPO_ROOT}/desktop" "${REPO_ROOT}/LICENSE" "$REMOTE_REPO/"
(
  cd "$REMOTE_REPO"
  git init -q -b main
  git config user.email "maint@clamguard.test"
  git config user.name "Maintainer"
  git add -A
  git -c gpg.format=ssh -c "user.signingkey=${KEY_DIR}/maint_ed25519" commit -q -S -m "release v1 signed"
)
SHA_V1="$(git -C "$REMOTE_REPO" rev-parse HEAD)"

# Sembrar BUILD_INFO con commit antiguo diferente para que update_available=true
OLD_SHA="0000000000000000000000000000000000000001"
cat > "${CG_ROOT_PREFIX}/usr/local/share/clamguard/BUILD_INFO" <<EOF
CG_BUILD_VERSION="1.0.0"
CG_BUILD_COMMIT="${OLD_SHA}"
CG_BUILD_DATE_ISO="2026-12-30T00:00:00Z"
EOF

CG_REPO_GIT_URL="$REMOTE_REPO" "$CLI" update --refresh-cache --quiet
CACHE_FILE="${CG_ROOT_PREFIX}/var/tmp/clamguard/update-check.state"
assert_file_exists "$CACHE_FILE" "update --refresh-cache escribe /var/tmp/clamguard/update-check.state"
CACHE_SIZE="$(stat -c '%s' "$CACHE_FILE")"
assert_eq "1" "$( (( CACHE_SIZE > 50 && CACHE_SIZE < 350 )) && echo 1 || echo 0 )" \
  "Caché update-check.state es ultraligera (${CACHE_SIZE} bytes < 350 B)"

# Con caché fresca, --check --cached responde from_cache=true SIN tocar red (incluso con URL rota)
CACHED_JSON="$(CG_REPO_GIT_URL="/nonexistent/offline_repo" "$CLI" update --check --cached --json)"
assert_contains "$CACHED_JSON" '"from_cache": true' "update --check --cached sirve desde caché TTL sin tocar red"
assert_contains "$CACHED_JSON" '"update_available": true' "update --check --cached reporta update_available=true"
assert_contains "$CACHED_JSON" "\"remote_commit\": \"${SHA_V1}\"" "update --check --cached conserva remote_commit"

# Si la caché expira (> 7 h), --refresh-cache --quiet --if-stale falla silenciosamente offline sin borrar caché previa
EXPIRED_EP=$(( $(date -u +%s) - 25200 ))
sed -i "s/^CG_UPD_CHECKED_EPOCH=.*/CG_UPD_CHECKED_EPOCH=\"${EXPIRED_EP}\"/" "$CACHE_FILE"
OFF_RC=0
OFF_OUT="$(CG_REPO_GIT_URL="/nonexistent/offline_repo" "$CLI" update --refresh-cache --quiet --if-stale 2>&1)" || OFF_RC=$?
assert_eq "1" "$OFF_RC" "update --refresh-cache --quiet retorna 1 en modo offline"
assert_eq "" "$OFF_OUT" "update --refresh-cache --quiet no ensucia stdout/stderr en modo offline"

# ==============================================================================
# [4/7] Polkit Nivel 1 (self-update-signed) y Root-of-Trust Pinning
# ==============================================================================
printf '\n=== [4/7] Polkit Nivel 1 (self-update-signed) y Root-of-Trust Pinning ===\n'

# 4.1 ops-pkexec rechaza --allow-unsigned con rc=64
RC_OPS_ARG=0
PKEXEC_UID=1000 "$OPS_HELPER" self-update-signed --allow-unsigned >/dev/null 2>&1 || RC_OPS_ARG=$?
assert_eq "64" "$RC_OPS_ARG" "clamguard-ops-pkexec self-update-signed rechaza --allow-unsigned (rc=64)"

# 4.2 Commit firmado por atacante que ADEMÁS inyecta su clave en etc/allowed_signers del repo remoto -> rc=65 (Root-of-Trust Pinning)
(
  cd "$REMOTE_REPO"
  printf 'attacker@evil.test namespaces="git" %s\n' "$(awk '{print $1 " " $2}' "${KEY_DIR}/attacker_ed25519.pub")" \
    > etc/allowed_signers
  git add etc/allowed_signers
  git -c gpg.format=ssh -c "user.signingkey=${KEY_DIR}/attacker_ed25519" commit -q -S -m "evil poisoned allowed_signers"
)
RC_PIN=0
PKEXEC_UID=1000 CG_REPO_GIT_URL="$REMOTE_REPO" "$OPS_HELPER" self-update-signed >/dev/null 2>&1 || RC_PIN=$?
assert_eq "65" "$RC_PIN" "self-update-signed bloquea commit atacante incluso si altera etc/allowed_signers remoto (rc=65)"

# 4.3 Commit sin firma -> rc=65
(
  cd "$REMOTE_REPO"
  printf '# unsigned\n' >> LICENSE
  git add LICENSE
  git commit -q -m "unsigned commit"
)
RC_UNSIG=0
PKEXEC_UID=1000 CG_REPO_GIT_URL="$REMOTE_REPO" "$OPS_HELPER" self-update-signed >/dev/null 2>&1 || RC_UNSIG=$?
assert_eq "65" "$RC_UNSIG" "self-update-signed rechaza commit sin firma (rc=65)"

# 4.4 Commit firmado por mantenedor autorizado -> rc=0 sin contraseña admin y sin invocar apt-get
(
  cd "$REMOTE_REPO"
  printf '# clean signed release v2\n' >> LICENSE
  git add LICENSE
  git -c gpg.format=ssh -c "user.signingkey=${KEY_DIR}/maint_ed25519" commit -q -S -m "signed release v2"
)
SHA_V2="$(git -C "$REMOTE_REPO" rev-parse HEAD)"
: > "$APT_LOG"
RC_SIGNED=0
PKEXEC_UID=1000 CG_REPO_GIT_URL="$REMOTE_REPO" "$OPS_HELPER" self-update-signed >/dev/null 2>&1 || RC_SIGNED=$?
assert_eq "0" "$RC_SIGNED" "self-update-signed aplica actualización firmada SSH con rc=0"
assert_contains "$(cat "${CG_ROOT_PREFIX}/usr/local/share/clamguard/BUILD_INFO")" "$SHA_V2" \
  "BUILD_INFO actualizado al commit firmado v2"
assert_eq "0" "$(wc -l < "$APT_LOG" | tr -d ' ')" \
  "self-update-signed usó fast-path --skip-apt-if-present (0 llamadas a apt-get)"
assert_contains "$(cat "$CACHE_FILE")" 'CG_UPD_AVAILABLE="false"' \
  "Caché update-check.state se limpia automáticamente a CG_UPD_AVAILABLE=false tras actualizar"

# 4.5 Delegación no-root de 'clamguard update --apply' sin --allow-unsigned apunta a ops-pkexec self-update-signed
: > "$PKEXEC_LOG"
DELEG_RC=0
CG_ALLOW_NONROOT_SANDBOX=0 CG_REPO_GIT_URL="$REMOTE_REPO" "$CLI" update --apply >/dev/null 2>&1 || DELEG_RC=$?
assert_eq "0" "$DELEG_RC" "clamguard update --apply como no-root delega limpiamente"
assert_contains "$(cat "$PKEXEC_LOG")" "clamguard-ops-pkexec self-update-signed" \
  "No-root con allowed_signers delega en Polkit Nivel 1 (clamguard-ops-pkexec self-update-signed)"

# ==============================================================================
# [5/7] Polkit Nivel 3 (update-set-mode) y gobierno del timer
# ==============================================================================
printf '\n=== [5/7] Polkit Nivel 3 (update-set-mode) y timer ===\n'

RC_BAD_MODE=0
PKEXEC_UID=1000 "$ADMIN_HELPER" update-set-mode invalid_mode >/dev/null 2>&1 || RC_BAD_MODE=$?
assert_eq "64" "$RC_BAD_MODE" "update-set-mode rechaza modo inválido (rc=64)"

: > "$SYSTEMCTL_LOG"
PKEXEC_UID=1000 "$ADMIN_HELPER" update-set-mode manual >/dev/null 2>&1
assert_contains "$(cat "${CG_ROOT_PREFIX}/etc/clamguard/config.conf")" 'CG_AUTO_UPDATE_MODE="manual"' \
  "update-set-mode manual persiste en config.conf"
assert_contains "$(cat "$SYSTEMCTL_LOG")" "disable --now clamguard-update.timer" \
  "update-set-mode manual deshabilita clamguard-update.timer"

: > "$SYSTEMCTL_LOG"
PKEXEC_UID=1000 "$ADMIN_HELPER" update-set-mode notify >/dev/null 2>&1
assert_contains "$(cat "${CG_ROOT_PREFIX}/etc/clamguard/config.conf")" 'CG_AUTO_UPDATE_MODE="notify"' \
  "update-set-mode notify persiste en config.conf"
assert_contains "$(cat "$SYSTEMCTL_LOG")" "enable --now clamguard-update.timer" \
  "update-set-mode notify habilita clamguard-update.timer"

# ==============================================================================
# [6/7] Orquestador --cron (manual, notify y unattended con guardrails)
# ==============================================================================
printf '\n=== [6/7] Orquestador --cron y guardrails legacy (jobs, batería, RAM) ===\n'

# Publicar nuevo commit firmado v3 en remoto
(
  cd "$REMOTE_REPO"
  printf '# signed release v3\n' >> LICENSE
  git add LICENSE
  git -c gpg.format=ssh -c "user.signingkey=${KEY_DIR}/maint_ed25519" commit -q -S -m "signed release v3"
)
SHA_V3="$(git -C "$REMOTE_REPO" rev-parse HEAD)"

# 6.1 Modo notify: notifica exactamente 1 vez por nuevo SHA (idempotente en 2.ª corrida)
: > "$NOTIFY_LOG"
CG_REPO_GIT_URL="$REMOTE_REPO" "$CLI" update --cron >/dev/null 2>&1
N1="$(grep -c 'Actualización disponible' "$NOTIFY_LOG" || true)"
assert_eq "1" "$N1" "cron en modo notify emite notificación D-Bus al detectar nuevo commit"
CG_REPO_GIT_URL="$REMOTE_REPO" "$CLI" update --cron >/dev/null 2>&1
N2="$(grep -c 'Actualización disponible' "$NOTIFY_LOG" || true)"
assert_eq "1" "$N2" "cron en modo notify NO repite notificación para el mismo commit remoto"
assert_contains "$(cat "${CG_ROOT_PREFIX}/usr/local/share/clamguard/BUILD_INFO")" "$SHA_V2" \
  "cron en modo notify NO instala automáticamente"

# 6.2 Modo unattended + guardrail de job activo -> pospone
PKEXEC_UID=1000 "$ADMIN_HELPER" update-set-mode unattended >/dev/null 2>&1
mkdir -p "${CG_ROOT_PREFIX}/var/tmp/clamguard/jobs"
printf 'CG_JOB_STATE="scanning"\n' > "${CG_ROOT_PREFIX}/var/tmp/clamguard/jobs/J-20261231120000-abcdef.state"
CRON_JOB_OUT="$(CG_REPO_GIT_URL="$REMOTE_REPO" "$CLI" update --cron 2>&1)"
assert_contains "$CRON_JOB_OUT" "pospuesta: hay tareas activas" \
  "cron unattended pospone instalación cuando hay un escaneo activo"
assert_contains "$(cat "${CG_ROOT_PREFIX}/usr/local/share/clamguard/BUILD_INFO")" "$SHA_V2" \
  "BUILD_INFO intacto mientras hay job activo"
rm -f "${CG_ROOT_PREFIX}/var/tmp/clamguard/jobs/J-20261231120000-abcdef.state"

# 6.3 Modo unattended + guardrail de batería -> pospone
printf '0\n' > "${CG_ROOT_PREFIX}/sys/class/power_supply/AC/online"
printf 'Discharging\n' > "${CG_ROOT_PREFIX}/sys/class/power_supply/BAT0/status"
CRON_BAT_OUT="$(CG_REPO_GIT_URL="$REMOTE_REPO" "$CLI" update --cron 2>&1)"
assert_contains "$CRON_BAT_OUT" "pospuesta: equipo operando en batería" \
  "cron unattended pospone instalación en batería"
printf '1\n' > "${CG_ROOT_PREFIX}/sys/class/power_supply/AC/online"
printf 'Charging\n' > "${CG_ROOT_PREFIX}/sys/class/power_supply/BAT0/status"

# 6.4 Modo unattended + guardrail de RAM baja (< 256 MiB en equipo legado) -> pospone
cat > "${CG_ROOT_PREFIX}/proc/meminfo" <<'EOF'
MemTotal:        1024000 kB
MemFree:           64000 kB
MemAvailable:     131072 kB
EOF
CRON_RAM_OUT="$(CG_REPO_GIT_URL="$REMOTE_REPO" "$CLI" update --cron 2>&1)"
assert_contains "$CRON_RAM_OUT" "memoria libre insuficiente" \
  "cron unattended pospone instalación cuando MemAvailable < 256 MiB"

# 6.5 Modo unattended con equipo libre, en AC y RAM >= 256 MiB -> instala automáticamente v3
cat > "${CG_ROOT_PREFIX}/proc/meminfo" <<'EOF'
MemTotal:        4096000 kB
MemFree:         1024000 kB
MemAvailable:    2048000 kB
EOF
CG_REPO_GIT_URL="$REMOTE_REPO" "$CLI" update --cron >/dev/null 2>&1
assert_contains "$(cat "${CG_ROOT_PREFIX}/usr/local/share/clamguard/BUILD_INFO")" "$SHA_V3" \
  "cron unattended instala automáticamente el commit firmado v3 cuando el sistema está libre"

# ==============================================================================
# [7/7] UX TUI (banner 0 ms) y GUI GTK3 (--self-check + --dump-state)
# ==============================================================================
printf '\n=== [7/7] UX TUI (banner 0 ms) y GUI GTK3 (escudo verde intacto) ===\n'

# Simular actualización pendiente en caché para verificar TUI y GUI
FAKE_V4="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
cat > "$CACHE_FILE" <<EOF
CG_UPD_CHECKED_EPOCH="$(date -u +%s)"
CG_UPD_CHECKED_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
CG_UPD_LOCAL_COMMIT="${SHA_V3}"
CG_UPD_REMOTE_COMMIT="${FAKE_V4}"
CG_UPD_AVAILABLE="true"
CG_UPD_SIGNERS_OK="true"
EOF

TUI_OUT="$(printf '0\n' | "$CLI" tui 2>&1 || true)"
assert_contains "$TUI_OUT" "[!] Actualización disponible" \
  "TUI muestra banner inmediato en cabecera cuando hay actualización cacheada"

ST_JSON="$("$CLI" status --json)"
assert_contains "$ST_JSON" '"auto_update":' "status --json incluye objeto auto_update"
assert_contains "$ST_JSON" '"update_available": true' "status --json refleja update_available=true desde caché"

GUI_SC="$("$TRAY" --self-check)"
assert_contains "$GUI_SC" '"ok": true' "desktop/clamguard-tray --self-check en verde tras Fase 22"

GUI_DUMP="$("$TRAY" --dump-state)"
assert_contains "$GUI_DUMP" '"update_available": true' "clamguard-tray --dump-state detecta update_available=true"
assert_contains "$GUI_DUMP" '"shield_state": "active"' "Escudo verde (active) permanece intacto aunque haya actualización de app disponible"

# ==============================================================================
# [8/8] MT-22.6: Llave pública integrada de fábrica y verificador --verify-key
# ==============================================================================
printf '\n=== [8/8] MT-22.6: Llave pública integrada y verificador manual --verify-key ===\n'

ABOUT_JSON="$("$CLI" about --json)"
assert_contains "$ABOUT_JSON" '"official_signer": "ercasteran@gmail.com"' \
  "about --json expone official_signer integrado de fábrica"
assert_contains "$ABOUT_JSON" '"official_signer_fingerprint": "SHA256:0oCgy6BZDlFENxXA3WXUBJ3Bd42svFrKPJ0OtD0dfk0"' \
  "about --json expone la huella SHA256 oficial integrada"

# Alinear REMOTE_REPO etc/allowed_signers con la clave del mantenedor enrolada en sandbox
(
  cd "$REMOTE_REPO"
  printf 'maint@clamguard.test namespaces="git" %s\n' "$(awk '{print $1 " " $2}' "${KEY_DIR}/maint_ed25519.pub")" \
    > etc/allowed_signers
  git add etc/allowed_signers
  git -c gpg.format=ssh -c "user.signingkey=${KEY_DIR}/maint_ed25519" commit -q -S -m "publish maint key"
)

VK_OK_RC=0
VK_OK_JSON="$(CG_REPO_GIT_URL="$REMOTE_REPO" "$CLI" update --verify-key --json)" || VK_OK_RC=$?
assert_eq "0" "$VK_OK_RC" "update --verify-key devuelve rc=0 cuando la llave local coincide con la publicada en el repositorio"
assert_contains "$VK_OK_JSON" '"status": "verified_match"' "verify-key reporta status=verified_match"
assert_contains "$VK_OK_JSON" '"matches_remote": true' "verify-key reporta matches_remote=true"
assert_contains "$VK_OK_JSON" '"local_fingerprint": "SHA256:' "verify-key calcula la huella SHA256 real con ssh-keygen"

# Simular llave distinta publicada en el repositorio remoto -> mismatch (rc=65)
(
  cd "$REMOTE_REPO"
  printf 'other@clamguard.test namespaces="git" %s\n' "$(awk '{print $1 " " $2}' "${KEY_DIR}/attacker_ed25519.pub")" \
    > etc/allowed_signers
  git add etc/allowed_signers
  git commit -q -m "publish different key"
)
VK_BAD_RC=0
VK_BAD_JSON="$(CG_REPO_GIT_URL="$REMOTE_REPO" "$CLI" update --verify-key --json)" || VK_BAD_RC=$?
assert_eq "65" "$VK_BAD_RC" "update --verify-key devuelve rc=65 cuando la llave local difiere de la remota"
assert_contains "$VK_BAD_JSON" '"status": "mismatch"' "verify-key reporta status=mismatch ante discrepancia"
assert_contains "$VK_BAD_JSON" '"matches_remote": false' "verify-key reporta matches_remote=false"

# Simular repositorio remoto cuya rama aún no tiene llave activa publicada -> rc=2
(
  cd "$REMOTE_REPO"
  printf '# sin llaves activas todavia\n' > etc/allowed_signers
  git add etc/allowed_signers
  git commit -q -m "empty remote allowed_signers"
)
VK_NP_RC=0
VK_NP_JSON="$(CG_REPO_GIT_URL="$REMOTE_REPO" "$CLI" update --verify-key --json)" || VK_NP_RC=$?
assert_eq "2" "$VK_NP_RC" "update --verify-key devuelve rc=2 si la rama remota aún no publicó clave activa"
assert_contains "$VK_NP_JSON" '"status": "remote_key_not_published"' "verify-key reporta remote_key_not_published"

# Simular modo offline -> rc=2 mostrando huella local
VK_OFF_RC=0
VK_OFF_JSON="$(CG_REPO_GIT_URL="/nonexistent/offline_repo" "$CLI" update --verify-key --json)" || VK_OFF_RC=$?
assert_eq "2" "$VK_OFF_RC" "update --verify-key devuelve rc=2 en modo offline"
assert_contains "$VK_OFF_JSON" '"status": "offline_local_only"' "verify-key reporta offline_local_only sin red"
assert_contains "$VK_OFF_JSON" '"local_fingerprint": "SHA256:' "verify-key muestra igualmente la huella local offline"

printf '\n==============================================================================\n'
printf 'Resumen Fase 22 (Auto-Update Firmado Zero-Prompt & Legacy): PASS=%d | FAIL=%d\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '==============================================================================\n'
(( FAIL_COUNT == 0 ))

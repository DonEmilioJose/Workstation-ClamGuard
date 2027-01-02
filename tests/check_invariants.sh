#!/usr/bin/env bash
# ==============================================================================
# tests/check_invariants.sh — Compuerta Estática de Sintaxis e Invariantes
# 100 % Bash nativo (Zero-Dependencies) · Ejecución rápida (< 2 s) sin sudo
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PASS=0
FAIL=0

ok()   { PASS=$((PASS + 1)); printf '  [PASS] %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf '  [FAIL] %s\n' "$1" >&2; }

printf '=== Compuerta de Invariantes — Workstation-ClamGuard ===\n'

# ------------------------------------------------------------------------------
# Gate 1: Sintaxis Bash y Python
# ------------------------------------------------------------------------------
if bash -n install.sh bin/clamguard bin/clamguard-pkexec bin/clamguard-ops-pkexec \
    bin/clamguard-admin-pkexec bin/clamguard-onaccess bin/clamguard-freshclam-mon \
    lib/*.sh tests/*.sh; then
  ok "Gate 1a: bash -n limpio (install.sh, bin/*, lib/*.sh, tests/*.sh)"
else
  fail "Gate 1a: error de sintaxis Bash"
fi

if python3 -m py_compile desktop/clamguard-tray; then
  ok "Gate 1b: python3 -m py_compile limpio (desktop/clamguard-tray)"
else
  fail "Gate 1b: error de sintaxis Python en desktop/clamguard-tray"
fi

# ------------------------------------------------------------------------------
# Gate 2: Self-Check Headless GI de desktop/clamguard-tray
# ------------------------------------------------------------------------------
if ./desktop/clamguard-tray --self-check >/dev/null 2>&1; then
  ok "Gate 2: desktop/clamguard-tray --self-check en verde"
else
  fail "Gate 2: desktop/clamguard-tray --self-check falló"
fi

# ------------------------------------------------------------------------------
# Gate 3: Firewall Git e Higiene de Documentación Pública
# ------------------------------------------------------------------------------
DEV_CACHE_PAT='\.dev''_cache'
AGENTS_PAT='\.ag''ents'

if command -v git >/dev/null 2>&1 && [[ -d .git ]]; then
  tracked_dev="$(git ls-files .dev_cache .agents 2>/dev/null || true)"
  if [[ -z "$tracked_dev" ]]; then
    ok "Gate 3a: Firewall Git limpio (0 archivos internos rastreados)"
  else
    fail "Gate 3a: Firewall Git violado -> ${tracked_dev}"
  fi
fi

for doc in README.md CONTRIBUTING.md; do
  if [[ ! -f "$doc" ]]; then
    fail "Gate 3b: falta archivo público obligatorio '${doc}'"
    continue
  fi
  if grep -Eq "${DEV_CACHE_PAT}|${AGENTS_PAT}" "$doc"; then
    fail "Gate 3b: '${doc}' expone referencias internas prohibidas"
  else
    ok "Gate 3b: '${doc}' limpio de referencias internas"
  fi
done

for req in "GPL-2.0-or-later" "Cisco Systems, Inc." "ClamAV®"; do
  if grep -Fq "$req" README.md; then
    ok "Gate 3c: README.md conserva aviso obligatorio '${req}'"
  else
    fail "Gate 3c: README.md perdió cadena obligatoria '${req}'"
  fi
done

# ------------------------------------------------------------------------------
# Gate 4: Invariantes Estáticos de Seguridad en bin/ y lib/
# ------------------------------------------------------------------------------
missing_guard=()
for mod in lib/*.sh; do
  if ! grep -Eq '^readonly[[:space:]]+_CG_[A-Z0-9_]+_LOADED=1' "$mod"; then
    missing_guard+=("$mod")
  fi
done
if (( ${#missing_guard[@]} == 0 )); then
  ok "Gate 4a: todas las librerías lib/*.sh declaran guardia _CG_*_LOADED"
else
  fail "Gate 4a: librerías sin guardia _CG_*_LOADED: ${missing_guard[*]}"
fi

pk_fail=()
for helper in bin/clamguard-pkexec bin/clamguard-ops-pkexec bin/clamguard-admin-pkexec; do
  if ! grep -Fq 'PKEXEC_UID' "$helper" || ! grep -Fq 'exit 126' "$helper" || ! grep -Fq 'exit 64' "$helper"; then
    pk_fail+=("$helper")
  fi
done
if (( ${#pk_fail[@]} == 0 )); then
  ok "Gate 4b: los 3 helpers Polkit validan PKEXEC_UID y retornan rc=64/126"
else
  fail "Gate 4b: helpers Polkit sin invariantes completos: ${pk_fail[*]}"
fi

dep_hits=""
dep_hits="$(
  for f in bin/* lib/*.sh; do
    [[ -f "$f" && ! "$f" == *".gitkeep" ]] || continue
    grep -nE '^[[:space:]]*[^#].*\b(jq|sqlite3|perl)[[:space:]]' "$f" || true
  done
)"
if [[ -z "$dep_hits" ]]; then
  ok "Gate 4c: Zero-Dependencies verificado en bin/ y lib/ (sin jq/sqlite3/perl)"
else
  fail "Gate 4c: posible dependencia prohibida en core: ${dep_hits}"
fi

# ------------------------------------------------------------------------------
# Gate 5: Coherencia Criptográfica In-Tree (ADR-023 / MANIFEST.sha256)
# ------------------------------------------------------------------------------
if (
  # shellcheck source=lib/core.sh
  source "${REPO_ROOT}/lib/core.sh"
  # shellcheck source=lib/updater.sh
  source "${REPO_ROOT}/lib/updater.sh"
  cg_update_verify_tree_ssh "$REPO_ROOT" "${REPO_ROOT}/etc/allowed_signers" >/dev/null 2>&1
); then
  ok "Gate 5: coherencia criptográfica in-tree verificada (MANIFEST.sha256 + .sshsig + TREE_ID)"
else
  fail "Gate 5: fallo de coherencia criptográfica in-tree (ejecuta './bin/clamguard sign-tree')"
fi

# ------------------------------------------------------------------------------
# Gate 6: ShellCheck oportunista (si está instalado)
# ------------------------------------------------------------------------------
if command -v shellcheck >/dev/null 2>&1; then
  if shellcheck -S error install.sh bin/clamguard bin/clamguard-pkexec bin/clamguard-ops-pkexec \
      bin/clamguard-admin-pkexec bin/clamguard-onaccess bin/clamguard-freshclam-mon lib/*.sh; then
    ok "Gate 6: shellcheck (-S error) limpio"
  else
    fail "Gate 6: shellcheck reportó errores"
  fi
else
  printf '  [INFO] Gate 6: shellcheck no instalado en PATH (omitido; gates nativos activos)\n'
fi

printf '\nResumen compuerta: %d PASS, %d FAIL\n' "$PASS" "$FAIL"
(( FAIL == 0 ))

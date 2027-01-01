#!/usr/bin/env bash
# ==============================================================================
# /lib/systemd/system-sleep/clamguard-ephemeral-clamd (ADR-022 / Fase 24)
# Libera el 100% de la RAM del worker clamd efímero antes de suspender/hibernar.
# ==============================================================================
set -euo pipefail

case "${1:-}" in
  pre)
    if [[ -x "/usr/local/bin/clamguard" ]]; then
      /usr/local/bin/clamguard ephemeral-clamd watchdog --on-sleep >/dev/null 2>&1 || true
    fi
    ;;
esac
exit 0

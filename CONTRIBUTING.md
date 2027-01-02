# Guía de Contribución y Desarrollo — Workstation-ClamGuard

> **Enfoque:** 100 % Bash Nativo · Zero-Dependencies · Pruebas Aisladas en Sandbox (`CG_ROOT_PREFIX`, sin `sudo`)  
> ¿Buscas instrucciones de instalación y uso diario como usuario final? Consulta [README.md](README.md).

---

## 1. Estructura Modular del Repositorio

```text
Workstation-ClamGuard/
├── install.sh                         # Instalador bootstrap verificable (curl + firma SSH Ed25519 fail-closed rc=65, canales stable|beta, </dev/tty)
├── README.md                          # Documentación de usuario final, contrato TSV v1 y licencias
├── CONTRIBUTING.md                    # Esta guía para desarrolladores y colaboradores
├── LICENSE                            # Licencia GNU GPL v2.0 o posterior (GPL-2.0-or-later)
├── bin/
│   ├── clamguard                      # CLI principal, TUI ANSI, gestor tray, release-pack y sign-tree
│   ├── clamguard-ops-pkexec           # Helper Polkit Nivel 1 (org.clamguard.ops, 0 contraseñas: firmas, ephemeral-clamd-ensure, self-update-signed, self-test, pause-resume, escaneos, cuarentena propia list/verify/restore/delete y jobs propios/USB)
│   ├── clamguard-pkexec               # Helper Polkit Nivel 2 (org.clamguard.pkexec, auth_self_keep: usb-action Zenity, quarantine-isolate-own con staging 0700 anti-TOCTOU, scan-cancel-own y fallback de cuarentena propia)
│   ├── clamguard-admin-pkexec         # Helper Polkit Nivel 3 (org.clamguard.admin, auth_admin_keep: blindaje anti-tampering global — perfil, rol, pause-set, rutas/exclusiones, whitelist, quarantine-purge/list-all, update-set-mode/channel, clamtk-coexist-mode, self-update)
│   ├── clamguard-onaccess             # Wrapper clamonacc -> cuarentena transaccional TSV v1 + política DB-Safe
│   └── clamguard-freshclam-mon        # Wrapper monitor clamav-freshclam.service (0 % CPU en reposo)
├── lib/                               # 19 módulos Bash nativos con guardia de carga única (_CG_<MOD>_LOADED)
│   ├── core.sh                        # Logging TTY/syslog, parser seguro sin eval, JSON puro, CG_ROOT_PREFIX, cg_exec_elevated, cg_close_extra_fds, filtro Unicode Bidi
│   ├── hw_detect.sh                   # Autodetección agnóstica (RAM, CPU, batería/AC, escritorio/gestor de archivos)
│   ├── profiles.sh                    # Cuotas adaptativas (ligero/realtime), roles globales y fusión Upgrade-Safe de config.conf
│   ├── ephemeral_clamd.sh             # Worker clamd efímero bajo demanda en Perfil Ligero (MemAvailable >= 1843 MiB, purga < 512 MiB / 10 min / batería / suspensión)
│   ├── pkg_manager.sh                 # Instalación APT, gobierno systemd, fangfrisch quirúrgico, tmpfiles.d, udev, XDG y ciclo de vida en install/uninstall
│   ├── desktop_menus.sh               # Menús contextuales en 5 gestores (Nemo, Thunar, Caja, Nautilus, Dolphin) y coexistencia respetuosa con ClamTk (dpkg-divert reversible)
│   ├── quarantine.sh                  # Motor transaccional TSV v1 (12 cols, flock, SHA-256, blobs 0000, sidecar forense .meta, anti-symlink/TOCTOU)
│   ├── user_policy.sh                 # Gobernanza multi-usuario Zero-Trust (~/.config/clamguard/user.conf)
│   ├── activity.sh                    # Telemetría viva X/N con privacidad DAC, anillo history.tsv (50 filas), milestones.tsv (5 hitos) y threats.tsv (5.000 filas)
│   ├── jobs.sh                        # Orquestador multi-job (/var/tmp/clamguard/jobs/), cola híbrida, cuota por UID, SIGSTOP/SIGCONT anti-PID-reuse y setpriv/clamav
│   ├── pause.sh                       # Pausa multinivel (4 niveles × 4 plazos, systemd-run, tmpfiles.d)
│   ├── whitelist.sh                   # Lista blanca criptográfica SHA-256 sincronizada con /var/lib/clamav/clamguard-local.fp
│   ├── paths_exclusions.sh            # Rutas Real-Time/programadas, exclusions.tsv multialcance, guardrails Zero-Trust y bloque reversible clamd.conf
│   ├── notify.sh                      # Notificaciones D-Bus multi-sesión vía loginctl (alertas threat inmunes a silent)
│   ├── scanner.sh                     # Motores incremental/full/path/device/system, OS-Safe, DB-Safe, poda eCryptfs, streaming awk, firmas y self-test EICAR
│   ├── usb_guard.sh                   # Guardián hotplug USB/LUKS, watchdog de desmontaje y diálogo Zenity --no-markup con timeout seguro
│   ├── plugins.sh                     # Bus seguro de hooks plugins.d/ (root:root, 0750, sin symlinks, timeout 15 s)
│   ├── updater.sh                     # Actualizador universal HTTPS sin git (Releases + rama firmada sign-tree, ssh-keygen -Y verify fail-closed rc=65, canales stable|beta, caché TTL 6 h, release-pack y sign-tree)
│   └── tui.sh                         # Menú interactivo ANSI
├── etc/
│   ├── config.conf                    # Plantilla de configuración global
│   ├── allowed_signers                # Llave pública SSH Ed25519 oficial (namespaces git + release + tree)
│   ├── MANIFEST.sha256                # Manifiesto SHA-256 determinista del árbol productivo
│   ├── MANIFEST.sha256.sshsig         # Firma criptográfica SSH Ed25519 de MANIFEST.sha256
│   ├── RELEASE_INFO                   # Metadatos firmados de versión, TREE_ID y fecha ISO
│   ├── roles/{dev,office,strict}.conf # Plantillas de rol global
│   ├── fangfrisch/fangfrisch.conf.tpl # Plantilla de feeds no oficiales
│   ├── polkit/org.clamguard.policy    # Política Polkit 3-Niveles (ops / pkexec / admin)
│   ├── tmpfiles.d/clamguard.conf      # Arquitectura cero-/run (D! /var/tmp/clamguard, R! /run/clamguard)
│   ├── systemd/                       # Unidades y timers (incremental, weekly, usb@, update, ephemeral-clamd + sleep hook)
│   ├── udev/99-clamguard-usb.rules    # Reglas hotplug USB y volúmenes cifrados LUKS
│   └── logrotate/clamguard            # Rotación de logs (30 días, directiva su segura)
├── desktop/
│   ├── clamguard-tray                 # Applet bandeja (XApp/Ayatana) + Centro de Control GTK3 5 pestañas + --askpass
│   ├── clamguard-tray.desktop         # Lanzador de aplicaciones (--control-center)
│   ├── clamguard-tray-autostart.desktop # Autostart XDG de sesión
│   ├── clamguard.nemo_action          # Acción contextual Cinnamon/Nemo (%F)
│   ├── clamguard-dolphin.desktop      # ServiceMenu KDE/Dolphin
│   └── icons/clamguard-*.svg          # 5 escudos SVG de color + 5 variantes simbólicas
├── plugins.d/README.md                # Especificación oficial del contrato de plugins v1
├── legacy/setup-clamav-workstation.sh # Script semilla histórico de referencia
└── tests/                             # 27 suites automatizadas en sandbox + check_invariants.sh (sin sudo)
```

---

## 2. Ejecución en Modo Desarrollo y Sandbox Aislado (`CG_ROOT_PREFIX`)

Todo el núcleo soporta inyección de prefijo raíz (`CG_ROOT_PREFIX`) para ejecutar y depurar cualquier flujo **sin `sudo` y sin modificar el sistema host**:

```bash
# 1. Probar comandos de lectura directamente desde el repositorio
./bin/clamguard --version
./bin/clamguard status --json
NO_COLOR=1 ./bin/clamguard status
printf '1\n2\n0\n' | ./bin/clamguard tui

# 2. Levantar un sandbox efímero aislado para probar flujos privilegiados sin root
SB="$(mktemp -d)"
mkdir -p "${SB}/proc" "${SB}/sys/class/power_supply" "${SB}/etc/clamguard"
printf 'MemTotal:       8192000 kB\nMemAvailable:   4096000 kB\n' > "${SB}/proc/meminfo"
cp etc/config.conf "${SB}/etc/clamguard/config.conf"

# Aplicar rol y consultar estado dentro del sandbox sin tocar /etc del host
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 ./bin/clamguard role apply dev
CG_ROOT_PREFIX="$SB" ./bin/clamguard status --json

# Limpiar sandbox
rm -rf "$SB"
```

---

## 3. Compuerta de Sintaxis, Invariantes y Batería de 27 Suites Automatizadas

Antes de cualquier commit o pull request, ejecuta la compuerta de invariantes y las **27 suites** en sandbox (todas usan mocks aislados en `PATH` y no requieren `sudo`):

```bash
# 1. Compuerta rápida de sintaxis, GI --self-check, higiene pública, invariantes estáticos y coherencia MANIFEST.sha256
bash tests/check_invariants.sh

# (Equivalente manual de sintaxis)
bash -n install.sh bin/clamguard bin/clamguard-pkexec bin/clamguard-ops-pkexec \
  bin/clamguard-admin-pkexec bin/clamguard-onaccess bin/clamguard-freshclam-mon \
  lib/*.sh tests/*.sh
python3 -m py_compile desktop/clamguard-tray
./desktop/clamguard-tray --self-check

# 2. Batería completa en sandbox sin sudo (27 suites)
for suite in tests/test_fase*.sh tests/test_hotfix*.sh; do
  echo "=== Ejecutando ${suite} ==="
  bash "$suite" || exit 1
done
```

### Cobertura Completa de las 27 Suites

| Suite | Cobertura Principal | Aserciones |
|---|---|---:|
| `tests/test_fase1_core.sh` | 4 perfiles de hardware (Laptop 8G, Workstation 32G, Mini-PC 4G XFCE, Headless), gobierno post-APT `systemd`, `profile`/`role apply`, `status --json` y `uninstall`. | 55 |
| `tests/test_fase2_quarantine_polkit.sh` | Cuarentena `TSV v1` (rutas con espacios/símbolos, blobs `0000`, `SHA-256`, symlinks, `flock` paralelo), aislamiento Polkit `UID 1000` vs `1001`, Zero-Trust `user.conf` y purga 90d. | 54 |
| `tests/test_fase3_scanner_systemd.sh` | Escaneo incremental `last_incremental.ts`, aplazamiento en batería + recuperación AC, D-Bus `loginctl` multi-sesión, `signatures`, `self-test` EICAR y unidades `systemd` adaptativas. | 41 |
| `tests/test_fase4_usb_desktop.sh` | Hotplug USB/LUKS (`dm-0`), diálogo Zenity (`rc=0`, timeout `rc=5`, cancelar `rc=1`, Headless), límite tamaño USB, watchdog de aborto al extraer y `.nemo_action` condicional. | 34 |
| `tests/test_fase5_tui_plugins_e2e.sh` | Seguridad anti-escalación `plugins.d/` (`0777`/`0775`/symlink/UID/timeout), emisión real de los 5 eventos `v1`, menú TUI ANSI, `logrotate` 30d y ciclo E2E completo. | 37 |
| `tests/test_fase6_backend_controls.sh` | Telemetría viva `X/N` con privacidad DAC, anillo de historial (50 eventos), pausa multinivel (4×4 + aborto + `scan path`), lista blanca `SHA-256` (`.fp`), vigencia de firmas (`72h`) y doble Polkit. | 48 |
| `tests/test_fase7_tray_ui.sh` | Validación XML de 10 SVG, `--self-check` GI headless, máquina de 5 estados de escudo + privacidad DAC en tooltip, preferencias `tray mode`/`style`, guardrail RAM `<16 GiB`, despliegue XDG/iconos y degradación headless. | 32 |
| `tests/test_fase8_paths_exclusions_onaccess.sh` | Presets Real-Time (`ingress`/`full`/`custom`) + XDG `Descargas`/`Downloads`, guardrails Zero-Trust, exclusiones 4 alcances + toggle + persistencia ante roles, `--no-excludes`, `paths test`, bloque reversible `clamd.conf` y wrapper On-Access -> `TSV v1`. | 40 |
| `tests/test_fase9_tray_paths_tab.sh` | 5.ª pestaña GTK3 `"Rutas y Exclusiones"`, `--dump-paths`, `--test-path`, flujo Base64URL Polkit completo y propagación de aviso `Descargas excluida` al escudo/tooltip de bandeja. | 25 |
| `tests/test_fase10_jobs_ops_scans.sh` | `tmpfiles.d`, `freshclam-mon`, multi-job DAC, cola híbrida (`ligero` FIFO=1 vs paralelo=2), pausa `SIGSTOP`/reanudación `SIGCONT`/cancelación/auto-cancelación por timeout, Polkit 3-niveles (`ops-pkexec` + `quarantine-isolate-verified`), `scan path` `%F`, `scan device` y `scan system` *OS-Safe*. | 31 |
| `tests/test_fase11_gui_jobs_sync.sh` | `--self-check`, `--dump-jobs`, reconexión tras creación tardía de `/var/tmp/clamguard/jobs`, badge `45/120 (+1)`, estado `En pausa 45/120` en escudo azul `scanning`, retención visual `100 %`, constructores Polkit 3-niveles, `CG_USER_LIGHT_PARALLEL` y Nemo `%F`. | 17 |
| `tests/test_fase13_zero_prompt_ops_and_delegation.sh` | Aislamiento sandbox vs host en resolución de helpers, delegación Nivel 1 (`ops-pkexec`, `0` contraseñas) para firmas/USB/`pause resume`/cuarentena propia (`list`/`verify`/`restore`/`delete` + rechazo `126` cross-UID), delegación Nivel 3 (`admin-pkexec`) y enrutamiento TUI/GTK3. | 44 |
| `tests/test_fase14_no_run_ecryptfs_streaming.sh` | Arquitectura cero-`/run` (`/var/tmp/clamguard` + `tmpfiles.d` `D!`/`R!`), saneamiento en `install`, poda `find -prune` (`/home/.ecryptfs`, `*/.Private`, `node_modules`), preservación de `last_incremental.ts` ante `eCryptfs` desmontado, ventana `24 h`, streaming sin `: OK` en disco y Fallo Temprano (`rc=28`) ante `ENOSPC`. | 32 |
| `tests/test_fase15_selftest_setpriv_and_install_lifecycle.sh` | Sonda `setpriv --securebits=+no_setuid_fixup,+no_setuid_fixup_locked` (`0600`/`0700`), filtro streaming `awk` por exclusión (`: Access denied` preservado), `self-test` unificado en `/var/tmp/clamguard/.tmp` y ciclo de vida automático en `install`. | 29 |
| `tests/test_fase16_rebrand_migration_about_update.sh` | Licencia `GPL-2.0-or-later`, aviso de marcas registradas, higiene de rebranding `clamguard`, migración automática desde `clamav-guard`, `clamguard about --json`, `clamguard update` y delegación Polkit Nivel 3 `self-update`. | 44 |
| `tests/test_hotfix18_polkit_fallback_and_github_report.sh` | Fallback reactivo y preventivo Polkit (`No session for cookie`) hacia `sudo` / `sudo -A --askpass` GTK3, supresión de `"This incident has been reported."` y recomendación honesta de reporte en GitHub Issues. | 31 |
| `tests/test_hotfix19_gui_selfupdate_signatures_and_milestones.sh` | Protección anti-`SIGPIPE`/`SIGHUP` en `self-update` desde GUI, fallback `PKEXEC_UID`, estado dual de firmas (`age_minutes` + `last_checked`) y persistencia de los 5 hitos en `milestones.tsv`. | 19 |
| `tests/test_hotfix20_security_lpe_toctou_zenity_xdg_notify_bidi.sh` | Validación ofensiva de 6 vectores: bloqueo LPE symlink padre en `restore`, anti-TOCTOU/hardlinks (`nlink=1`) y `OWNER_UID` en staging `0700`, `--no-markup` Zenity, confinamiento `XDG_DOWNLOAD_DIR`, alertas `threat` inmunes a `silent` y filtro Unicode Bidi (`RTLO`). | 47 |
| `tests/test_fase21_hardening360_dbsafe_forense_ssh.sh` | Anti-PID-reuse (`/proc/<PID>/stat` `starttime` + `cmdline`), cuota `CG_MAX_JOBS_PER_UID` (`rc=29`), política *DB-Safe* (`db_safe_alert`), guarda FS de red/espacio cuarentena, sidecar forense `.meta` + `threats.tsv`, *canary check* `fangfrisch` y verificación SSH `allowed_signers`. | 63 |
| `tests/test_fase22_autoupdate_signed_ttl_unattended.sh` | Llave pública SSH oficial en `etc/allowed_signers`, `self-update-signed` Polkit Nivel 1 (*fail-closed* `rc=65`), caché TTL `6 h` `< 300 B`, modos `notify|unattended|manual`, `--verify-key`, fast-path `--skip-apt-if-present` y guardrails del timer `clamguard-update`. | 68 |
| `tests/test_hotfix23_scan_path_xfce_rc2.sh` | Delegación Zero-Trust de `scan path` a Nivel 1 ante subarchivos `0000`, fallback `-readable`, cuarentena `quarantine-caller-uid`, degradación `[TRANSIENT-VANISHED-SKIP]` (`rc=2 -> 0`), propagación de errores reales en `stderr` y `BUILD_INFO` `release-*` íntegro. | 31 |
| `tests/test_fase24_ephemeral_clamd_https_update_and_menus.sh` | Worker `clamd` efímero (`>= 1843 MiB`, purga `< 512 MiB` / `10 min` / `--on-sleep`), `release-pack` + actualización HTTPS firmada sin `git` (`ssh-keygen -Y verify`), menús en 5 gestores y `dpkg-divert` reversible de `clamtk`. | 60 |
| `tests/test_hotfix25_tree_signed_https_timeout_and_xdg.sh` | `clamguard sign-tree` (`etc/MANIFEST.sha256` + `.sshsig` + `TREE_ID`), cascada HTTPS sin `git` hacia rama firmada, rechazo `rc=65` de archivos extra/symlinks, timeout dual `4 s`/`15 s` y propagación XDG en bandeja. | 29 |
| `tests/test_hotfix26_config_preservation_and_channel_freshness.sh` | Preservación *Upgrade-Safe* de `config.conf`, `fangfrisch.conf` quirúrgico, `roles/*.conf` estilo `dpkg`, respaldo `.bak` en `--reset-defaults` y comparador automático de frescura HTTPS (`Releases` vs `main` por `CG_REL_DATE_ISO`). | 34 |
| `tests/test_fase27_clamtk_coexist_bootstrap_and_channels.sh` | Coexistencia respetuosa con `ClamTk` (`keep_both` / `unify_menu`, `0` `apt remove`, protección `~/.clamtk/viruses` y `db`, `crontab` solo-lectura), canales duales `stable|beta` e instalador bootstrap `./install.sh` (*fail-closed* `rc=65`). | 49 |
| `tests/test_hotfix28_selfupdate_flock_fd_leak_and_rc29.sh` | Cierre de fuga de descriptor `flock` (`self-update.lock` -> `clamguard-tray`), `cg_close_extra_fds`, auto-recuperación de candados huérfanos vía `/proc/locks` + `PID:STARTTIME` y manejo semántico `rc=29` en `stderr`/GUI. | 17 |
| `tests/test_hotfix29_gui_update_progress_fd_purge_and_rc29_retry.sh` | Purga en memoria `release_foreign_lock_fds()`, estado integrado no bloqueante `"Actualizando…"` en 4 controles GUI y recuperación en 1 clic `build_detached_update_recovery_cmd()` ante `rc=29`. | 20 |

### Receta Práctica: Cómo Escribir una Nueva Suite con `CG_ROOT_PREFIX`

```bash
#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SB="$(mktemp -d)"
trap 'rm -rf "$SB"' EXIT

PASS=0; FAIL=0
assert_eq() {
  if [[ "$1" == "$2" ]]; then PASS=$((PASS + 1)); printf '  [PASS] %s\n' "$3"
  else FAIL=$((FAIL + 1)); printf '  [FAIL] %s (esperado=%s, obtenido=%s)\n' "$3" "$1" "$2" >&2; fi
}

# 1. Preparar árbol sandbox y mocks en PATH (sin sudo ni efectos en el host)
mkdir -p "${SB}/mockbin" "${SB}/etc/clamguard" "${SB}/proc" "${SB}/sys/class/power_supply"
printf 'MemTotal:       8192000 kB\nMemAvailable:   4096000 kB\n' > "${SB}/proc/meminfo"
cp "${REPO_ROOT}/etc/config.conf" "${SB}/etc/clamguard/config.conf"

cat > "${SB}/mockbin/systemctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${SB}/mockbin/systemctl"

export PATH="${SB}/mockbin:${PATH}"
export CG_ROOT_PREFIX="$SB"
export CG_ALLOW_NONROOT_SANDBOX=1

# 2. Ejecutar y validar
out="$("${REPO_ROOT}/bin/clamguard" status --json)"
assert_eq "0" "$?" "status --json retorna 0 en sandbox"

printf '\nResumen: %d PASS, %d FAIL\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
```

---

## 4. Desarrollo de Extensiones y Plugins (`plugins.d/` Contrato `v1`)

Puedes extender `Workstation-ClamGuard` en cualquier lenguaje (Bash, Python, Go, Rust) para integrarlo con webhooks, SIEM, Telegram/Slack o YARA sin tocar el núcleo. Consulta el contrato completo en [plugins.d/README.md](plugins.d/README.md).

### Receta Práctica: Plugin `v1` Mínimo Funcional

1. Crea un script con prefijo numérico `[0-9][0-9]-nombre` en `/etc/clamguard/plugins.d/`:

```bash
sudo tee /etc/clamguard/plugins.d/10-ejemplo-alerta.sh >/dev/null <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

# Solo actuar ante detección real de amenaza
[[ "${CG_EVENT:-}" == "on_threat_detected" ]] || exit 0

logger -t "clamguard-plugin" \
  "Amenaza=${CG_THREAT_NAME:-unknown} QID=${CG_QUARANTINE_ID:-none} SHA256=${CG_SHA256:-none} UID=${CG_OWNER_UID:-0}"
EOF
```

2. Aplica los permisos obligatorios anti-escalación (el bus rechaza automáticamente symlinks, propietarios distintos de `root:root` o permisos escribibles por grupo/otros, y aplica timeout de `15 s`):

```bash
sudo chown root:root /etc/clamguard/plugins.d/10-ejemplo-alerta.sh
sudo chmod 0750 /etc/clamguard/plugins.d/10-ejemplo-alerta.sh
```

3. Verifica su ejecución disparando una autoprueba controlada (`clamguard self-test`). Variables disponibles en el contrato `v1`: `CG_SCHEMA_VERSION`, `CG_EVENT` (`on_threat_detected`, `on_scan_complete`, `on_quarantine_change`, `on_usb_mount`, `on_profile_switch`), `CG_TIMESTAMP`, `CG_SCAN_TYPE`, `CG_PROFILE`, `CG_TARGET_PATH`, `CG_THREAT_NAME`, `CG_SHA256`, `CG_QUARANTINE_ID`, `CG_OWNER_UID`, `CG_OWNER_USER`, `CG_MANIFEST_PATH`, `CG_EXIT_CODE`.

---

## 5. Estándares de Contribución y Firmado de Árbol

- **Zero-Dependencies en el core:** Prohibido introducir `jq`, `sqlite3`, `python3` o `perl` dentro de `bin/` o `lib/`. (`desktop/clamguard-tray` utiliza exclusivamente Python 3 + bindings GI preinstalados del SO, sin `pip`).
- **Modo estricto y aislamiento:** Todo ejecutable usa `#!/usr/bin/env bash` y `set -euo pipefail`; toda librería en `lib/*.sh` declara guardia de carga única (`_CG_<MOD>_LOADED`), globales con prefijo `CG_` y variables internas con `local`.
- **Aislamiento de pruebas (`CG_ROOT_PREFIX`):** Toda ruta del sistema (`/etc`, `/var`, `/proc`, `/sys`, `/usr`) debe resolverse vía `cg_init_paths` y `CG_ROOT_PREFIX`.
- **Códigos de salida canónicos:**
  - `0` éxito / limpio · `1` amenaza detectada o error operativo · `2` error real de motor ClamAV / rollback canario / verificación offline
  - `28` `ENOSPC` / cuota de disco o inodos agotada (Fallo Temprano limpio) · `29` contención de concurrencia (`CG_MAX_JOBS_PER_UID` o `self-update.lock` ocupado)
  - `64` argumento o uso inválido (`EX_USAGE`) · `65` fallo criptográfico *fail-closed* SSH Ed25519 o integridad de árbol · `126` denegación Polkit / aislamiento cross-UID (`OWNER_UID != PKEXEC_UID`).
- **Firmado de árbol productivo (Mantenedores):** Cualquier cambio sobre `bin/`, `lib/`, `etc/`, `desktop/`, `plugins.d/`, `install.sh`, `LICENSE`, `README.md`, `.gitignore` o `.gitattributes` requiere regenerar `etc/MANIFEST.sha256`, `etc/MANIFEST.sha256.sshsig` y `etc/RELEASE_INFO` con `./bin/clamguard sign-tree` y validar con `bash tests/check_invariants.sh`.

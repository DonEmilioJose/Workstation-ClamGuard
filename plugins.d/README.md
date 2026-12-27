# Contrato de Hooks y Extensiones (`plugins.d/`)

El directorio `/etc/clamguard/plugins.d/` (y su homólogo de desarrollo `plugins.d/` en este repositorio) permite extender **Workstation-ClamGuard** mediante scripts o binarios externos (Python, Rust, Go, webhooks SIEM, YARA, Telegram/Slack, etc.) sin modificar ni acoplar el núcleo 100% Bash.

---

## 1. Reglas de Descubrimiento y Seguridad

1. **Nomenclatura y orden:** Los hooks se ejecutan en orden lexicográfico estricto si cumplen el patrón `[0-9][0-9]-*` (ej. `10-siem-webhook.sh`, `50-yara-enrich.py`).
2. **Propiedad y permisos obligatorios (Anti-Escalación):** Antes de invocar un hook, `lib/plugins.sh` verifica que:
   - Es un archivo regular ejecutable (`-f` y `-x`, no enlace simbólico a directorios escribibles por terceros).
   - Pertenece a `root:root` (`UID=0`, `GID=0`).
   - No es escribible por grupo ni por otros (`mode & 0022 == 0`, típicamente `0755` o `0700`).
   - Cualquier archivo que viole estas reglas se omite y registra una advertencia de seguridad en syslog/`/var/log/clamav/`.
3. **Aislamiento y no bloqueo:**
   - Cada hook se ejecuta con timeout acotado (`CG_PLUGIN_TIMEOUT_SEC`, por defecto `15s`) usando `timeout`.
   - Un código de salida distinto de `0` o un timeout en un plugin **nunca aborta** la cuarentena, el escaneo ni las notificaciones del núcleo.

---

## 2. Eventos Soportados (`CG_EVENT`)

| Valor de `CG_EVENT` | Momento de disparo |
|---|---|
| `on_threat_detected` | Inmediatamente tras detectar un archivo infectado (antes o junto a la cuarentena/alerta). |
| `on_scan_complete` | Al finalizar un escaneo (`incremental`, `full`, `path`, `usb` o `self-test`). |
| `on_quarantine_change` | Al aislar (`quarantine`), restaurar (`restore`), eliminar (`delete`) o purgar (`purge`) un elemento. |
| `on_usb_mount` | Al detectar e iniciar el análisis de un dispositivo USB o volumen LUKS montado. |
| `on_profile_switch` | Al cambiar el perfil de motor (`ligero` / `realtime`) o rol de seguridad (`dev` / `office` / `strict`). |

---

## 3. Contrato de Variables de Entorno Exportadas

Todas las ejecuciones de hooks reciben un entorno limpio con las siguientes variables (`v1`):

| Variable | Descripción | Ejemplo |
|---|---|---|
| `CG_SCHEMA_VERSION` | Versión del contrato de eventos | `1` |
| `CG_EVENT` | Nombre del evento disparado | `on_threat_detected` |
| `CG_TIMESTAMP` | Marca temporal ISO-8601 UTC | `2026-12-25T04:30:00Z` |
| `CG_SCAN_TYPE` | Tipo de escaneo o flujo | `incremental` \| `full` \| `path` \| `usb` \| `self-test` |
| `CG_PROFILE` | Perfil de motor activo | `ligero` \| `realtime` |
| `CG_TARGET_PATH` | Ruta del archivo o punto de montaje analizado | `/home/alice/Descargas/doc.pdf` |
| `CG_THREAT_NAME` | Firma detectada por ClamAV (vacío si no aplica) | `Eicar-Signature` |
| `CG_SHA256` | Hash SHA-256 del archivo implicado (vacío si no aplica) | `275a021bbfb6489e...` |
| `CG_QUARANTINE_ID` | Identificador único en `manifest.tsv` (si aplica) | `Q-20261225043000-a1b2c3` |
| `CG_OWNER_UID` | `UID` numérico del propietario del archivo | `1000` |
| `CG_OWNER_USER` | Nombre del usuario propietario | `alice` |
| `CG_MANIFEST_PATH` | Ruta al manifiesto `TSV v1` activo | `/var/quarantine/clamguard/manifest.tsv` |
| `CG_EXIT_CODE` | Código de salida del motor o acción ejecutada | `0` \| `1` \| `2` |

---

## 4. Plantilla Mínima de Plugin (Referencia)

```bash
#!/usr/bin/env bash
set -euo pipefail

# Ejemplo: registrar detecciones críticas en un canal externo o log personalizado
if [[ "${CG_EVENT:-}" == "on_threat_detected" ]]; then
  logger -t clamguard-plugin "Amenaza=${CG_THREAT_NAME:-unknown} QID=${CG_QUARANTINE_ID:-none} SHA256=${CG_SHA256:-none} UID=${CG_OWNER_UID:-unknown}"
fi
```

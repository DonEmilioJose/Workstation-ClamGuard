# Workstation-ClamGuard

**Suite modular de seguridad antivirus 100% Bash nativo (Zero-Dependencies) para estaciones de trabajo Linux de la familia Debian, Ubuntu y Linux Mint (`APT` + `systemd` + `udev` + `Polkit` + `D-Bus`).**

---

## 1. Presentación de la Aplicación

### ¿Qué es `Workstation-ClamGuard`?

`Workstation-ClamGuard` transforma la instalación estándar de ClamAV en un orquestador de seguridad moderno, liviano y multi-usuario listo para producción en portátiles, estaciones de trabajo y equipos headless.

Mientras que una instalación convencional de ClamAV suele dejar `clamav-daemon` consumiendo ~1.2 GiB de RAM en reposo, pierde metadatos al mover archivos con `clamscan --move`, omite días apagados al usar `-mtime -1` o bloquea la expulsión de memorias USB en el gestor de archivos, **`Workstation-ClamGuard` resuelve cada uno de estos problemas de forma agnóstica al hardware y sin dependencias externas** (sin `jq`, `sqlite3`, `python3` ni `pip`).

### Capacidades Clave

| Capacidad | Descripción |
|---|---|
| **Perfiles Adaptativos y Worker `clamd` Efímero en RAM** | Autodetecta RAM, núcleos CPU y batería para elegir entre **`ligero`** (`0 MB` RAM y `0` wakeups en reposo; si `MemAvailable >= 1.8 GiB`, levanta un worker `clamd` efímero bajo demanda para análisis consecutivos en `~0,02 s` y libera el `100 %` de la RAM tras `10 min` inactivo, suspensión, batería baja o `< 512 MiB` libres) y **`realtime`** (`clamav-daemon` + `clamonacc` activos en equipos ≥ 16 GiB RAM en AC), calculando `CPUQuota`, `Nice`, `IOSchedulingClass` y feeds `fangfrisch` automáticamente. |
| **Cuarentena Transaccional `TSV v1`** | Aísla amenazas en `/var/quarantine/clamguard/` (`0700 root:root`) con blobs inertes `0000`, bloqueo concurrente `flock`, verificación `SHA-256` en aislamiento y restauración, permisos octales originales y ruta codificada en `base64 -w0` (`ORIG_PATH_B64`) inmune a espacios o caracteres especiales. |
| **Gobernanza Multi-Usuario Zero-Trust + Polkit** | Combina roles globales de `root` (`dev`, `office`, `strict`) con preferencias personales en `~/.config/clamguard/user.conf` (sin poder excluir rutas obligatorias de `root` salvo habilitación explícita). Los usuarios estándar inspeccionan o restauran **únicamente sus propios archivos** vía `pkexec` (`PKEXEC_UID == OWNER_UID`) sin necesidad de `sudo`. |
| **Cadencia Dual e Higiene Automática** | Escaneo incremental diario por marca de tiempo persistente (`last_incremental.ts` con aplazamiento automático en batería hasta conectar AC) + escaneo completo semanal en AC + rotación `logrotate` (30 días) + purga automática de cuarentena (90 días). |
| **Guardián Hotplug USB y LUKS** | Reglas `udev` para particiones USB, discos sin tabla de particiones y volúmenes cifrados **LUKS**, límite de `500 MB`/archivo, aborto limpio ante extracción para no bloquear Nemo y diálogo interactivo **Zenity** con timeout que degrada de forma segura a modo solo-alerta. |
| **Consola TUI ANSI, Bandeja del Sistema, Menús en 5 Escritorios y Plugins** | Menú interactivo ANSI (`clamguard tui`), **applet de bandeja (`XApp.StatusIcon`/`Ayatana`)** con 5 escudos SVG semánticos y **Centro de Control GTK3 de 5 pestañas** (`0%` CPU en reposo vía `Gio.FileMonitor`), notificaciones D-Bus multi-sesión vía `loginctl`, acción contextual *"Escanear con Workstation-ClamGuard"* con escudo propio en **5 gestores de archivos** (`Nemo`, `Thunar`, `Caja`, `Nautilus`, `Dolphin`, suprimiendo de forma reversible duplicados de `clamtk`), actualizaciones universales HTTPS firmadas con `ssh-keygen -Y verify` sin requerir `git` y bus seguro de hooks `plugins.d/` (`v1`). |
| **Telemetría Multi-Job Cero-`/run`, Pausa `SIGSTOP`/`SIGCONT`, Streaming y `eCryptfs`** | Progreso en vivo en streaming (`stdbuf -oL`, `0 bytes` de líneas `: OK` en disco y contador compacto) por tarea en `/var/tmp/clamguard/jobs/` (`0` archivos en `/run` `tmpfs`, limpiado al arranque vía `tmpfiles.d` `D!`) + `~/.cache/clamguard/` (`0600`) con Fallo Temprano limpio (`ENOSPC`, sin `.act.*` huérfanos), reconexión `Gio.FileMonitor`, poda real `find -prune` (incluyendo `/home/.ecryptfs` y `*/.Private` con protección de `last_incremental.ts` si el `$HOME` está desmontado), primer incremental acotado a `24 h`, cola híbrida (`ligero` FIFO `max=1` o paralelo `max=2`; `realtime` `min(4, cores)`), botones `⏸/▶/⏹`, pausa de escudos (`4×4`), lista blanca `.fp` y vigencia `72h`. |
| **Permisos Polkit Zero-Prompt + Cuenta `clamav` + Escaneos `device`/`system`** | Nivel 1 (`org.clamguard.ops`, `0` contraseñas) para todas las acciones defensivas y de cuarentena propia (`OWNER_UID == PKEXEC_UID`): firmas `freshclam`/`fangfrisch` (bajo cuenta de servicio `clamav`), escaneos `incremental`/`full`/`path` (`%F`)/`usb`/`device`/`system` (`/` con Cuarentena Híbrida *OS-Safe*), `self-test` unificado, `pause resume` (`▶ Reanudar todo`), `quarantine list`/`verify`/`restore`/`delete` propios y control `pause`/`resume`/`cancel` de tareas propias o USB de sesión; Nivel 3 (`org.clamguard.admin`, `auth_admin_keep`) como blindaje anti-tampering para pausar escudos (`pause set`), perfil/rol, rutas/exclusiones (`paths *`, `exclusions *`), `whitelist add`/`trust-qid`/`remove`, `quarantine purge` y `quarantine list --all-users` (sin bloqueos `sudo` en CLI/TUI/GUI). Confinamiento `setpriv` (`clamav` + `CAP_DAC_READ_SEARCH` + `--securebits=+no_setuid_fixup`, solo-lectura compatible con `access(R_OK)` sobre archivos `0600`/`0700`). |
| **Rutas Real-Time, Exclusiones Multialcance y On-Access `TSV v1`** | Presets Real-Time (`ingress` autodetectando XDG `Descargas`/`Downloads` + `/tmp` + `/media`, `full`, `custom`), raíces programadas editables, exclusiones persistentes en `exclusions.tsv` (independientes del rol, con switch Activa/Inactiva y 4 alcances `all\|realtime\|scheduled\|usb`), guardrails Zero-Trust, verificador `paths test`, bloque reversible en `/etc/clamav/clamd.conf` (`OnAccessPrevention yes`, `50M`) y wrapper `clamguard-onaccess` directo a `manifest.tsv`. |

### Requisitos del Sistema

- **Distribuciones soportadas:** Debian, Ubuntu y Linux Mint (`APT`, `systemd`, `udev`).
- **Utilidades nativas del SO (preinstaladas):** `bash`, `awk`, `sed`, `grep`, `find`, `sha256sum`, `base64`, `stat`, `flock`, `timeout`, `loginctl`, `udevadm`, `systemctl`, `pkexec`.
- **Paquetes gestionados automáticamente por `clamguard install`:** `clamav`, `clamav-freshclam`, `clamav-daemon`, `clamdscan`, `libclamunrar`, `fangfrisch`, `clamav-testfiles`, `libnotify-bin`, `zenity` (sin `clamtk` ni dependencia de `git` en equipos de usuario).

---

## 2. Instrucciones de Ejecución a Nivel Usuario

### 2.1 Instalación y Puesta en Marcha

#### Opción A — Instalación verificada en 1 línea (`curl` + firma SSH Ed25519)

Descarga el paquete oficial como usuario sin privilegios, verifica la firma criptográfica SSH Ed25519 (`SHA256:0oCgy6BZDlFENxXA3WXUBJ3Bd42svFrKPJ0OtD0dfk0`) en modo *fail-closed* y solo entonces solicita `sudo` para instalar:

```bash
# Canal estable (recomendado — autodetección de hardware y rol office)
curl -fsSL https://raw.githubusercontent.com/DonEmilioJose/Workstation-ClamGuard/main/install.sh | bash

# Con opciones personalizadas (ej. rol dev o canal beta firmado)
curl -fsSL https://raw.githubusercontent.com/DonEmilioJose/Workstation-ClamGuard/main/install.sh | bash -s -- --profile auto --role dev
curl -fsSL https://raw.githubusercontent.com/DonEmilioJose/Workstation-ClamGuard/main/install.sh | bash -s -- --channel beta
```

*(Opción auditable en 2 pasos: descarga primero el instalador con `curl -fsSLO https://raw.githubusercontent.com/DonEmilioJose/Workstation-ClamGuard/main/install.sh`, revísalo con `less install.sh` y ejecútalo con `bash install.sh`).*

#### Opción B — Instalación desde el repositorio clonado (`git`)

1. **Clonar el repositorio y diagnosticar el equipo (sin `root`):**

```bash
git clone https://github.com/DonEmilioJose/Workstation-ClamGuard.git
cd Workstation-ClamGuard

# Inspecciona hardware detectado, perfil recomendado y estado actual sin modificar el sistema
./bin/clamguard status
./bin/clamguard profile list
./bin/clamguard role list
```

2. **Instalar la suite completa y habilitar servicios/timers/reglas:**

```bash
# Instalación recomendada con autodetección de hardware y rol de uso
sudo ./bin/clamguard install --profile auto --role office

# Ejemplos para estación de desarrollo o política estricta (modo desatendido con --yes)
sudo ./bin/clamguard install --profile auto --role dev --yes
sudo ./bin/clamguard install --profile ligero --role strict --yes
```

> **Convivencia respetuosa con `ClamTk`:** Si tu equipo ya cuenta con `ClamTk`, ambos comparten el motor `ClamAV®` y pueden coexistir sin interferencias. Durante la instalación interactiva se muestra una comparativa neutral y puedes elegir mantener ambos menús visibles (`keep_both`, predeterminado) o unificar el menú contextual en `Workstation-ClamGuard` de forma 100 % reversible (`unify_menu`), sin eliminar `ClamTk` ni modificar tus tareas de `crontab`. Además, `~/.clamtk/viruses` y `~/.clamtk/db` quedan protegidos automáticamente de escaneos generales. Puedes cambiar esta preferencia en cualquier momento con `clamguard clamtk-coexist mode <keep_both|unify_menu>` o desde la pestaña *Historial y Preferencias* del Centro de Control.

> **Nota sobre consumo de RAM:** Si el equipo tiene ≤ 8 GiB de RAM o funciona en batería, `--profile auto` selecciona **`ligero`** y detiene/deshabilita explícitamente `clamav-daemon` y `clamav-clamonacc` tras la instalación APT para mantener **`0 MB` de RAM en reposo**.

3. **Verificar el funcionamiento extremo a extremo (Autoprueba EICAR):**

```bash
sudo clamguard self-test
```

Ejecuta una prueba segura en un directorio temporal con la firma estándar inerte EICAR, comprobando detección, aislamiento en `manifest.tsv`, integridad `SHA-256`, restauración y limpieza sin dejar residuos.

---

### 2.2 Uso Diario para Usuarios Estándar de Escritorio (Sin `sudo`)

Una vez instalado en `/usr/local/bin/clamguard`, cualquier cuenta local puede operar de forma segura sin pertenecer a `sudoers`:

#### Consola Interactiva TUI ANSI
```bash
# Abre el menú interactivo ANSI (o simplemente ejecuta 'clamguard' en una terminal)
clamguard tui
```

#### Indicador de Bandeja y Centro de Control GTK3 (Cinnamon / XFCE / MATE / GNOME)
```bash
clamguard tray start                       # Inicia el escudo en la barra de tareas (junto al reloj)
clamguard tray --control-center            # Abre el Centro de Control GTK3 de 5 pestañas
clamguard tray status                      # Consulta si el applet de bandeja está activo
clamguard tray stop                        # Detiene el applet de la sesión actual
clamguard tray mode activity-only          # Modos: always | activity-only | disabled
clamguard tray style symbolic              # Estilo de escudos: color | symbolic
```

- **5 estados visuales del escudo:** Verde (`Protegido`), Azul (`Escaneando X/N`, `En pausa X/N`, `En cola`, `Firmas…`, `Tiempo real…`, `Autoprueba…` con sufijo `(+K)` multi-tarea), Naranja (`Protección en pausa`), Amarillo (`Firmas >72h` o `Descargas excluida`), Rojo (`Amenaza reciente`).
- **Clic izquierdo:** abre el Centro de Control GTK3 de **5 pestañas** (*Estado y Actividad* con tarjetas multi-tarea `⏸/▶/⏹`, 4 botones de escaneo *Archivo/Carpeta/Dispositivo/Sistema `/`*, *Actualizar firmas*, *Sincronizar Fangfrisch*, *Autoprueba EICAR* y switch de paralelismo en perfil ligero; *Cuarentena* con carga automática sin contraseña; *Lista Blanca `.fp`*; *Rutas y Exclusiones* con verificador visual; e *Historial y Preferencias*).
- **Clic derecho:** menú rápido con control individual `⏸/▶/⏹` por tarea, escanear archivos/carpetas/dispositivos montados/sistema (`/`), actualizar firmas/Fangfrisch, autoprueba EICAR, pausar protección (4 niveles × 4 plazos), cambiar perfil/rol, modo No Molestar o abrir la TUI.

#### Diagnóstico, Rutas, Exclusiones, Pausa, Lista Blanca e Historial
```bash
clamguard status                         # Resumen legible de hardware, perfil, servicios, firmas, pausa y actividad
clamguard status --json                  # Salida JSON pura (incluye vigencia 72h, pause, activity y paths)
clamguard paths status                   # Preset Real-Time, carpetas vigiladas y raíces programadas (sin root)
clamguard paths test ~/Descargas/a.iso   # Verifica qué motor analiza o excluye una ruta (sin root)
clamguard exclusions list                # Exclusiones personalizadas persistentes (sin root)
clamguard exclusions role-list           # Exclusiones heredadas del rol activo (sin root)
clamguard pause status                   # Consulta pausas activas sin root
clamguard whitelist list                 # Lista los hashes SHA-256 confiables (.fp) sin root
clamguard history --limit 20             # Últimos eventos registrados (anillo de 50 eventos)
clamguard signatures status              # Listado y antigüedad de bases locales (.cvd/.cld/fangfrisch)
clamguard profile list                   # Perfiles disponibles y cuotas adaptativas calculadas
clamguard role list                      # Roles globales de seguridad
clamguard about                          # Versión instalada, licencia GPL-2.0-or-later, atribuciones y aviso legal
clamguard about --json                   # Metadatos de versión y compilación en JSON puro
clamguard update --check [--cached]      # Comprueba si existe una versión más nueva (caché TTL 6 h, sin root)
clamguard update --verify-key            # Valida manualmente la llave pública SSH local frente al repositorio oficial
```

#### Gestión de Cuarentena Propia vía Polkit Zero-Prompt (`pkexec`)
Al ejecutar estos comandos sin `root`, `clamguard` delega automáticamente en el helper operativo `clamguard-ops-pkexec` (`0` contraseñas), que valida tu identidad (`PKEXEC_UID`) y restringe estrictamente el acceso a tus propios archivos (`OWNER_UID == PKEXEC_UID`):

```bash
clamguard quarantine list                # Lista únicamente tus archivos aislados (sin contraseña)
clamguard quarantine verify [QID]        # Verifica integridad SHA-256 de tus blobs (sin contraseña)
clamguard quarantine restore <QID>       # Restaura un falso positivo propio verificando SHA-256 y permisos
clamguard quarantine delete <QID>        # Elimina definitivamente un elemento propio en cuarentena
```
*(Las acciones globales `quarantine list --all-users` y `quarantine purge` delegan limpiamente en `clamguard-admin-pkexec` solicitando autenticación de administrador).*

#### Integración Gráfica (5 Gestores de Archivos y Unidades USB/LUKS)
- **Menú contextual en 5 gestores de archivos (`Nemo`, `Thunar`, `Caja`, `Nautilus`, `Dolphin`):** Haz clic derecho sobre cualquier archivo o carpeta → **"Escanear con Workstation-ClamGuard"**.
- **Escaneo rápido bajo demanda sin `root` (modo alerta):**
  ```bash
  clamguard scan path ~/Descargas --alert-only
  ```
- **Memorias USB y volúmenes cifrados LUKS:** Al conectar o desbloquear un dispositivo extraíble en `/media/$USER`, el escaneo arranca automáticamente en segundo plano (máximo `500 MB` por archivo). Si expulsas la unidad, el escaneo se aborta limpiamente sin bloquear Nemo. Si se detecta una amenaza, aparece un diálogo **Zenity** para decidir entre **"Aislar en Cuarentena"** o **"Ignorar (Solo Alerta)"** (si expira el tiempo de 60s, el archivo permanece intacto y recibes una notificación crítica).

#### Preferencias Personales (`~/.config/clamguard/user.conf`)
Cada usuario puede personalizar notificaciones y rutas extra dentro de su propio `$HOME`:

```ini
# Nivel de notificaciones D-Bus: "all" | "threats-only" | "silent"
CG_USER_NOTIFY_LEVEL="threats-only"

# Rutas adicionales dentro del propio HOME (separadas por '|')
CG_USER_EXTRA_SCAN_PATHS="/home/tu_usuario/Documentos|/home/tu_usuario/Descargas"

# Exclusiones opcionales (bloqueadas por Zero-Trust salvo que root active CG_ALLOW_USER_EXCLUSIONS="true")
# CG_USER_EXCLUDE_PATTERNS="*/mis_vms/*"
```

---

### 2.3 Administración Avanzada (`sudo`)

```bash
# Cambiar perfil de motor en caliente (detiene o inicia clamd/clamonacc y actualiza cuotas systemd)
sudo clamguard profile apply ligero
sudo clamguard profile apply realtime
sudo clamguard profile auto

# Cambiar rol global de exclusiones y políticas
sudo clamguard role apply dev       # Excluye cachés de desarrollo (node_modules, .venv, target, docker)
sudo clamguard role apply office    # Equilibrio para hogar/ofimática
sudo clamguard role apply strict    # Máxima cobertura Zero-Trust sin exclusiones de caché

# Escaneos manuales y control de tareas (sin contraseña en sesión local activa)
clamguard scan path ~/Descargas/archivo.pdf ~/Documentos/carpeta
clamguard scan device --list
clamguard scan device /media/usuario/MI_USB
clamguard scan system                      # Todo '/' con Cuarentena Híbrida OS-Safe
clamguard scan system --no-excludes        # Auditoría profunda (ignora exclusiones de rol)
clamguard jobs list                        # Lista tareas activas, en pausa y en cola
clamguard jobs pause <JOB_ID>              # Pausa (SIGSTOP) un análisis en curso
clamguard jobs resume <JOB_ID>             # Reanuda (SIGCONT) un análisis pausado
clamguard jobs cancel <JOB_ID>             # Cancela limpiamente (incluso si está pausado)
clamguard signatures update                # Actualiza /var/lib/clamav bajo cuenta 'clamav' sin contraseña
clamguard signatures fangfrisch-sync       # Sincroniza feeds adicionales sin contraseña
clamguard self-test                        # Autoprueba EICAR E2E sin contraseña

# Gestión global de cuarentena e higiene
sudo clamguard quarantine list --all-users
sudo clamguard quarantine verify [QID]
sudo clamguard quarantine purge --older-than-days 90

# Rutas Real-Time, raíces programadas y exclusiones persistentes multialcance
sudo clamguard paths rt-preset ingress               # Presets: ingress | full | custom
sudo clamguard paths rt-add /home/usuario/Proyectos  # Añade carpeta a clamonacc (con guardrails Zero-Trust)
sudo clamguard paths onaccess-max-mb 50              # Límite OnAccessMaxFileSize en MiB (1..2000)
sudo clamguard exclusions add "*.iso" --scope all --label "ISOs"
sudo clamguard exclusions add /home/usuario/VMs --scope realtime --label "VMs"
sudo clamguard exclusions toggle <RULE_ID> false     # Activa/desactiva sin borrar la regla
sudo clamguard scan path /ruta/carpeta --no-excludes # Fuerza análisis ignorando exclusiones

# Pausa multinivel y lista blanca criptográfica SHA-256 (.fp)
sudo clamguard pause set usb 15m               # Niveles: all | realtime | usb | scheduled
sudo clamguard pause set scheduled until-reboot # Plazos: 15m | 1h | until-reboot | permanent
sudo clamguard pause resume all
sudo clamguard whitelist trust-qid <QID>       # Restaura falso positivo y genera /var/lib/clamav/clamguard-local.fp
sudo clamguard whitelist remove <SHA256>

# Actualización de la suite Workstation-ClamGuard desde el repositorio oficial
# La llave pública SSH oficial (ercasteran@gmail.com | SHA256:0oCgy6BZDlFENxXA3WXUBJ3Bd42svFrKPJ0OtD0dfk0)
# viene integrada de fábrica en etc/allowed_signers y opera de forma transparente al instalar o actualizar.
clamguard update --check [--cached]      # Consulta si hay actualizaciones disponibles (sin contraseña, < 1 KiB)
clamguard update --verify-key            # Contrasta manualmente tu llave pública local con la publicada en GitHub
clamguard update                         # Descarga, verifica firma SSH y actualiza en 1 paso sin contraseña (Polkit Nivel 1)
clamguard update --mode notify           # Configura política: notify (default) | unattended | manual (Polkit Nivel 3)
clamguard update --channel stable        # Configura canal oficial: stable (default) | beta (Polkit Nivel 3)
clamguard clamtk-coexist status          # Consulta estado de convivencia con ClamTk y tareas crontab (solo lectura)
clamguard clamtk-coexist mode keep_both  # Cambia convivencia: keep_both | unify_menu (Polkit Nivel 3, reversible)

# Actualización manual de firmas oficiales y feeds adicionales
sudo clamguard signatures update
sudo clamguard signatures fangfrisch-sync

# Desinstalación limpia (preserva /etc/clamguard y /var/quarantine/clamguard por defecto)
sudo clamguard uninstall
# Desinstalación con purga total de configuración y cuarentena
sudo clamguard uninstall --purge-config --purge-quarantine
```

---

## 3. Contrato del Manifiesto de Cuarentena (`TSV v1`) y Referencias

El manifiesto transaccional `/var/quarantine/clamguard/manifest.tsv` (`0600 root:root`, protegido con `flock` en `/run/lock/clamguard-manifest.lock`) utiliza un esquema plano de **12 columnas separadas por tabulación (`\t`)** apto para integraciones externas:

| # | Columna | Descripción |
|---|---|---|
| 1 | `QID` | Identificador único (`Q-YYYYMMDDHHMMSS-<6hex>`) validado estrictamente en `clamguard-pkexec` |
| 2 | `TIMESTAMP_ISO` | Fecha y hora UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) |
| 3 | `OWNER_UID` | `UID` numérico del propietario original (validado contra `PKEXEC_UID` en operaciones no-root) |
| 4 | `OWNER_USER` | Nombre de usuario propietario al momento del aislamiento |
| 5 | `ORIGIN_TYPE` | Origen de la detección: `local` \| `usb` \| `manual` |
| 6 | `THREAT_NAME` | Firma reportada por ClamAV (sanitizada sin tabs ni saltos de línea) |
| 7 | `SHA256` | Hash SHA-256 verificado en aislamiento, auditoría y restauración |
| 8 | `SIZE_BYTES` | Tamaño exacto en bytes |
| 9 | `ORIG_MODE` | Permisos octales originales (restaurados enmascarando bits SUID/SGID) |
| 10 | `ORIG_PATH_B64` | Ruta absoluta original codificada con `base64 -w0` (inmune a espacios, comillas y símbolos) |
| 11 | `STORED_FILENAME` | Nombre del blob inerte en `/var/quarantine/clamguard/blobs/<QID>.quar` (`chmod 0000`) |
| 12 | `STATUS` | Estado actual: `quarantined` \| `restored` \| `deleted` \| `purged` |

### Referencias del Repositorio

> ¿Quieres contribuir, explorar la arquitectura modular, crear un plugin `v1`, levantar un sandbox `CG_ROOT_PREFIX` o ejecutar las 27 suites de pruebas? Consulta **[CONTRIBUTING.md](CONTRIBUTING.md)**.

- Guía de desarrollo, arquitectura y pruebas: [CONTRIBUTING.md](CONTRIBUTING.md)
- Especificación del Bus de Hooks y Plugins (`v1`): [plugins.d/README.md](plugins.d/README.md)
- Política Polkit de aislamiento por `UID`: [etc/polkit/org.clamguard.policy](etc/polkit/org.clamguard.policy)
- Reglas `udev` USB y LUKS: [etc/udev/99-clamguard-usb.rules](etc/udev/99-clamguard-usb.rules)
- Licencia completa (`GPL-2.0-or-later`): [LICENSE](LICENSE)

---

## 4. Licencia, Marcas Registradas y Atribuciones

### Licencia

**Workstation-ClamGuard** se distribuye como software libre bajo los términos de la licencia **GNU General Public License v2.0 o posterior (`GPL-2.0-or-later`)**. Consulta el texto íntegro en [LICENSE](LICENSE).

Este proyecto **no redistribuye binarios ni código fuente de ClamAV**, sino que orquesta e integra los paquetes oficiales instalados por el gestor de paquetes de la distribución (`APT`).

### Aviso de Marcas Registradas (No Afiliación)

`Workstation-ClamGuard` es un proyecto independiente de código abierto y **no está afiliado, patrocinado ni respaldado por Cisco Systems, Inc.**

**ClamAV®** es una marca registrada de **Cisco Systems, Inc.** y/o sus filiales en los Estados Unidos y otros países. Todas las referencias a ClamAV en este repositorio se utilizan estrictamente de forma nominativa para indicar compatibilidad e interoperabilidad con el motor antivirus de código abierto ClamAV.

### Atribuciones y Créditos de Terceros

- **ClamAV®** — Motor antivirus de código abierto desarrollado por **Cisco Talos** (`GPL-2.0`).
- **Fangfrisch** — Utilidad de sincronización segura de firmas no oficiales (`GPL-3.0`).
- **Sanesecurity** — Firmas comunitarias complementarias de detección de phishing, spam y malware.
- **URLhaus / abuse.ch** — Feeds comunitarios de indicadores de malware.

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

#### Integración Gráfica (Cinnamon/Nemo y Unidades USB/LUKS)
- **Menú contextual en Nemo:** Haz clic derecho sobre cualquier archivo o carpeta → **"Escanear con Workstation-ClamGuard"**.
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

## 3. Instrucciones de Ejecución a Nivel Desarrollador

### 3.1 Estructura Modular del Repositorio

```text
Workstation-ClamGuard/
├── bin/
│   ├── clamguard                  # CLI principal y punto de entrada TUI/tray
│   ├── clamguard-pkexec           # Helper Polkit Nivel 2 (auth_self_keep, restaurar/borrar cuarentena propia)
│   ├── clamguard-ops-pkexec       # Helper Polkit Nivel 1 (allow_active=yes, firmas/escaneos/jobs propios)
│   ├── clamguard-admin-pkexec     # Helper Polkit Nivel 3 (auth_admin_keep, anti-tampering global)
│   ├── clamguard-onaccess         # Wrapper clamonacc -> cuarentena transaccional TSV v1
│   └── clamguard-freshclam-mon    # Wrapper monitor clamav-freshclam.service (0% CPU idle)
├── lib/
│   ├── core.sh                       # Logging TTY/syslog, parser seguro, JSON puro, CG_ROOT_PREFIX
│   ├── hw_detect.sh                  # Autodetección agnóstica (RAM, CPU, batería/AC, escritorio)
│   ├── profiles.sh                   # Cuotas adaptativas (ligero/realtime) y roles globales
│   ├── pkg_manager.sh                # Instalación APT, gobierno systemd, fangfrisch, tmpfiles.d, udev, XDG
│   ├── quarantine.sh                 # Motor transaccional TSV v1 (12 cols, flock, SHA-256, 0000)
│   ├── user_policy.sh                # Gobernanza multi-usuario Zero-Trust (user.conf)
│   ├── activity.sh                   # Telemetría viva X/N con privacidad DAC e historial 50 filas
│   ├── jobs.sh                       # Orquestador multi-job, cola híbrida, SIGSTOP/SIGCONT y setpriv/clamav
│   ├── pause.sh                      # Pausa multinivel (4 niveles × 4 plazos, systemd-run, tmpfs)
│   ├── whitelist.sh                  # Lista blanca criptográfica SHA-256 sincronizada con .fp nativo
│   ├── paths_exclusions.sh           # Rutas Real-Time/programadas, exclusions.tsv, guardrails y clamd.conf
│   ├── notify.sh                     # Notificaciones D-Bus multi-sesión vía loginctl
│   ├── scanner.sh                    # Escaneo incremental/full/path, firmas y self-test EICAR
│   ├── usb_guard.sh                  # Guardián hotplug USB/LUKS, watchdog desmontaje y Zenity
│   ├── plugins.sh                    # Bus seguro de hooks plugins.d/ (root:root, timeout 15s)
│   ├── updater.sh                    # Metadatos about, comprobación y auto-actualización segura (git)
│   └── tui.sh                        # Menú interactivo ANSI
├── LICENSE                           # Licencia GNU GPL v2.0 o posterior (GPL-2.0-or-later)
├── etc/
│   ├── config.conf                   # Plantilla de configuración global
│   ├── roles/{dev,office,strict}.conf
│   ├── fangfrisch/fangfrisch.conf.tpl
│   ├── polkit/org.clamguard.policy
│   ├── systemd/clamguard-{incremental,weekly}.{service.tpl,timer}
│   ├── systemd/clamguard-usb@.service.tpl
│   ├── udev/99-clamguard-usb.rules
│   └── logrotate/clamguard
├── desktop/
│   ├── clamguard-tray             # Applet bandeja (XApp/Ayatana) + Centro de Control GTK3 5 pestañas
│   ├── clamguard-tray.desktop     # Lanzador menú aplicaciones (--control-center)
│   ├── clamguard-tray-autostart.desktop # Autostart XDG de sesión
│   ├── clamguard.nemo_action      # Acción contextual Cinnamon/Nemo
│   └── icons/clamguard-*.svg      # 5 escudos SVG de color + 5 variantes simbólicas
├── plugins.d/README.md               # Especificación oficial del contrato de plugins v1
├── legacy/setup-clamav-workstation.sh
└── tests/                            # 15 suites automatizadas en sandbox (sin sudo)
```

### 3.2 Ejecución en Modo Desarrollo y Sandbox Aislado (`CG_ROOT_PREFIX`)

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
printf 'MemTotal:       8192000 kB\n' > "${SB}/proc/meminfo"
cp etc/config.conf "${SB}/etc/clamguard/config.conf"

# Aplicar rol y consultar estado dentro del sandbox sin tocar /etc del host
CG_ROOT_PREFIX="$SB" CG_ALLOW_NONROOT_SANDBOX=1 ./bin/clamguard role apply dev
CG_ROOT_PREFIX="$SB" ./bin/clamguard status --json

# Limpiar sandbox
rm -rf "$SB"
```

### 3.3 Compuerta de Sintaxis y Batería de Pruebas Automatizadas

Antes de cualquier commit o pull request, ejecuta la compuerta de sintaxis y las 15 suites de pruebas en sandbox (todas usan mocks aislados en `PATH` y no requieren `sudo`):

```bash
# 1. Compuerta obligatoria de sintaxis Bash y Python (y shellcheck si está disponible)
bash -n bin/clamguard bin/clamguard-pkexec bin/clamguard-ops-pkexec bin/clamguard-admin-pkexec bin/clamguard-onaccess bin/clamguard-freshclam-mon lib/*.sh tests/*.sh
python3 -m py_compile desktop/clamguard-tray

# 2. Ejecutar la batería completa (15 suites en verde)
bash tests/test_fase1_core.sh && \
bash tests/test_fase2_quarantine_polkit.sh && \
bash tests/test_fase3_scanner_systemd.sh && \
bash tests/test_fase4_usb_desktop.sh && \
bash tests/test_fase5_tui_plugins_e2e.sh && \
bash tests/test_fase6_backend_controls.sh && \
bash tests/test_fase7_tray_ui.sh && \
bash tests/test_fase8_paths_exclusions_onaccess.sh && \
bash tests/test_fase9_tray_paths_tab.sh && \
bash tests/test_fase10_jobs_ops_scans.sh && \
bash tests/test_fase11_gui_jobs_sync.sh && \
bash tests/test_fase13_zero_prompt_ops_and_delegation.sh && \
bash tests/test_fase14_no_run_ecryptfs_streaming.sh && \
bash tests/test_fase15_selftest_setpriv_and_install_lifecycle.sh && \
bash tests/test_fase16_rebrand_migration_about_update.sh
```

| Suite | Cobertura Principal | Aserciones |
|---|---|---|
| `tests/test_fase1_core.sh` | 4 perfiles de hardware (Laptop 8G, Workstation 32G, Mini-PC 4G XFCE, Headless), gobierno post-APT `systemd`, `profile`/`role apply`, `status --json` y `uninstall`. | **58** |
| `tests/test_fase2_quarantine_polkit.sh` | Cuarentena `TSV v1` (rutas con espacios/símbolos, blobs `000`, `SHA-256`, symlinks, `flock` paralelo), aislamiento Polkit `UID 1000` vs `1001`, Zero-Trust `user.conf` y purga 90d. | **46** |
| `tests/test_fase3_scanner_systemd.sh` | Escaneo incremental `last_incremental.ts`, aplazamiento en batería + recuperación AC, D-Bus `loginctl` multi-sesión, `signatures`, `self-test` EICAR y unidades `systemd` adaptativas. | **35** |
| `tests/test_fase4_usb_desktop.sh` | Hotplug USB/LUKS (`dm-0`), diálogo Zenity (`rc=0`, timeout `rc=5`, cancelar `rc=1`, Headless), límite tamaño USB, watchdog de aborto al extraer y `.nemo_action` condicional. | **40** |
| `tests/test_fase5_tui_plugins_e2e.sh` | Seguridad anti-escalación `plugins.d/` (`0777`/`0775`/symlink/UID/timeout), emisión real de los 5 eventos `v1`, menú TUI ANSI, `logrotate` 30d y ciclo E2E completo. | **34** |
| `tests/test_fase6_backend_controls.sh` | Telemetría viva `X/N` con privacidad DAC, anillo de historial (50 eventos), pausa multinivel (4×4 + aborto + `scan path`), lista blanca `SHA-256` (`.fp`), vigencia de firmas (`72h`) y doble Polkit. | **56** |
| `tests/test_fase7_tray_ui.sh` | Validación XML de 10 SVG, `--self-check` GI headless, máquina de 5 estados de escudo + privacidad DAC en tooltip, preferencias `tray mode`/`style`, guardrail RAM `<16 GiB`, despliegue XDG/iconos y degradación headless. | **35** |
| `tests/test_fase8_paths_exclusions_onaccess.sh` | Presets Real-Time (`ingress`/`full`/`custom`) + XDG `Descargas`/`Downloads`, guardrails Zero-Trust, exclusiones 4 alcances + toggle + persistencia ante roles, `--no-excludes`, `paths test`, bloque reversible `clamd.conf` y wrapper On-Access -> `TSV v1`. | **59** |
| `tests/test_fase9_tray_paths_tab.sh` | 5.ª pestaña GTK3 `"Rutas y Exclusiones"`, `--dump-paths`, `--test-path`, flujo Base64URL Polkit completo y propagación de aviso `Descargas excluida` al escudo/tooltip de bandeja. | **24** |
| `tests/test_fase10_jobs_ops_scans.sh` | `tmpfiles.d`, `freshclam-mon`, multi-job DAC, cola híbrida (`ligero` FIFO=1 vs paralelo=2), pausa `SIGSTOP`/reanudación `SIGCONT`/cancelación/auto-cancelación por timeout, Polkit 3-niveles (`ops-pkexec` + `quarantine-isolate-verified`), `scan path` `%F`, `scan device` y `scan system` *OS-Safe*. | **36** |
| `tests/test_fase11_gui_jobs_sync.sh` | `--self-check`, `--dump-jobs`, reconexión tras creación tardía de `/var/tmp/clamguard/jobs`, badge `45/120 (+1)`, estado `En pausa 45/120` en escudo azul `scanning`, retención visual `100%`, constructores Polkit 3-niveles, `CG_USER_LIGHT_PARALLEL` y Nemo `%F`. | **15** |
| `tests/test_fase13_zero_prompt_ops_and_delegation.sh` | Aislamiento sandbox vs host en resolución de helpers, delegación Nivel 1 (`ops-pkexec`, 0 contraseñas) para firmas/USB/`pause resume`/cuarentena propia (`list`/`verify`/`restore`/`delete` + rechazo `126` cross-UID), delegación Nivel 3 (`admin-pkexec`) para `pause set`/`whitelist add`/`quarantine purge`/`quarantine list --all-users`/`paths sync`, enrutamiento TUI y botones GTK3. | **41** |
| `tests/test_fase14_no_run_ecryptfs_streaming.sh` | Arquitectura Cero-`/run` (`/var/tmp/clamguard` + `tmpfiles.d` `D!`/`R!`), saneamiento automático en `install`, poda `find -prune` (`/home/.ecryptfs`, `*/.Private`, `node_modules`), preservación de `last_incremental.ts` ante `eCryptfs` desmontado, ventana `24 h` (`-mtime -1`) en primer incremental, streaming sin líneas `: OK` en disco y Fallo Temprano limpio (`rc=28`) ante `ENOSPC` sin `.act.*` huérfanos. | **29** |
| `tests/test_fase15_selftest_setpriv_and_install_lifecycle.sh` | Sonda `setpriv --securebits=+no_setuid_fixup,+no_setuid_fixup_locked` (`0600`/`0700`), filtro streaming `awk` por exclusión (`: Access denied` preservado), `self-test` E2E unificado en `/var/tmp/clamguard/.tmp` (`1` sola fila `self-test`, `0` filas `path`), y ciclo de vida automático en `install` (cancelación de jobs, parada/arranque de servicios respetando pausas permanentes, y parada/arranque automático de `clamguard-tray` + reapertura de `--control-center`). | **23** |
| `tests/test_fase16_rebrand_migration_about_update.sh` | Licencia `GPL-2.0-or-later`, aviso de marcas registradas, higiene de rebranding `clamguard`, migración automática no destructiva desde `clamav-guard` (cuarentena + `SHA-256` + configuración + bloque `clamd.conf` + limpieza de artefactos heredados), `clamguard about --json`, `clamguard update --check/--apply` contra repositorio Git bare y delegación Polkit Nivel 3 `self-update`. | **39** |

### 3.4 Desarrollo de Extensiones y Plugins (`plugins.d/` Contrato `v1`)

Puedes extender `Workstation-ClamGuard` en cualquier lenguaje (Bash, Python, Go, Rust) para integrarlo con webhooks, SIEM, Telegram/Slack o YARA sin modificar el núcleo:

1. Coloca el ejecutable en `/etc/clamguard/plugins.d/` siguiendo el patrón `[0-9][0-9]-nombre` (ej. `10-siem-alert.sh`).
2. Asegura los permisos obligatorios anti-escalación (cualquier symlink, propietario distinto de `root:root` o permiso escribible por grupo/otros es rechazado automáticamente):
   ```bash
   sudo chown root:root /etc/clamguard/plugins.d/10-siem-alert.sh
   sudo chmod 0750 /etc/clamguard/plugins.d/10-siem-alert.sh
   ```
3. Consume las variables del contrato `v1` (`CG_SCHEMA_VERSION`, `CG_EVENT`, `CG_TIMESTAMP`, `CG_SCAN_TYPE`, `CG_PROFILE`, `CG_TARGET_PATH`, `CG_THREAT_NAME`, `CG_SHA256`, `CG_QUARANTINE_ID`, `CG_OWNER_UID`, `CG_OWNER_USER`, `CG_MANIFEST_PATH`, `CG_EXIT_CODE`). Consulta la especificación completa en [plugins.d/README.md](plugins.d/README.md).

### 3.5 Estándares de Contribución

- **Zero-Dependencies en el core:** Prohibido introducir `jq`, `sqlite3`, `python3` o `perl` dentro de `bin/` o `lib/`.
- **Modo estricto y aislamiento:** Todo ejecutable usa `#!/usr/bin/env bash` y `set -euo pipefail`; toda librería en `lib/*.sh` declara guardia de carga única (`_CG_<MOD>_LOADED`), variables globales con prefijo `CG_` y variables locales con `local`.
- **Aislamiento de pruebas (`CG_ROOT_PREFIX`):** Toda operación sobre rutas del sistema (`/etc`, `/var`, `/proc`, `/sys`, `/run`) debe respetar `CG_ROOT_PREFIX` para permitir pruebas completas sin `sudo`.
- **Compuerta obligatoria:** Todo cambio debe pasar `bash -n` y las 15 suites en `tests/` en verde antes de abrir un pull request.

---

## 4. Contrato del Manifiesto de Cuarentena (`TSV v1`) y Referencias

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

- Especificación del Bus de Hooks y Plugins (`v1`): [plugins.d/README.md](plugins.d/README.md)
- Política Polkit de aislamiento por `UID`: [etc/polkit/org.clamguard.policy](etc/polkit/org.clamguard.policy)
- Reglas `udev` USB y LUKS: [etc/udev/99-clamguard-usb.rules](etc/udev/99-clamguard-usb.rules)
- Licencia completa (`GPL-2.0-or-later`): [LICENSE](LICENSE)

---

## 5. Licencia, Marcas Registradas y Atribuciones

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

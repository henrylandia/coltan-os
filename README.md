<div align="center">

<img src="docs/banner.svg" alt="Coltan OS - network security operating system" width="100%">

<br>

![FreeBSD](https://img.shields.io/badge/FreeBSD-14.4-AB2B28?style=for-the-badge&logo=freebsd&logoColor=white)
![PF](https://img.shields.io/badge/FIREWALL-PF-0ea5e9?style=for-the-badge)
![Suricata](https://img.shields.io/badge/IDS%2FIPS-SURICATA-f97316?style=for-the-badge)
![WireGuard](https://img.shields.io/badge/VPN-WIREGUARD-88171a?style=for-the-badge&logo=wireguard&logoColor=white)
![2FA](https://img.shields.io/badge/2FA-TOTP-8b5cf6?style=for-the-badge)
![i18n](https://img.shields.io/badge/LANG-EN%20%7C%20ES%20%7C%20PT%20%7C%20DE%20%7C%20FR-22c55e?style=for-the-badge)

### **[⬇  DOWNLOAD  →  coltanos.com](https://coltanos.com)**

</div>

---

```text
$ whoami
coltanos — a hardened network gateway you can install from a USB stick.

$ cat /etc/motto
Your perimeter should be strong by default and boring to operate.
```

**Coltan OS** turns a small PC with two network cards into a complete security gateway. It is built on **FreeBSD** and wraps battle-tested tools — **PF, Suricata, Unbound, Kea, WireGuard, OpenVPN** — in a fast web panel, so you get enterprise-grade controls without hand-editing configs at 3 a.m.

> Free to use, personally or commercially, on as many machines as you like. See [License](#-license).

<br>

## 🗺️ Architecture

<div align="center">
<img src="docs/architecture.svg" alt="Coltan OS architecture: WAN links and remote users on the untrusted side, Coltan OS in the middle, LAN, VLANs and guest Wi-Fi on the trusted side" width="100%">
</div>

<br>

## 🧅 Defense in depth

Every packet and every login goes through several independent layers:

```text
  INTERNET ──►  [ 1 PERIMETER ]   PF stateful firewall · packet scrubbing · NAT · blocked-IP tables
                [ 2 DETECTION ]   Suricata IDS/IPS · attack categories · automatic IP blocking
                [ 3 DNS LAYER ]   Unbound resolver · threat/ads blocklists · per-group policy · whitelist
                [ 4 ACCESS    ]   WireGuard / OpenVPN · captive portal · VLAN segmentation
                [ 5 CONTROL   ]   2FA (TOTP) · login rate-limiting · forced first-login password change
                [ 6 RESILIENCE]   Multi-WAN failover · default-route self-healing · one-click backup
  LAN      ◄──
```

## ⚙️ Feature matrix

<table>
<tr><td width="170"><b>🔥 Firewall</b></td><td>PF rule editor, port forwarding, blocked-IP lists, live state table. Rules are validated with <code>pfctl -n</code> before loading, so a bad rule never replaces a working ruleset.</td></tr>
<tr><td><b>🕵️ Intrusion detection</b></td><td>Suricata IDS/IPS with auto-block, attack timeline, category breakdown (malware, botnets, exploits, scans, DoS…) and top attackers.</td></tr>
<tr><td><b>🌐 Multi-WAN</b></td><td>Failover and load balancing across several links, VLAN-based WANs, <b>fixed sites per WAN</b> (force chosen domains out through a chosen link), 10 s health checks and automatic default-route repair.</td></tr>
<tr><td><b>🔐 VPN</b></td><td>WireGuard and OpenVPN servers with client management, split/full tunnel and downloadable client configs.</td></tr>
<tr><td><b>🚫 DNS &amp; site blocking</b></td><td>Curated blocklists, custom lists, groups, whitelist and per-domain/IP blocking.</td></tr>
<tr><td><b>📡 DHCP · DNS · VLAN</b></td><td>Kea DHCP with subnets, pools and static reservations; Unbound; 802.1Q VLANs.</td></tr>
<tr><td><b>🚦 QoS · Captive portal</b></td><td>Per-IP/MAC bandwidth limits with schedules; hotspot portals with users, groups and sessions.</td></tr>
<tr><td><b>📊 Reports · Alerts</b></td><td>Attack and traffic reports exportable to PDF; email (SMTP) and webhook notifications.</td></tr>
<tr><td><b>🖥️ Consoles</b></td><td>Web terminal in the panel, plus a <b>text menu on the physical console</b>: reset passwords, set interface IPs, ping, factory reset.</td></tr>
<tr><td><b>🔄 Ops</b></td><td>One-click system update, automatic NTP, log rotation, configuration backup/restore.</td></tr>
</table>

## 🔒 Hardening checklist

- [x] **Two-factor authentication** (TOTP — Google Authenticator, Authy, Microsoft Authenticator…) with one-time recovery codes
- [x] **Login rate-limiting** — repeated failures lock the source for 5 minutes
- [x] **Forced password change** on first login; passwords stored as **bcrypt** hashes
- [x] **Root SSH disabled by default**, one switch in Settings to enable it
- [x] **Firewall changes are validated** before they replace the running ruleset
- [x] **Automatic NTP** so TLS, updates and logs stay trustworthy
- [x] **No account, no cloud dependency** — everything runs on your box; the optional error report can be switched off in Settings → Diagnostics

## 🌍 Multi-language

The installer asks for your language first and the panel starts in it. Change it anytime in **Settings → System**.

`🇬🇧 English` · `🇪🇸 Español` · `🇧🇷 Português (Brasil)` · `🇩🇪 Deutsch` · `🇫🇷 Français`

## 🚀 Quickstart

### Option A: ready-made installer image (USB)

```bash
# 1. grab the installer image          →  https://coltanos.com
# 2. write it to a USB stick (dd, Rufus, balenaEtcher…)
# 3. boot the target PC from the stick and follow the wizard:
#       language → disk → network cards → WAN → LAN
# 4. open the panel
firefox http://<LAN-IP>:3000      # user: admin  (you'll be asked to set a new password)
```

**Requirements:** 64-bit PC · **2+ network cards** (WAN + LAN) · disk of **16 GB or more** (erased during install).

### Option B: install FreeBSD yourself, then bootstrap Coltan OS from GitHub

If you'd rather not use the Coltan OS installer image, you can install plain FreeBSD yourself and then
pull Coltan OS straight from this repo. Two steps: **(1) install FreeBSD**, **(2) run the bootstrap script**.

#### 1. Get and install FreeBSD 14.x

- Download the installer ISO from the official site: **[freebsd.org/where](https://www.freebsd.org/where/)**
  (pick **amd64**, "Installer" image), or go straight to the release directory, e.g.
  `https://download.freebsd.org/releases/ISO-IMAGES/14.4/FreeBSD-14.4-RELEASE-amd64-disc1.iso`
- Write it to a USB stick:
  - Linux/macOS: `dd if=FreeBSD-14.4-RELEASE-amd64-disc1.iso of=/dev/sdX bs=1M status=progress` (replace `/dev/sdX`
    with your actual USB device — double-check with `lsblk`/`diskutil list` first, this erases the drive)
  - Windows: [Rufus](https://rufus.ie) or [balenaEtcher](https://etcher.balena.io)
- Boot the target PC from the USB stick and run through the official FreeBSD installer (`bsdinstall`):
  1. Welcome → **Install**
  2. Keymap → default is fine for most users
  3. Hostname → anything (Coltan OS's own installer will set the real one later)
  4. Distribution sets → defaults are fine (base + kernel)
  5. Partitioning → **Auto (ZFS)**, default pool name `zroot`, default layout — this matches what Coltan OS expects
  6. Pick the disk → confirm (this erases it)
  7. When it asks for network config for the **install itself**, any working interface with DHCP is fine
  8. Root password → set one (you can change it again later; Coltan OS's own default is `Coltan` until you change it)
  9. Skip creating a regular user if you want a minimal box (optional)
  10. Finish → reboot, remove the USB stick

Full official walkthrough with screenshots: **[FreeBSD Handbook — Installing FreeBSD](https://docs.freebsd.org/en/books/handbook/bsdinstall/)**.

#### 2. Bootstrap Coltan OS

Boot into your fresh FreeBSD, log in as `root`, make sure you have an internet connection (`ping -c1 8.8.8.8`;
if the WAN card didn't get DHCP, bring it up with `dhclient <ifname>` — see `ifconfig` for the interface name),
then run:

```sh
fetch -o - https://raw.githubusercontent.com/henrylandia/coltan-os/main/scripts/bootstrap.sh | sh
```

What this does, step by step:
1. Installs every package Coltan OS needs via `pkg` (full list below) — nothing is assumed to be present already.
2. Clones this repo into `/opt/coltanos` (or updates it, if it's already there).
3. Installs the backend's Node dependencies (`npm install`).
4. Compiles the installer (`cc installer/installer.c`).
5. Runs the installer in **bare-metal mode** — the same wizard as the USB image (hostname → WAN → LAN), but it
   only configures the running system (network, firewall, DNS, VPN keys, panel). **It never repartitions the
   disk, never touches `/boot/loader.conf` or `/etc/fstab`, and never reinstalls the base system or kernel** —
   your existing FreeBSD install is left as-is.

At the end it reboots to apply everything, and the panel comes up at `http://<LAN-IP>:3000` (user `admin`,
password `Coltan` — you'll be asked to change it on first login).

**Packages installed by the bootstrap script** (via `pkg`): `bash` `cdrtools` `curl` `easy-rsa` `gcc` `git` `kea`
`nano` `ncurses` `nginx` `node` `npm` `openntpd` `openvpn` `restic` `samba423` `sanoid` `suricata` `unbound`
`wget` `xorriso`. WireGuard needs no extra package — it ships in the FreeBSD base system (`if_wg(4)` + `wg(8)`)
since 13.0.

**Requirements:** FreeBSD **14.x**, 64-bit (amd64) · **2+ network cards** (WAN + LAN) · root access ·
Internet on the WAN during bootstrap (to fetch packages and clone the repo) · a terminal of at least **80×24**
(the installer is a full-screen text UI — resize your terminal/console if it complains).

**If something fails midway:** the script uses `set -e`, so it stops at the first error instead of leaving
things half-configured. Common causes: no internet yet (fix the WAN interface and re-run), `pkg` mirrors
unreachable (`pkg update -f` again once DNS/Internet is confirmed working), or a terminal smaller than 80×24
(resize it, or use `tmux`/`screen` set to a larger size, then re-run the same one-liner — it's safe to run
more than once).

## 📰 Changelog

| Version | Highlights |
|---|---|
| **v1.0097** | README ampliado para el bootstrap desde GitHub: link y pasos para bajar/instalar FreeBSD 14.x desde cero (ISO oficial, `bsdinstall`, particionado ZFS recomendado), cómo conectar la WAN si no levanta DHCP sola, la lista completa de paquetes que instala `scripts/bootstrap.sh` (para saber qué se instala y por qué) y una sección de errores comunes (sin Internet, `pkg` sin mirrors, terminal chica). Sin cambios de código, solo documentación. |
| **v1.0096** | Nuevo: se puede instalar Coltan OS sobre un FreeBSD 14.x ya instalado (sin pendrive), bajándolo directo de GitHub. `scripts/bootstrap.sh` instala los paquetes necesarios, clona/actualiza el repo y corre el instalador en un nuevo modo "BARE" (`installer/installer.c`) que configura el equipo (red, firewall, panel, VPN, etc.) sin tocar el disco, el particionado ni el bootloader existentes. Uso: `fetch -o - https://raw.githubusercontent.com/henrylandia/coltan-os/main/scripts/bootstrap.sh \| sh` como root. |
| **v1.0095** | Nuevo: al primer arranque con Internet, cada instalacion avisa una sola vez (hostname, version y fecha, sin datos sensibles) a un endpoint propio (`install_report.php`) que manda un mail y guarda un registro — para llevar la cuenta de instalaciones hechas. Si no hay Internet en ese momento, reintenta solo en el proximo arranque. |
| **v1.0094** | Fix real del instalador (`installer/installer.c`): fallaba con "No se pudo crear la tabla de particiones" al reusar un disco/USB que ya tenía una instalación previa — se zereaba el principio del disco pero no el final, donde vive la tabla GPT de respaldo, y el kernel la detectaba y bloqueaba `gpart create`. Ahora se zerean los dos extremos del disco. También se agregó limpieza defensiva de un pool `zroot` o un `devfs` montado que hayan quedado de un intento anterior fallido (para reintentar sin tener que reiniciar el pendrive). |
| **v1.0093** | `scripts/build-img.sh` vuelve a dejar solo el `.img` sin comprimir (se deja el tema de achicar la base para más adelante). La imagen que se usa hoy es `ColtanOS-v1.0089-installer.img` (4GB), ya armada con el panel actualizado. |
| **v1.0092** | Fix en `scripts/shrink-base-img.sh`: abría la imagen vieja de solo lectura, pero hace falta escribir para poder sacarle el snapshot que se manda al pool nuevo — fallaba con "one or more devices is read only". Se abre normal (no se le toca ningún dato real igual: el snapshot no modifica nada existente). |
| **v1.0091** | Nuevo `scripts/shrink-base-img.sh`: crea una base `.img` de instalador mucho más chica a partir de la actual (clona el MBR/GPT/boot tal cual, bit a bit, y recrea la partición ZFS más chica copiando los datos reales con `zfs send`/`receive` — nada de truncar el pool a lo bruto). El `.img` actual de 4GB tiene esa medida fija aunque solo usa ~1.83GB reales; con esto se puede bajar a algo como 2.5GB **sin comprimir nada**, listo para bajar y quemar directo en un pendrive. |
| **v1.0090** | `scripts/build-img.sh`: vuelve a llenar de ceros el espacio libre antes de cerrar la imagen (es lo que hace que comprima chico) y comprime a `.gz` en vez de `.xz` — Balena Etcher y otras apps de pendrive fallan/se cuelgan con `.xz` grandes (quedan sin RAM intentando descomprimirlo entero), con `.gz` no pasa. Queda el `.img` sin comprimir (de base para la próxima) + el `.img.gz` chico para subir a coltanos.com. |
| **v1.0089** | `scripts/build-img.sh`: ya no llena de ceros ni comprime con xz al final — queda solo el `.img` sin procesar, como se usa siempre. |
| **v1.0088** | Revisión final de seguridad del sistema: `/ws/metrics` era un websocket sin autenticar y sin usar (el dashboard real usa `/api/metrics`, que sí está protegido) — se eliminó. Se encontró y arregló un bug real preexistente en DHCP: los botones "Delete" de un subnet y de una reserva estática fallaban siempre con un error 400 del lado del servidor (content-type JSON con body vacío) y nunca borraban nada, pero el panel igual mostraba "Subnet deleted"/"Reservation deleted" como si hubiera funcionado. |
| **v1.0087** | DHCP Server: el botón "View Active Leases" de cada subnet ahora abre un modal real con el listado de clientes conectados (IP, MAC, hostname, tiempo conectado), con una "X" para desconectar a cada uno y un botón "Clear Leases" para vaciar todos de una — usa el canal de control de Kea (`lease4-del`/`lease4-wipe`) en vez de tocar archivos a mano. También se puede editar el tiempo de lease de un subnet ya creado (botón "Edit"), sin tener que borrarlo y recrearlo. Se tradujeron varios textos de la página DHCP que quedaban en inglés aunque el panel estuviera en español ("Close", "IP", "MAC", "Kea DHCP Server", etc). Networking → Interfaces: la interfaz `tun0`/`tap0` creada por OpenVPN (o `wg0` por WireGuard) ahora se identifica como "OpenVPN"/"WireGuard" en vez de "Unassigned"/"Unknown" en rojo, y ya no se puede editar ni reasignar como una interfaz física común. |
| **v1.0086** | Aclaración en la ayuda del modal de descarga de OpenVPN: para quienes usan el NetworkManager propio de Linux (en vez de una app dedicada), el código del authenticator va solo en "Password", dejando "Private key password" vacío — evita confusión con los dos campos que pide ese diálogo. |
| **v1.0085** | Fix del link de "Linux app" en el modal de descarga de OpenVPN (v1.0084): apuntaba a una URL de openvpn.net que da 404, ahora apunta a la documentación real que sí existe. |
| **v1.0084** | Links a la app oficial de OpenVPN Connect (Windows y Linux) con un "?" de ayuda paso a paso en el modal de descarga del .ovpn, para usuarios que no quieren lidiar con NetworkManager. Fixes de UI en OpenVPN: el botón para apagar 2FA en un servidor decía "2FA desactivado" (confuso, sonaba a que ya estaba apagado) ahora dice "Desactivar 2FA"; la info de cada servidor (puerto, interfaz, red VPN, conectados) ahora se ve en tarjetas separadas en vez de todo amontonado; borrar un certificado viejo/revocado en la pestaña Certificados ahora funciona de verdad (antes solo reintentaba revocar, que fallaba silenciosamente si ya estaba revocado); el hover sobre filas de tablas (ej. lista de Clientes) ya no se ve negro con texto ilegible — era un bug de Bootstrap `table-dark` que ignoraba el tema claro/oscuro del panel, corregido para toda la app. |
| **v1.0083** | **Fix critico**: el 2FA de OpenVPN nunca funcionaba en el servidor real. El server corre como `user nobody`/`group nobody`, pero el script que verifica el código quedaba con permisos `700` (solo ejecutable por root) — `nobody` se encontraba con "Permission denied" y la conexión se rechazaba siempre, sin importar el código. Ahora el script queda `755`, y `ovpn-clients.json` / el archivo de intentos fallidos quedan con el grupo de `nobody` para que también pueda escribirlos (consumir un código de recuperación, por ejemplo). Confirmado invocando el script de verdad como usuario `nobody`, antes y después del fix. |
| **v1.0082** | Reubica el `auth-user-pass` en el .ovpn generado (ahora va junto a las demás directivas de conexión, antes de los bloques de certificado inline) por si algún parser de importación, como el de NetworkManager, no lo reconocía bien pegado al bloque `<ca>`. |
| **v1.0081** | Simplifica el flujo de 2FA en OpenVPN: si el servidor ya exige 2FA, al crear un cliente nuevo se abre directo el QR para escanear — ya no hace falta un paso aparte de "activar 2FA" en el cliente. Después de confirmar el código aparece un botón "Continue — download .ovpn" que lleva directo a descargar el archivo. El modal de "Agregar cliente" también avisa de entrada si ese servidor va a pedir 2FA. |
| **v1.0080** | OpenVPN 2FA: el modal de descarga del .ovpn ahora avisa claramente si el servidor del cliente ya exige 2FA o todavía no — evita el caso real de descargar un .ovpn antes de activar "Require 2FA" (ese archivo queda sin el `auth-user-pass` y nunca pide el código). Al activar "Require 2FA" en un servidor, el aviso recuerda volver a descargar/reimportar el .ovpn de los clientes existentes. |
| **v1.0079** | 2FA (TOTP) para OpenVPN: cada cliente VPN puede tener su propio código de autenticador (Google Authenticator/Authy/Microsoft Authenticator), con códigos de recuperación de un solo uso. Por servidor se puede exigir "Require 2FA": todos los clientes de ese servidor deben tener 2FA configurado para poder conectarse (certificado + código). Se verifica con un script standalone invocado por OpenVPN (`auth-user-pass-verify`), con límite de intentos fallidos. |
| **v1.0078** | Fix: "Escanear ahora", "Tomar instantánea actual como base" y "Aceptar todos" en Integridad de Archivos devolvían 400 "Body cannot be empty" — mismo caso que el fix de Coltan Audit (Fastify rechaza el `Content-Type: application/json` sin body). Ahora mandan un body vacío como el resto del panel. |
| **v1.0077** | Nuevo módulo "Integridad de Archivos" (FIM) en Seguridad: vigila archivos sensibles del sistema (usuarios, sudoers, SSH, cron, rc.conf) y avisa si algo cambia fuera de una actualización de Coltan OS. Los cambios dentro de la propia instalación del panel se aceptan solos justo después de un "pm2 restart" (así nunca confunde una actualización con un ataque); cualquier otro cambio queda pendiente de revisión hasta que un admin lo acepta. Rutas configurables, escaneo manual o programado, e historial de detecciones. |
| **v1.0076** | Dashboard: nuevo "Centro de Operaciones" con 5 widgets reales de seguridad — ataques bloqueados/honeypot/cuarentena/IPs únicas de las últimas 24h, un gráfico de actividad de ataques por hora, ataques por país (con bandera), capturas recientes del honeypot y el top de IPs atacantes. El selector de "Elegir ventanas" ahora tilda/destilda al instante (antes no hacía nada visible) y cada widget se puede colapsar a solo su título, con el estado guardado. |
| **v1.0075** | Dashboard overhaul: below the CPU/memory/disk/uptime stats, service panels (Services, VPN, Suricata, DNS Blocker, Site Blocking) only show up when that feature is actually active — no more "0 groups" or a red/off VPN cluttering the view. A new "Choose windows" button next to Save Layout/Reset lets you pin any panel to always show it, active or not. The speed/port test tool moved out of the dashboard into a speedometer icon in the header (next to the theme toggle), with tabs for each test, available from every page. The sidebar can now collapse to icons only via the hamburger button, and remembers whether it was collapsed across logout/login. |
| **v1.0074** | Quarantine is now its own module card in Security, separate from Network Guard: network-quarantine mode, isolated devices and the third-party panel all moved there, with their own badge showing how many devices are isolated right now. Network Guard keeps only the duplicate-IP/rogue-DHCP watch and its detected events. |
| **v1.0073** | New "Third-party panel" for Quarantine: lets someone at the company (no panel user) release or isolate quarantined devices from a dedicated page, signing in with a single password (no username) at a random link. Activating or re-generating the link always creates a brand-new random URL and instantly invalidates the previous one and any sessions open with it — the guest token can never be used against the rest of the panel's API. |
| **v1.0072** | Error reporting now defaults to OFF for new installs. The Telegram notifications card shows "Last send: OK/Error" with when it last tried to send an alert. |
| **v1.0071** | Fix: deleting a Coltan Audit report actually returned 400 "Body cannot be empty" from Fastify — the request sent `Content-Type: application/json` with no body, which Fastify rejects before the route even runs. Confirmed with the real log line from itcfalla; now sends an empty JSON body like every other delete in the panel. |
| **v1.0070** | Fix: deleting a Coltan Audit report could silently fail (e.g. a permissions issue) and the report would just reappear, because the backend always answered "deleted" even when the files weren't actually removed. It now checks and reports a real error, and the panel shows an alert instead of staying quiet. |
| **v1.0069** | Coltan Audit's result is now split into tabs (Vulnerabilities, Devices found with their open ports/services, Reports), and finishing a scan jumps you there automatically. Fix: the PDF download link was rejected with "Unauthorized" because it needs the session token passed as a query parameter (plain links can't send headers) — it now carries it. |
| **v1.0068** | Coltan Audit now identifies service versions more precisely and checks them against more known, named CVEs (Apache path traversal CVE-2021-41773/42013, Heartbleed CVE-2014-0160, Exim CVE-2019-10149, SambaCry CVE-2017-7494, ProFTPD mod_copy CVE-2015-3306, OpenSSH user enumeration CVE-2018-15473, old PHP). It also does a best-effort live lookup against the public CVE database (NVD) for any other identified service/version — silently skipped if the box has no Internet access. |
| **v1.0067** | Fix: Coltan Audit was scanning the ColtanOS box's own IP on the chosen interface, which hit its own honeypot decoys (e.g. SMB) and triggered false "touched a honeypot" alerts — its own IP is now excluded from the scan. |
| **v1.0066** | Fix: Coltan Audit's interface picker could list a WAN link (including a VLAN used as a second WAN in multi-WAN) instead of only LAN/VLAN-on-LAN interfaces — it now re-checks interface roles itself and never offers a WAN. |
| **v1.0065** | Coltan Audit rebuilt from scratch: it now scans a chosen LAN/VLAN (live hosts → open ports → services) and runs a deep analysis for real risks only (trojan ports, Telnet/SMB/RDP/VNC/Docker/Redis/Memcached/Elasticsearch exposure, anonymous FTP, EOL/vulnerable software banners, cross-referenced IDS and honeypot hits). Reports are sorted most-critical-first, exportable as PDF, and can be downloaded or deleted from the panel. |
| **v1.0064** | Fix: the Coltan Audit card and module were missing from the Security screen in v1.0063 (an incomplete patch) — now fully present. |
| **v1.0063** | Coltan Audit (Security → Coltan Audit): reviews the system's own configuration (SSH root, HTTPS, 2FA, panel IP allow-list, firewall rollback, DNS blocker, IDS/IPS and its rules, network watch, honeypot, external notifications, auto backups) and gives a score with findings and how to fix each one. Scans nothing from outside, changes nothing. |
| **v1.0062** | Cleaner panel: long screens (Settings → System/Security/Notifications, Security → Network watch/Panel access/Honeypot traps) now use pill sub-tabs with a soft transition instead of one endless page; your last choice is remembered. |
| **v1.0061** | Honeypot safety: an administrator with a valid panel session is never blocked or isolated by a decoy; the panel no longer counts its own missing pages as a scan. |
| **v1.0060** | Honeypot: choose per decoy (each port and each trap type) whether to only alert or also block (outside IP blocked on the firewall, local device quarantined). |
| **v1.0059** | Honeypot upgrade (Security → Honeypot, now in tabs): fake website with the paths scanners look for (.env, .git, admin, phpmyadmin, backups, fake API and login) on its own ports and on the panel port, your own custom paths/files, trap users and keys, canary links, decoy DNS names, scan-by-speed detection, tarpit delay, hidden hints for bots/AI, and your own custom decoy ports. |
| **v1.0058** | Suricata rules auto-update (Security → IDS/IPS → Configuration): the Emerging Threats ruleset is downloaded daily (MD5-verified, tested with `suricata -T`, live reload, automatic fallback to the previous rules), "Update now" button, rule count and last result, alert on failure. |
| **v1.0057** | Quarantine mode per network (Security → Network watch → Quarantine mode by network): pick a LAN/VLAN interface, enable the mode and choose whether the devices already connected are approved or also quarantined; new devices wait for approval (approve one / approve all / revoke); DHCP stays allowed so new devices show up; the administrator device is never locked out. |
| **v1.0056** | Honeypot (Security → Honeypot): decoy ports on the firewall (Telnet, FTP, RDP, SMB, VNC, MySQL, SQL Server, Redis) that record who touches them (user names tried on Telnet/FTP), alert through the bell/Telegram, optional automatic action (block external IPs, quarantine local devices) and one-click block/quarantine from the visit list. |
| **v1.0055** | Fix quarantine: existing connections are now cut right away (PF states are killed), the forced-DNS redirect no longer bypasses the quarantine, and releasing a device / clearing network-watch events no longer fails with "Bad Request". |
| **v1.0054** | Quarantine mode (Security → Network watch): isolate a device (no Internet, no LAN, no access to the firewall/panel) with an optional list of allowed destinations; it follows the device by MAC when DHCP changes its IP; one-click quarantine from rogue-DHCP/ARP events; alerts and automatic rollback. Fix: Captive Portal rdr rules were emitted after filter rules (PF "Rules must be in order"). |
| **v1.0053** | Network watch (Security → Network watch): detects duplicate IPs, someone impersonating the firewall (ARP spoofing) and rogue DHCP servers on every LAN/VLAN (passive capture + a test DHCP probe every 5 min). Alerts through the bell/Telegram, event list, trusted DHCP servers and ignored IPs. |
| **v1.0052** | Fix: forced DNS redirect rules were written after the WireGuard pass rules, so PF rejected pf.conf ("Rules must be in order"); they now go right after the rdr-anchor. |
| **v1.0051** | Forced DNS (Security → DNS Blocker → Forced DNS): every port-53 query from the LAN/VLANs is redirected to the firewall resolver (only on networks where Unbound answers), optional block of DNS-over-TLS and well-known DNS-over-HTTPS servers, exempt devices, applied with automatic rollback. Fix: accent buttons turned white on hover in the light theme. |
| **v1.0050** | Panel access allow-list (Security → Panel access): only the listed IPs/networks (plus the local LAN/VLAN/VPN) can open the panel, others get 403 before the login. Your current IP is added automatically, 60-second confirmation with automatic rollback, list of rejected attempts, and a physical-console menu option to disable it. |
| **v1.0049** | Country blocking now uses real geolocation (DB-IP) in addition to the official registry lists, so VPN/proxy exits located in a blocked country are blocked too; "Test an IP" tool; the panel reports an error if the firewall does not load the country list. |
| **v1.0048** | Country blocking (Firewall tab): flags, top attacking countries first, all countries alphabetical with search and pagination, block inbound (optionally outbound) via PF table fed by ipdeny lists, weekly auto-refresh, self-lockout warning and automatic rollback protection. |
| **v1.0047** | Automatic pagination: every list in the panel with more than 50 items is shown 50 per page with a page navigator (tables, rows and cards); Reports lists load more rows. |
| **v1.0046** | Reports: usage per device (IP/MAC/name, internet vs local network, per-client hourly chart and top sites), internet/link/power outage history with availability %, DNS query recording (visited sites, filter by device) and configurable data retention. |
| **v1.0045** | Visual redesign: light theme by default with a dark/light toggle next to the notification bell (remembered per browser), softer cards with shadows and hover effects, animated entrances, translucent top bar, themed scrollbars and popovers. |
| **v1.0044** | Dashboard: el recuadro de Suricata abre el detalle de alertas; nuevo Test de velocidad en ventana flotante con velocímetro (bajada y subida por separado, 10 s con descarte de arranque); nuevo Verificar puerto (escucha local, port forward y visibilidad desde internet). |
| **v1.0043** | Timezone fix: alerts, emails and logs use the server timezone (full zone list, browser suggestion, validation); hostname/timezone inputs validated |
| **v1.0042** | Time Machine: automatic configuration history with "what changed" view, safety snapshot before restores, encrypted email copies; backups now include users/2FA, DHCP, DNS, VPN keys and HTTPS certificate |
| **v1.0040** | Alert center: bell with a floating panel, Telegram / email / webhook notifications, queued retries, per-category switches; health watch for disk, ZFS and certificate expiry |
| **v1.0039** | Automatic firewall rollback: if a change cuts your access, the previous configuration is restored by itself |
| **v1.0038** | HTTPS for the panel: self-signed certificate generator or upload your own `.pem` + `.key`; automatic fallback to HTTP; console option to revert |
| **v1.0037** | New README, architecture and banner artwork |
| **v1.0036** | Legacy licensing code removed; leaner, cleaner codebase |
| **v1.0035** | Automatic pm2 log rotation |
| **v1.0034** | Login brute-force protection |
| **v1.0030–33** | 🌍 Full multi-language support · 🔑 Optional 2FA (TOTP) · multi-language installer & console menu |
| **earlier Dec 2026** | ⚡ Faster Multi-WAN failover with default-route self-healing · 📌 Fixed sites per WAN · 🖥️ Physical console menu · 🕐 Automatic NTP · 📦 Installer image down to ~1.5 GB |

## 🧩 Stack

`FreeBSD 14.4` · `PF` · `Suricata` · `Kea DHCP` · `Unbound` · `WireGuard` · `OpenVPN` · `ZFS` · `Node.js + Fastify` · `SQLite` · `Bootstrap`

## 📜 License

Coltan OS is **free to download, install and use** — personally or commercially, on any number of machines. The source is public so you can read and audit it. Modification and redistribution require the author's written permission. See [LICENSE](LICENSE).

---

<details>
<summary><b>🇪🇸 Resumen en español</b></summary>

<br>

**Coltan OS** convierte una PC chica con dos placas de red en un gateway de seguridad completo, basado en **FreeBSD** y administrado desde un panel web moderno.

**Defensa en profundidad:** firewall PF con inspección de estado, detección y bloqueo de intrusos con Suricata, filtrado DNS con listas de amenazas, VPN (WireGuard/OpenVPN), portal cautivo, VLANs, y control de acceso con autenticación en dos pasos y límite de intentos de login.

**Resiliencia:** Multi-WAN con failover, balanceo y *sitios fijos por WAN*, reparación automática de la ruta por defecto, backups con un clic.

**Operación:** menú de consola física, consola web, actualización desde el panel, reportes en PDF, alertas por email y webhook.

**Idiomas:** inglés, español, portugués, alemán y francés.

**Descarga e instalación:** [coltanos.com](https://coltanos.com). Gratis para uso personal o comercial, en la cantidad de equipos que quieras.

</details>

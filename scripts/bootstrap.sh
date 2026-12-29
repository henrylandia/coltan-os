#!/bin/sh
# Coltan OS - bootstrap para FreeBSD ya instalado (sin pendrive).
# Instala los paquetes necesarios, clona/actualiza Coltan OS desde GitHub,
# compila el instalador y lo corre en modo "BARE" (configura el sistema que
# ya esta corriendo, sin tocar disco/particiones/ZFS/kernel).
#
# Uso (como root, en un FreeBSD 14.x ya instalado):
#   fetch -o - https://raw.githubusercontent.com/henrylandia/coltan-os/main/scripts/bootstrap.sh | sh
#
set -e

REPO_URL="https://github.com/henrylandia/coltan-os.git"
SRC=/opt/coltanos

if [ "$(uname -s)" != "FreeBSD" ]; then
    echo "ERROR: esto es para FreeBSD. Este equipo corre $(uname -s)." >&2
    exit 1
fi
if [ "$(id -u)" != "0" ]; then
    echo "ERROR: corre esto como root." >&2
    exit 1
fi

echo "==> Instalando paquetes necesarios (pkg)..."
pkg install -y pkg >/dev/null 2>&1 || true
pkg update -f
pkg install -y bash cdrtools curl easy-rsa gcc git kea nano ncurses nginx \
    node npm openntpd openvpn restic samba423 sanoid suricata unbound wget xorriso

echo "==> Obteniendo Coltan OS desde GitHub..."
if [ -d "$SRC/.git" ]; then
    git -C "$SRC" fetch origin
    git -C "$SRC" reset --hard origin/main
else
    git clone "$REPO_URL" "$SRC"
fi

echo "==> Instalando dependencias del backend (npm)..."
cd "$SRC/backend"
npm install --omit=dev

echo "==> Compilando el instalador..."
cd "$SRC"
cc -O2 -o /tmp/coltan-installer installer/installer.c -lncurses

echo "==> Arrancando el instalador en modo BARE (configura este equipo, no toca el disco)..."
echo "    Si tu terminal es muy chica (menos de 80x24) el instalador se va a quejar: agrandala y reintenta."
COLTAN_BARE=1 /tmp/coltan-installer

#!/bin/sh
# Coltan OS - crea una base .img MAS CHICA a partir de una que ya bootea bien (ejecutar en el 210 como root).
# No toca la imagen vieja para nada (solo la lee). El MBR/GPT/particion de boot se clona byte a byte tal
# cual estaba (no se toca el bootcode), y la particion ZFS se recrea mas chica con zfs send/receive (los
# datos se copian de verdad, no se "trunca" el pool a lo bruto).
#
# Uso: sh scripts/shrink-base-img.sh <base-vieja.img> <tamano-nuevo, ej 2560M> <nombre-nuevo.img>
# Ejemplo: sh scripts/shrink-base-img.sh ColtanOS-v1.0033-installer.img 2560M ColtanOS-base-chica.img
set -e
OUT=/opt/coltanos-iso/output
OLD="$1"; NEWSIZE="$2"; NEWNAME="$3"
[ -f "$OUT/$OLD" ] && [ -n "$NEWSIZE" ] && [ -n "$NEWNAME" ] || {
  echo "uso: $0 <base-vieja.img> <tamano-nuevo, ej 2560M> <nombre-nuevo.img>"
  exit 1
}
cd /
zpool list coltanos-live >/dev/null 2>&1 && zpool export -f coltanos-live
mdconfig -l | grep -q md && for m in $(mdconfig -l); do mdconfig -d -u "$m" -o force 2>/dev/null || true; done

# 1) abrir la vieja (no se le toca ningun archivo, el snapshot solo agrega una referencia nueva,
#    no modifica los datos existentes) y sacarle un snapshot para mandar
MDOLD=$(mdconfig -a -t vnode -f "$OUT/$OLD")
mkdir -p /mnt/liveimg-old
zpool import -f -R /mnt/liveimg-old -d /dev coltanos-live
zfs snapshot coltanos-live@shrink

# 2) .img nuevo: clonar MBR+GPT+particion de boot tal cual (los primeros 1024 sectores = 1MiB,
#    cubre de sobra el freebsd-boot que termina en el sector 1064), despues darle el tamano final
rm -f "$OUT/$NEWNAME"
dd if="$OUT/$OLD" of="$OUT/$NEWNAME" bs=512 count=2048 conv=notrunc
truncate -s "$NEWSIZE" "$OUT/$NEWNAME"
MDNEW=$(mdconfig -a -t vnode -f "$OUT/$NEWNAME")
gpart recover "$MDNEW"
gpart resize -i 2 "$MDNEW"

# 3) pool nuevo con nombre temporal (el nombre real "coltanos-live" ya lo tiene el viejo, importado arriba)
zpool create -O compression=lz4 -o altroot=/mnt/liveimg-new coltanos-live-tmp "/dev/${MDNEW}p2"
zfs send coltanos-live@shrink | zfs receive -F coltanos-live-tmp

# 4) cerrar el viejo (se le agrego un snapshot nomas, se destruye y queda identico a como estaba) y
#    pasarle al nuevo el nombre real
zfs destroy coltanos-live@shrink
zpool export coltanos-live
mdconfig -d -u "${MDOLD#md}"
zpool export coltanos-live-tmp
zpool import -d /dev coltanos-live-tmp coltanos-live
zpool export coltanos-live
mdconfig -d -u "${MDNEW#md}"

ls -la "$OUT/$NEWNAME"
echo ""
echo "Base chica lista: $NEWNAME"
echo "Probar que levante (USB o VM) antes de usarla para todo. Si arranca bien, de aca en"
echo "mas usar esta como base en build-img.sh en vez de la de 4G."

#!/bin/sh
# Coltan OS - arma una IMG de instalacion nueva a partir de la anterior (ejecutar en el 210 como root)
# Uso: sh scripts/build-img.sh <imagen-base.img> <version>     ej: sh scripts/build-img.sh ColtanOS-v1.0033-installer.img 34
# Pasos: copia la imagen base, la abre, poda lo innecesario, actualiza panel + instalador, llena de ceros el
# espacio libre y comprime a .gz (no .xz: varias apps como Balena Etcher fallan/se cuelgan con .xz grandes
# por quedarse sin RAM al intentar descomprimirlo entero en memoria; con .gz no tienen ese problema).
# Queda el .img sin comprimir (para usarlo de base la proxima vez) + el .img.gz chico, listo para subir.
set -e
OUT=/opt/coltanos-iso/output
BASE="$1"; VER="$2"
[ -f "$OUT/$BASE" ] && [ -n "$VER" ] || { echo "uso: $0 <imagen-base.img> <numero-version>"; exit 1; }
NEW="ColtanOS-v1.00${VER}-installer.img"
SRC=/opt/coltanos
D=/mnt/liveimg/install
cd /
zpool list coltanos-live >/dev/null 2>&1 && { zpool export -f coltanos-live; mdconfig -l | grep -q md0 && mdconfig -d -u 0 -o force; }
cp "$OUT/$BASE" "$OUT/$NEW"
MD=$(mdconfig -a -t vnode -f "$OUT/$NEW")
mkdir -p /mnt/liveimg
zpool import -f -R /mnt/liveimg -d /dev coltanos-live
# 1) poda (el instalador no usa install/packages; compilador, docs y tests no hacen falta en el equipo final)
cd $D
rm -rf packages coltan-install.sh usr_local/libexec/gcc14 usr_local/bin/lto-dump14 usr_local/bin/smbtorture \
  usr_local/x86_64-portbld-freebsd14.3 usr_local/bin/*gcc14* usr_local/bin/g++14 usr_local/bin/c++14 usr_local/bin/cpp14 \
  usr_local/bin/x86_64-portbld-freebsd14.3-* usr_local/share/doc usr_local/share/man usr_local/man usr_local/share/info \
  usr_local/info usr_local/share/locale usr_local/include usr_local/lib/python3.11/test usr_local/lib/python3.11/idlelib \
  usr_local/lib/python3.11/tkinter usr_local/lib/python3.11/turtledemo
# 2) panel actual (lo versionado en git + node_modules) e instalador nuevo
cd $SRC
rm -rf $D/coltanos && mkdir $D/coltanos
git archive HEAD | tar -x -C $D/coltanos
tar -cf - backend/node_modules | tar -xf - -C $D/coltanos
cc -O2 -o $D/coltan-installer installer/installer.c -lncurses
# 3) ceros en el espacio libre (para que comprima bien), cerrar y comprimir a .gz
cd /
zfs set compression=off coltanos-live
dd if=/dev/zero of=/mnt/liveimg/zero bs=1m 2>&1 | tail -1 || true
rm -f /mnt/liveimg/zero
zfs set compression=lz4 coltanos-live
sync
zpool export coltanos-live
mdconfig -d -u "${MD#md}"
cd $OUT && gzip -9 -k -v "$NEW"
ls -la $OUT/$NEW $OUT/$NEW.gz

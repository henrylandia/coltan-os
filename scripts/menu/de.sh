#!/bin/sh
# (generado por scripts/menu/build.js, NO editar) Coltan OS - menu de consola [de] (login fisico con teclado y monitor)
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
ROOT="${COLTAN_ROOT:-/opt/coltanos}"
# Idioma elegido (installer / panel): usa la version traducida del menu
if [ -z "$COLTAN_NOLANG" ]; then
  CL=$(sed -n 's/.*"lang" *: *"\([a-z][a-z]\)".*/\1/p' "${COLTAN_LANGFILE:-/usr/local/etc/coltan/language.json}" 2>/dev/null)
  case "$CL" in en|pt|de|fr) [ -f "$ROOT/scripts/menu/$CL.sh" ] && COLTAN_NOLANG=1 exec sh "$ROOT/scripts/menu/$CL.sh" "$@" ;; esac
fi
HELPER="$ROOT/scripts/menu-helper.js"
TMP="/tmp/coltan-menu.$$"
trap 'rm -f "$TMP" "$TMP.if"' EXIT
trap ':' INT

G='\033[1;32m'; Y='\033[1;33m'; R='\033[1;31m'; C='\033[1;36m'; D='\033[2m'; N='\033[0m'

run() { if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] $*"; else "$@"; fi; }
helper() { node "$HELPER" "$@" 2>&1; }
clear_screen() { printf '\033[2J\033[H'; }
pause() { printf "\n${D}ENTER druecken, um zum Menue zurueckzukehren...${N}"; read -r _; }

valid_ip() {
  echo "$1" | awk -F. 'NF==4 { for (i=1;i<=4;i++) { if ($i !~ /^[0-9]+$/ || $i+0 > 255) exit 1 } exit 0 } { exit 1 }'
}
valid_host() { echo "$1" | grep -Eq '^[A-Za-z0-9._-]{1,253}$'; }

HTTPS_FLAG="${COLTAN_HTTPS_FLAG:-/usr/local/etc/coltan/https/enabled}"

confirm() { # confirm "texto"  -> 0 si responde s
  printf "%s [j/N]: " "$1"; read -r a
  case "$a" in j|J|ja|JA) return 0 ;; *) return 1 ;; esac
}

header() {
  clear_screen
  ver=$(helper version)
  lan=$(helper lan-ip)
  printf "${G}============================================================${N}\n"
  printf "${G}  COLTAN OS  ${N}%s\n" "$ver"
  printf "${G}============================================================${N}\n"
  printf "  Geraet: %s\n" "$(hostname)"
  scheme=http; [ -f "$HTTPS_FLAG" ] && scheme=https
  if [ -n "$lan" ]; then printf "  Web-Panel: ${C}%s://%s:3000${N}\n" "$scheme" "$lan"; fi
  printf "\n  ${Y}SCHNITTSTELLEN${N}\n"
  helper ifaces > "$TMP.if"
  if [ -s "$TMP.if" ]; then
    awk -F'|' '{ printf "    %-8s %-6s %-16s %s\n", $1, $2, $3, $4 }' "$TMP.if"
  else
    echo "    (keine Daten)"
  fi
  echo
}

show_menu() {
  printf "  ${Y}1)${N} Dienststatus\n"
  printf "  ${Y}2)${N} IP einer Schnittstelle konfigurieren\n"
  printf "  ${Y}3)${N} Panel-Kennwort zuruecksetzen (admin / Coltan)\n"
  printf "  ${Y}4)${N} Root-Kennwort zuruecksetzen (Coltan)\n"
  printf "  ${Y}5)${N} Root-SSH aktivieren oder deaktivieren\n"
  printf "  ${Y}6)${N} Panel neu starten\n"
  printf "  ${Y}7)${N} Konnektivitaet testen (Ping)\n"
  printf "  ${Y}8)${N} Werkseinstellungen (Panel-Konfiguration)\n"
  printf "  ${Y}9)${N} Geraet neu starten oder herunterfahren\n"
  printf "  ${Y}10)${N} Panel-HTTPS deaktivieren (zurueck zu HTTP)\n"
  printf "  ${Y}11)${N} Die Liste der erlaubten Panel-IPs deaktivieren\n"
  printf "  ${Y}0)${N} Zur Shell\n"
  printf "\n  Auswahl: "
}

svc_state() { # svc_state nombre
  if service "$1" onestatus >/dev/null 2>&1; then printf "${G}aktiv${N}"; else printf "${R}gestoppt${N}"; fi
}

opt_status() {
  header
  printf "  ${Y}DIENSTE${N}\n"
  printf "    %-12s %b\n" "Firewall(pf)" "$(if pfctl -si >/dev/null 2>&1; then printf "${G}aktiv${N}"; else printf "${R}gestoppt${N}"; fi)"
  printf "    %-12s %b\n" "DHCP (kea)" "$(svc_state kea)"
  printf "    %-12s %b\n" "DNS" "$(svc_state unbound)"
  printf "    %-12s %b\n" "Suricata" "$(svc_state suricata)"
  printf "    %-12s %b\n" "SSH" "$(svc_state sshd)"
  pid=$(pm2 pid coltanos-backend 2>/dev/null | tr -d ' \n')
  if [ -n "$pid" ] && [ "$pid" != "0" ]; then printf "    %-12s ${G}aktiv${N}\n" "Panel web"; else printf "    %-12s ${R}gestoppt${N}\n" "Panel web"; fi
  printf "\n  Standardroute: %s\n" "$(netstat -rn -f inet 2>/dev/null | awk '$1=="default"{print $2" por "$4; exit}')"
  printf "  Systemzeit: %s\n" "$(date '+%d-%m-%Y %H:%M:%S')"
  pause
}

pick_iface() { # llena $IFN con el nombre elegido
  IFN=""
  helper ifaces > "$TMP.if"
  [ -s "$TMP.if" ] || { echo "  Keine Schnittstellen gefunden."; return 1; }
  echo
  awk -F'|' '{ printf "    %d) %-8s %-6s %s\n", NR, $1, $2, $3 }' "$TMP.if"
  printf "\n  Schnittstellennummer (ENTER bricht ab): "; read -r n
  [ -n "$n" ] || return 1
  case "$n" in *[!0-9]*) echo "  Ungueltige Auswahl."; return 1 ;; esac
  IFN=$(sed -n "${n}p" "$TMP.if" | cut -d'|' -f1)
  IFROLE=$(sed -n "${n}p" "$TMP.if" | cut -d'|' -f2)
  [ -n "$IFN" ] || { echo "  Ungueltige Auswahl."; return 1; }
  return 0
}

opt_ip() {
  header
  printf "  ${Y}IP EINER SCHNITTSTELLE KONFIGURIEREN${N}\n"
  pick_iface || { pause; return; }
  echo
  printf "  Schnittstelle %s (%s)\n  1) DHCP (automatisch)\n  2) Statische IP\n\n  Modus: " "$IFN" "$IFROLE"; read -r m
  case "$m" in
    1)
      if confirm "  DHCP auf $IFN anwenden?"; then
        run pkill -f "dhclient: $IFN"
        run sysrc ifconfig_$IFN="DHCP"
        run timeout 25 dhclient "$IFN"
        echo "  Fertig."
      fi ;;
    2)
      printf "  IP: "; read -r ip;  valid_ip "$ip" || { echo "  Ungueltige IP."; pause; return; }
      printf "  Netzmaske (ENTER = 255.255.255.0): "; read -r mk; [ -n "$mk" ] || mk=255.255.255.0
      valid_ip "$mk" || { echo "  Ungueltige Netzmaske."; pause; return; }
      gw=""
      if [ "$IFROLE" = "WAN" ]; then
        printf "  Gateway (ENTER = unveraendert): "; read -r gw
        if [ -n "$gw" ]; then valid_ip "$gw" || { echo "  Ungueltiges Gateway."; pause; return; }; fi
      fi
      if [ "$IFROLE" = "LAN" ]; then
        printf "\n  ${Y}Hinweis:${N} Das Aendern der LAN-IP wirkt sich auf DHCP und das Panel aus.\n  Pruefen Sie den DHCP-Server nach der Aenderung im Panel.\n"
      fi
      if confirm "  $ip / $mk auf $IFN anwenden?"; then
        run pkill -f "dhclient: $IFN"
        run sysrc ifconfig_$IFN="inet $ip netmask $mk"
        run ifconfig "$IFN" inet "$ip" netmask "$mk"
        if [ -n "$gw" ]; then
          run sysrc defaultrouter="$gw"
          run route -n delete default
          run route -n add default "$gw"
        fi
        echo "  Fertig."
      fi ;;
    *) echo "  Abgebrochen." ;;
  esac
  pause
}

opt_panel_pass() {
  header
  printf "  ${Y}PANEL-KENNWORT ZURUECKSETZEN${N}\n\n  Der Benutzer admin erhaelt das Kennwort Coltan und muss es\n  beim Login aendern. Falls 2FA aktiv war, wird es deaktiviert.\n\n"
  if confirm "  Continuar?"; then
    if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] node menu-helper.js reset-pass"; else r=$(helper reset-pass); echo "  Ergebnis: $r"; fi
  fi
  pause
}

opt_root_pass() {
  header
  printf "  ${Y}ROOT-KENNWORT ZURUECKSETZEN${N}\n\n  Das Root-Kennwort (Konsole und SSH) lautet danach: Coltan\n\n"
  if confirm "  Continuar?"; then
    if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] pw usermod root -h 0"; else echo Coltan | pw usermod root -h 0 && echo "  Fertig."; fi
  fi
  pause
}

opt_ssh() {
  header
  cur=$(sshd -T 2>/dev/null | awk '/^permitrootlogin/{print $2}')
  printf "  ${Y}ROOT-SSH${N}\n\n  Aktueller Status von PermitRootLogin: %s\n\n" "${cur:-unbekannt}"
  case "$cur" in
    yes) if confirm "  Root-SSH-Zugang deaktivieren?"; then if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] ssh-off"; else echo "  $(helper ssh-off)"; fi; fi ;;
    *)   if confirm "  Root-SSH-Zugang aktivieren?"; then if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] ssh-on"; else echo "  $(helper ssh-on)"; fi; fi ;;
  esac
  pause
}

opt_panel_restart() {
  header
  if confirm "  Web-Panel neu starten?"; then run pm2 restart coltanos-backend; fi
  pause
}

opt_ping() {
  header
  printf "  ${Y}KONNEKTIVITAET TESTEN${N}\n\n  Ziel (ENTER = 8.8.8.8): "; read -r t
  [ -n "$t" ] || t=8.8.8.8
  valid_host "$t" || { echo "  Ungueltiges Ziel."; pause; return; }
  echo
  run ping -c 4 -t 12 "$t"
  pause
}

opt_factory() {
  header
  printf "  ${R}WERKSEINSTELLUNGEN${N}\n\n"
  printf "  Geloescht werden: Firewall-Regeln, Sperren, VLANs, QoS, Suricata,\n  Multi-WAN und Panel-Benutzer (admin wird wieder Coltan).\n"
  printf "  Erhalten bleiben: IPs und Rollen der Schnittstellen sowie VPN-Schluessel.\n\n"
  printf "  Zur Bestaetigung RESET eingeben: "; read -r a
  if [ "$a" = "RESET" ]; then
    if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] node menu-helper.js factory + reinicio del panel"; else
      r=$(helper factory); echo "  Ergebnis: $r"
      pm2 restart coltanos-backend >/dev/null 2>&1
      echo "  Panel neu gestartet. Anmeldung mit admin / Coltan."
    fi
  else
    echo "  Abgebrochen."
  fi
  pause
}

opt_https() {
  header
  printf "  ${Y}PANEL-HTTPS${N}\n\n"
  if [ -f "$HTTPS_FLAG" ]; then
    printf "  Das Panel laeuft mit HTTPS.\n\n"
    if confirm "  Zurueck zu einfachem HTTP?"; then
      if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] rm $HTTPS_FLAG + reinicio del panel"; else
        rm -f "$HTTPS_FLAG"; pm2 restart coltanos-backend >/dev/null 2>&1
        echo "  Das Panel laeuft wieder mit einfachem HTTP."
      fi
    fi
  else
    printf "  HTTPS ist deaktiviert. Aktivieren Sie es im Panel: Settings > System.\n"
  fi
  pause
}

opt_access() {
  header
  printf "  ${Y}ERLAUBTE PANEL-IPS${N}\n\n"
  if [ -n "$COLTAN_DRY" ]; then st=on; else st=$(helper access-status); fi
  if [ "$st" = "on" ]; then
    printf "  Die Liste der erlaubten IPs ist aktiv.\n\n"
    if confirm "  Deaktivieren, damit das Panel von jeder IP geoeffnet werden kann?"; then
      if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] access-off"; else echo "  $(helper access-off)"; echo "  Liste deaktiviert."; fi
    fi
  else
    printf "  Die Liste der erlaubten IPs ist deaktiviert. Aktivieren Sie sie im Panel: Sicherheit > Panel-Zugriff.\n"
  fi
  pause
}

opt_power() {
  header
  printf "  ${Y}ENERGIE${N}\n\n  1) Neu starten\n  2) Herunterfahren\n\n  Auswahl: "; read -r p
  case "$p" in
    1) if confirm "  Geraet jetzt neu starten?"; then run shutdown -r now; fi ;;
    2) if confirm "  Geraet jetzt herunterfahren?"; then run shutdown -p now; fi ;;
  esac
  pause
}

while :; do
  header
  show_menu
  read -r op || break
  case "$op" in
    1) opt_status ;;
    2) opt_ip ;;
    3) opt_panel_pass ;;
    4) opt_root_pass ;;
    5) opt_ssh ;;
    6) opt_panel_restart ;;
    7) opt_ping ;;
    8) opt_factory ;;
    9) opt_power ;;
    10) opt_https ;;
    11) opt_access ;;
    0) clear_screen; echo "Root-Shell. 'coltan-menu' eingeben, um zum Menue zurueckzukehren."; break ;;
    *) ;;
  esac
done
exit 0

#!/bin/sh
# (generado por scripts/menu/build.js, NO editar) Coltan OS - menu de consola [en] (login fisico con teclado y monitor)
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
pause() { printf "\n${D}Press ENTER to return to the menu...${N}"; read -r _; }

valid_ip() {
  echo "$1" | awk -F. 'NF==4 { for (i=1;i<=4;i++) { if ($i !~ /^[0-9]+$/ || $i+0 > 255) exit 1 } exit 0 } { exit 1 }'
}
valid_host() { echo "$1" | grep -Eq '^[A-Za-z0-9._-]{1,253}$'; }

HTTPS_FLAG="${COLTAN_HTTPS_FLAG:-/usr/local/etc/coltan/https/enabled}"

confirm() { # confirm "texto"  -> 0 si responde s
  printf "%s [y/N]: " "$1"; read -r a
  case "$a" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

header() {
  clear_screen
  ver=$(helper version)
  lan=$(helper lan-ip)
  printf "${G}============================================================${N}\n"
  printf "${G}  COLTAN OS  ${N}%s\n" "$ver"
  printf "${G}============================================================${N}\n"
  printf "  Device: %s\n" "$(hostname)"
  scheme=http; [ -f "$HTTPS_FLAG" ] && scheme=https
  if [ -n "$lan" ]; then printf "  Web panel: ${C}%s://%s:3000${N}\n" "$scheme" "$lan"; fi
  printf "\n  ${Y}INTERFACES${N}\n"
  helper ifaces > "$TMP.if"
  if [ -s "$TMP.if" ]; then
    awk -F'|' '{ printf "    %-8s %-6s %-16s %s\n", $1, $2, $3, $4 }' "$TMP.if"
  else
    echo "    (no data)"
  fi
  echo
}

show_menu() {
  printf "  ${Y}1)${N} Service status\n"
  printf "  ${Y}2)${N} Configure an interface IP\n"
  printf "  ${Y}3)${N} Reset panel password (admin / Coltan)\n"
  printf "  ${Y}4)${N} Reset root password (Coltan)\n"
  printf "  ${Y}5)${N} Enable or disable root SSH\n"
  printf "  ${Y}6)${N} Restart the panel\n"
  printf "  ${Y}7)${N} Test connectivity (ping)\n"
  printf "  ${Y}8)${N} Factory reset (panel configuration)\n"
  printf "  ${Y}9)${N} Restart or shut down the machine\n"
  printf "  ${Y}10)${N} Disable panel HTTPS (back to HTTP)\n"
  printf "  ${Y}11)${N} Disable the panel allowed-IP list\n"
  printf "  ${Y}0)${N} Go to shell\n"
  printf "\n  Option: "
}

svc_state() { # svc_state nombre
  if service "$1" onestatus >/dev/null 2>&1; then printf "${G}active${N}"; else printf "${R}stopped${N}"; fi
}

opt_status() {
  header
  printf "  ${Y}SERVICES${N}\n"
  printf "    %-12s %b\n" "Firewall(pf)" "$(if pfctl -si >/dev/null 2>&1; then printf "${G}active${N}"; else printf "${R}stopped${N}"; fi)"
  printf "    %-12s %b\n" "DHCP (kea)" "$(svc_state kea)"
  printf "    %-12s %b\n" "DNS" "$(svc_state unbound)"
  printf "    %-12s %b\n" "Suricata" "$(svc_state suricata)"
  printf "    %-12s %b\n" "SSH" "$(svc_state sshd)"
  pid=$(pm2 pid coltanos-backend 2>/dev/null | tr -d ' \n')
  if [ -n "$pid" ] && [ "$pid" != "0" ]; then printf "    %-12s ${G}active${N}\n" "Panel web"; else printf "    %-12s ${R}stopped${N}\n" "Panel web"; fi
  printf "\n  Default route: %s\n" "$(netstat -rn -f inet 2>/dev/null | awk '$1=="default"{print $2" por "$4; exit}')"
  printf "  System time: %s\n" "$(date '+%d-%m-%Y %H:%M:%S')"
  pause
}

pick_iface() { # llena $IFN con el nombre elegido
  IFN=""
  helper ifaces > "$TMP.if"
  [ -s "$TMP.if" ] || { echo "  No interfaces found."; return 1; }
  echo
  awk -F'|' '{ printf "    %d) %-8s %-6s %s\n", NR, $1, $2, $3 }' "$TMP.if"
  printf "\n  Interface number (ENTER cancels): "; read -r n
  [ -n "$n" ] || return 1
  case "$n" in *[!0-9]*) echo "  Invalid option."; return 1 ;; esac
  IFN=$(sed -n "${n}p" "$TMP.if" | cut -d'|' -f1)
  IFROLE=$(sed -n "${n}p" "$TMP.if" | cut -d'|' -f2)
  [ -n "$IFN" ] || { echo "  Invalid option."; return 1; }
  return 0
}

opt_ip() {
  header
  printf "  ${Y}CONFIGURE AN INTERFACE IP${N}\n"
  pick_iface || { pause; return; }
  echo
  printf "  Interface %s (%s)\n  1) DHCP (automatic)\n  2) Static IP\n\n  Mode: " "$IFN" "$IFROLE"; read -r m
  case "$m" in
    1)
      if confirm "  Apply DHCP on $IFN?"; then
        run pkill -f "dhclient: $IFN"
        run sysrc ifconfig_$IFN="DHCP"
        run timeout 25 dhclient "$IFN"
        echo "  Done."
      fi ;;
    2)
      printf "  IP: "; read -r ip;  valid_ip "$ip" || { echo "  Invalid IP."; pause; return; }
      printf "  Netmask (ENTER = 255.255.255.0): "; read -r mk; [ -n "$mk" ] || mk=255.255.255.0
      valid_ip "$mk" || { echo "  Invalid netmask."; pause; return; }
      gw=""
      if [ "$IFROLE" = "WAN" ]; then
        printf "  Gateway (ENTER = keep): "; read -r gw
        if [ -n "$gw" ]; then valid_ip "$gw" || { echo "  Invalid gateway."; pause; return; }; fi
      fi
      if [ "$IFROLE" = "LAN" ]; then
        printf "\n  ${Y}Warning:${N} changing the LAN IP affects DHCP and the panel.\n  Check the DHCP server from the panel after the change.\n"
      fi
      if confirm "  Apply $ip / $mk on $IFN?"; then
        run pkill -f "dhclient: $IFN"
        run sysrc ifconfig_$IFN="inet $ip netmask $mk"
        run ifconfig "$IFN" inet "$ip" netmask "$mk"
        if [ -n "$gw" ]; then
          run sysrc defaultrouter="$gw"
          run route -n delete default
          run route -n add default "$gw"
        fi
        echo "  Done."
      fi ;;
    *) echo "  Cancelled." ;;
  esac
  pause
}

opt_panel_pass() {
  header
  printf "  ${Y}RESET PANEL PASSWORD${N}\n\n  The admin user gets the password Coltan and will be asked\n  to change it on login. If it had 2FA, it is disabled.\n\n"
  if confirm "  Continuar?"; then
    if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] node menu-helper.js reset-pass"; else r=$(helper reset-pass); echo "  Result: $r"; fi
  fi
  pause
}

opt_root_pass() {
  header
  printf "  ${Y}RESET ROOT PASSWORD${N}\n\n  The root password (console and SSH) becomes: Coltan\n\n"
  if confirm "  Continuar?"; then
    if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] pw usermod root -h 0"; else echo Coltan | pw usermod root -h 0 && echo "  Done."; fi
  fi
  pause
}

opt_ssh() {
  header
  cur=$(sshd -T 2>/dev/null | awk '/^permitrootlogin/{print $2}')
  printf "  ${Y}ROOT SSH${N}\n\n  Current PermitRootLogin state: %s\n\n" "${cur:-unknown}"
  case "$cur" in
    yes) if confirm "  Disable root SSH access?"; then if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] ssh-off"; else echo "  $(helper ssh-off)"; fi; fi ;;
    *)   if confirm "  Enable root SSH access?"; then if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] ssh-on"; else echo "  $(helper ssh-on)"; fi; fi ;;
  esac
  pause
}

opt_panel_restart() {
  header
  if confirm "  Restart the web panel?"; then run pm2 restart coltanos-backend; fi
  pause
}

opt_ping() {
  header
  printf "  ${Y}TEST CONNECTIVITY${N}\n\n  Target (ENTER = 8.8.8.8): "; read -r t
  [ -n "$t" ] || t=8.8.8.8
  valid_host "$t" || { echo "  Invalid target."; pause; return; }
  echo
  run ping -c 4 -t 12 "$t"
  pause
}

opt_factory() {
  header
  printf "  ${R}FACTORY RESET${N}\n\n"
  printf "  Deleted: firewall rules, blocks, VLANs, QoS, Suricata,\n  Multi-WAN and panel users (admin goes back to Coltan).\n"
  printf "  Kept: interface IPs and roles, and VPN keys.\n\n"
  printf "  To confirm type RESET: "; read -r a
  if [ "$a" = "RESET" ]; then
    if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] node menu-helper.js factory + reinicio del panel"; else
      r=$(helper factory); echo "  Result: $r"
      pm2 restart coltanos-backend >/dev/null 2>&1
      echo "  Panel restarted. Log in with admin / Coltan."
    fi
  else
    echo "  Cancelled."
  fi
  pause
}

opt_https() {
  header
  printf "  ${Y}PANEL HTTPS${N}\n\n"
  if [ -f "$HTTPS_FLAG" ]; then
    printf "  The panel is running on HTTPS.\n\n"
    if confirm "  Go back to plain HTTP?"; then
      if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] rm $HTTPS_FLAG + reinicio del panel"; else
        rm -f "$HTTPS_FLAG"; pm2 restart coltanos-backend >/dev/null 2>&1
        echo "  The panel is back on plain HTTP."
      fi
    fi
  else
    printf "  HTTPS is off. Enable it from the panel: Settings > System.\n"
  fi
  pause
}

opt_access() {
  header
  printf "  ${Y}PANEL ALLOWED IPS${N}\n\n"
  if [ -n "$COLTAN_DRY" ]; then st=on; else st=$(helper access-status); fi
  if [ "$st" = "on" ]; then
    printf "  The allowed-IP list is active.\n\n"
    if confirm "  Disable it so the panel can be opened from any IP?"; then
      if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] access-off"; else echo "  $(helper access-off)"; echo "  List disabled."; fi
    fi
  else
    printf "  The allowed-IP list is off. Enable it from the panel: Security > Panel access.\n"
  fi
  pause
}

opt_power() {
  header
  printf "  ${Y}POWER${N}\n\n  1) Restart\n  2) Shut down\n\n  Option: "; read -r p
  case "$p" in
    1) if confirm "  Restart the machine now?"; then run shutdown -r now; fi ;;
    2) if confirm "  Shut down the machine now?"; then run shutdown -p now; fi ;;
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
    0) clear_screen; echo "Root shell. Type 'coltan-menu' to return to the menu."; break ;;
    *) ;;
  esac
done
exit 0

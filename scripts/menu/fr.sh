#!/bin/sh
# (generado por scripts/menu/build.js, NO editar) Coltan OS - menu de consola [fr] (login fisico con teclado y monitor)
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
pause() { printf "\n${D}Appuyez sur ENTREE pour revenir au menu...${N}"; read -r _; }

valid_ip() {
  echo "$1" | awk -F. 'NF==4 { for (i=1;i<=4;i++) { if ($i !~ /^[0-9]+$/ || $i+0 > 255) exit 1 } exit 0 } { exit 1 }'
}
valid_host() { echo "$1" | grep -Eq '^[A-Za-z0-9._-]{1,253}$'; }

HTTPS_FLAG="${COLTAN_HTTPS_FLAG:-/usr/local/etc/coltan/https/enabled}"

confirm() { # confirm "texto"  -> 0 si responde s
  printf "%s [o/N]: " "$1"; read -r a
  case "$a" in o|O|oui|OUI) return 0 ;; *) return 1 ;; esac
}

header() {
  clear_screen
  ver=$(helper version)
  lan=$(helper lan-ip)
  printf "${G}============================================================${N}\n"
  printf "${G}  COLTAN OS  ${N}%s\n" "$ver"
  printf "${G}============================================================${N}\n"
  printf "  Equipement : %s\n" "$(hostname)"
  scheme=http; [ -f "$HTTPS_FLAG" ] && scheme=https
  if [ -n "$lan" ]; then printf "  Panneau web : ${C}%s://%s:3000${N}\n" "$scheme" "$lan"; fi
  printf "\n  ${Y}INTERFACES${N}\n"
  helper ifaces > "$TMP.if"
  if [ -s "$TMP.if" ]; then
    awk -F'|' '{ printf "    %-8s %-6s %-16s %s\n", $1, $2, $3, $4 }' "$TMP.if"
  else
    echo "    (aucune donnee)"
  fi
  echo
}

show_menu() {
  printf "  ${Y}1)${N} Etat des services\n"
  printf "  ${Y}2)${N} Configurer l'IP d'une interface\n"
  printf "  ${Y}3)${N} Reinitialiser le mot de passe du panneau (admin / Coltan)\n"
  printf "  ${Y}4)${N} Reinitialiser le mot de passe root (Coltan)\n"
  printf "  ${Y}5)${N} Activer ou desactiver SSH root\n"
  printf "  ${Y}6)${N} Redemarrer le panneau\n"
  printf "  ${Y}7)${N} Tester la connectivite (ping)\n"
  printf "  ${Y}8)${N} Reinitialisation usine (configuration du panneau)\n"
  printf "  ${Y}9)${N} Redemarrer ou eteindre l'equipement\n"
  printf "  ${Y}10)${N} Desactiver le HTTPS du panneau (retour en HTTP)\n"
  printf "  ${Y}11)${N} Desactiver la liste des IP autorisees du panneau\n"
  printf "  ${Y}0)${N} Aller au shell\n"
  printf "\n  Option : "
}

svc_state() { # svc_state nombre
  if service "$1" onestatus >/dev/null 2>&1; then printf "${G}actif${N}"; else printf "${R}arrete${N}"; fi
}

opt_status() {
  header
  printf "  ${Y}SERVICES${N}\n"
  printf "    %-12s %b\n" "Firewall(pf)" "$(if pfctl -si >/dev/null 2>&1; then printf "${G}actif${N}"; else printf "${R}arrete${N}"; fi)"
  printf "    %-12s %b\n" "DHCP (kea)" "$(svc_state kea)"
  printf "    %-12s %b\n" "DNS" "$(svc_state unbound)"
  printf "    %-12s %b\n" "Suricata" "$(svc_state suricata)"
  printf "    %-12s %b\n" "SSH" "$(svc_state sshd)"
  pid=$(pm2 pid coltanos-backend 2>/dev/null | tr -d ' \n')
  if [ -n "$pid" ] && [ "$pid" != "0" ]; then printf "    %-12s ${G}actif${N}\n" "Panel web"; else printf "    %-12s ${R}arrete${N}\n" "Panel web"; fi
  printf "\n  Route par defaut : %s\n" "$(netstat -rn -f inet 2>/dev/null | awk '$1=="default"{print $2" por "$4; exit}')"
  printf "  Heure du systeme : %s\n" "$(date '+%d-%m-%Y %H:%M:%S')"
  pause
}

pick_iface() { # llena $IFN con el nombre elegido
  IFN=""
  helper ifaces > "$TMP.if"
  [ -s "$TMP.if" ] || { echo "  Aucune interface trouvee."; return 1; }
  echo
  awk -F'|' '{ printf "    %d) %-8s %-6s %s\n", NR, $1, $2, $3 }' "$TMP.if"
  printf "\n  Numero d'interface (ENTREE annule) : "; read -r n
  [ -n "$n" ] || return 1
  case "$n" in *[!0-9]*) echo "  Option invalide."; return 1 ;; esac
  IFN=$(sed -n "${n}p" "$TMP.if" | cut -d'|' -f1)
  IFROLE=$(sed -n "${n}p" "$TMP.if" | cut -d'|' -f2)
  [ -n "$IFN" ] || { echo "  Option invalide."; return 1; }
  return 0
}

opt_ip() {
  header
  printf "  ${Y}CONFIGURER L'IP D'UNE INTERFACE${N}\n"
  pick_iface || { pause; return; }
  echo
  printf "  Interface %s (%s)\n  1) DHCP (automatique)\n  2) IP fixe\n\n  Mode : " "$IFN" "$IFROLE"; read -r m
  case "$m" in
    1)
      if confirm "  Appliquer DHCP sur $IFN ?"; then
        run pkill -f "dhclient: $IFN"
        run sysrc ifconfig_$IFN="DHCP"
        run timeout 25 dhclient "$IFN"
        echo "  Termine."
      fi ;;
    2)
      printf "  IP : "; read -r ip;  valid_ip "$ip" || { echo "  IP invalide."; pause; return; }
      printf "  Masque (ENTREE = 255.255.255.0) : "; read -r mk; [ -n "$mk" ] || mk=255.255.255.0
      valid_ip "$mk" || { echo "  Masque invalide."; pause; return; }
      gw=""
      if [ "$IFROLE" = "WAN" ]; then
        printf "  Passerelle (ENTREE = inchangee) : "; read -r gw
        if [ -n "$gw" ]; then valid_ip "$gw" || { echo "  Passerelle invalide."; pause; return; }; fi
      fi
      if [ "$IFROLE" = "LAN" ]; then
        printf "\n  ${Y}Avertissement :${N} changer l'IP du LAN affecte le DHCP et le panneau.\n  Verifiez le serveur DHCP depuis le panneau apres le changement.\n"
      fi
      if confirm "  Appliquer $ip / $mk sur $IFN ?"; then
        run pkill -f "dhclient: $IFN"
        run sysrc ifconfig_$IFN="inet $ip netmask $mk"
        run ifconfig "$IFN" inet "$ip" netmask "$mk"
        if [ -n "$gw" ]; then
          run sysrc defaultrouter="$gw"
          run route -n delete default
          run route -n add default "$gw"
        fi
        echo "  Termine."
      fi ;;
    *) echo "  Annule." ;;
  esac
  pause
}

opt_panel_pass() {
  header
  printf "  ${Y}REINITIALISER LE MOT DE PASSE DU PANNEAU${N}\n\n  L'utilisateur admin recoit le mot de passe Coltan et devra\n  le changer a la connexion. Si le 2FA etait active, il est desactive.\n\n"
  if confirm "  Continuar?"; then
    if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] node menu-helper.js reset-pass"; else r=$(helper reset-pass); echo "  Resultat : $r"; fi
  fi
  pause
}

opt_root_pass() {
  header
  printf "  ${Y}REINITIALISER LE MOT DE PASSE ROOT${N}\n\n  Le mot de passe root (console et SSH) devient : Coltan\n\n"
  if confirm "  Continuar?"; then
    if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] pw usermod root -h 0"; else echo Coltan | pw usermod root -h 0 && echo "  Termine."; fi
  fi
  pause
}

opt_ssh() {
  header
  cur=$(sshd -T 2>/dev/null | awk '/^permitrootlogin/{print $2}')
  printf "  ${Y}SSH ROOT${N}\n\n  Etat actuel de PermitRootLogin : %s\n\n" "${cur:-inconnu}"
  case "$cur" in
    yes) if confirm "  Desactiver l'acces SSH root ?"; then if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] ssh-off"; else echo "  $(helper ssh-off)"; fi; fi ;;
    *)   if confirm "  Activer l'acces SSH root ?"; then if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] ssh-on"; else echo "  $(helper ssh-on)"; fi; fi ;;
  esac
  pause
}

opt_panel_restart() {
  header
  if confirm "  Redemarrer le panneau web ?"; then run pm2 restart coltanos-backend; fi
  pause
}

opt_ping() {
  header
  printf "  ${Y}TESTER LA CONNECTIVITE${N}\n\n  Cible (ENTREE = 8.8.8.8) : "; read -r t
  [ -n "$t" ] || t=8.8.8.8
  valid_host "$t" || { echo "  Cible invalide."; pause; return; }
  echo
  run ping -c 4 -t 12 "$t"
  pause
}

opt_factory() {
  header
  printf "  ${R}REINITIALISATION USINE${N}\n\n"
  printf "  Supprimes : regles de pare-feu, blocages, VLAN, QoS, Suricata,\n  Multi-WAN et utilisateurs du panneau (admin redevient Coltan).\n"
  printf "  Conserves : les IP et roles des interfaces, et les cles VPN.\n\n"
  printf "  Pour confirmer, saisissez RESET : "; read -r a
  if [ "$a" = "RESET" ]; then
    if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] node menu-helper.js factory + reinicio del panel"; else
      r=$(helper factory); echo "  Resultat : $r"
      pm2 restart coltanos-backend >/dev/null 2>&1
      echo "  Panneau redemarre. Connectez-vous avec admin / Coltan."
    fi
  else
    echo "  Annule."
  fi
  pause
}

opt_https() {
  header
  printf "  ${Y}HTTPS DU PANNEAU${N}\n\n"
  if [ -f "$HTTPS_FLAG" ]; then
    printf "  Le panneau fonctionne en HTTPS.\n\n"
    if confirm "  Revenir au HTTP simple ?"; then
      if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] rm $HTTPS_FLAG + reinicio del panel"; else
        rm -f "$HTTPS_FLAG"; pm2 restart coltanos-backend >/dev/null 2>&1
        echo "  Le panneau est revenu en HTTP simple."
      fi
    fi
  else
    printf "  Le HTTPS est desactive. Activez-le depuis le panneau : Settings > System.\n"
  fi
  pause
}

opt_access() {
  header
  printf "  ${Y}IP AUTORISEES DU PANNEAU${N}\n\n"
  if [ -n "$COLTAN_DRY" ]; then st=on; else st=$(helper access-status); fi
  if [ "$st" = "on" ]; then
    printf "  La liste des IP autorisees est active.\n\n"
    if confirm "  La desactiver pour que le panneau puisse s'ouvrir depuis n'importe quelle IP ?"; then
      if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] access-off"; else echo "  $(helper access-off)"; echo "  Liste desactivee."; fi
    fi
  else
    printf "  La liste des IP autorisees est desactivee. Activez-la depuis le panneau : Securite > Acces au panneau.\n"
  fi
  pause
}

opt_power() {
  header
  printf "  ${Y}ALIMENTATION${N}\n\n  1) Redemarrer\n  2) Eteindre\n\n  Option : "; read -r p
  case "$p" in
    1) if confirm "  Redemarrer l'equipement maintenant ?"; then run shutdown -r now; fi ;;
    2) if confirm "  Eteindre l'equipement maintenant ?"; then run shutdown -p now; fi ;;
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
    0) clear_screen; echo "Shell root. Saisissez 'coltan-menu' pour revenir au menu."; break ;;
    *) ;;
  esac
done
exit 0

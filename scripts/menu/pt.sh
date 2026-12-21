#!/bin/sh
# (generado por scripts/menu/build.js, NO editar) Coltan OS - menu de consola [pt] (login fisico con teclado y monitor)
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
pause() { printf "\n${D}Pressione ENTER para voltar ao menu...${N}"; read -r _; }

valid_ip() {
  echo "$1" | awk -F. 'NF==4 { for (i=1;i<=4;i++) { if ($i !~ /^[0-9]+$/ || $i+0 > 255) exit 1 } exit 0 } { exit 1 }'
}
valid_host() { echo "$1" | grep -Eq '^[A-Za-z0-9._-]{1,253}$'; }

HTTPS_FLAG="${COLTAN_HTTPS_FLAG:-/usr/local/etc/coltan/https/enabled}"

confirm() { # confirm "texto"  -> 0 si responde s
  printf "%s [s/N]: " "$1"; read -r a
  case "$a" in s|S|sim|SIM) return 0 ;; *) return 1 ;; esac
}

header() {
  clear_screen
  ver=$(helper version)
  lan=$(helper lan-ip)
  printf "${G}============================================================${N}\n"
  printf "${G}  COLTAN OS  ${N}%s\n" "$ver"
  printf "${G}============================================================${N}\n"
  printf "  Equipamento: %s\n" "$(hostname)"
  scheme=http; [ -f "$HTTPS_FLAG" ] && scheme=https
  if [ -n "$lan" ]; then printf "  Painel web: ${C}%s://%s:3000${N}\n" "$scheme" "$lan"; fi
  printf "\n  ${Y}INTERFACES${N}\n"
  helper ifaces > "$TMP.if"
  if [ -s "$TMP.if" ]; then
    awk -F'|' '{ printf "    %-8s %-6s %-16s %s\n", $1, $2, $3, $4 }' "$TMP.if"
  else
    echo "    (sem dados)"
  fi
  echo
}

show_menu() {
  printf "  ${Y}1)${N} Estado dos servicos\n"
  printf "  ${Y}2)${N} Configurar IP de uma interface\n"
  printf "  ${Y}3)${N} Redefinir senha do painel (admin / Coltan)\n"
  printf "  ${Y}4)${N} Redefinir senha do root (Coltan)\n"
  printf "  ${Y}5)${N} Ativar ou desativar SSH de root\n"
  printf "  ${Y}6)${N} Reiniciar o painel\n"
  printf "  ${Y}7)${N} Testar conectividade (ping)\n"
  printf "  ${Y}8)${N} Restaurar de fabrica (configuracao do painel)\n"
  printf "  ${Y}9)${N} Reiniciar ou desligar o equipamento\n"
  printf "  ${Y}10)${N} Desativar HTTPS do painel (voltar para HTTP)\n"
  printf "  ${Y}11)${N} Desativar a lista de IPs permitidos do painel\n"
  printf "  ${Y}0)${N} Ir para o shell\n"
  printf "\n  Opcao: "
}

svc_state() { # svc_state nombre
  if service "$1" onestatus >/dev/null 2>&1; then printf "${G}ativo${N}"; else printf "${R}parado${N}"; fi
}

opt_status() {
  header
  printf "  ${Y}SERVICOS${N}\n"
  printf "    %-12s %b\n" "Firewall(pf)" "$(if pfctl -si >/dev/null 2>&1; then printf "${G}ativo${N}"; else printf "${R}parado${N}"; fi)"
  printf "    %-12s %b\n" "DHCP (kea)" "$(svc_state kea)"
  printf "    %-12s %b\n" "DNS" "$(svc_state unbound)"
  printf "    %-12s %b\n" "Suricata" "$(svc_state suricata)"
  printf "    %-12s %b\n" "SSH" "$(svc_state sshd)"
  pid=$(pm2 pid coltanos-backend 2>/dev/null | tr -d ' \n')
  if [ -n "$pid" ] && [ "$pid" != "0" ]; then printf "    %-12s ${G}ativo${N}\n" "Panel web"; else printf "    %-12s ${R}parado${N}\n" "Panel web"; fi
  printf "\n  Rota padrao: %s\n" "$(netstat -rn -f inet 2>/dev/null | awk '$1=="default"{print $2" por "$4; exit}')"
  printf "  Hora do sistema: %s\n" "$(date '+%d-%m-%Y %H:%M:%S')"
  pause
}

pick_iface() { # llena $IFN con el nombre elegido
  IFN=""
  helper ifaces > "$TMP.if"
  [ -s "$TMP.if" ] || { echo "  Nenhuma interface encontrada."; return 1; }
  echo
  awk -F'|' '{ printf "    %d) %-8s %-6s %s\n", NR, $1, $2, $3 }' "$TMP.if"
  printf "\n  Numero da interface (ENTER cancela): "; read -r n
  [ -n "$n" ] || return 1
  case "$n" in *[!0-9]*) echo "  Opcao invalida."; return 1 ;; esac
  IFN=$(sed -n "${n}p" "$TMP.if" | cut -d'|' -f1)
  IFROLE=$(sed -n "${n}p" "$TMP.if" | cut -d'|' -f2)
  [ -n "$IFN" ] || { echo "  Opcao invalida."; return 1; }
  return 0
}

opt_ip() {
  header
  printf "  ${Y}CONFIGURAR IP DE UMA INTERFACE${N}\n"
  pick_iface || { pause; return; }
  echo
  printf "  Interface %s (%s)\n  1) DHCP (automatico)\n  2) IP fixo\n\n  Modo: " "$IFN" "$IFROLE"; read -r m
  case "$m" in
    1)
      if confirm "  Aplicar DHCP em $IFN?"; then
        run pkill -f "dhclient: $IFN"
        run sysrc ifconfig_$IFN="DHCP"
        run timeout 25 dhclient "$IFN"
        echo "  Pronto."
      fi ;;
    2)
      printf "  IP: "; read -r ip;  valid_ip "$ip" || { echo "  IP invalido."; pause; return; }
      printf "  Mascara (ENTER = 255.255.255.0): "; read -r mk; [ -n "$mk" ] || mk=255.255.255.0
      valid_ip "$mk" || { echo "  Mascara invalida."; pause; return; }
      gw=""
      if [ "$IFROLE" = "WAN" ]; then
        printf "  Gateway (ENTER = nao alterar): "; read -r gw
        if [ -n "$gw" ]; then valid_ip "$gw" || { echo "  Gateway invalido."; pause; return; }; fi
      fi
      if [ "$IFROLE" = "LAN" ]; then
        printf "\n  ${Y}Aviso:${N} alterar o IP da LAN afeta o DHCP e o painel.\n  Revise o servidor DHCP pelo painel apos a alteracao.\n"
      fi
      if confirm "  Aplicar $ip / $mk em $IFN?"; then
        run pkill -f "dhclient: $IFN"
        run sysrc ifconfig_$IFN="inet $ip netmask $mk"
        run ifconfig "$IFN" inet "$ip" netmask "$mk"
        if [ -n "$gw" ]; then
          run sysrc defaultrouter="$gw"
          run route -n delete default
          run route -n add default "$gw"
        fi
        echo "  Pronto."
      fi ;;
    *) echo "  Cancelado." ;;
  esac
  pause
}

opt_panel_pass() {
  header
  printf "  ${Y}REDEFINIR SENHA DO PAINEL${N}\n\n  O usuario admin fica com a senha Coltan e sera solicitado\n  a troca-la ao entrar. Se tinha 2FA, ele e desativado.\n\n"
  if confirm "  Continuar?"; then
    if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] node menu-helper.js reset-pass"; else r=$(helper reset-pass); echo "  Resultado: $r"; fi
  fi
  pause
}

opt_root_pass() {
  header
  printf "  ${Y}REDEFINIR SENHA DO ROOT${N}\n\n  A senha do root (console e SSH) passa a ser: Coltan\n\n"
  if confirm "  Continuar?"; then
    if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] pw usermod root -h 0"; else echo Coltan | pw usermod root -h 0 && echo "  Pronto."; fi
  fi
  pause
}

opt_ssh() {
  header
  cur=$(sshd -T 2>/dev/null | awk '/^permitrootlogin/{print $2}')
  printf "  ${Y}SSH DE ROOT${N}\n\n  Estado atual de PermitRootLogin: %s\n\n" "${cur:-desconhecido}"
  case "$cur" in
    yes) if confirm "  Desativar o acesso SSH de root?"; then if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] ssh-off"; else echo "  $(helper ssh-off)"; fi; fi ;;
    *)   if confirm "  Ativar o acesso SSH de root?"; then if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] ssh-on"; else echo "  $(helper ssh-on)"; fi; fi ;;
  esac
  pause
}

opt_panel_restart() {
  header
  if confirm "  Reiniciar o painel web?"; then run pm2 restart coltanos-backend; fi
  pause
}

opt_ping() {
  header
  printf "  ${Y}TESTAR CONECTIVIDADE${N}\n\n  Destino (ENTER = 8.8.8.8): "; read -r t
  [ -n "$t" ] || t=8.8.8.8
  valid_host "$t" || { echo "  Destino invalido."; pause; return; }
  echo
  run ping -c 4 -t 12 "$t"
  pause
}

opt_factory() {
  header
  printf "  ${R}RESTAURAR DE FABRICA${N}\n\n"
  printf "  Removidos: regras de firewall, bloqueios, VLANs, QoS, Suricata,\n  Multi-WAN e usuarios do painel (admin volta a Coltan).\n"
  printf "  Mantidos: os IPs e funcoes das interfaces, e as chaves VPN.\n\n"
  printf "  Para confirmar digite RESET: "; read -r a
  if [ "$a" = "RESET" ]; then
    if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] node menu-helper.js factory + reinicio del panel"; else
      r=$(helper factory); echo "  Resultado: $r"
      pm2 restart coltanos-backend >/dev/null 2>&1
      echo "  Painel reiniciado. Entre com admin / Coltan."
    fi
  else
    echo "  Cancelado."
  fi
  pause
}

opt_https() {
  header
  printf "  ${Y}HTTPS DO PAINEL${N}\n\n"
  if [ -f "$HTTPS_FLAG" ]; then
    printf "  O painel esta em HTTPS.\n\n"
    if confirm "  Voltar para HTTP simples?"; then
      if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] rm $HTTPS_FLAG + reinicio del panel"; else
        rm -f "$HTTPS_FLAG"; pm2 restart coltanos-backend >/dev/null 2>&1
        echo "  O painel voltou ao HTTP simples."
      fi
    fi
  else
    printf "  O HTTPS esta desativado. Ative-o no painel: Settings > System.\n"
  fi
  pause
}

opt_access() {
  header
  printf "  ${Y}IPS PERMITIDOS DO PAINEL${N}\n\n"
  if [ -n "$COLTAN_DRY" ]; then st=on; else st=$(helper access-status); fi
  if [ "$st" = "on" ]; then
    printf "  A lista de IPs permitidos esta ativa.\n\n"
    if confirm "  Desativa-la para que o painel possa ser aberto de qualquer IP?"; then
      if [ -n "$COLTAN_DRY" ]; then echo "[simulacion] access-off"; else echo "  $(helper access-off)"; echo "  Lista desativada."; fi
    fi
  else
    printf "  A lista de IPs permitidos esta desativada. Ative-a no painel: Seguranca > Acesso ao painel.\n"
  fi
  pause
}

opt_power() {
  header
  printf "  ${Y}ENERGIA${N}\n\n  1) Reiniciar\n  2) Desligar\n\n  Opcao: "; read -r p
  case "$p" in
    1) if confirm "  Reiniciar o equipamento agora?"; then run shutdown -r now; fi ;;
    2) if confirm "  Desligar o equipamento agora?"; then run shutdown -p now; fi ;;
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
    0) clear_screen; echo "Shell de root. Digite 'coltan-menu' para voltar ao menu."; break ;;
    *) ;;
  esac
done
exit 0

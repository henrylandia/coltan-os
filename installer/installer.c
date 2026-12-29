/*
 * Coltan OS Installer
 * Network Security OS - FreeBSD + ZFS + Coltan panel
 *
 * Instalador en modo texto (ncurses). Asistente por pasos, se puede volver
 * atras con ESC. Soporta arranque BIOS y UEFI en el mismo disco.
 *
 * Variables de entorno SOLO para pruebas (no se usan en una instalacion real):
 *   COLTAN_DRYRUN=1   no ejecuta comandos ni toca discos; usa discos/placas falsos
 *   COLTAN_MNT=/ruta  directorio donde se escriben los archivos de configuracion
 */
#include <ncurses.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdarg.h>
#include <ctype.h>
#include <stdint.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define VERSION   "2.0"
#define AUTHOR    "Enrique Molina"
#define EMAIL     "enriquefmolina@gmail.com"
#define WEBSITE   "coltanos.com"
#define LOGFILE   "/tmp/coltan-install.log"
#define REPO_URL  "https://github.com/henrylandia/coltan-os.git"

#define MIN_DISK_GIB 16

#define C_TITLE  1
#define C_MENU   2
#define C_OK     3
#define C_ERR    4
#define C_INFO   5
#define C_BORDER 6
#define C_DIM    7

#define MAX_DISKS 16
#define MAX_NICS  16
#define BOX_W     72

static FILE *logfp = NULL;
static int   DRY   = 0;
static int   BARE  = 0;  /* COLTAN_BARE=1: configurar Coltan OS sobre un FreeBSD ya instalado, sin tocar el disco */
static char  MNT[200] = "/mnt";
static int   SCRH = 24, SCRW = 80;

/* ------------------------------------------------------------------ */
/* Utilidades                                                          */
/* ------------------------------------------------------------------ */

static void log_msg(const char *fmt, ...) {
    if (!logfp) return;
    va_list args;
    va_start(args, fmt);
    vfprintf(logfp, fmt, args);
    fprintf(logfp, "\n");
    fflush(logfp);
    va_end(args);
}

/* Ruta dentro del sistema que se esta instalando (MNT + sufijo) */
static const char *P(const char *suffix) {
    static char buf[8][512];
    static int i = 0;
    i = (i + 1) % 8;
    snprintf(buf[i], sizeof(buf[i]), "%s%s", MNT, suffix);
    return buf[i];
}

static void trim(char *s) {
    char *p = s;
    while (*p && isspace((unsigned char)*p)) p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
}

/* ------------------------------------------------------------------ */
/* Direcciones IP                                                      */
/* ------------------------------------------------------------------ */

static int parse_ip(const char *s, uint32_t *out) {
    struct in_addr a;
    if (!s || !*s) return 0;
    for (const char *c = s; *c; c++)
        if (!isdigit((unsigned char)*c) && *c != '.') return 0;
    if (inet_pton(AF_INET, s, &a) != 1) return 0;
    *out = ntohl(a.s_addr);
    return 1;
}

static void ip_to_str(uint32_t ip, char *out, size_t n) {
    snprintf(out, n, "%u.%u.%u.%u", (ip >> 24) & 255, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
}

static int mask_prefix(uint32_t m) {
    int p = 0;
    while (p < 32 && (m & (0x80000000u >> p))) p++;
    return p;
}

/* Acepta 255.255.255.0, /24 o 24. Devuelve la mascara en formato puntos. */
static int normalize_mask(const char *in, char *out, size_t n, uint32_t *mask) {
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%s", in);
    trim(tmp);
    uint32_t m;
    if (strchr(tmp, '.')) {
        if (!parse_ip(tmp, &m)) return 0;
    } else {
        const char *q = tmp[0] == '/' ? tmp + 1 : tmp;
        if (!*q) return 0;
        for (const char *c = q; *c; c++) if (!isdigit((unsigned char)*c)) return 0;
        int p = atoi(q);
        if (p < 8 || p > 30) return 0;
        m = p == 0 ? 0 : (0xFFFFFFFFu << (32 - p));
    }
    /* debe ser contigua: unos seguidos de ceros */
    uint32_t inv = ~m;
    if ((inv & (inv + 1)) != 0) return 0;
    int p = mask_prefix(m);
    if (p < 8 || p > 30) return 0;
    ip_to_str(m, out, n);
    if (mask) *mask = m;
    return 1;
}

static int valid_hostname(const char *h) {
    size_t n = strlen(h);
    if (n < 1 || n > 63) return 0;
    if (h[0] == '-' || h[n - 1] == '-') return 0;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)h[i]) && h[i] != '-') return 0;
    return 1;
}

/* ------------------------------------------------------------------ */
/* Dibujo                                                              */
/* ------------------------------------------------------------------ */

static void init_colors(void) {
    start_color();
    use_default_colors();
    init_pair(C_TITLE,  COLOR_CYAN,   COLOR_BLACK);
    init_pair(C_MENU,   COLOR_WHITE,  COLOR_BLACK);
    init_pair(C_OK,     COLOR_GREEN,  COLOR_BLACK);
    init_pair(C_ERR,    COLOR_RED,    COLOR_BLACK);
    init_pair(C_INFO,   COLOR_YELLOW, COLOR_BLACK);
    init_pair(C_BORDER, COLOR_CYAN,   COLOR_BLACK);
    init_pair(C_DIM,    COLOR_WHITE,  COLOR_BLACK);
}

/* >>> i18n >>> (generado por i18n/patch.js) */
static int LANGCOL = 0; /* 0 es, 1 en, 2 pt, 3 de, 4 fr */
static const char *LANGCODE[5] = {"es","en","pt","de","fr"};
static const char *TRTAB[][5] = {
  {"Bienvenido al instalador de Coltan OS","Welcome to the Coltan OS installer","Bem-vindo ao instalador do Coltan OS","Willkommen beim Coltan-OS-Installer","Bienvenue dans l'installateur de Coltan OS"},
  {"Sistema operativo de red y seguridad basado en FreeBSD","Network and security operating system based on FreeBSD","Sistema operacional de rede e seguranca baseado em FreeBSD","Netzwerk- und Sicherheitsbetriebssystem auf FreeBSD-Basis","Systeme d'exploitation reseau et securite base sur FreeBSD"},
  {"Este asistente instala Coltan OS en un disco de este equipo.","This wizard installs Coltan OS on a disk of this machine.","Este assistente instala o Coltan OS em um disco deste equipamento.","Dieser Assistent installiert Coltan OS auf einem Datentraeger.","Cet assistant installe Coltan OS sur un disque de cet equipement."},
  {"Vas a necesitar:","You will need:","Voce vai precisar de:","Sie benoetigen:","Vous aurez besoin de :"},
  {"- Un disco de al menos %d GB (se borra por completo)","- A disk of at least %d GB (it is erased completely)","- Um disco de pelo menos %d GB (sera apagado por completo)","- Datentraeger mit mind. %d GB (wird komplett geloescht)","- Un disque d'au moins %d Go (entierement efface)"},
  {"- Dos placas de red: una para Internet (WAN) y otra para tu LAN","- Two network cards: one for Internet (WAN) and one for your LAN","- Duas placas de rede: uma p/ Internet (WAN) e outra p/ a LAN","- Zwei Netzwerkkarten: eine fuer Internet (WAN), eine fuer LAN","- Deux cartes reseau : une pour Internet (WAN), une pour le LAN"},
  {"- Conexion a Internet en la WAN, para actualizar luego","- Internet connection on the WAN, to update later","- Conexao com a Internet na WAN, para atualizar depois","- Internetverbindung am WAN, um spaeter zu aktualisieren","- Connexion Internet sur le WAN, pour mettre a jour ensuite"},
  {"ATENCION: el disco que elijas se borrara por completo.","WARNING: the disk you choose will be erased completely.","ATENCAO: o disco escolhido sera apagado por completo.","ACHTUNG: Der gewaehlte Datentraeger wird vollstaendig geloescht.","ATTENTION : le disque choisi sera entierement efface."},
  {"Enter: continuar   Q: salir","Enter: continue   Q: quit","Enter: continuar   Q: sair","Enter: weiter   Q: beenden","Entree : continuer   Q : quitter"},
  {"Disco de instalacion","Installation disk","Disco de instalacao","Installationsdatentraeger","Disque d'installation"},
  {"Elegi el disco donde se instalara. Se borrara todo su contenido.","Choose the disk to install on. All its contents will be erased.","Escolha o disco onde instalar. Todo o conteudo sera apagado.","Datentraeger fuer die Installation waehlen. Alles wird geloescht.","Choisissez le disque d'installation. Tout son contenu sera efface."},
  {"Flechas: elegir   Enter: seleccionar   Esc: volver","Arrows: choose   Enter: select   Esc: back","Setas: escolher   Enter: selecionar   Esc: voltar","Pfeile: waehlen   Enter: auswaehlen   Esc: zurueck","Fleches : choisir   Entree : valider   Echap : retour"},
  {"Esc: volver   Q: salir","Esc: back   Q: quit","Esc: voltar   Q: sair","Esc: zurueck   Q: beenden","Echap : retour   Q : quitter"},
  {"Enter: siguiente   Tab/Flechas: moverse   Esc: volver","Enter: next   Tab/Arrows: move   Esc: back","Enter: proximo   Tab/Setas: mover   Esc: voltar","Enter: weiter   Tab/Pfeile: bewegen   Esc: zurueck","Entree : suivant   Tab/Fleches : deplacer   Echap : retour"},
  {"Presiona una tecla para salir...","Press any key to exit...","Pressione uma tecla para sair...","Beliebige Taste zum Beenden...","Appuyez sur une touche pour quitter..."},
  {"Presiona una tecla...","Press any key...","Pressione uma tecla...","Beliebige Taste druecken...","Appuyez sur une touche..."},
  {"Detalle en el log: ","Details in the log: ","Detalhes no log: ","Details im Protokoll: ","Details dans le journal : "},
  {"Paso %d de %d","Step %d of %d","Passo %d de %d","Schritt %d von %d","Etape %d sur %d"},
  {"Placa de red WAN (Internet)","WAN network card (Internet)","Placa de rede WAN (Internet)","WAN-Netzwerkkarte (Internet)","Carte reseau WAN (Internet)"},
  {"Conecta el cable de Internet: la placa con cable aparece 'enlazada'.","Plug in the Internet cable: the card with a cable is 'linked'.","Conecte o cabo da Internet: a placa com cabo fica 'enlazada'.","Internetkabel anschliessen: die Karte mit Kabel ist 'verbunden'.","Branchez le cable Internet : la carte avec cable est 'liee'."},
  {"Placa de red LAN (tu red local)","LAN network card (your local network)","Placa de rede LAN (sua rede local)","LAN-Netzwerkkarte (Ihr lokales Netzwerk)","Carte reseau LAN (votre reseau local)"},
  {"La que se conecta a tus equipos (switch/PCs).","The one that connects to your devices (switch/PCs).","A que se conecta aos seus equipamentos (switch/PCs).","Die, die mit Ihren Geraeten verbunden ist (Switch/PCs).","Celle qui se connecte a vos equipements (switch/PC)."},
  {"PLACAS DE RED INSUFICIENTES","NOT ENOUGH NETWORK CARDS","PLACAS DE REDE INSUFICIENTES","NICHT GENUEGEND NETZWERKKARTEN","CARTES RESEAU INSUFFISANTES"},
  {"Se detectaron %d placas de red. Se necesitan al menos 2.","%d network cards detected. At least 2 are needed.","Foram detectadas %d placas de rede. Sao necessarias pelo menos 2.","%d Netzwerkkarten erkannt. Mindestens 2 werden benoetigt.","%d cartes reseau detectees. Au moins 2 sont necessaires."},
  {"Se detecto %d placa de red. Se necesitan al menos 2.","%d network card detected. At least 2 are needed.","Foi detectada %d placa de rede. Sao necessarias pelo menos 2.","%d Netzwerkkarte erkannt. Mindestens 2 werden benoetigt.","%d carte reseau detectee. Au moins 2 sont necessaires."},
  {"Coltan OS necesita una placa para WAN y otra para LAN.","Coltan OS needs one card for WAN and another for LAN.","O Coltan OS precisa de uma placa para WAN e outra para LAN.","Coltan OS benoetigt eine Karte fuer WAN und eine fuer LAN.","Coltan OS necessite une carte WAN et une carte LAN."},
  {"Agrega una placa y volve a iniciar el instalador.","Add a card and restart the installer.","Adicione uma placa e reinicie o instalador.","Fuegen Sie eine Karte hinzu und starten Sie den Installer neu.","Ajoutez une carte et relancez l'installateur."},
  {"Configuracion de la WAN","WAN configuration","Configuracao da WAN","WAN-Konfiguration","Configuration du WAN"},
  {"Como obtiene Internet la placa %s.","How the card %s gets Internet.","Como a placa %s obtem Internet.","Wie die Karte %s ihr Internet erhaelt.","Comment la carte %s obtient Internet."},
  {"Automatica (DHCP)  - recomendado, lo da tu proveedor o router","Automatic (DHCP)  - recommended, given by your provider or router","Automatica (DHCP)  - recomendado, vem do provedor ou roteador","Automatisch (DHCP)  - empfohlen, vom Provider oder Router vergeben","Automatique (DHCP)  - recommande, fourni par le FAI/routeur"},
  {"IP estatica        - ingresas IP, mascara, gateway y DNS","Static IP         - enter IP, mask, gateway and DNS","IP estatico        - informe IP, mascara, gateway e DNS","Statische IP       - IP, Maske, Gateway und DNS eingeben","IP statique        - saisir IP, masque, passerelle et DNS"},
  {"WAN con IP estatica","WAN with static IP","WAN com IP estatico","WAN mit statischer IP","WAN avec IP statique"},
  {"Datos de tu conexion a Internet.","Your Internet connection details.","Dados da sua conexao com a Internet.","Daten Ihrer Internetverbindung.","Donnees de votre connexion Internet."},
  {"IP de la WAN","WAN IP","IP da WAN","WAN-IP","IP du WAN"},
  {"Mascara de red","Netmask","Mascara de rede","Netzmaske","Masque de reseau"},
  {"Mascara","Netmask","Mascara","Netzmaske","Masque"},
  {"Gateway","Gateway","Gateway","Gateway","Passerelle"},
  {"DNS principal","Primary DNS","DNS primario","Primaerer DNS","DNS principal"},
  {"DNS secundario","Secondary DNS","DNS secundario","Sekundaerer DNS","DNS secondaire"},
  {"Opcional","Optional","Opcional","Optional","Facultatif"},
  {"Direccion IP que te dio tu proveedor. Ej: 200.45.10.20","IP address given by your provider. E.g.: 200.45.10.20","Endereco IP fornecido pelo provedor. Ex.: 200.45.10.20","Von Ihrem Provider erhaltene IP-Adresse. Z. B.: 200.45.10.20","Adresse IP donnee par votre fournisseur. Ex. : 200.45.10.20"},
  {"Ej: 255.255.255.0 o /24","E.g.: 255.255.255.0 or /24","Ex.: 255.255.255.0 ou /24","Z. B.: 255.255.255.0 oder /24","Ex. : 255.255.255.0 ou /24"},
  {"Puerta de enlace de tu proveedor","Your provider's gateway","Gateway do seu provedor","Gateway Ihres Providers","Passerelle de votre fournisseur"},
  {"Ej: 8.8.8.8","E.g.: 8.8.8.8","Ex.: 8.8.8.8","Z. B.: 8.8.8.8","Ex. : 8.8.8.8"},
  {"Configuracion de la LAN","LAN configuration","Configuracao da LAN","LAN-Konfiguration","Configuration du LAN"},
  {"Red local en la placa %s. Los equipos recibiran IP por DHCP.","Local network on card %s. Devices will get IPs via DHCP.","Rede local na placa %s. Os equipamentos receberao IP por DHCP.","Lokales Netzwerk an Karte %s. Geraete erhalten ihre IP per DHCP.","Reseau local sur la carte %s. Les equipements recevront une IP DHCP."},
  {"IP del equipo (LAN)","Device IP (LAN)","IP do equip. (LAN)","Geraete-IP (LAN)","IP equipement (LAN)"},
  {"Direccion del router en tu red local. Ej: 192.168.1.1","Router address on your local network. E.g.: 192.168.1.1","Endereco do roteador na sua rede local. Ex.: 192.168.1.1","Router-Adresse in Ihrem lokalen Netzwerk. Z. B.: 192.168.1.1","Adresse du routeur sur votre reseau local. Ex. : 192.168.1.1"},
  {"Nombre del equipo","Device name","Nome do equipamento","Geraetename","Nom de l'equipement"},
  {"Es el nombre con el que se identifica este equipo en la red.","The name that identifies this device on the network.","O nome que identifica este equipamento na rede.","Der Name, mit dem dieses Geraet im Netzwerk erkannt wird.","Le nom qui identifie cet equipement sur le reseau."},
  {"Letras, numeros y guion. Ej: coltanos, firewall-sucursal1","Letters, numbers and hyphen. E.g.: coltanos, firewall-branch1","Letras, numeros e hifen. Ex.: coltanos, firewall-filial1","Buchstaben, Zahlen, Bindestrich. Z. B.: coltanos, firewall-1","Lettres, chiffres et tiret. Ex. : coltanos, pare-feu-agence1"},
  {"Resumen de la instalacion","Installation summary","Resumo da instalacao","Installationsuebersicht","Resume de l'installation"},
  {"Revisa los datos antes de instalar.","Review the details before installing.","Revise os dados antes de instalar.","Pruefen Sie die Angaben vor der Installation.","Verifiez les informations avant d'installer."},
  {"Equipo:     %s","Device:     %s","Equipamento: %s","Geraet:      %s","Equipement : %s"},
  {"Disco:      /dev/%s  (%s)","Disk:        /dev/%s  (%s)","Disco:       /dev/%s  (%s)","Datentraeger: /dev/%s  (%s)","Disque :     /dev/%s  (%s)"},
  {"WAN:        %s  -  DHCP","WAN:        %s  -  DHCP","WAN:        %s  -  DHCP","WAN:        %s  -  DHCP","WAN :       %s  -  DHCP"},
  {"SE BORRARA POR COMPLETO /dev/%s. No hay vuelta atras.","/dev/%s WILL BE ERASED COMPLETELY. There is no going back.","/dev/%s SERA APAGADO POR COMPLETO. Nao ha volta.","/dev/%s WIRD VOLLSTAENDIG GELOESCHT. Es gibt kein Zurueck.","/dev/%s SERA ENTIEREMENT EFFACE. Pas de retour en arriere."},
  {"S: instalar ahora   Esc: volver y cambiar algo","S: install now   Esc: go back and change something","S: instalar agora   Esc: voltar e alterar algo","S: jetzt installieren   Esc: zurueck und aendern","S : installer maintenant   Echap : retour pour modifier"},
  {"Instalando Coltan OS","Installing Coltan OS","Instalando o Coltan OS","Coltan OS wird installiert","Installation de Coltan OS"},
  {"Particionando el disco (BIOS + UEFI)","Partitioning the disk (BIOS + UEFI)","Particionando o disco (BIOS + UEFI)","Datentraeger wird partitioniert (BIOS + UEFI)","Partitionnement du disque (BIOS + UEFI)"},
  {"Creando el pool ZFS","Creating the ZFS pool","Criando o pool ZFS","ZFS-Pool wird erstellt","Creation du pool ZFS"},
  {"Instalando FreeBSD base","Installing FreeBSD base","Instalando o FreeBSD base","FreeBSD-Basissystem wird installiert","Installation de FreeBSD de base"},
  {"Instalando el kernel","Installing the kernel","Instalando o kernel","Kernel wird installiert","Installation du noyau"},
  {"Configurando el sistema","Configuring the system","Configurando o sistema","System wird konfiguriert","Configuration du systeme"},
  {"Instalando software (tarda varios minutos)","Installing software (takes several minutes)","Instalando software (demora alguns minutos)","Software wird installiert (dauert einige Minuten)","Installation des logiciels (plusieurs minutes)"},
  {"Configurando el estado inicial","Setting the initial state","Configurando o estado inicial","Ausgangszustand wird eingerichtet","Configuration de l'etat initial"},
  {"Arranque automatico del panel","Automatic panel startup","Inicializacao automatica do painel","Automatischer Start des Panels","Demarrage automatique du panneau"},
  {"Verificacion final","Final verification","Verificacao final","Abschliessende Pruefung","Verification finale"},
  {"No apagues el equipo   |   Tiempo transcurrido: %02d:%02d","Do not turn off the machine   |   Elapsed time: %02d:%02d","Nao desligue o equipamento   |   Tempo decorrido: %02d:%02d","Geraet nicht ausschalten   |   Verstrichene Zeit: %02d:%02d","N'eteignez pas l'equipement   |   Temps ecoule : %02d:%02d"},
  {"COLTAN OS INSTALADO CORRECTAMENTE","COLTAN OS INSTALLED SUCCESSFULLY","COLTAN OS INSTALADO COM SUCESSO","COLTAN OS ERFOLGREICH INSTALLIERT","COLTAN OS INSTALLE AVEC SUCCES"},
  {"Equipo:         %s","Device:         %s","Equipamento:    %s","Geraet:         %s","Equipement :    %s"},
  {"Panel web:      http://%s:3000","Web panel:      http://%s:3000","Painel web:     http://%s:3000","Web-Panel:      http://%s:3000","Panneau web :   http://%s:3000"},
  {"Panel usuario:  admin        clave: Coltan","Panel user:    admin        password: Coltan","Usuario painel: admin       senha: Coltan","Panel-Benutzer: admin       Kennwort: Coltan","Util. panneau :  admin       mot de passe : Coltan"},
  {"Consola/root:   root         clave: Coltan","Console/root:   root         password: Coltan","Console/root:   root         senha: Coltan","Konsole/root:    root         Kennwort: Coltan","Console/root :   root         mot de passe : Coltan"},
  {"El panel te va a pedir cambiar la clave en el primer ingreso.","The panel will ask you to change the password on first login.","O painel vai pedir para trocar a senha no primeiro acesso.","Das Panel verlangt beim ersten Login einen Kennwortwechsel.","Le panneau demandera de changer le mot de passe a la 1re connexion."},
  {"Cambia tambien la clave de root con el comando: passwd","Also change the root password with the command: passwd","Troque tambem a senha do root com o comando: passwd","Aendern Sie auch das Root-Kennwort mit dem Befehl: passwd","Changez aussi le mot de passe root avec la commande : passwd"},
  {"SSH como root viene desactivado: activalo en Settings -> Security.","SSH as root is disabled: enable it in Settings -> Security.","O SSH como root vem desativado: ative em Settings -> Security.","SSH als root ist deaktiviert: Settings -> Security aktivieren.","SSH root est desactive : activez-le dans Settings -> Security."},
  {"Retira el medio de instalacion y presiona Enter para reiniciar","Remove the installation media and press Enter to reboot","Retire a midia de instalacao e pressione Enter para reiniciar","Installationsmedium entfernen und Enter zum Neustart druecken","Retirez le support d'installation et Entree pour redemarrer"},
  {"DISCO NO DISPONIBLE","DISK NOT AVAILABLE","DISCO INDISPONIVEL","DATENTRAEGER NICHT VERFUEGBAR","DISQUE NON DISPONIBLE"},
  {"Elegi otro disco.","Choose another disk.","Escolha outro disco.","Waehlen Sie einen anderen Datentraeger.","Choisissez un autre disque."},
  {"%s no se puede usar (%s).","%s cannot be used (%s).","%s nao pode ser usado (%s).","%s kann nicht verwendet werden (%s).","%s ne peut pas etre utilise (%s)."},
  {"No se encontro ningun disco.","No disk was found.","Nenhum disco foi encontrado.","Es wurde kein Datentraeger gefunden.","Aucun disque n'a ete trouve."},
  {"en uso","in use","em uso","in Gebrauch","utilise"},
  {"muy chico","too small","muito pequeno","zu klein","trop petit"},
  {"sin cable","no cable","sem cabo","kein Kabel","pas de cable"},
  {"(sin descripcion)","(no description)","(sem descricao)","(keine Beschreibung)","(sans description)"},
  {"Escribi un nombre para el equipo.","Enter a name for the device.","Digite um nome para o equipamento.","Geben Sie einen Namen fuer das Geraet ein.","Saisissez un nom pour l'equipement."},
  {"Solo letras, numeros y guion (no al inicio ni al final).","Only letters, numbers and hyphen (not at start or end).","Somente letras, numeros e hifen (nao no inicio nem no fim).","Nur Buchstaben, Zahlen, Bindestrich (nicht am Anfang/Ende).","Uniquement lettres, chiffres et tiret (pas au debut ni a la fin)."},
  {"La IP no es valida (ej: 192.168.1.1).","The IP is not valid (e.g.: 192.168.1.1).","O IP nao e valido (ex.: 192.168.1.1).","Die IP ist ungueltig (z. B.: 192.168.1.1).","L'IP n'est pas valide (ex. : 192.168.1.1)."},
  {"Mascara invalida (ej: 255.255.255.0 o /24).","Invalid mask (e.g.: 255.255.255.0 or /24).","Mascara invalida (ex.: 255.255.255.0 ou /24).","Ungueltige Maske (z. B.: 255.255.255.0 oder /24).","Masque invalide (ex. : 255.255.255.0 ou /24)."},
  {"Esa IP es la direccion de red o de broadcast.","That IP is the network or broadcast address.","Esse IP e o endereco de rede ou de broadcast.","Diese IP ist die Netz- oder Broadcast-Adresse.","Cette IP est l'adresse de reseau ou de diffusion."},
  {"Esa IP no se puede usar en una red local.","That IP cannot be used on a local network.","Esse IP nao pode ser usado em uma rede local.","Diese IP kann in einem lokalen Netzwerk nicht verwendet werden.","Cette IP ne peut pas etre utilisee sur un reseau local."},
  {"La red LAN coincide con la de la WAN. Usa otra.","The LAN network overlaps with the WAN. Use another one.","A rede LAN coincide com a da WAN. Use outra.","Das LAN-Netz ueberlappt mit dem WAN. Bitte ein anderes waehlen.","Le reseau LAN chevauche celui du WAN. Utilisez-en un autre."},
  {"La IP de la WAN no es valida.","The WAN IP is not valid.","O IP da WAN nao e valido.","Die WAN-IP ist ungueltig.","L'IP du WAN n'est pas valide."},
  {"El gateway no es valido.","The gateway is not valid.","O gateway nao e valido.","Das Gateway ist ungueltig.","La passerelle n'est pas valide."},
  {"El gateway no esta en la misma red que la IP.","The gateway is not on the same network as the IP.","O gateway nao esta na mesma rede que o IP.","Das Gateway liegt nicht im selben Netz wie die IP.","La passerelle n'est pas sur le meme reseau que l'IP."},
  {"El gateway no puede ser la misma IP.","The gateway cannot be the same IP.","O gateway nao pode ser o mesmo IP.","Das Gateway darf nicht dieselbe IP sein.","La passerelle ne peut pas etre la meme IP."},
  {"El DNS principal no es valido.","The primary DNS is not valid.","O DNS primario nao e valido.","Der primaere DNS ist ungueltig.","Le DNS principal n'est pas valide."},
  {"El DNS secundario no es valido (o dejalo vacio).","The secondary DNS is not valid (or leave it empty).","O DNS secundario nao e valido (ou deixe vazio).","Der sekundaere DNS ist ungueltig (oder leer lassen).","Le DNS secondaire n'est pas valide (ou laissez vide)."},
  {"Instalador","Installer","Instalador","Installer","Installateur"},
  {"enlazada","linked","enlazada","verbunden","liee"},
};
static const char *T(const char *s) {
  if (!s || LANGCOL == 0) return s;
  for (size_t i = 0; i < sizeof(TRTAB)/sizeof(TRTAB[0]); i++)
    if (strcmp(TRTAB[i][0], s) == 0) return TRTAB[i][LANGCOL];
  return s;
}
/* <<< i18n <<< */

static void draw_box(int y, int x, int h, int w) {
    for (int r = 1; r < h - 1; r++) mvhline(y + r, x + 1, ' ', w - 2);
    attron(COLOR_PAIR(C_BORDER));
    mvhline(y,         x + 1, ACS_HLINE, w - 2);
    mvhline(y + h - 1, x + 1, ACS_HLINE, w - 2);
    mvvline(y + 1,     x,     ACS_VLINE, h - 2);
    mvvline(y + 1,     x + w - 1, ACS_VLINE, h - 2);
    mvaddch(y,         x,         ACS_ULCORNER);
    mvaddch(y,         x + w - 1, ACS_URCORNER);
    mvaddch(y + h - 1, x,         ACS_LLCORNER);
    mvaddch(y + h - 1, x + w - 1, ACS_LRCORNER);
    attroff(COLOR_PAIR(C_BORDER));
}

static void center_text(int y, const char *text, int pair, int bold) {
    int x = (SCRW - (int)strlen(text)) / 2;
    if (x < 0) x = 0;
    attron(COLOR_PAIR(pair) | (bold ? A_BOLD : 0));
    mvprintw(y, x, "%s", T(text));
    attroff(COLOR_PAIR(pair) | A_BOLD);
}

static void put(int y, int x, int pair, int bold, const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), T(fmt), ap);
    va_end(ap);
    attron(COLOR_PAIR(pair) | (bold ? A_BOLD : 0));
    mvprintw(y, x, "%s", buf);
    attroff(COLOR_PAIR(pair) | A_BOLD);
}

static int box_x(void) { int x = (SCRW - BOX_W) / 2; return x < 0 ? 0 : x; }
static int box_y(void) { return 9; }
static int box_h(void) { int h = SCRH - 11; if (h > 16) h = 16; return h < 10 ? 10 : h; }

static void footer(const char *txt) {
    move(SCRH - 1, 0);
    clrtoeol();
    center_text(SCRH - 1, T(txt), C_INFO, 0);
}

static void draw_header(void) {
    getmaxyx(stdscr, SCRH, SCRW);
    erase();
    center_text(0, " ######   #####  ##     ######   #####  ##  ##     #####    ###### ", C_TITLE, 1);
    center_text(1, " ##      ##   ## ##        ##   ##   ## ### ##    ##   ##  ##      ", C_TITLE, 1);
    center_text(2, " ##      ##   ## ##        ##   ####### ## ###    ##   ##   #####  ", C_TITLE, 1);
    center_text(3, " ##      ##   ## ##        ##   ##   ## ##  ##    ##   ##       ## ", C_TITLE, 1);
    center_text(4, " ######   #####  ######    ##   ##   ## ##  ##     #####   ######  ", C_TITLE, 1);
    char sub[160];
    snprintf(sub, sizeof(sub), "Network Security OS - %s v%s", T("Instalador"), VERSION);
    center_text(6, sub, C_INFO, 1);
    snprintf(sub, sizeof(sub), "by %s | %s | %s", AUTHOR, EMAIL, WEBSITE);
    center_text(7, sub, C_MENU, 0);
    attron(COLOR_PAIR(C_BORDER));
    mvhline(8, 0, ACS_HLINE, SCRW);
    attroff(COLOR_PAIR(C_BORDER));
}

/* Caja generica con titulo y subtitulo; devuelve la fila donde empieza el contenido */
static int draw_panel(int stage, int total, const char *title, const char *subtitle) {
    int x = box_x(), y = box_y(), h = box_h();
    draw_box(y, x, h, BOX_W);
    if (stage > 0) {
        char st[32];
        snprintf(st, sizeof(st), T("Paso %d de %d"), stage, total);
        put(y, x + BOX_W - (int)strlen(st) - 3, C_INFO, 0, " %s ", st);
    }
    put(y + 1, x + 3, C_TITLE, 1, "%s", T(title));
    if (subtitle && *subtitle) put(y + 2, x + 3, C_DIM, 0, "%s", T(subtitle));
    return y + 4;
}

static int modal(const char *title, int color, const char *l1, const char *l2, const char *l3, const char *hint, const char *keys) {
    int w = 66, h = 9;
    int x = (SCRW - w) / 2, y = (SCRH - h) / 2;
    if (x < 0) x = 0;
    draw_box(y, x, h, w);
    put(y + 1, x + 3, color, 1, "%s", T(title));
    if (l1) put(y + 3, x + 3, C_MENU, 0, "%.58s", T(l1));
    if (l2) put(y + 4, x + 3, C_MENU, 0, "%.58s", T(l2));
    if (l3) put(y + 5, x + 3, C_MENU, 0, "%.58s", T(l3));
    put(y + 7, x + 3, C_INFO, 0, "%s", T(hint));
    refresh();
    while (1) {
        int ch = getch();
        if (!keys) return ch;
        if (ch == 27) return 27;
        if (strchr(keys, ch) || (ch < 256 && ch > 0 && strchr(keys, tolower(ch)))) return tolower(ch);
    }
}

static void show_error(const char *msg) {
    char l3[128] = "";
    FILE *fp = popen("tail -n 1 " LOGFILE " 2>/dev/null", "r");
    if (fp) {
        if (fgets(l3, sizeof(l3), fp)) l3[strcspn(l3, "\n")] = '\0';
        pclose(fp);
    }
    char l2[160];
    snprintf(l2, sizeof(l2), "%s%s", T("Detalle en el log: "), LOGFILE);
    modal("ERROR", C_ERR, msg, l2, l3, "Presiona una tecla para salir...", NULL);
}

static void fatal(const char *msg) {
    log_msg("FATAL: %s", msg);
    show_error(msg);
    endwin();
    if (logfp) fclose(logfp);
    exit(1);
}

/* ------------------------------------------------------------------ */
/* Ejecucion de comandos                                               */
/* ------------------------------------------------------------------ */

static int run_cmd(const char *fmt, ...) {
    char cmd[8192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);
    log_msg("CMD: %s", cmd);
    if (DRY) { log_msg("RET: 0 (dry-run)"); return 0; }
    char full[8400];
    snprintf(full, sizeof(full), "( %s ) >> " LOGFILE " 2>&1", cmd);
    int ret = system(full);
    log_msg("RET: %d", ret);
    return ret;
}

static void run_check(const char *errmsg, const char *fmt, ...) {
    char cmd[8192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof(cmd), fmt, ap);
    va_end(ap);
    if (run_cmd("%s", cmd) != 0) fatal(errmsg);
}

static FILE *fo(const char *suffix) {
    FILE *f = fopen(P(suffix), "w");
    if (!f) {
        char m[300];
        snprintf(m, sizeof(m), "No se pudo crear %s", P(suffix));
        fatal(m);
    }
    return f;
}

/* ------------------------------------------------------------------ */
/* Deteccion de discos y placas de red                                 */
/* ------------------------------------------------------------------ */

typedef struct {
    char name[32];
    char descr[64];
    long long bytes;
    int usable;   /* 1 = se puede elegir */
    char label[96];
    char note[24];
} Disk;

typedef struct {
    char name[32];
    char mac[24];
    char link[16];
    char desc[56];
    char label[96];
} Nic;

static int disk_in_use(const char *name) {
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "mount 2>/dev/null | grep -c '^/dev/%s'", name);
    FILE *fp = popen(cmd, "r");
    int n = 0;
    if (fp) { if (fscanf(fp, "%d", &n) != 1) n = 0; pclose(fp); }
    return n > 0;
}

static int get_disks(Disk *d, int max) {
    int n = 0;
    if (DRY) {
        snprintf(d[0].name, 32, "ada0"); snprintf(d[0].descr, 64, "Samsung SSD 860 EVO 500GB"); d[0].bytes = 500107862016LL;
        snprintf(d[1].name, 32, "da0");  snprintf(d[1].descr, 64, "Kingston DataTraveler 8GB");  d[1].bytes = 8000000000LL;
        snprintf(d[2].name, 32, "nvd0"); snprintf(d[2].descr, 64, "WD Blue SN570 250GB");        d[2].bytes = 250059350016LL;
        n = 3;
    } else {
        FILE *fp = popen("geom disk list 2>/dev/null", "r");
        if (!fp) return 0;
        char line[256];
        int cur = -1;
        while (fgets(line, sizeof(line), fp)) {
            char *p;
            if (strncmp(line, "Geom name:", 10) == 0) {
                if (cur + 1 >= max) break;
                cur++;
                memset(&d[cur], 0, sizeof(Disk));
                sscanf(line + 10, "%31s", d[cur].name);
            } else if (cur >= 0 && (p = strstr(line, "Mediasize:"))) {
                d[cur].bytes = strtoll(p + 10, NULL, 10);
            } else if (cur >= 0 && (p = strstr(line, "descr:"))) {
                snprintf(d[cur].descr, sizeof(d[cur].descr), "%s", p + 6);
                trim(d[cur].descr);
            }
        }
        pclose(fp);
        n = cur + 1;
    }
    /* filtrar: sin CD/md, y marcar los que estan en uso o son muy chicos */
    int out = 0;
    for (int i = 0; i < n; i++) {
        if (strncmp(d[i].name, "cd", 2) == 0 || strncmp(d[i].name, "md", 2) == 0) continue;
        Disk t = d[i];
        t.usable = 1;
        t.note[0] = '\0';
        if (!DRY && disk_in_use(t.name)) { t.usable = 0; snprintf(t.note, sizeof(t.note), "%s", T("en uso")); }
        else if (t.bytes < (long long)MIN_DISK_GIB * 1073741824LL) { t.usable = 0; snprintf(t.note, sizeof(t.note), "%s", T("muy chico")); }
        long long gb = (t.bytes + 536870912LL) / 1073741824LL;
        snprintf(t.label, sizeof(t.label), "%-7s %5lld GB  %-30.30s %s", t.name, gb,
                 t.descr[0] ? t.descr : T("(sin descripcion)"), t.note[0] ? t.note : "");
        d[out++] = t;
    }
    return out;
}

static int nic_is_pseudo(const char *n) {
    static const char *skip[] = { "lo", "pflog", "pfsync", "enc", "bridge", "tap", "tun", "epair",
                                  "vlan", "gif", "gre", "wg", "ipfw", "lagg", "stf", "ng", "plip",
                                  "wlan", "vm-", "ovpn", "iwn", "iwm", "iwx", "iwlwifi", "ath", "rtwn", "rtw", "urtwn",
                                  "bwn", "wpi", "ral", "rum", "zyd", "otus", "mwl", "malo", NULL };
    for (int i = 0; skip[i]; i++)
        if (strncmp(n, skip[i], strlen(skip[i])) == 0) return 1;
    return 0;
}

static int get_nics(Nic *nics, int max) {
    int n = 0;
    if (DRY) {
        const char *cnt = getenv("COLTAN_NICS");
        int want = cnt ? atoi(cnt) : 3;
        const char *nm[] = { "em0", "em1", "igc0" };
        const char *mac[] = { "52:54:00:12:34:56", "52:54:00:12:34:57", "a8:a1:59:0c:11:2e" };
        const char *lk[] = { T("enlazada"), T("sin cable"), T("enlazada") };
        const char *ds[] = { "Intel(R) PRO/1000 Network Connection", "Intel(R) PRO/1000 Network Connection", "Intel(R) Ethernet Controller I225-V" };
        for (int i = 0; i < 3 && i < want; i++) {
            memset(&nics[n], 0, sizeof(Nic));
            snprintf(nics[n].name, 32, "%s", nm[i]);
            snprintf(nics[n].mac, 24, "%s", mac[i]);
            snprintf(nics[n].link, 16, "%s", lk[i]);
            snprintf(nics[n].desc, 56, "%s", ds[i]);
            n++;
        }
    } else {
        FILE *fp = popen("ifconfig -l 2>/dev/null", "r");
        if (!fp) return 0;
        char all[1024] = "";
        if (!fgets(all, sizeof(all), fp)) all[0] = '\0';
        pclose(fp);
        char *save = NULL;
        for (char *tok = strtok_r(all, " \n", &save); tok && n < max; tok = strtok_r(NULL, " \n", &save)) {
            if (nic_is_pseudo(tok)) continue;
            char cmd[128], line[256];
            snprintf(cmd, sizeof(cmd), "ifconfig %s 2>/dev/null", tok);
            FILE *ip = popen(cmd, "r");
            if (!ip) continue;
            Nic t;
            memset(&t, 0, sizeof(t));
            snprintf(t.name, 32, "%s", tok);
            snprintf(t.link, 16, "?");
            int has_ether = 0;
            while (fgets(line, sizeof(line), ip)) {
                char *p;
                if ((p = strstr(line, "ether "))) { sscanf(p + 6, "%23s", t.mac); has_ether = 1; }
                else if ((p = strstr(line, "status:"))) {
                    p += 7; while (*p == ' ') p++;
                    if (strncmp(p, "active", 6) == 0) snprintf(t.link, 16, "%s", T("enlazada"));
                    else snprintf(t.link, 16, "%s", T("sin cable"));
                }
            }
            pclose(ip);
            if (!has_ether) continue;
            /* descripcion del driver: em0 -> dev.em.0.%desc */
            char drv[32] = "";
            int unit = 0, k = 0;
            while (tok[k] && !isdigit((unsigned char)tok[k]) && k < 30) { drv[k] = tok[k]; k++; }
            drv[k] = '\0';
            unit = atoi(tok + k);
            snprintf(cmd, sizeof(cmd), "sysctl -n dev.%s.%d.%%desc 2>/dev/null", drv, unit);
            FILE *sp = popen(cmd, "r");
            if (sp) {
                if (fgets(t.desc, sizeof(t.desc), sp)) trim(t.desc); else t.desc[0] = '\0';
                pclose(sp);
            }
            nics[n++] = t;
        }
    }
    for (int i = 0; i < n; i++)
        snprintf(nics[i].label, sizeof(nics[i].label), "%-7.15s %-17.17s %-10.10s %-.26s",
                 nics[i].name, nics[i].mac, nics[i].link, nics[i].desc);
    return n;
}

/* ------------------------------------------------------------------ */
/* Menu de seleccion (con scroll)                                      */
/* ------------------------------------------------------------------ */

/* Devuelve 1 si eligio, 0 si volvio atras (ESC) */
static int menu_select(int stage, int total, const char *title, const char *subtitle,
                       char labels[][96], int n, int *sel, const char *hint) {
    int x = box_x();
    int y0 = draw_panel(stage, total, title, subtitle);
    int visible = box_h() - 5;
    int cur = (*sel >= 0 && *sel < n) ? *sel : 0;
    int top = 0;
    footer(hint);
    while (1) {
        if (cur < top) top = cur;
        if (cur >= top + visible) top = cur - visible + 1;
        for (int i = 0; i < visible; i++) {
            int idx = top + i;
            mvhline(y0 + i, x + 2, ' ', BOX_W - 4);
            if (idx >= n) continue;
            if (idx == cur) {
                attron(A_REVERSE | COLOR_PAIR(C_OK));
                mvprintw(y0 + i, x + 2, " %-*.*s ", BOX_W - 8, BOX_W - 8, T(labels[idx]));
                attroff(A_REVERSE | COLOR_PAIR(C_OK));
            } else {
                attron(COLOR_PAIR(C_MENU));
                mvprintw(y0 + i, x + 2, " %-*.*s ", BOX_W - 8, BOX_W - 8, T(labels[idx]));
                attroff(COLOR_PAIR(C_MENU));
            }
        }
        if (top > 0)               put(y0,               x + BOX_W - 4, C_INFO, 1, "^");
        if (top + visible < n)     put(y0 + visible - 1, x + BOX_W - 4, C_INFO, 1, "v");
        refresh();
        int ch = getch();
        if (ch == KEY_UP && cur > 0) cur--;
        else if (ch == KEY_DOWN && cur < n - 1) cur++;
        else if (ch == KEY_HOME) cur = 0;
        else if (ch == KEY_END) cur = n - 1;
        else if (ch == KEY_PPAGE) { cur -= visible; if (cur < 0) cur = 0; }
        else if (ch == KEY_NPAGE) { cur += visible; if (cur > n - 1) cur = n - 1; }
        else if (ch == '\n' || ch == '\r' || ch == KEY_ENTER) { *sel = cur; return 1; }
        else if (ch == 27) return 0;
    }
}

/* ------------------------------------------------------------------ */
/* Formularios                                                         */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *label;
    char val[64];
    int maxlen;
    const char *hint;
} Field;

typedef int (*ValidateFn)(Field *f, int n, char *err, size_t errlen);

/* 1 = aceptado, 0 = volver (ESC) */
static int run_form(int stage, int total, const char *title, const char *subtitle,
                    Field *f, int n, ValidateFn validate) {
    int x = box_x();
    int y0 = draw_panel(stage, total, title, subtitle);
    int step = (n <= 4) ? 2 : 1;
    int cur = 0, fresh = 1;
    char err[160] = "";
    footer("Enter: siguiente   Tab/Flechas: moverse   Esc: volver");
    curs_set(1);
    while (1) {
        for (int i = 0; i < n; i++) {
            int row = y0 + i * step;
            mvhline(row, x + 2, ' ', BOX_W - 4);
            put(row, x + 3, C_MENU, 0, "%-20s", T(f[i].label));
            if (i == cur) attron(A_REVERSE | COLOR_PAIR(C_OK));
            else          attron(A_UNDERLINE | COLOR_PAIR(C_MENU));
            mvprintw(row, x + 25, "%-*s", f[i].maxlen + 1, f[i].val);
            if (i == cur) attroff(A_REVERSE | COLOR_PAIR(C_OK));
            else          attroff(A_UNDERLINE | COLOR_PAIR(C_MENU));
        }
        /* ayuda del campo actual y error */
        int hy = box_y() + box_h() - 3;
        mvhline(hy, x + 2, ' ', BOX_W - 4);
        mvhline(hy + 1, x + 2, ' ', BOX_W - 4);
        if (f[cur].hint) put(hy, x + 3, C_DIM, 0, "%.64s", T(f[cur].hint));
        if (err[0]) put(hy + 1, x + 3, C_ERR, 1, "%.64s", T(err));
        move(y0 + cur * step, x + 25 + (int)strlen(f[cur].val));
        refresh();

        int ch = getch();
        if (ch == 27) { curs_set(0); return 0; }
        else if (ch == KEY_UP || ch == KEY_BTAB) { if (cur > 0) { cur--; fresh = 1; } }
        else if (ch == KEY_DOWN || ch == '\t') { if (cur < n - 1) { cur++; fresh = 1; } }
        else if (ch == '\n' || ch == '\r' || ch == KEY_ENTER) {
            if (cur < n - 1) { cur++; fresh = 1; err[0] = '\0'; continue; }
            err[0] = '\0';
            for (int i = 0; i < n; i++) trim(f[i].val);
            int bad = validate ? validate(f, n, err, sizeof(err)) : -1;
            if (bad < 0) { curs_set(0); return 1; }
            cur = bad; fresh = 1;
        }
        else if (ch == KEY_BACKSPACE || ch == 127 || ch == 8) {
            size_t l = strlen(f[cur].val);
            if (l > 0) f[cur].val[l - 1] = '\0';
            fresh = 0; err[0] = '\0';
        }
        else if (ch >= 32 && ch < 127) {
            if (fresh) f[cur].val[0] = '\0';
            fresh = 0;
            size_t l = strlen(f[cur].val);
            if ((int)l < f[cur].maxlen) { f[cur].val[l] = (char)ch; f[cur].val[l + 1] = '\0'; }
            err[0] = '\0';
        }
    }
}

/* Validadores */

static int v_hostname(Field *f, int n, char *err, size_t el) {
    (void)n;
    if (!f[0].val[0]) { snprintf(err, el, "Escribi un nombre para el equipo."); return 0; }
    if (!valid_hostname(f[0].val)) { snprintf(err, el, "Solo letras, numeros y guion (no al inicio ni al final)."); return 0; }
    return -1;
}

static char g_wan_ip[64], g_wan_mask[64];   /* para detectar choques entre WAN y LAN */
static int  g_wan_static = 0;

static int v_lan(Field *f, int n, char *err, size_t el) {
    (void)n;
    uint32_t ip, mask;
    char m[64];
    if (!parse_ip(f[0].val, &ip)) { snprintf(err, el, "La IP no es valida (ej: 192.168.1.1)."); return 0; }
    if (!normalize_mask(f[1].val, m, sizeof(m), &mask)) { snprintf(err, el, "Mascara invalida (ej: 255.255.255.0 o /24)."); return 1; }
    uint32_t net = ip & mask, bc = net | ~mask;
    if (ip == net || ip == bc) { snprintf(err, el, "Esa IP es la direccion de red o de broadcast."); return 0; }
    if ((ip >> 24) == 127 || (ip >> 24) == 0 || (ip >> 24) >= 224) { snprintf(err, el, "Esa IP no se puede usar en una red local."); return 0; }
    if (g_wan_static) {
        uint32_t wip, wmask;
        if (parse_ip(g_wan_ip, &wip) && parse_ip(g_wan_mask, &wmask)) {
            if ((wip & wmask) == net || (ip & wmask) == (wip & wmask)) {
                snprintf(err, el, "La red LAN coincide con la de la WAN. Usa otra.");
                return 0;
            }
        }
    }
    snprintf(f[1].val, sizeof(f[1].val), "%s", m);
    return -1;
}

static int v_wan(Field *f, int n, char *err, size_t el) {
    (void)n;
    uint32_t ip, mask, gw, d;
    char m[64];
    if (!parse_ip(f[0].val, &ip)) { snprintf(err, el, "La IP de la WAN no es valida."); return 0; }
    if (!normalize_mask(f[1].val, m, sizeof(m), &mask)) { snprintf(err, el, "Mascara invalida (ej: 255.255.255.0 o /24)."); return 1; }
    if (!parse_ip(f[2].val, &gw)) { snprintf(err, el, "El gateway no es valido."); return 2; }
    if ((ip & mask) != (gw & mask)) { snprintf(err, el, "El gateway no esta en la misma red que la IP."); return 2; }
    if (gw == ip) { snprintf(err, el, "El gateway no puede ser la misma IP."); return 2; }
    if (!parse_ip(f[3].val, &d)) { snprintf(err, el, "El DNS principal no es valido."); return 3; }
    if (f[4].val[0] && !parse_ip(f[4].val, &d)) { snprintf(err, el, "El DNS secundario no es valido (o dejalo vacio)."); return 4; }
    snprintf(f[1].val, sizeof(f[1].val), "%s", m);
    return -1;
}

/* ------------------------------------------------------------------ */
/* Progreso de instalacion                                             */
/* ------------------------------------------------------------------ */

#define NSTEPS 10
static const char *STEP_NAMES[NSTEPS] = {
    "Particionando el disco (BIOS + UEFI)",
    "Creando el pool ZFS",
    "Instalando FreeBSD base",
    "Instalando el kernel",
    "Configurando el sistema",
    "Instalando software (tarda varios minutos)",
    "Instalando Coltan OS",
    "Configurando el estado inicial",
    "Arranque automatico del panel",
    "Verificacion final"
};
static int step_state[NSTEPS];   /* 0 pendiente, 1 en curso, 2 listo */
static time_t t_start;

static void draw_install(void) {
    int x = box_x(), y = box_y();
    int h = SCRH - 10;          /* recuadro mas alto: 10 pasos + barra */
    if (h < 14) h = 14;
    draw_header();
    draw_box(y, x, h, BOX_W);
    put(y + 1, x + 3, C_TITLE, 1, "Instalando Coltan OS");
    int y0 = y + 2;
    int done = 0;
    for (int i = 0; i < NSTEPS; i++) {
        int row = y0 + i;
        const char *mk; int col, bold = 0;
        if (step_state[i] == 2)      { mk = "[OK]"; col = C_OK; done++; }
        else if (step_state[i] == 1) { mk = "[ >]"; col = C_INFO; bold = 1; }
        else                         { mk = "[  ]"; col = C_DIM; }
        put(row, x + 3, col, bold, "%s", mk);
        put(row, x + 9, step_state[i] == 0 ? C_DIM : C_MENU, bold, "%-.58s", T(STEP_NAMES[i]));
    }
    int bar_w = BOX_W - 16;
    int filled = (bar_w * done) / NSTEPS;
    int by = y0 + NSTEPS;
    mvprintw(by, x + 3, "[");
    attron(COLOR_PAIR(C_OK));
    for (int i = 0; i < filled; i++) addch('=');
    attroff(COLOR_PAIR(C_OK));
    for (int i = filled; i < bar_w; i++) addch('-');
    printw("] %3d%%", (done * 100) / NSTEPS);
    int el = (int)(time(NULL) - t_start);
    char buf[96];
    snprintf(buf, sizeof(buf), "No apagues el equipo   |   Tiempo transcurrido: %02d:%02d", el / 60, el % 60);
    move(SCRH - 1, 0);
    clrtoeol();
    center_text(SCRH - 1, buf, C_INFO, 0);
    refresh();
}

static void step_begin(int i) { step_state[i] = 1; draw_install(); if (DRY) usleep(120000); }
static void step_end(int i)   { step_state[i] = 2; draw_install(); if (DRY) usleep(120000); }

/* ------------------------------------------------------------------ */
/* Programa principal                                                  */
/* ------------------------------------------------------------------ */

int main(void) {
    const char *e;
    if ((e = getenv("COLTAN_DRYRUN")) && *e == '1') DRY = 1;
    if ((e = getenv("COLTAN_BARE")) && *e == '1') BARE = 1;
    if (BARE) MNT[0] = '\0';                                    /* real bare-metal: escribe en "/" */
    if ((e = getenv("COLTAN_MNT")) && *e) snprintf(MNT, sizeof(MNT), "%s", e); /* override explicito (tests), pisa lo anterior */

    logfp = fopen(LOGFILE, "w");
    log_msg("=== Coltan OS Installer v" VERSION "%s%s ===", DRY ? " (DRY-RUN)" : "", BARE ? " (BARE)" : "");

    setenv("ESCDELAY", "25", 1);
    initscr();
    keypad(stdscr, TRUE);
    cbreak();
    noecho();
    curs_set(0);
    init_colors();
    getmaxyx(stdscr, SCRH, SCRW);

    if (SCRH < 24 || SCRW < 80) {
        endwin();
        fprintf(stderr, "La terminal es muy chica (%dx%d). Se necesita al menos 80x24.\n", SCRW, SCRH);
        return 1;
    }
    if (!DRY && geteuid() != 0) {
        endwin();
        fprintf(stderr, "El instalador debe ejecutarse como root.\n");
        return 1;
    }
    if (!DRY && !BARE && access("/install/base.txz", F_OK) != 0) {
        endwin();
        fprintf(stderr, "ERROR: No se encontro /install/base.txz\n");
        return 1;
    }

    /* Estado del asistente */
    Disk disks[MAX_DISKS];
    int ndisks = 0, disk_sel = 0;
    Nic nics[MAX_NICS];
    int nnics = 0, wan_sel = 0, lan_sel = 0;
    char hostname[64] = "coltanos";
    int wan_dhcp = 1;
    char wan_ip[64] = "", wan_mask[64] = "255.255.255.0", wan_gw[64] = "", wan_dns1[64] = "8.8.8.8", wan_dns2[64] = "1.1.1.1";
    char lan_ip[64] = "192.168.1.1", lan_mask[64] = "255.255.255.0";

    const int TOTAL = 7;
    int stage = 0;


    {
        char lb[5][96] = {"English", "Espanol", "Portugues (Brasil)", "Deutsch", "Francais"};
        const int colof[5] = {1, 0, 2, 3, 4};
        int ls = 0;
        draw_header();
        menu_select(0, 0, "Language / Idioma / Sprache / Langue", "Select the installer language (the panel will use it too)", lb, 5, &ls, "Arrows: choose   Enter: select");
        LANGCOL = colof[ls];
        log_msg("Idioma elegido: %s", LANGCODE[LANGCOL]);
    }

    ndisks = BARE ? 0 : get_disks(disks, MAX_DISKS);
    nnics  = get_nics(nics, MAX_NICS);
    log_msg("Discos detectados: %d, placas de red: %d", ndisks, nnics);

    while (stage < 8) {
        draw_header();

        if (stage == 0) {                       /* ---- Bienvenida ---- */
            int x = box_x();
            if (BARE) {
                int y0 = draw_panel(0, 0, "Bienvenido al instalador de Coltan OS", "Configuracion sobre un FreeBSD ya instalado");
                put(y0,     x + 3, C_MENU, 0, "Este asistente configura Coltan OS sobre el FreeBSD de este equipo.");
                put(y0 + 2, x + 3, C_MENU, 0, "No se toca el disco ni el particionado existente. Vas a necesitar:");
                put(y0 + 3, x + 5, C_MENU, 0, "- Dos placas de red: una para Internet (WAN) y otra para tu LAN");
                put(y0 + 4, x + 5, C_MENU, 0, "- Conexion a Internet en la WAN, para actualizar luego");
                put(y0 + 6, x + 3, C_INFO, 1, "Se van a sobrescribir: rc.conf, pf.conf, sshd_config y la config de red.");
                footer("Enter: continuar   Q: salir");
                refresh();
                int ch = getch();
                if (ch == 'q' || ch == 'Q') { endwin(); return 0; }
                if (ch == '\n' || ch == '\r' || ch == KEY_ENTER) stage = 2;
                continue;
            }
            int y0 = draw_panel(0, 0, "Bienvenido al instalador de Coltan OS", "Sistema operativo de red y seguridad basado en FreeBSD");
            put(y0,     x + 3, C_MENU, 0, "Este asistente instala Coltan OS en un disco de este equipo.");
            put(y0 + 2, x + 3, C_MENU, 0, "Vas a necesitar:");
            put(y0 + 3, x + 5, C_MENU, 0, "- Un disco de al menos %d GB (se borra por completo)", MIN_DISK_GIB);
            put(y0 + 4, x + 5, C_MENU, 0, "- Dos placas de red: una para Internet (WAN) y otra para tu LAN");
            put(y0 + 5, x + 5, C_MENU, 0, "- Conexion a Internet en la WAN, para actualizar luego");
            put(y0 + 7, x + 3, C_ERR, 1, "ATENCION: el disco que elijas se borrara por completo.");
            if (ndisks == 0) { modal("ERROR", C_ERR, "No se encontro ningun disco.", NULL, NULL, "Presiona una tecla para salir...", NULL); endwin(); return 1; }
            footer("Enter: continuar   Q: salir");
            refresh();
            int ch = getch();
            if (ch == 'q' || ch == 'Q') { endwin(); return 0; }
            if (ch == '\n' || ch == '\r' || ch == KEY_ENTER) stage = 1;
        }
        else if (stage == 1) {                  /* ---- Disco ---- */
            char labels[MAX_DISKS][96];
            for (int i = 0; i < ndisks; i++) snprintf(labels[i], 96, "%s", disks[i].label);
            if (!menu_select(1, TOTAL, "Disco de instalacion", "Elegi el disco donde se instalara. Se borrara todo su contenido.",
                             labels, ndisks, &disk_sel, "Flechas: elegir   Enter: seleccionar   Esc: volver")) { stage = 0; continue; }
            if (!disks[disk_sel].usable) {
                char m[96];
                snprintf(m, sizeof(m), "%s no se puede usar (%s).", disks[disk_sel].name, disks[disk_sel].note);
                modal("DISCO NO DISPONIBLE", C_ERR, m, "Elegi otro disco.", NULL, "Presiona una tecla...", NULL);
                continue;
            }
            stage = 2;
        }
        else if (stage == 2) {                  /* ---- Hostname ---- */
            Field f[1] = {{ "Nombre del equipo", "", 40, "Letras, numeros y guion. Ej: coltanos, firewall-sucursal1" }};
            snprintf(f[0].val, sizeof(f[0].val), "%s", hostname);
            if (!run_form(2, TOTAL, "Nombre del equipo", "Es el nombre con el que se identifica este equipo en la red.", f, 1, v_hostname)) { stage = BARE ? 0 : 1; continue; }
            snprintf(hostname, sizeof(hostname), "%s", f[0].val);
            stage = 3;
        }
        else if (stage == 3 || stage == 4) {    /* ---- Placas WAN / LAN ---- */
            if (nnics < 2) {
                char m[96];
                snprintf(m, sizeof(m), "Se detecto %d placa de red. Se necesitan al menos 2.", nnics);
                if (nnics != 1) snprintf(m, sizeof(m), "Se detectaron %d placas de red. Se necesitan al menos 2.", nnics);
                int k = modal("PLACAS DE RED INSUFICIENTES", C_ERR, m, "Coltan OS necesita una placa para WAN y otra para LAN.", "Agrega una placa y volve a iniciar el instalador.", "Esc: volver   Q: salir", "q");
                if (k == 'q') { endwin(); if (logfp) fclose(logfp); return 1; }
                stage = 2;
                continue;
            }
            char labels[MAX_NICS][96];
            int map[MAX_NICS], cnt = 0;
            for (int i = 0; i < nnics; i++) {
                if (stage == 4 && i == wan_sel) continue;
                snprintf(labels[cnt], 96, "%s", nics[i].label);
                map[cnt++] = i;
            }
            int sel = 0;
            if (stage == 4) { for (int i = 0; i < cnt; i++) if (map[i] == lan_sel) sel = i; }
            else sel = wan_sel < cnt ? wan_sel : 0;
            const char *ttl = stage == 3 ? "Placa de red WAN (Internet)" : "Placa de red LAN (tu red local)";
            const char *sub = stage == 3 ? "Conecta el cable de Internet: la placa con cable aparece 'enlazada'."
                                          : "La que se conecta a tus equipos (switch/PCs).";
            if (!menu_select(stage, TOTAL, ttl, sub, labels, cnt, &sel, "Flechas: elegir   Enter: seleccionar   Esc: volver")) { stage--; continue; }
            if (stage == 3) wan_sel = map[sel]; else lan_sel = map[sel];
            stage++;
        }
        else if (stage == 5) {                  /* ---- Configuracion WAN ---- */
            char labels[2][96] = {
                "Automatica (DHCP)  - recomendado, lo da tu proveedor o router",
                "IP estatica        - ingresas IP, mascara, gateway y DNS"
            };
            int sel = wan_dhcp ? 0 : 1;
            char sub[96];
            snprintf(sub, sizeof(sub), T("Como obtiene Internet la placa %s."), nics[wan_sel].name);
            if (!menu_select(5, TOTAL, "Configuracion de la WAN", sub, labels, 2, &sel, "Flechas: elegir   Enter: seleccionar   Esc: volver")) { stage = 4; continue; }
            if (sel == 0) { wan_dhcp = 1; g_wan_static = 0; stage = 6; continue; }
            Field f[5] = {
                { "IP de la WAN",       "", 15, "Direccion IP que te dio tu proveedor. Ej: 200.45.10.20" },
                { "Mascara",            "", 15, "Ej: 255.255.255.0 o /24" },
                { "Gateway",            "", 15, "Puerta de enlace de tu proveedor" },
                { "DNS principal",      "", 15, "Ej: 8.8.8.8" },
                { "DNS secundario",     "", 15, "Opcional" }
            };
            snprintf(f[0].val, 64, "%s", wan_ip);   snprintf(f[1].val, 64, "%s", wan_mask);
            snprintf(f[2].val, 64, "%s", wan_gw);   snprintf(f[3].val, 64, "%s", wan_dns1);
            snprintf(f[4].val, 64, "%s", wan_dns2);
            draw_header();
            if (!run_form(5, TOTAL, "WAN con IP estatica", "Datos de tu conexion a Internet.", f, 5, v_wan)) continue;
            snprintf(wan_ip, 64, "%s", f[0].val);  snprintf(wan_mask, 64, "%s", f[1].val);
            snprintf(wan_gw, 64, "%s", f[2].val);  snprintf(wan_dns1, 64, "%s", f[3].val);
            snprintf(wan_dns2, 64, "%s", f[4].val);
            wan_dhcp = 0; g_wan_static = 1;
            snprintf(g_wan_ip, 64, "%s", wan_ip); snprintf(g_wan_mask, 64, "%s", wan_mask);
            stage = 6;
        }
        else if (stage == 6) {                  /* ---- LAN ---- */
            Field f[2] = {
                { "IP del equipo (LAN)", "", 15, "Direccion del router en tu red local. Ej: 192.168.1.1" },
                { "Mascara de red",      "", 15, "Ej: 255.255.255.0 o /24" }
            };
            snprintf(f[0].val, 64, "%s", lan_ip);
            snprintf(f[1].val, 64, "%s", lan_mask);
            char sub[96];
            snprintf(sub, sizeof(sub), T("Red local en la placa %s. Los equipos recibiran IP por DHCP."), nics[lan_sel].name);
            if (!run_form(6, TOTAL, "Configuracion de la LAN", sub, f, 2, v_lan)) { stage = 5; continue; }
            snprintf(lan_ip, 64, "%s", f[0].val);
            snprintf(lan_mask, 64, "%s", f[1].val);
            stage = 7;
        }
        else if (stage == 7) {                  /* ---- Resumen ---- */
            int x = box_x();
            int y0 = draw_panel(7, TOTAL, "Resumen de la instalacion", "Revisa los datos antes de instalar.");
            int yy = y0;
            if (!BARE) { put(yy, x + 3, C_MENU, 0, "Disco:      /dev/%s  (%s)", disks[disk_sel].name, disks[disk_sel].descr); yy++; }
            put(yy, x + 3, C_MENU, 0, "Equipo:     %s", hostname); yy++;
            if (wan_dhcp)
                put(yy, x + 3, C_MENU, 0, "WAN:        %s  -  DHCP", nics[wan_sel].name);
            else
                put(yy, x + 3, C_MENU, 0, "WAN:        %s  -  %s / %s  gw %s", nics[wan_sel].name, wan_ip, wan_mask, wan_gw);
            yy++;
            put(yy, x + 3, C_MENU, 0, "LAN:        %s  -  %s / %s", nics[lan_sel].name, lan_ip, lan_mask);
            yy += 2;
            if (BARE)
                put(yy, x + 3, C_ERR, 1, "Se sobrescribiran rc.conf, pf.conf, sshd_config y la config de red.");
            else
                put(yy, x + 3, C_ERR, 1, "SE BORRARA POR COMPLETO /dev/%s. No hay vuelta atras.", disks[disk_sel].name);
            footer("S: instalar ahora   Esc: volver y cambiar algo");
            refresh();
            int ch = getch();
            if (ch == 's' || ch == 'S') stage = 8;
            else if (ch == 27) stage = 6;
        }
    }

    /* ================================================================ */
    /*  INSTALACION                                                      */
    /* ================================================================ */
    const char *disk = BARE ? "" : disks[disk_sel].name;
    const char *wan_if = nics[wan_sel].name;
    const char *lan_if = nics[lan_sel].name;
    long long disk_gib = BARE ? 0 : disks[disk_sel].bytes / 1073741824LL;
    const char *swap_sz = disk_gib < 32 ? "2g" : "4g";

    uint32_t lan_ip_n = 0, lan_mask_n = 0;
    parse_ip(lan_ip, &lan_ip_n);
    parse_ip(lan_mask, &lan_mask_n);
    uint32_t net_n = lan_ip_n & lan_mask_n, bc_n = net_n | ~lan_mask_n;
    int prefix = mask_prefix(lan_mask_n);
    char lan_net[32], lan_cidr[48], pool_start[32], pool_end[32];
    ip_to_str(net_n, lan_net, sizeof(lan_net));
    snprintf(lan_cidr, sizeof(lan_cidr), "%s/%d", lan_net, prefix);
    uint32_t ps = net_n + 2, pe = net_n + 99;
    if (pe > bc_n - 1) pe = bc_n - 1;
    if (lan_ip_n >= ps && lan_ip_n <= pe) ps = lan_ip_n + 1;
    if (ps > pe) { ps = net_n + 1 == lan_ip_n ? net_n + 2 : net_n + 1; pe = bc_n - 1; }
    ip_to_str(ps, pool_start, sizeof(pool_start));
    ip_to_str(pe, pool_end, sizeof(pool_end));

    t_start = time(NULL);
    memset(step_state, 0, sizeof(step_state));
    draw_install();
    FILE *f;

    if (!BARE) {
    /* 1: Particiones. Layout: p1 boot BIOS, p2 EFI, p3 swap, p4 ZFS */
    step_begin(0);
    /* Si el disco ya tenia una instalacion previa (tipico al reusar el mismo disco/USB en
       pruebas), el kernel puede tener una tabla GPT secundaria/backup valida al FINAL del
       disco aunque la primaria este rota o ya la hayamos borrado. gpart create se niega a
       crear una tabla nueva si detecta esa copia de respaldo. Por eso zereamos los dos
       extremos del disco, no solo el principio, antes de crear la tabla nueva. */
    long long disk_mb = disks[disk_sel].bytes / 1048576LL;
    long long tail_seek_mb = disk_mb - 4;
    if (tail_seek_mb < 0) tail_seek_mb = 0;
    /* Si se reintenta la instalacion sin reiniciar (despues de un error a mitad de camino),
       puede haber quedado un pool "zroot" de un intento anterior todavia importado en esta
       misma sesion viva. Si no lo cerramos, el "zpool create zroot" de mas abajo va a fallar
       por nombre duplicado aunque el disco ya este vacio. */
    run_cmd("zpool export -f zroot 2>/dev/null; true");
    run_cmd("gpart destroy -F /dev/%s 2>/dev/null; true", disk);
    run_cmd("dd if=/dev/zero of=/dev/%s bs=1m count=4 2>/dev/null; true", disk);
    run_cmd("dd if=/dev/zero of=/dev/%s bs=1m count=4 oseek=%lld 2>/dev/null; true", disk, tail_seek_mb);
    run_check("No se pudo crear la tabla de particiones", "gpart create -s gpt /dev/%s", disk);
    run_check("No se pudo crear la particion de arranque", "gpart add -t freebsd-boot -s 512k /dev/%s", disk);
    run_check("No se pudo crear la particion EFI", "gpart add -t efi -a 4k -s 260m /dev/%s", disk);
    run_check("No se pudo crear la particion swap", "gpart add -t freebsd-swap -a 1m -s %s /dev/%s", swap_sz, disk);
    run_check("No se pudo crear la particion ZFS", "gpart add -t freebsd-zfs -a 1m /dev/%s", disk);
    run_check("No se pudo instalar el bootcode BIOS", "gpart bootcode -b /boot/pmbr -p /boot/gptzfsboot -i 1 /dev/%s", disk);
    /* EFI: si falla no es fatal, el arranque BIOS sigue funcionando */
    run_cmd("newfs_msdos -F 32 -c 1 /dev/%sp2 && mkdir -p /tmp/efi && mount -t msdosfs /dev/%sp2 /tmp/efi && "
            "mkdir -p /tmp/efi/EFI/BOOT && cp /boot/loader.efi /tmp/efi/EFI/BOOT/BOOTX64.efi; umount /tmp/efi 2>/dev/null; true",
            disk, disk);
    step_end(0);

    /* 2: ZFS */
    step_begin(1);
    run_check("No se pudo crear el pool ZFS",
              "zpool create -f -o altroot=%s -o autoexpand=on -O compress=lz4 -O atime=off zroot /dev/%sp4", MNT, disk);
    run_check("zfs ROOT",     "zfs create -o mountpoint=none zroot/ROOT");
    run_check("zfs default",  "zfs create -o mountpoint=/ zroot/ROOT/default");
    run_check("zfs tmp",      "zfs create -o mountpoint=/tmp zroot/tmp");
    run_check("zfs usr",      "zfs create -o mountpoint=/usr -o canmount=off zroot/usr");
    run_check("zfs home",     "zfs create zroot/usr/home");
    run_check("zfs var",      "zfs create -o mountpoint=/var -o canmount=off zroot/var");
    run_check("zfs var/log",  "zfs create zroot/var/log");
    run_check("zfs var/tmp",  "zfs create zroot/var/tmp");
    run_check("bootfs",       "zpool set bootfs=zroot/ROOT/default zroot");
    step_end(1);

    /* 3: Base */
    step_begin(2);
    run_check("No se pudo instalar el sistema base", "tar -xpJf /install/base.txz -C %s", MNT);
    step_end(2);

    /* 4: Kernel */
    step_begin(3);
    run_check("No se pudo instalar el kernel", "tar -xpJf /install/kernel.txz -C %s", MNT);
    step_end(3);
    } else {
        /* Sin particionado: el FreeBSD ya esta instalado. Mostramos los 4 primeros pasos
           igual (UI consistente) pero sin ejecutar nada de disco/ZFS/base/kernel. */
        step_begin(0); step_end(0);
        step_begin(1); step_end(1);
        step_begin(2); step_end(2);
        step_begin(3); step_end(3);
    }

    /* 5: Configuracion del sistema */
    step_begin(4);
    if (!BARE) {
    f = fo("/etc/fstab");
    fprintf(f, "/dev/%sp3  none  swap  sw  0  0\n", disk);
    fclose(f);
    }

    f = fo("/etc/rc.conf");
    fprintf(f, "hostname=\"%s\"\n", hostname);
    fprintf(f, "zfs_enable=\"YES\"\n");
    fprintf(f, "gateway_enable=\"YES\"\n");
    if (wan_dhcp) {
        fprintf(f, "ifconfig_%s=\"DHCP\"\n", wan_if);
    } else {
        fprintf(f, "ifconfig_%s=\"inet %s netmask %s\"\n", wan_if, wan_ip, wan_mask);
        fprintf(f, "defaultrouter=\"%s\"\n", wan_gw);
    }
    fprintf(f, "ifconfig_%s=\"inet %s netmask %s\"\n", lan_if, lan_ip, lan_mask);
    fprintf(f, "sshd_enable=\"YES\"\n");
    fprintf(f, "pf_enable=\"YES\"\n");
    fprintf(f, "kea_enable=\"YES\"\n");
    fprintf(f, "unbound_enable=\"YES\"\n");
    fprintf(f, "ntpd_enable=\"YES\"\n");
    fprintf(f, "ntpd_sync_on_start=\"YES\"\n");
    fprintf(f, "suricata_enable=\"NO\"\n");
    fprintf(f, "samba_server_enable=\"NO\"\n");
    fprintf(f, "rc_local=\"/etc/rc.local\"\n");
    fclose(f);

    if (!BARE) {
    /* loader.conf es especifico del layout de disco/ZFS que acabamos de crear: en modo
       BARE el sistema ya tiene su propio arranque configurado, no se toca. */
    f = fo("/boot/loader.conf");
    fprintf(f, "zfs_load=\"YES\"\n");
    fprintf(f, "vfs.root.mountfrom=\"zfs:zroot/ROOT/default\"\n");
    fprintf(f, "autoboot_delay=\"3\"\n");
    fprintf(f, "kern.geom.label.disk_ident.enable=\"0\"\n");
    fprintf(f, "kern.geom.label.gptid.enable=\"0\"\n");
    fclose(f);
    }

    f = fo("/etc/ntp.conf");
    fprintf(f, "pool 0.freebsd.pool.ntp.org iburst\n");
    fprintf(f, "pool 1.freebsd.pool.ntp.org iburst\n");
    fprintf(f, "restrict default limited kod nomodify notrap noquery nopeer\n");
    fprintf(f, "restrict 127.0.0.1\n");
    fprintf(f, "driftfile /var/db/ntpd.drift\n");
    fclose(f);

    f = fo("/etc/hostname");
    fprintf(f, "%s\n", hostname);
    fclose(f);

    f = fo("/etc/resolv.conf");
    if (wan_dhcp) {
        fprintf(f, "nameserver 8.8.8.8\nnameserver 1.1.1.1\n");
    } else {
        fprintf(f, "nameserver %s\n", wan_dns1);
        if (wan_dns2[0]) fprintf(f, "nameserver %s\n", wan_dns2);
    }
    fclose(f);

    /* SSH: root remoto DESACTIVADO por defecto (se habilita desde Settings -> Security) */
    f = fo("/etc/ssh/sshd_config");
    fprintf(f, "Port 22\nPermitRootLogin no\nPasswordAuthentication yes\n");
    fprintf(f, "ChallengeResponseAuthentication no\nUsePAM yes\n");
    fprintf(f, "X11Forwarding no\nPrintMotd yes\n");
    fprintf(f, "Subsystem sftp /usr/libexec/sftp-server\n");
    fclose(f);

    f = fo("/etc/pf.conf");
    fprintf(f, "WAN=\"%s\"\nLAN=\"%s\"\nLAN_NET=\"%s\"\n", wan_if, lan_if, lan_cidr);
    fprintf(f, "set skip on lo\nnat on $WAN from $LAN_NET to any -> ($WAN)\npass all\n");
    fclose(f);

    f = fo("/etc/motd.template");
    fprintf(f, "\nColtan OS - Network Security OS\n");
    fprintf(f, "Panel web: http://%s:3000  (usuario: admin)\n\n", lan_ip);
    fclose(f);
    step_end(4);

    /* 6: Software */
    step_begin(5);
    /* En modo BARE los paquetes ya se instalaron con pkg(8) antes de correr el instalador
       (ver scripts/bootstrap.sh) — no hay /install/usr_local de donde copiar. */
    if (!BARE)
        run_check("No se pudo instalar el software", "tar -cf - -C /install/usr_local . | tar -xf - -C %s", P("/usr/local/"));
    step_end(5);

    /* 7: Coltan OS */
    step_begin(6);
    /* En modo BARE Coltan OS ya esta clonado en /opt/coltanos por bootstrap.sh. */
    if (!BARE) {
        run_check("No se pudo crear /opt/coltanos", "mkdir -p %s", P("/opt/coltanos"));
        run_check("No se pudo instalar Coltan OS", "tar -cf - -C /install/coltanos . | tar -xf - -C %s", P("/opt/coltanos/"));
    }
    run_cmd("mkdir -p %s && chmod 700 %s", P("/root/.ssh"), P("/root/.ssh"));
    run_cmd("touch %s && chmod 600 %s", P("/root/.ssh/authorized_keys"), P("/root/.ssh/authorized_keys"));
    step_end(6);

    /* 8: Estado inicial */
    step_begin(7);
    run_cmd("mkdir -p %s %s %s", P("/usr/local/etc/coltan"), P("/var/db/coltanos"), P("/var/log/suricata"));
    run_cmd("touch %s", P("/var/log/suricata/eve.json"));

    char langjson[64];
    snprintf(langjson, sizeof(langjson), "{\"lang\":\"%s\"}", LANGCODE[LANGCOL]);
    const char *json_files[][2] = {
        {"/usr/local/etc/coltan/language.json",          langjson},
        {"/usr/local/etc/coltan/vlans.json",             "[]"},
        {"/usr/local/etc/coltan/qos.json",               "[]"},
        {"/usr/local/etc/coltan/firewall-rules.json",    "[]"},
        {"/usr/local/etc/coltan/blocked-ips.json",       "[]"},
        {"/usr/local/etc/coltan/blocked-sites.json",     "[]"},
        {"/usr/local/etc/coltan/blocked-groups.json",    "[]"},
        {"/usr/local/etc/coltan/custom-categories.json", "[]"},
        {"/usr/local/etc/coltan/suricata.json",
            "{\"enabled\":false,\"autoBlock\":false,\"interfaces\":[],\"rules\":[]}"},
        {"/usr/local/etc/coltan/security.json",
            "{\"ssh\":{\"enabled\":true,\"port\":22},\"webui\":{\"port\":3000}}"},
        {"/usr/local/etc/coltan/settings.json",
            "{\"notifications\":{},\"webhook\":{}}"},
        {NULL, NULL}
    };
    for (int i = 0; json_files[i][0]; i++) {
        f = fo(json_files[i][0]);
        fprintf(f, "%s\n", json_files[i][1]);
        fclose(f);
    }

    f = fo("/usr/local/etc/coltan/interfaces.json");
    fprintf(f, "{\n  \"%s\": {\"role\": \"WAN\", \"description\": \"Internet\"},\n", wan_if);
    fprintf(f, "  \"%s\": {\"role\": \"LAN\", \"description\": \"LAN\"}\n}\n", lan_if);
    fclose(f);

    run_cmd("mkdir -p %s %s %s %s", P("/usr/local/etc/kea"), P("/var/db/kea"), P("/var/run/kea"), P("/var/log/kea"));
    f = fo("/usr/local/etc/kea/kea-dhcp4.conf");
    fprintf(f, "{\n  \"Dhcp4\": {\n");
    fprintf(f, "    \"interfaces-config\": {\"interfaces\": [\"%s\"]},\n", lan_if);
    fprintf(f, "    \"lease-database\": {\"type\": \"memfile\", \"persist\": true, \"name\": \"/var/db/kea/dhcp4.leases\"},\n");
    fprintf(f, "    \"subnet4\": [{\"id\": 1, \"subnet\": \"%s\",\n", lan_cidr);
    fprintf(f, "      \"pools\": [{\"pool\": \"%s-%s\"}],\n", pool_start, pool_end);
    fprintf(f, "      \"option-data\": [\n");
    fprintf(f, "        {\"name\": \"routers\", \"data\": \"%s\"},\n", lan_ip);
    fprintf(f, "        {\"name\": \"domain-name-servers\", \"data\": \"8.8.8.8, 1.1.1.1\"}\n");
    fprintf(f, "      ]\n    }]\n  }\n}\n");
    fclose(f);
    step_end(7);

    /* 9: Root + PM2 + rc.local. El usuario admin lo crea el panel en el primer arranque
          (admin / Coltan, y exige cambiar la clave en el primer ingreso). */
    step_begin(8);
    if (!BARE) {
        /* En modo BARE el equipo YA esta corriendo (no hay un $MNT a montar/chrootear:
           somos el propio sistema vivo). Tocar /dev o hacer chroot "" aca seria catastrofico. */
        run_cmd("umount %s 2>/dev/null; true", P("/dev")); /* por si quedo montado de un intento anterior */
        run_cmd("mount -t devfs devfs %s", P("/dev"));
        run_cmd("chroot %s /bin/sh -c \"echo Coltan | pw usermod root -h 0 && pwd_mkdb -p /etc/master.passwd\"", MNT);
    } else {
        run_cmd("echo Coltan | pw usermod root -h 0 && pwd_mkdb -p /etc/master.passwd");
    }
    /* PKI de OpenVPN propio de cada equipo (la imagen no trae claves) */
    run_cmd("rm -rf %s %s %s %s", P("/usr/local/etc/openvpn/easy-rsa/pki"), P("/usr/local/etc/coltan/users.json"),
            P("/usr/local/etc/coltan/cron-token.txt"), P("/usr/local/etc/wireguard/server_private.key"));
    if (!BARE) {
        run_cmd("chroot %s /bin/sh -c 'cd /usr/local/etc/openvpn/easy-rsa && export EASYRSA_BATCH=1 EASYRSA_REQ_CN=\"Coltan OS CA\" && "
                "easyrsa init-pki && easyrsa build-ca nopass && easyrsa build-server-full server nopass && "
                "mkdir -p pki && openvpn --genkey secret pki/ta.key 2>/dev/null || openvpn --genkey --secret pki/ta.key; "
                "easyrsa gen-crl && cp pki/crl.pem /usr/local/etc/openvpn/crl.pem'", MNT);
        run_cmd("cp /install/dh.pem %s", P("/usr/local/etc/openvpn/easy-rsa/pki/dh.pem"));
    } else {
        run_cmd("cd /usr/local/etc/openvpn/easy-rsa && export EASYRSA_BATCH=1 EASYRSA_REQ_CN='Coltan OS CA' && "
                "easyrsa init-pki && easyrsa build-ca nopass && easyrsa build-server-full server nopass && "
                "mkdir -p pki && (openvpn --genkey secret pki/ta.key 2>/dev/null || openvpn --genkey --secret pki/ta.key) && "
                "easyrsa gen-crl && cp pki/crl.pem /usr/local/etc/openvpn/crl.pem");
        /* No hay dh.pem pre-generado fuera de la imagen: se genera uno nuevo (tarda unos segundos) */
        run_cmd("openssl dhparam -out %s 2048", P("/usr/local/etc/openvpn/easy-rsa/pki/dh.pem"));
    }
    run_cmd("chmod 700 %s", P("/usr/local/etc/openvpn/easy-rsa/pki/private"));

    run_cmd("mkdir -p %s %s", P("/root/.pm2/logs"), P("/root/.pm2/pids"));
    f = fo("/root/.pm2/dump.pm2");
    fprintf(f, "[{\"name\":\"coltanos-backend\",\"namespace\":\"default\",");
    fprintf(f, "\"pm_exec_path\":\"/opt/coltanos/backend/src/server.js\",");
    fprintf(f, "\"pm_cwd\":\"/opt/coltanos/backend\",");
    fprintf(f, "\"exec_interpreter\":\"node\",\"exec_mode\":\"fork_mode\",");
    fprintf(f, "\"autorestart\":true,\"watch\":false,\"status\":\"online\",");
    fprintf(f, "\"pm_out_log_path\":\"/root/.pm2/logs/coltanos-backend-out.log\",");
    fprintf(f, "\"pm_err_log_path\":\"/root/.pm2/logs/coltanos-backend-error.log\",");
    fprintf(f, "\"pm_pid_path\":\"/root/.pm2/pids/coltanos-backend-0.pid\",");
    fprintf(f, "\"created_at\":1700000000000,\"version\":\"1.0.0\"}]\n");
    fclose(f);

    f = fo("/etc/rc.local");
    fprintf(f, "#!/bin/sh\n");
    fprintf(f, "export PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin\n");
    fprintf(f, "LOG=/var/log/rc.local.log\n");
    fprintf(f, "echo \"[$(date)] rc.local starting\" >> $LOG\n");
    fprintf(f, "pfctl -f /etc/pf.conf >> $LOG 2>&1 || true\n");
    fprintf(f, "sysctl net.inet.ip.forwarding=1 >> $LOG 2>&1\n");
    fprintf(f, "mkdir -p /var/run/kea && chmod 750 /var/run/kea >> $LOG 2>&1\n");
    fprintf(f, "service kea onestart >> $LOG 2>&1 || true\n");
    fprintf(f, "export HOME=/root\n");
    fprintf(f, "export PM2_HOME=/root/.pm2\n");
    fprintf(f, "/usr/local/lib/node_modules/pm2/bin/pm2 start /opt/coltanos/backend/src/server.js --name coltanos-backend >> $LOG 2>&1\n");
    fprintf(f, "/usr/local/lib/node_modules/pm2/bin/pm2 save >> $LOG 2>&1\n");
    fprintf(f, "# Inicializar git repo si no existe (primer boot)\n");
    fprintf(f, "if [ ! -d /opt/coltanos/.git ]; then\n");
    fprintf(f, "  git -C /opt/coltanos init -b main >> $LOG 2>&1\n");
    fprintf(f, "  git -C /opt/coltanos remote add origin " REPO_URL " >> $LOG 2>&1\n");
    fprintf(f, "  git -C /opt/coltanos config user.email 'install@coltanos.com' >> $LOG 2>&1\n");
    fprintf(f, "  git -C /opt/coltanos config user.name 'Coltan OS' >> $LOG 2>&1\n");
    fprintf(f, "  git -C /opt/coltanos config core.pager cat >> $LOG 2>&1\n");
    fprintf(f, "  git -C /opt/coltanos config pager.log false >> $LOG 2>&1\n");
    fprintf(f, "  git -C /opt/coltanos config pager.diff false >> $LOG 2>&1\n");
    fprintf(f, "  git -C /opt/coltanos config pager.show false >> $LOG 2>&1\n");
    fprintf(f, "  git -C /opt/coltanos add -A >> $LOG 2>&1\n");
    fprintf(f, "  git -C /opt/coltanos commit -m 'Coltan OS - instalacion inicial' >> $LOG 2>&1\n");
    fprintf(f, "fi\n");
    fprintf(f, "echo \"[$(date)] rc.local done\" >> $LOG\n");
    fclose(f);
    chmod(P("/etc/rc.local"), 0755);
    step_end(8);

    /* 10: Verificacion */
    step_begin(9);
    const char *check_paths[][2] = {
        {"/opt/coltanos/backend/src/server.js",   "server.js"},
        {"/usr/local/etc/coltan/interfaces.json", "interfaces.json"},
        {"/usr/local/etc/kea/kea-dhcp4.conf",     "kea-dhcp4.conf"},
        {"/etc/rc.local",                         "rc.local"},
        {"/etc/rc.conf",                          "rc.conf"},
        {"/etc/pf.conf",                          "pf.conf"},
        {"/root/.pm2/dump.pm2",                   "PM2 dump"},
        {NULL, NULL}
    };
    int all_ok = 1;
    char failed[256] = "";
    for (int i = 0; check_paths[i][0]; i++) {
        struct stat st;
        int ok = DRY ? (stat(P(check_paths[i][0]), &st) == 0) : (stat(P(check_paths[i][0]), &st) == 0 && st.st_size > 0);
        if (DRY && !ok && strcmp(check_paths[i][1], "server.js") == 0) ok = 1;
        if (!ok) {
            all_ok = 0;
            strncat(failed, check_paths[i][1], sizeof(failed) - strlen(failed) - 2);
            strncat(failed, " ", sizeof(failed) - strlen(failed) - 1);
            log_msg("VERIFY FAIL: %s", P(check_paths[i][0]));
        }
    }
    run_cmd("cp " LOGFILE " %s 2>/dev/null || true", P("/var/log/coltan-install.log"));
    if (!all_ok) {
        char m[300];
        snprintf(m, sizeof(m), "Faltan archivos: %.200s", failed);
        fatal(m);
    }
    if (!BARE) {
        run_cmd("umount %s 2>/dev/null || true", P("/dev"));
        run_cmd("zpool export zroot");
    }
    step_end(9);

    /* ================================================================ */
    /*  PANTALLA FINAL                                                   */
    /* ================================================================ */
    draw_header();
    int x = box_x();
    int y0 = draw_panel(0, 0, "COLTAN OS INSTALADO CORRECTAMENTE", "");
    attron(COLOR_PAIR(C_OK) | A_BOLD);
    mvprintw(box_y() + 1, x + 3, "COLTAN OS INSTALADO CORRECTAMENTE");
    attroff(COLOR_PAIR(C_OK) | A_BOLD);
    put(y0 - 1, x + 3, C_DIM, 0, "%-60s", " ");
    put(y0,     x + 3, C_MENU, 0, "Equipo:         %s", hostname);
    put(y0 + 1, x + 3, C_MENU, 0, "Panel web:      http://%s:3000", lan_ip);
    put(y0 + 2, x + 3, C_MENU, 0, "Panel usuario:  admin        clave: Coltan");
    put(y0 + 3, x + 3, C_MENU, 0, "Consola/root:   root         clave: Coltan");
    put(y0 + 5, x + 3, C_INFO, 1, "El panel te va a pedir cambiar la clave en el primer ingreso.");
    put(y0 + 6, x + 3, C_INFO, 0, "Cambia tambien la clave de root con el comando: passwd");
    put(y0 + 7, x + 3, C_DIM,  0, "SSH como root viene desactivado: activalo en Settings -> Security.");
    footer(BARE ? "Presiona Enter para reiniciar y aplicar la configuracion"
                : "Retira el medio de instalacion y presiona Enter para reiniciar");
    refresh();
    if (!DRY) {
        int ch;
        do { ch = getch(); } while (ch != '\n' && ch != '\r' && ch != KEY_ENTER);
    } else {
        getch();
    }
    endwin();
    if (logfp) fclose(logfp);
    if (!DRY) { int rr = system("/sbin/reboot"); (void)rr; }
    return 0;
}

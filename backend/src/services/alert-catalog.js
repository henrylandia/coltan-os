'use strict'
// Catalogo de alertas: cada codigo tiene severidad, categoria, enfriamiento (para no repetir lo mismo)
// y titulo/texto en los 5 idiomas [en, es, pt, de, fr]. Los {parametros} se reemplazan al mostrar.
const LANGS = ['en', 'es', 'pt', 'de', 'fr']

const CATEGORIES = {
  login_fail: { defaultExternal: true,  label: ['Failed logins', 'Logins fallidos', 'Logins com falha', 'Fehlgeschlagene Anmeldungen', 'Connexions échouées'] },
  login_ok:   { defaultExternal: false, label: ['Panel logins', 'Ingresos al panel', 'Acessos ao painel', 'Panel-Anmeldungen', 'Connexions au panneau'] },
  attack:     { defaultExternal: true,  label: ['Attacks blocked', 'Ataques bloqueados', 'Ataques bloqueados', 'Blockierte Angriffe', 'Attaques bloquées'] },
  wan:        { defaultExternal: true,  label: ['Internet links up/down', 'Caídas y recuperaciones de Internet', 'Quedas e recuperações da Internet', 'Internet-Ausfälle und -Wiederherstellung', 'Pannes et reprises d\'Internet'] },
  config:     { defaultExternal: false, label: ['Configuration changes', 'Cambios de configuración', 'Alterações de configuração', 'Konfigurationsänderungen', 'Modifications de configuration'] },
  cert:       { defaultExternal: true,  label: ['Certificate expiry', 'Vencimiento de certificados', 'Vencimento de certificados', 'Ablauf von Zertifikaten', 'Expiration des certificats'] },
  network:    { defaultExternal: true,  label: ['Network threats (duplicate IP, rogue DHCP)', 'Amenazas en la red (IP duplicada, DHCP falso)', 'Ameaças na rede (IP duplicado, DHCP falso)', 'Netzwerkbedrohungen (doppelte IP, falscher DHCP)', 'Menaces réseau (IP en double, faux DHCP)'] },
  system:     { defaultExternal: true,  label: ['System health', 'Salud del sistema', 'Saúde do sistema', 'Systemzustand', 'État du système'] }
}

const MIN = 60 * 1000
const CODES = {
  login_failed: { sev: 'warning', cat: 'login_fail', cooldown: 10 * MIN,
    t: ['Failed login', 'Login fallido', 'Login com falha', 'Fehlgeschlagene Anmeldung', 'Connexion échouée'],
    m: ['Failed panel login for user "{user}" from {ip}', 'Intento de ingreso fallido al panel con el usuario "{user}" desde {ip}', 'Tentativa de acesso falha ao painel com o usuário "{user}" a partir de {ip}', 'Fehlgeschlagene Panel-Anmeldung für Benutzer "{user}" von {ip}', 'Tentative de connexion échouée au panneau avec l\'utilisateur "{user}" depuis {ip}'] },
  login_locked: { sev: 'critical', cat: 'login_fail', cooldown: 5 * MIN,
    t: ['Login brute force blocked', 'Fuerza bruta de login bloqueada', 'Força bruta de login bloqueada', 'Login-Brute-Force blockiert', 'Force brute de connexion bloquée'],
    m: ['Too many failed logins for "{user}" from {ip}. Logins from there are paused for 5 minutes.', 'Demasiados logins fallidos de "{user}" desde {ip}. Se pausan los ingresos desde ahí por 5 minutos.', 'Muitos logins com falha de "{user}" a partir de {ip}. Os acessos de lá ficam pausados por 5 minutos.', 'Zu viele fehlgeschlagene Anmeldungen für "{user}" von {ip}. Anmeldungen von dort sind 5 Minuten pausiert.', 'Trop de connexions échouées pour "{user}" depuis {ip}. Les connexions depuis cette adresse sont suspendues 5 minutes.'] },
  login_ok: { sev: 'info', cat: 'login_ok', cooldown: 0,
    t: ['Panel login', 'Ingreso al panel', 'Acesso ao painel', 'Panel-Anmeldung', 'Connexion au panneau'],
    m: ['"{user}" logged in from {ip}', '"{user}" ingresó desde {ip}', '"{user}" acessou a partir de {ip}', '"{user}" hat sich von {ip} angemeldet', '"{user}" s\'est connecté depuis {ip}'] },
  attack_blocked: { sev: 'critical', cat: 'attack', cooldown: 60 * MIN,
    t: ['Attack blocked', 'Ataque bloqueado', 'Ataque bloqueado', 'Angriff blockiert', 'Attaque bloquée'],
    m: ['{ip} was blocked automatically: {reason}', '{ip} fue bloqueada automáticamente: {reason}', '{ip} foi bloqueado automaticamente: {reason}', '{ip} wurde automatisch blockiert: {reason}', '{ip} a été bloquée automatiquement : {reason}'] },
  wan_down: { sev: 'warning', cat: 'wan', cooldown: MIN,
    t: ['Internet link down', 'Se cayó un enlace de Internet', 'Um link de Internet caiu', 'Internetverbindung ausgefallen', 'Un lien Internet est tombé'],
    m: ['Link {iface} stopped responding.', 'El enlace {iface} dejó de responder.', 'O link {iface} parou de responder.', 'Verbindung {iface} antwortet nicht mehr.', 'Le lien {iface} ne répond plus.'] },
  wan_down_all: { sev: 'critical', cat: 'wan', cooldown: MIN,
    t: ['No Internet', 'Sin Internet', 'Sem Internet', 'Kein Internet', 'Plus d\'Internet'],
    m: ['All Internet links are down (last: {iface}).', 'Todos los enlaces de Internet están caídos (último: {iface}).', 'Todos os links de Internet estão fora do ar (último: {iface}).', 'Alle Internetverbindungen sind ausgefallen (zuletzt: {iface}).', 'Tous les liens Internet sont tombés (dernier : {iface}).'] },
  wan_up: { sev: 'info', cat: 'wan', cooldown: MIN,
    t: ['Internet link recovered', 'Se recuperó un enlace de Internet', 'Um link de Internet voltou', 'Internetverbindung wiederhergestellt', 'Un lien Internet est rétabli'],
    m: ['Link {iface} is working again.', 'El enlace {iface} volvió a funcionar.', 'O link {iface} voltou a funcionar.', 'Verbindung {iface} funktioniert wieder.', 'Le lien {iface} fonctionne à nouveau.'] },
  rollback_auto: { sev: 'warning', cat: 'config', cooldown: 0,
    t: ['Firewall change reverted', 'Cambio de firewall revertido', 'Alteração de firewall revertida', 'Firewall-Änderung zurückgesetzt', 'Modification du pare-feu annulée'],
    m: ['A firewall change cut access to the panel and the previous configuration was restored automatically.', 'Un cambio de firewall cortó el acceso al panel y se restauró automáticamente la configuración anterior.', 'Uma alteração de firewall cortou o acesso ao painel e a configuração anterior foi restaurada automaticamente.', 'Eine Firewall-Änderung hat den Zugriff auf das Panel unterbrochen; die vorherige Konfiguration wurde automatisch wiederhergestellt.', 'Une modification du pare-feu a coupé l\'accès au panneau et la configuration précédente a été restaurée automatiquement.'] },
  firewall_changed: { sev: 'info', cat: 'config', cooldown: 0,
    t: ['Firewall changed', 'Firewall modificado', 'Firewall alterado', 'Firewall geändert', 'Pare-feu modifié'],
    m: ['"{user}" changed the firewall from {ip}.', '"{user}" modificó el firewall desde {ip}.', '"{user}" alterou o firewall a partir de {ip}.', '"{user}" hat die Firewall von {ip} aus geändert.', '"{user}" a modifié le pare-feu depuis {ip}.'] },
  cert_expiring: { sev: 'warning', cat: 'cert', cooldown: 24 * 60 * MIN,
    t: ['HTTPS certificate expiring', 'Certificado HTTPS por vencer', 'Certificado HTTPS prestes a vencer', 'HTTPS-Zertifikat läuft bald ab', 'Certificat HTTPS bientôt expiré'],
    m: ['The panel certificate expires in {days} days.', 'El certificado del panel vence en {days} días.', 'O certificado do painel vence em {days} dias.', 'Das Zertifikat des Panels läuft in {days} Tagen ab.', 'Le certificat du panneau expire dans {days} jours.'] },
  system_boot: { sev: 'info', cat: 'system', cooldown: 0,
    t: ['Server started', 'Servidor iniciado', 'Servidor iniciado', 'Server gestartet', 'Serveur démarré'],
    m: ['Coltan OS {version} started after a power-on or reboot.', 'Coltan OS {version} arrancó después de un encendido o reinicio.', 'O Coltan OS {version} iniciou após ligar ou reiniciar.', 'Coltan OS {version} wurde nach Einschalten oder Neustart gestartet.', 'Coltan OS {version} a démarré après une mise sous tension ou un redémarrage.'] },
  panel_restarted: { sev: 'info', cat: 'config', cooldown: 0,
    t: ['Panel restarted', 'Panel reiniciado', 'Painel reiniciado', 'Panel neu gestartet', 'Panneau redémarré'],
    m: ['The panel (Coltan OS {version}) was restarted.', 'Se reinició el panel (Coltan OS {version}).', 'O painel (Coltan OS {version}) foi reiniciado.', 'Das Panel (Coltan OS {version}) wurde neu gestartet.', 'Le panneau (Coltan OS {version}) a été redémarré.'] },
  disk_high: { sev: 'warning', cat: 'system', cooldown: 6 * 60 * MIN,
    t: ['Disk almost full', 'Disco casi lleno', 'Disco quase cheio', 'Datenträger fast voll', 'Disque presque plein'],
    m: ['{mount} is {pct}% full.', '{mount} está al {pct}% de su capacidad.', '{mount} está com {pct}% da capacidade usada.', '{mount} ist zu {pct}% belegt.', '{mount} est plein à {pct}%.'] },
  zfs_unhealthy: { sev: 'critical', cat: 'system', cooldown: 6 * 60 * MIN,
    t: ['Storage problem (ZFS)', 'Problema de almacenamiento (ZFS)', 'Problema de armazenamento (ZFS)', 'Speicherproblem (ZFS)', 'Problème de stockage (ZFS)'],
    m: ['ZFS reports a problem: {detail}', 'ZFS informa un problema: {detail}', 'O ZFS informa um problema: {detail}', 'ZFS meldet ein Problem: {detail}', 'ZFS signale un problème : {detail}'] },
  ip_conflict: { sev: 'warning', cat: 'network', cooldown: 30 * MIN,
    t: ['Duplicate IP address', 'IP duplicada en la red', 'IP duplicado na rede', 'Doppelte IP-Adresse', 'Adresse IP en double'],
    m: ['Two devices ({mac1} and {mac2}) are using the same IP {ip} on {iface}.', 'Dos equipos ({mac1} y {mac2}) están usando la misma IP {ip} en {iface}.', 'Dois equipamentos ({mac1} e {mac2}) estão usando o mesmo IP {ip} em {iface}.', 'Zwei Geräte ({mac1} und {mac2}) verwenden dieselbe IP {ip} auf {iface}.', 'Deux appareils ({mac1} et {mac2}) utilisent la même IP {ip} sur {iface}.'] },
  arp_spoof: { sev: 'critical', cat: 'network', cooldown: 10 * MIN,
    t: ['Someone is impersonating the firewall', 'Alguien se hace pasar por el firewall', 'Alguém está se passando pelo firewall', 'Jemand gibt sich als Firewall aus', 'Quelqu\'un usurpe l\'identité du pare-feu'],
    m: ['The device {mac} is claiming the firewall IP {ip} on {iface} (possible ARP spoofing attack).', 'El equipo {mac} dice tener la IP del firewall {ip} en {iface} (posible ataque de suplantación ARP).', 'O equipamento {mac} afirma ter o IP do firewall {ip} em {iface} (possível ataque de falsificação ARP).', 'Das Gerät {mac} beansprucht die Firewall-IP {ip} auf {iface} (möglicher ARP-Spoofing-Angriff).', 'L\'appareil {mac} revendique l\'IP du pare-feu {ip} sur {iface} (attaque d\'usurpation ARP possible).'] },
  rogue_dhcp: { sev: 'critical', cat: 'network', cooldown: 30 * MIN,
    t: ['Rogue DHCP server detected', 'Servidor DHCP falso detectado', 'Servidor DHCP falso detectado', 'Falscher DHCP-Server erkannt', 'Faux serveur DHCP détecté'],
    m: ['The device {ip} ({mac}) is handing out addresses ({offered}) on {iface}. It is not this firewall.', 'El equipo {ip} ({mac}) está repartiendo direcciones ({offered}) en {iface}. No es este firewall.', 'O equipamento {ip} ({mac}) está distribuindo endereços ({offered}) em {iface}. Não é este firewall.', 'Das Gerät {ip} ({mac}) vergibt Adressen ({offered}) auf {iface}. Es ist nicht diese Firewall.', 'L\'appareil {ip} ({mac}) distribue des adresses ({offered}) sur {iface}. Ce n\'est pas ce pare-feu.'] },
  test: { sev: 'info', cat: 'system', cooldown: 0,
    t: ['Test alert', 'Alerta de prueba', 'Alerta de teste', 'Testalarm', 'Alerte de test'],
    m: ['This is a test. If you can read it, notifications work.', 'Esto es una prueba. Si lo estás leyendo, las notificaciones funcionan.', 'Isto é um teste. Se você está lendo, as notificações funcionam.', 'Das ist ein Test. Wenn Sie das lesen, funktionieren die Benachrichtigungen.', 'Ceci est un test. Si vous lisez ceci, les notifications fonctionnent.'] }
}

module.exports = { LANGS, CATEGORIES, CODES }

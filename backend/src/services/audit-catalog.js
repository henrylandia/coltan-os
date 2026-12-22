'use strict'
// Catálogo de hallazgos de Coltan Audit: igual patrón que alert-catalog.js (5 idiomas, {parametros}).
// Se resuelve una sola vez, con el idioma del panel en el momento del escaneo, y queda guardado así
// en el reporte (igual que las alertas), para no tener que re-traducir reportes viejos.
const LANGS = ['en', 'es', 'pt', 'de', 'fr']

const CODES = {
  trojan_port: {
    t: ['Possible trojan or backdoor on {host}', 'Posible troyano o backdoor en {host}', 'Possível trojan ou backdoor em {host}', 'Mögliches Trojaner- oder Backdoor-Programm auf {host}', 'Cheval de Troie ou backdoor possible sur {host}'],
    d: ['Port {port} open, typical of {service}.', 'Puerto {port} abierto, típico de {service}.', 'Porta {port} aberta, típica de {service}.', 'Port {port} offen, typisch für {service}.', 'Port {port} ouvert, typique de {service}.']
  },
  telnet_open: {
    t: ['Telnet open on {host}', 'Telnet abierto en {host}', 'Telnet aberto em {host}', 'Telnet offen auf {host}', 'Telnet ouvert sur {host}'],
    d: ['Unencrypted protocol: username and password travel in plain text. Anyone on the network can read them.', 'Protocolo sin cifrar: usuario y clave viajan en texto plano. Cualquiera en la red los puede leer.', 'Protocolo sem criptografia: usuário e senha trafegam em texto puro. Qualquer um na rede pode lê-los.', 'Unverschlüsseltes Protokoll: Benutzername und Passwort werden im Klartext übertragen. Jeder im Netzwerk kann sie lesen.', 'Protocole non chiffré : identifiant et mot de passe circulent en clair. N\'importe qui sur le réseau peut les lire.']
  },
  smb_exposed: {
    t: ['SMB exposed on {host}', 'SMB expuesto en {host}', 'SMB exposto em {host}', 'SMB exponiert auf {host}', 'SMB exposé sur {host}'],
    d: ['Protocol typically used to spread ransomware (e.g. WannaCry/EternalBlue) if unpatched.', 'Protocolo típico de propagación de ransomware (ej. WannaCry/EternalBlue) si no está parchado.', 'Protocolo típico de propagação de ransomware (ex. WannaCry/EternalBlue) se não estiver corrigido.', 'Protokoll, das typischerweise zur Verbreitung von Ransomware (z. B. WannaCry/EternalBlue) genutzt wird, wenn es nicht gepatcht ist.', 'Protocole typiquement utilisé pour propager des rançongiciels (ex. WannaCry/EternalBlue) s\'il n\'est pas corrigé.']
  },
  rdp_exposed: {
    t: ['Remote Desktop (RDP) exposed on {host}', 'Escritorio remoto (RDP) expuesto en {host}', 'Área de trabalho remota (RDP) exposta em {host}', 'Remotedesktop (RDP) exponiert auf {host}', 'Bureau à distance (RDP) exposé sur {host}'],
    d: ['Frequent target of brute-force and ransomware attacks.', 'Blanco frecuente de ataques de fuerza bruta y ransomware.', 'Alvo frequente de ataques de força bruta e ransomware.', 'Häufiges Ziel von Brute-Force- und Ransomware-Angriffen.', 'Cible fréquente des attaques par force brute et des rançongiciels.']
  },
  vnc_exposed: {
    t: ['VNC exposed on {host}', 'VNC expuesto en {host}', 'VNC exposto em {host}', 'VNC exponiert auf {host}', 'VNC exposé sur {host}'],
    d: ['Many VNC installs have no password or use a very weak one.', 'Muchas instalaciones de VNC no piden contraseña o usan una muy débil.', 'Muitas instalações de VNC não pedem senha ou usam uma muito fraca.', 'Viele VNC-Installationen haben kein Passwort oder ein sehr schwaches.', 'De nombreuses installations VNC n\'ont pas de mot de passe ou en utilisent un très faible.']
  },
  docker_exposed: {
    t: ['Docker without TLS exposed on {host}', 'Docker sin TLS expuesto en {host}', 'Docker sem TLS exposto em {host}', 'Docker ohne TLS exponiert auf {host}', 'Docker sans TLS exposé sur {host}'],
    d: ['Allows taking full control of the host without authentication.', 'Permite tomar control total del equipo sin autenticación.', 'Permite assumir o controle total do equipamento sem autenticação.', 'Ermöglicht die vollständige Kontrolle über das Gerät ohne Authentifizierung.', 'Permet de prendre le contrôle total de l\'appareil sans authentification.']
  },
  memcached_exposed: {
    t: ['Memcached exposed on {host}', 'Memcached expuesto en {host}', 'Memcached exposto em {host}', 'Memcached exponiert auf {host}', 'Memcached exposé sur {host}'],
    d: ['No authentication by design: anyone on the network can read or flush the cache.', 'Sin autenticación por diseño: cualquiera en la red puede leer o vaciar la caché.', 'Sem autenticação por padrão: qualquer um na rede pode ler ou esvaziar o cache.', 'Standardmäßig ohne Authentifizierung: Jeder im Netzwerk kann den Cache lesen oder leeren.', 'Sans authentification par conception : n\'importe qui sur le réseau peut lire ou vider le cache.']
  },
  elastic_exposed: {
    t: ['Elasticsearch exposed on {host}', 'Elasticsearch expuesto en {host}', 'Elasticsearch exposto em {host}', 'Elasticsearch exponiert auf {host}', 'Elasticsearch exposé sur {host}'],
    d: ['If it has no authentication, anyone on the network can read or delete the data.', 'Si no tiene autenticación, cualquiera en la red puede leer o borrar los datos.', 'Se não tiver autenticação, qualquer um na rede pode ler ou apagar os dados.', 'Ohne Authentifizierung kann jeder im Netzwerk die Daten lesen oder löschen.', 'Sans authentification, n\'importe qui sur le réseau peut lire ou supprimer les données.']
  },
  anon_ftp: {
    t: ['FTP with anonymous access on {host}', 'FTP con acceso anónimo en {host}', 'FTP com acesso anônimo em {host}', 'FTP mit anonymem Zugriff auf {host}', 'FTP avec accès anonyme sur {host}'],
    d: ['Anyone can connect without a username or password.', 'Cualquiera puede conectarse sin usuario ni clave.', 'Qualquer um pode se conectar sem usuário nem senha.', 'Jeder kann sich ohne Benutzername oder Passwort verbinden.', 'N\'importe qui peut se connecter sans identifiant ni mot de passe.']
  },
  redis_open: {
    t: ['Redis without a password on {host}', 'Redis sin clave en {host}', 'Redis sem senha em {host}', 'Redis ohne Passwort auf {host}', 'Redis sans mot de passe sur {host}'],
    d: ['Anyone on the network can read, modify or delete the entire database.', 'Cualquiera en la red puede leer, modificar o borrar toda la base de datos.', 'Qualquer um na rede pode ler, modificar ou apagar todo o banco de dados.', 'Jeder im Netzwerk kann die gesamte Datenbank lesen, ändern oder löschen.', 'N\'importe qui sur le réseau peut lire, modifier ou supprimer toute la base de données.']
  },
  high_surface: {
    t: ['High attack surface on {host}', 'Superficie de ataque alta en {host}', 'Superfície de ataque alta em {host}', 'Hohe Angriffsfläche auf {host}', 'Surface d\'attaque élevée sur {host}'],
    d: ['{count} open ports found.', '{count} puertos abiertos encontrados.', '{count} portas abertas encontradas.', '{count} offene Ports gefunden.', '{count} ports ouverts trouvés.']
  },
  ids_detected: {
    t: ['The IDS already flagged suspicious traffic from {host}', 'El IDS ya detectó tráfico sospechoso de {host}', 'O IDS já detectou tráfego suspeito de {host}', 'Das IDS hat bereits verdächtigen Datenverkehr von {host} erkannt', 'L\'IDS a déjà détecté un trafic suspect depuis {host}'],
    d: ['{signatures}', '{signatures}', '{signatures}', '{signatures}', '{signatures}']
  },
  honeypot_touch: {
    t: ['{host} touched a honeypot decoy', '{host} tocó un señuelo del honeypot', '{host} tocou uma isca do honeypot', '{host} hat einen Honeypot-Köder berührt', '{host} a touché un leurre du honeypot'],
    d: ['Sign of internal scanning or a compromised device ({services}).', 'Señal de escaneo interno o de equipo comprometido ({services}).', 'Sinal de varredura interna ou equipamento comprometido ({services}).', 'Hinweis auf internes Scannen oder ein kompromittiertes Gerät ({services}).', 'Signe d\'un scan interne ou d\'un appareil compromis ({services}).']
  },
  eol_vsftpd234: {
    t: ['vsftpd 2.3.4 on {host}: version with a publicly known backdoor', 'vsftpd 2.3.4 en {host}: versión con una puerta trasera conocida públicamente', 'vsftpd 2.3.4 em {host}: versão com uma porta dos fundos conhecida publicamente', 'vsftpd 2.3.4 auf {host}: Version mit einer öffentlich bekannten Hintertür', 'vsftpd 2.3.4 sur {host} : version avec une porte dérobée connue publiquement'],
    d: ['Port {port}: {banner}', 'Puerto {port}: {banner}', 'Porta {port}: {banner}', 'Port {port}: {banner}', 'Port {port} : {banner}']
  },
  eol_proftpd133: {
    t: ['ProFTPD 1.3.3 on {host}: version with a known remote command flaw', 'ProFTPD 1.3.3 en {host}: versión con un fallo que permite ejecutar comandos', 'ProFTPD 1.3.3 em {host}: versão com uma falha conhecida de execução remota de comandos', 'ProFTPD 1.3.3 auf {host}: Version mit einer bekannten Schwachstelle zur Remotebefehlsausführung', 'ProFTPD 1.3.3 sur {host} : version avec une faille connue d\'exécution de commandes à distance'],
    d: ['Port {port}: {banner}', 'Puerto {port}: {banner}', 'Porta {port}: {banner}', 'Port {port}: {banner}', 'Port {port} : {banner}']
  },
  eol_openssh_old: {
    t: ['Very old OpenSSH on {host}, with known flaws', 'OpenSSH muy antiguo en {host}, con fallas conocidas', 'OpenSSH muito antigo em {host}, com falhas conhecidas', 'Sehr altes OpenSSH auf {host}, mit bekannten Schwachstellen', 'OpenSSH très ancien sur {host}, avec des failles connues'],
    d: ['Port {port}: {banner}', 'Puerto {port}: {banner}', 'Porta {port}: {banner}', 'Port {port}: {banner}', 'Port {port} : {banner}']
  },
  eol_openssh_52: {
    t: ['Outdated OpenSSH on {host} (5.0–5.2 series), with known flaws', 'OpenSSH desactualizado en {host} (serie 5.0–5.2), con fallas conocidas', 'OpenSSH desatualizado em {host} (série 5.0–5.2), com falhas conhecidas', 'Veraltetes OpenSSH auf {host} (Serie 5.0–5.2), mit bekannten Schwachstellen', 'OpenSSH obsolète sur {host} (série 5.0–5.2), avec des failles connues'],
    d: ['Port {port}: {banner}', 'Puerto {port}: {banner}', 'Porta {port}: {banner}', 'Port {port}: {banner}', 'Port {port} : {banner}']
  },
  eol_apache1: {
    t: ['Apache 1.x on {host}: unsupported for over a decade', 'Apache 1.x en {host}: sin soporte hace más de una década', 'Apache 1.x em {host}: sem suporte há mais de uma década', 'Apache 1.x auf {host}: seit über einem Jahrzehnt ohne Support', 'Apache 1.x sur {host} : sans support depuis plus d\'une décennie'],
    d: ['Port {port}: {banner}', 'Puerto {port}: {banner}', 'Porta {port}: {banner}', 'Port {port}: {banner}', 'Port {port} : {banner}']
  },
  eol_apache22: {
    t: ['Apache 2.0/2.2 on {host}: unsupported, with known flaws', 'Apache 2.0/2.2 en {host}: sin soporte, con fallas conocidas', 'Apache 2.0/2.2 em {host}: sem suporte, com falhas conhecidas', 'Apache 2.0/2.2 auf {host}: ohne Support, mit bekannten Schwachstellen', 'Apache 2.0/2.2 sur {host} : sans support, avec des failles connues'],
    d: ['Port {port}: {banner}', 'Puerto {port}: {banner}', 'Porta {port}: {banner}', 'Port {port}: {banner}', 'Port {port} : {banner}']
  },
  eol_iis6: {
    t: ['IIS 6.0 on {host}: only runs on unsupported Windows (2003), very vulnerable', 'IIS 6.0 en {host}: corre solo en Windows sin soporte (2003), muy vulnerable', 'IIS 6.0 em {host}: só roda em Windows sem suporte (2003), muito vulnerável', 'IIS 6.0 auf {host}: läuft nur auf Windows ohne Support (2003), sehr anfällig', 'IIS 6.0 sur {host} : ne fonctionne que sur Windows sans support (2003), très vulnérable'],
    d: ['Port {port}: {banner}', 'Puerto {port}: {banner}', 'Porta {port}: {banner}', 'Port {port}: {banner}', 'Port {port} : {banner}']
  },
  eol_samba3: {
    t: ['Samba 3.x on {host}: old version, affected by serious known SMB flaws', 'Samba 3.x en {host}: versión vieja, afectada por fallas graves de SMB conocidas', 'Samba 3.x em {host}: versão antiga, afetada por falhas graves conhecidas de SMB', 'Samba 3.x auf {host}: alte Version, betroffen von schwerwiegenden bekannten SMB-Schwachstellen', 'Samba 3.x sur {host} : ancienne version, affectée par de graves failles SMB connues'],
    d: ['Port {port}: {banner}', 'Puerto {port}: {banner}', 'Porta {port}: {banner}', 'Port {port}: {banner}', 'Port {port} : {banner}']
  },
  eol_mysql55: {
    t: ['MySQL 5.0–5.5 on {host}: unsupported for years', 'MySQL 5.0–5.5 en {host}: sin soporte hace años', 'MySQL 5.0–5.5 em {host}: sem suporte há anos', 'MySQL 5.0–5.5 auf {host}: seit Jahren ohne Support', 'MySQL 5.0–5.5 sur {host} : sans support depuis des années'],
    d: ['Port {port}: {banner}', 'Puerto {port}: {banner}', 'Porta {port}: {banner}', 'Port {port}: {banner}', 'Port {port} : {banner}']
  }
}

// Textos fijos de la UI/el PDF que no dependen de un hallazgo puntual.
const UI = {
  critical: ['CRITICAL', 'CRÍTICO', 'CRÍTICO', 'KRITISCH', 'CRITIQUE'],
  warning: ['WARNING', 'ADVERTENCIA', 'AVISO', 'WARNUNG', 'AVERTISSEMENT'],
  no_findings: ['No risks were found in this analysis.', 'No se encontraron riesgos en este análisis.', 'Nenhum risco foi encontrado nesta análise.', 'Bei dieser Analyse wurden keine Risiken gefunden.', 'Aucun risque n\'a été trouvé dans cette analyse.'],
  pdf_title: ['Coltan Audit — Network report', 'Coltan Audit — Reporte de red', 'Coltan Audit — Relatório de rede', 'Coltan Audit — Netzwerkbericht', 'Coltan Audit — Rapport réseau'],
  pdf_hosts: ['hosts found', 'equipos encontrados', 'equipamentos encontrados', 'gefundene Geräte', 'équipements trouvés']
}

function li(l) { const i = LANGS.indexOf(l); return i < 0 ? 1 : i }
function fill(tpl, params) { return tpl.replace(/\{(\w+)\}/g, (m, k) => (params && params[k] != null ? String(params[k]) : '')) }
function render(code, params, l) {
  const def = CODES[code]; const i = li(l)
  if (!def) return { title: code, detail: '' }
  return { title: fill(def.t[i], params), detail: def.d ? fill(def.d[i], params) : '' }
}
function ui(key, l) { const def = UI[key]; return def ? def[li(l)] : key }

module.exports = { LANGS, CODES, render, ui }

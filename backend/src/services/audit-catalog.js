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
  },
  eol_php5: {
    t: ['PHP 5.x on {host}: unsupported for years, with multiple known flaws', 'PHP 5.x en {host}: sin soporte hace años, con múltiples fallas conocidas', 'PHP 5.x em {host}: sem suporte há anos, com várias falhas conhecidas', 'PHP 5.x auf {host}: seit Jahren ohne Support, mit mehreren bekannten Schwachstellen', 'PHP 5.x sur {host} : sans support depuis des années, avec plusieurs failles connues'],
    d: ['Port {port}: {banner}', 'Puerto {port}: {banner}', 'Porta {port}: {banner}', 'Port {port}: {banner}', 'Port {port} : {banner}']
  },
  eol_php73: {
    t: ['PHP 7.0–7.3 on {host}: unsupported, update it', 'PHP 7.0–7.3 en {host}: sin soporte, hay que actualizarlo', 'PHP 7.0–7.3 em {host}: sem suporte, é preciso atualizar', 'PHP 7.0–7.3 auf {host}: ohne Support, sollte aktualisiert werden', 'PHP 7.0–7.3 sur {host} : sans support, à mettre à jour'],
    d: ['Port {port}: {banner}', 'Puerto {port}: {banner}', 'Porta {port}: {banner}', 'Port {port}: {banner}', 'Port {port} : {banner}']
  },
  cve_proftpd135_modcopy: {
    t: ['ProFTPD 1.3.5 on {host}: vulnerable to CVE-2015-3306 (mod_copy)', 'ProFTPD 1.3.5 en {host}: vulnerable a CVE-2015-3306 (mod_copy)', 'ProFTPD 1.3.5 em {host}: vulnerável ao CVE-2015-3306 (mod_copy)', 'ProFTPD 1.3.5 auf {host}: anfällig für CVE-2015-3306 (mod_copy)', 'ProFTPD 1.3.5 sur {host} : vulnérable à CVE-2015-3306 (mod_copy)'],
    d: ['Lets an unauthenticated attacker read or write arbitrary files on the server. Port {port}: {banner}', 'Permite a un atacante sin autenticar leer o escribir archivos arbitrarios en el servidor. Puerto {port}: {banner}', 'Permite que um invasor não autenticado leia ou grave arquivos arbitrários no servidor. Porta {port}: {banner}', 'Ermöglicht einem nicht authentifizierten Angreifer, beliebige Dateien auf dem Server zu lesen oder zu schreiben. Port {port}: {banner}', 'Permet à un attaquant non authentifié de lire ou d\'écrire des fichiers arbitraires sur le serveur. Port {port} : {banner}']
  },
  cve_openssh_userenum: {
    t: ['OpenSSH on {host}: possibly vulnerable to CVE-2018-15473 (user enumeration)', 'OpenSSH en {host}: posiblemente vulnerable a CVE-2018-15473 (enumeración de usuarios)', 'OpenSSH em {host}: possivelmente vulnerável ao CVE-2018-15473 (enumeração de usuários)', 'OpenSSH auf {host}: möglicherweise anfällig für CVE-2018-15473 (Benutzeraufzählung)', 'OpenSSH sur {host} : potentiellement vulnérable à CVE-2018-15473 (énumération d\'utilisateurs)'],
    d: ['Lets an attacker check which usernames exist on the system. Port {port}: {banner}', 'Permite a un atacante averiguar qué usuarios existen en el sistema. Puerto {port}: {banner}', 'Permite que um invasor descubra quais usuários existem no sistema. Porta {port}: {banner}', 'Ermöglicht einem Angreifer herauszufinden, welche Benutzer auf dem System existieren. Port {port}: {banner}', 'Permet à un attaquant de vérifier quels utilisateurs existent sur le système. Port {port} : {banner}']
  },
  cve_apache_pathtraversal: {
    t: ['Apache on {host}: vulnerable to CVE-2021-41773 / CVE-2021-42013 (path traversal and remote code execution)', 'Apache en {host}: vulnerable a CVE-2021-41773 / CVE-2021-42013 (path traversal y ejecución remota de código)', 'Apache em {host}: vulnerável ao CVE-2021-41773 / CVE-2021-42013 (path traversal e execução remota de código)', 'Apache auf {host}: anfällig für CVE-2021-41773 / CVE-2021-42013 (Path Traversal und Remotecodeausführung)', 'Apache sur {host} : vulnérable à CVE-2021-41773 / CVE-2021-42013 (traversée de répertoire et exécution de code à distance)'],
    d: ['One of the most exploited flaws of 2021: can let an attacker read files or run commands on the server. Update immediately. Port {port}: {banner}', 'Una de las fallas más explotadas de 2021: puede permitir leer archivos o ejecutar comandos en el servidor. Actualizar de inmediato. Puerto {port}: {banner}', 'Uma das falhas mais exploradas de 2021: pode permitir ler arquivos ou executar comandos no servidor. Atualize imediatamente. Porta {port}: {banner}', 'Eine der am häufigsten ausgenutzten Schwachstellen von 2021: kann einem Angreifer erlauben, Dateien zu lesen oder Befehle auf dem Server auszuführen. Sofort aktualisieren. Port {port}: {banner}', 'L\'une des failles les plus exploitées de 2021 : peut permettre de lire des fichiers ou d\'exécuter des commandes sur le serveur. À mettre à jour immédiatement. Port {port} : {banner}']
  },
  cve_openssl_heartbleed: {
    t: ['OpenSSL on {host}: vulnerable to Heartbleed (CVE-2014-0160)', 'OpenSSL en {host}: vulnerable a Heartbleed (CVE-2014-0160)', 'OpenSSL em {host}: vulnerável ao Heartbleed (CVE-2014-0160)', 'OpenSSL auf {host}: anfällig für Heartbleed (CVE-2014-0160)', 'OpenSSL sur {host} : vulnérable à Heartbleed (CVE-2014-0160)'],
    d: ['Lets an attacker read chunks of the server\'s memory (keys, passwords, data) without leaving a trace. Port {port}: {banner}', 'Permite a un atacante leer fragmentos de la memoria del servidor (claves, contraseñas, datos) sin dejar rastro. Puerto {port}: {banner}', 'Permite que um invasor leia pedaços da memória do servidor (chaves, senhas, dados) sem deixar rastro. Porta {port}: {banner}', 'Ermöglicht einem Angreifer, Teile des Arbeitsspeichers des Servers (Schlüssel, Passwörter, Daten) spurlos auszulesen. Port {port}: {banner}', 'Permet à un attaquant de lire des fragments de la mémoire du serveur (clés, mots de passe, données) sans laisser de trace. Port {port} : {banner}']
  },
  cve_exim_wizard: {
    t: ['Exim on {host}: possibly vulnerable to CVE-2019-10149 ("Return of the WIZard", remote code execution)', 'Exim en {host}: posiblemente vulnerable a CVE-2019-10149 ("Return of the WIZard", ejecución remota de código)', 'Exim em {host}: possivelmente vulnerável ao CVE-2019-10149 ("Return of the WIZard", execução remota de código)', 'Exim auf {host}: möglicherweise anfällig für CVE-2019-10149 ("Return of the WIZard", Remotecodeausführung)', 'Exim sur {host} : potentiellement vulnérable à CVE-2019-10149 (« Return of the WIZard », exécution de code à distance)'],
    d: ['Can let an attacker run commands on the server, in some cases without authenticating. Port {port}: {banner}', 'Puede permitir ejecutar comandos en el servidor, en algunos casos sin autenticarse. Puerto {port}: {banner}', 'Pode permitir executar comandos no servidor, em alguns casos sem autenticação. Porta {port}: {banner}', 'Kann einem Angreifer erlauben, Befehle auf dem Server auszuführen, in manchen Fällen ohne Authentifizierung. Port {port}: {banner}', 'Peut permettre d\'exécuter des commandes sur le serveur, dans certains cas sans authentification. Port {port} : {banner}']
  },
  cve_nvd: {
    t: ['Possible vulnerability on {host}: {product} {version} matches {cveId}', 'Posible vulnerabilidad en {host}: {product} {version} coincide con {cveId}', 'Possível vulnerabilidade em {host}: {product} {version} corresponde a {cveId}', 'Mögliche Schwachstelle auf {host}: {product} {version} entspricht {cveId}', 'Vulnérabilité possible sur {host} : {product} {version} correspond à {cveId}'],
    d: ['Found by searching the public CVE database (NVD) by product and version; verify it applies to your exact setup. {summary}', 'Encontrado al buscar en la base pública de CVEs (NVD) por producto y versión; conviene confirmar que aplica a tu instalación exacta. {summary}', 'Encontrado ao buscar na base pública de CVEs (NVD) por produto e versão; convém confirmar se se aplica à sua instalação exata. {summary}', 'Gefunden durch Suche in der öffentlichen CVE-Datenbank (NVD) nach Produkt und Version; prüfen Sie, ob dies auf Ihre genaue Installation zutrifft. {summary}', 'Trouvé en recherchant dans la base publique des CVE (NVD) par produit et version ; à vérifier pour votre installation exacte. {summary}']
  },
  cve_samba_sambacry: {
    t: ['Samba on {host}: possibly vulnerable to CVE-2017-7494 ("SambaCry", remote code execution)', 'Samba en {host}: posiblemente vulnerable a CVE-2017-7494 ("SambaCry", ejecución remota de código)', 'Samba em {host}: possivelmente vulnerável ao CVE-2017-7494 ("SambaCry", execução remota de código)', 'Samba auf {host}: möglicherweise anfällig für CVE-2017-7494 ("SambaCry", Remotecodeausführung)', 'Samba sur {host} : potentiellement vulnérable à CVE-2017-7494 (« SambaCry », exécution de code à distance)'],
    d: ['Lets an attacker who can write to a shared folder run code on the server. Port {port}: {banner}', 'Permite que un atacante que puede escribir en una carpeta compartida ejecute código en el servidor. Puerto {port}: {banner}', 'Permite que um invasor que consiga gravar em uma pasta compartilhada execute código no servidor. Porta {port}: {banner}', 'Ermöglicht einem Angreifer, der in einen freigegebenen Ordner schreiben kann, Code auf dem Server auszuführen. Port {port}: {banner}', 'Permet à un attaquant pouvant écrire dans un dossier partagé d\'exécuter du code sur le serveur. Port {port} : {banner}']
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

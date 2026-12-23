'use strict'
// Coltan Audit: escanea una LAN o VLAN propia (equipos vivos, puertos abiertos, servicios) y analiza lo
// encontrado en busca de riesgos reales: protocolos inseguros, claves por defecto, versiones viejas y
// conocidas por sus vulnerabilidades, puertos típicos de troyanos/backdoors, y cruces con lo que ya vieron
// el IDS (Suricata) y el honeypot. Solo informa lo que está mal; no toca ni cambia nada.
const fs = require('fs')
const path = require('path')
const net = require('net')
const https = require('https')
const { execFile } = require('child_process')
const { PdfLite } = require('./pdf-lite')
const auditCatalog = require('./audit-catalog')
function lang() { try { return require('./language.service').getLang() } catch (e) { return 'es' } }

const DB_DIR = process.env.COLTAN_DB_DIR || '/var/db/coltanos'
const REPORTS_DIR = path.join(DB_DIR, 'audit-reports')
const MAX_REPORTS = 20
const MAX_HOSTS = 512          // tope de IPs a barrer por escaneo (una VLAN /22 como mucho)
const PING_CONCURRENCY = 40
const PORT_CONCURRENCY = 100
const PORT_TIMEOUT = 600

function run(cmd, args, timeout) {
  return new Promise(resolve => execFile(cmd, args, { timeout, maxBuffer: 2 * 1024 * 1024 }, (err, stdout) => resolve({ err, out: String(stdout || '') })))
}
async function pool(items, limit, worker) {
  const out = new Array(items.length)
  let i = 0
  async function next() { while (i < items.length) { const idx = i++; out[idx] = await worker(items[idx], idx) } }
  await Promise.all(Array.from({ length: Math.min(limit, items.length || 1) }, next))
  return out
}

// ── puertos a revisar: servicios comunes + puertos clásicos de troyanos/backdoors conocidos ────────────
const PORTS = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 69: 'TFTP', 80: 'HTTP',
  110: 'POP3', 111: 'RPC', 135: 'MSRPC', 139: 'NetBIOS', 143: 'IMAP', 161: 'SNMP',
  389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 512: 'rexec', 513: 'rlogin', 514: 'rsh',
  515: 'Impresora (LPD)', 548: 'AFP', 587: 'SMTP (envío)', 631: 'IPP', 873: 'Rsync',
  993: 'IMAPS', 995: 'POP3S', 1433: 'MSSQL', 1521: 'Oracle', 1723: 'PPTP', 2049: 'NFS',
  2375: 'Docker (sin TLS)', 2376: 'Docker', 3000: 'Panel web', 3306: 'MySQL',
  3389: 'RDP', 5000: 'UPnP/HTTP', 5432: 'PostgreSQL', 5900: 'VNC', 5901: 'VNC',
  6379: 'Redis', 7001: 'WebLogic', 8080: 'HTTP alterno', 8081: 'HTTP alterno',
  8291: 'MikroTik Winbox', 8443: 'HTTPS alterno', 8888: 'HTTP alterno', 9000: 'HTTP alterno',
  9200: 'Elasticsearch', 10000: 'Webmin', 11211: 'Memcached', 20000: 'Usermin',
  27017: 'MongoDB', 32400: 'Plex',
  // puertos clásicos de troyanos / backdoors
  1243: 'troyano SubSeven', 1604: 'troyano SubSeven/DarkComet', 1999: 'backdoor (BackDoor-G)',
  2023: 'troyano Ripper', 2140: 'troyano Deep Throat', 3127: 'troyano MyDoom',
  4444: 'shell remota (Metasploit)', 6666: 'IRC (típico de botnets)', 6667: 'IRC (típico de botnets)',
  6711: 'troyano SubSeven', 6712: 'troyano SubSeven', 6713: 'troyano SubSeven', 6776: 'troyano SubSeven',
  12345: 'troyano NetBus', 12346: 'troyano NetBus', 20034: 'troyano NetBus 2',
  27374: 'troyano SubSeven', 31337: 'backdoor Back Orifice', 31338: 'backdoor Back Orifice',
  54320: 'backdoor Back Orifice 2000', 54321: 'backdoor Back Orifice 2000', 65000: 'troyano Devil'
}
const TROJAN_PORTS = new Set([1243, 1604, 1999, 2023, 2140, 3127, 4444, 6666, 6667, 6711, 6712, 6713, 6776, 12345, 12346, 20034, 27374, 31337, 31338, 54320, 54321, 65000])
const HTTPISH = new Set([80, 443, 8080, 8081, 8443, 8888, 9000, 10000, 20000, 32400, 5000])

// Firmas de versiones viejas o con fallas conocidas, buscadas en el banner del servicio.
// Firmas de versiones con una vulnerabilidad concreta y conocida (con su CVE), además de las
// genéricas de "versión vieja sin soporte". Se buscan en el banner/encabezados capturados.
const EOL_SIGNS = [
  { re: /vsftpd 2\.3\.4/i, code: 'eol_vsftpd234' },
  { re: /ProFTPD 1\.3\.3/i, code: 'eol_proftpd133' },
  { re: /ProFTPD 1\.3\.5\b/i, code: 'cve_proftpd135_modcopy' },
  { re: /OpenSSH_[1-4]\./i, code: 'eol_openssh_old' },
  { re: /OpenSSH_5\.[0-2]\b/i, code: 'eol_openssh_52' },
  { re: /OpenSSH_7\.[2-7]\b/i, code: 'cve_openssh_userenum' },
  { re: /Apache\/1\./i, code: 'eol_apache1' },
  { re: /Apache\/2\.[0-2]\./i, code: 'eol_apache22' },
  { re: /Apache\/2\.4\.49\b/i, code: 'cve_apache_pathtraversal' },
  { re: /Apache\/2\.4\.50\b/i, code: 'cve_apache_pathtraversal' },
  { re: /OpenSSL\/1\.0\.1[a-f]?\b/i, code: 'cve_openssl_heartbleed' },
  { re: /Exim (4\.8[0-9]|4\.9[01])\b/i, code: 'cve_exim_wizard' },
  { re: /Microsoft-IIS\/6\.0/i, code: 'eol_iis6' },
  { re: /Samba 3\./i, code: 'eol_samba3' },
  { re: /Samba (3\.[5-9]|4\.[0-6]\.[0-4])\b/i, code: 'cve_samba_sambacry' },
  { re: /MySQL\D+5\.[0-5]\./i, code: 'eol_mysql55' },
  { re: /PHP\/5\./i, code: 'eol_php5' },
  { re: /PHP\/7\.[0-3]\./i, code: 'eol_php73' }
]

// Reconoce producto+versión en un banner para poder buscarlo en el catálogo público de CVEs (NVD),
// cuando no hay ya una firma local puntual que lo haya marcado.
const PRODUCT_PATTERNS = [
  { re: /vsftpd ([\d.]+)/i, product: 'vsftpd' },
  { re: /ProFTPD ([\d.]+)/i, product: 'proftpd' },
  { re: /OpenSSH_([\d.]+)/i, product: 'openssh' },
  { re: /Apache\/([\d.]+)/i, product: 'apache http server' },
  { re: /nginx\/([\d.]+)/i, product: 'nginx' },
  { re: /Microsoft-IIS\/([\d.]+)/i, product: 'iis' },
  { re: /Samba ([\d.]+)/i, product: 'samba' },
  { re: /OpenSSL\/([\d.]+[a-z]?)/i, product: 'openssl' },
  { re: /Exim ([\d.]+)/i, product: 'exim' },
  { re: /PHP\/([\d.]+)/i, product: 'php' },
  { re: /MySQL\D+([\d.]+)/i, product: 'mysql' },
  { re: /lighttpd\/([\d.]+)/i, product: 'lighttpd' }
]
function extractProductVersion(banner) {
  for (const p of PRODUCT_PATTERNS) { const m = p.re.exec(banner); if (m) return { product: p.product, version: m[1] } }
  return null
}

// Búsqueda de CVEs públicos (NVD) por palabra clave, como enriquecimiento best-effort: si no hay
// Internet o NVD no responde a tiempo, se salta sola y el resto del análisis sigue normal.
const NVD_TIMEOUT = 6000
const NVD_MAX_QUERIES = 8
const NVD_SPACING = 6500   // NVD limita a 5 pedidos cada 30s sin API key; con este margen no se pasa
function nvdSearch(query) {
  return new Promise(resolve => {
    const url = 'https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=3&keywordSearch=' + encodeURIComponent(query)
    let done = false
    const finish = v => { if (done) return; done = true; resolve(v) }
    const req = https.get(url, { timeout: NVD_TIMEOUT, headers: { 'User-Agent': 'ColtanOS-Audit/1.0' } }, res => {
      if (res.statusCode !== 200) { res.resume(); return finish([]) }
      let data = ''
      res.on('data', c => { data += c; if (data.length > 2000000) req.destroy() })
      res.on('end', () => {
        try {
          const j = JSON.parse(data)
          finish((j.vulnerabilities || []).map(v => {
            const c = v.cve
            const desc = (c.descriptions || []).find(d => d.lang === 'en')
            const metrics = c.metrics || {}
            const src = (metrics.cvssMetricV31 || metrics.cvssMetricV30 || metrics.cvssMetricV2 || [])[0]
            const sev = src && src.cvssData ? String(src.cvssData.baseSeverity || '').toUpperCase() : ''
            return { id: c.id, summary: desc ? desc.value.slice(0, 180) : '', sev }
          }))
        } catch (e) { finish([]) }
      })
    })
    req.on('error', () => finish([]))
    req.on('timeout', () => { req.destroy(); finish([]) })
  })
}
function sleep(ms) { return new Promise(r => setTimeout(r, ms)) }

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }
function ipToInt(ip) { const p = ip.split('.').map(Number); return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3] }
function intToIp(n) { return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.') }
function maskLen(mask) { return mask.split('.').map(Number).reduce((a, o) => a + o.toString(2).split('1').length - 1, 0) }

// No confiamos solo en firewall.service.getLanIfaces(): acá volvemos a filtrar nosotros mismos,
// directo contra los roles guardados, para blindarnos de cualquier WAN (física o VLAN de un
// multi-WAN) que se haya colado. Nunca debe aparecer para escanear una interfaz que sea WAN.
async function listTargets() {
  const roles = readJSON('/usr/local/etc/coltan/interfaces.json', {})
  const mwan = readJSON('/usr/local/etc/coltan/multiwan.json', { wans: [] })
  const multiwanIfaces = new Set((mwan.wans || []).map(w => w.iface))
  const phys = await require('./interfaces.service').getPhysicalInterfaces().catch(() => [])
  const byName = Object.fromEntries(phys.map(p => [p.name, p]))
  const out = []
  for (const [name, v] of Object.entries(roles)) {
    if (!v) continue
    const role = String(v.role || '').toUpperCase()
    if (role === 'WAN') continue                 // nunca una WAN, sea física o VLAN de multi-WAN
    if (multiwanIfaces.has(name)) continue        // nunca algo que se esté usando como enlace WAN
    if (!(role === 'LAN' || role.startsWith('OPT'))) continue
    const p = byName[name]
    if (!p || !p.ip) continue
    const bits = maskLen(p.netmask)
    const size = Math.pow(2, 32 - bits)
    out.push({ iface: name, ip: p.ip, netmask: p.netmask, cidr: p.ip + '/' + bits, hosts: Math.max(0, size - 2) })
  }
  return out
}

function hostRange(target) {
  const bits = maskLen(target.netmask)
  const base = ipToInt(target.ip) & (bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0)
  const size = Math.pow(2, 32 - bits)
  const ips = []
  // Nunca escanearse a sí mismo: la IP del propio ColtanOS en esta interfaz queda afuera
  // (si no, el port-scan toca sus propios señuelos del honeypot y dispara alertas falsas).
  for (let i = 1; i < size - 1 && ips.length < MAX_HOSTS; i++) {
    const ip = intToIp((base + i) >>> 0)
    if (ip !== target.ip) ips.push(ip)
  }
  return ips
}

// ── job en curso ────────────────────────────────────────────────────────────
let job = null   // { status, iface, phase, progress:{current,total}, startedAt }
function status() { return job || { status: 'idle' } }

async function discover(ips, onProgress) {
  let done = 0
  const alive = []
  await pool(ips, PING_CONCURRENCY, async ip => {
    const r = await run('ping', ['-c', '1', '-t', '1', ip], 2000)
    done++; onProgress(done, ips.length)
    if (!r.err && /1 (packets )?received|bytes from/.test(r.out)) alive.push(ip)
  })
  // MAC desde la tabla ARP (si el equipo respondió, ya debería estar)
  const arp = await run('arp', ['-an'], 5000)
  const macs = {}
  for (const l of arp.out.split('\n')) { const m = /\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:]{11,17})/i.exec(l); if (m) macs[m[1]] = m[2].toLowerCase() }
  return alive.map(ip => ({ ip, mac: macs[ip] || null }))
}

function grabBanner(ip, port) {
  return new Promise(resolve => {
    let data = ''
    const sock = net.connect({ host: ip, port, timeout: PORT_TIMEOUT })
    let settled = false
    const finish = ok => { if (settled) return; settled = true; try { sock.destroy() } catch (e) {}; resolve(ok ? data.slice(0, 300) : null) }
    sock.on('connect', () => {
      if (HTTPISH.has(port)) sock.write('HEAD / HTTP/1.0\r\nHost: x\r\nUser-Agent: ColtanAudit\r\n\r\n')
      else if (port === 6379) sock.write('PING\r\n')
      else if (port === 21) { /* saludo lo manda el servidor solo */ }
      setTimeout(() => finish(true), 350)
    })
    sock.on('data', d => { data += d.toString('latin1') })
    sock.on('timeout', () => finish(true))
    sock.on('error', () => finish(false))
  })
}

async function checkAnonFtp(ip) {
  return new Promise(resolve => {
    let stage = 0, buf = ''
    const sock = net.connect({ host: ip, port: 21, timeout: 1500 })
    const done = v => { try { sock.destroy() } catch (e) {}; resolve(v) }
    sock.on('timeout', () => done(false))
    sock.on('error', () => done(false))
    sock.on('data', d => {
      buf += d.toString('latin1')
      if (stage === 0 && /^220/m.test(buf)) { stage = 1; buf = ''; sock.write('USER anonymous\r\n') }
      else if (stage === 1 && /^331/m.test(buf)) { stage = 2; buf = ''; sock.write('PASS audit@coltanos.local\r\n') }
      else if (stage === 2) { done(/^230/m.test(buf)) }
    })
  })
}

async function scanHost(host, ports, onPort) {
  const open = []
  await pool(ports, Math.ceil(PORT_CONCURRENCY / 1), async port => {
    const ok = await new Promise(resolve => {
      const sock = net.connect({ host: host.ip, port, timeout: PORT_TIMEOUT })
      let done = false
      const finish = v => { if (done) return; done = true; try { sock.destroy() } catch (e) {}; resolve(v) }
      sock.on('connect', () => finish(true)); sock.on('timeout', () => finish(false)); sock.on('error', () => finish(false))
    })
    onPort()
    if (ok) open.push(port)
  })
  const withBanner = []
  for (const port of open) {
    const banner = await grabBanner(host.ip, port)
    withBanner.push({ port, name: PORTS[port] || ('puerto ' + port), banner: banner ? banner.replace(/[\r\n]+/g, ' ').trim().slice(0, 160) : null })
  }
  return withBanner
}

function sevRank(s) { return s === 'critical' ? 0 : 1 }

async function recentThreatIps() {
  const byIp = new Map()
  try {
    const alerts = await require('./suricata.service').getAlerts(300)
    for (const a of alerts) for (const ip of [a.srcIP, a.dstIP]) { if (!ip) continue; if (!byIp.has(ip)) byIp.set(ip, new Set()); if (a.signature) byIp.get(ip).add(a.signature) }
  } catch (e) {}
  return byIp
}
function honeypotTouches() {
  const byIp = new Map()
  try {
    const events = require('./honeypot.service').getEvents()
    for (const e of events) if (e.local) { if (!byIp.has(e.ip)) byIp.set(e.ip, []); byIp.get(e.ip).push(e.service) }
  } catch (e) {}
  return byIp
}

async function analyze(hosts) {
  const findings = []
  const l = lang()
  const add = (sev, code, params) => { const r = auditCatalog.render(code, params, l); findings.push({ sev, code, title: r.title, detail: r.detail }) }
  const threats = await recentThreatIps()
  const hpTouches = honeypotTouches()
  const nvdCandidates = new Map() // "producto|version" -> [{label, port}] (solo lo que no tenía ya una firma local puntual)

  for (const host of hosts) {
    const label = host.ip + (host.mac ? ' (' + host.mac + ')' : '')
    for (const p of host.ports) {
      if (TROJAN_PORTS.has(p.port)) add('critical', 'trojan_port', { host: label, port: p.port, service: p.name })
      if (p.port === 23) add('critical', 'telnet_open', { host: label })
      if (p.port === 445) add('warning', 'smb_exposed', { host: label })
      if (p.port === 3389) add('warning', 'rdp_exposed', { host: label })
      if (p.port === 5900 || p.port === 5901) add('warning', 'vnc_exposed', { host: label })
      if (p.port === 2375) add('critical', 'docker_exposed', { host: label })
      if (p.port === 11211) add('warning', 'memcached_exposed', { host: label })
      if (p.port === 9200) add('warning', 'elastic_exposed', { host: label })
      let localMatch = false
      if (p.banner) for (const sig of EOL_SIGNS) if (sig.re.test(p.banner)) { add('critical', sig.code, { host: label, port: p.port, banner: p.banner }); localMatch = true }
      if (!localMatch && p.banner) {
        const pv = extractProductVersion(p.banner)
        if (pv) {
          const key = pv.product + '|' + pv.version
          if (!nvdCandidates.has(key)) nvdCandidates.set(key, [])
          nvdCandidates.get(key).push({ label, port: p.port })
        }
      }
    }
    if (host.anonFtp) add('critical', 'anon_ftp', { host: label })
    if (host.redisOpen) add('critical', 'redis_open', { host: label })
    if (host.ports.length > 15) add('warning', 'high_surface', { host: label, count: host.ports.length })

    const sigs = threats.get(host.ip)
    if (sigs && sigs.size) add('critical', 'ids_detected', { host: label, signatures: [...sigs].slice(0, 3).join(' · ') })
    const hp = hpTouches.get(host.ip)
    if (hp && hp.length) add('critical', 'honeypot_touch', { host: host.ip, services: hp.slice(0, 3).join(', ') })
  }

  // Enriquecimiento con CVEs públicos (NVD) para servicios/versiones sin firma local propia.
  // Es best-effort: si no hay Internet o NVD no contesta, se salta sola sin romper el reporte.
  const pairs = [...nvdCandidates.entries()].slice(0, NVD_MAX_QUERIES)
  for (let i = 0; i < pairs.length; i++) {
    const [key, targets] = pairs[i]
    const [product, version] = key.split('|')
    let results = []
    try { results = await nvdSearch(product + ' ' + version) } catch (e) {}
    if (results.length) {
      for (const t of targets) for (const r of results.slice(0, 2)) {
        const sev = (r.sev === 'CRITICAL' || r.sev === 'HIGH') ? 'critical' : 'warning'
        add(sev, 'cve_nvd', { host: t.label, product, version, cveId: r.id, summary: r.summary || '' })
      }
    }
    if (i < pairs.length - 1) await sleep(NVD_SPACING)
  }

  findings.sort((a, b) => sevRank(a.sev) - sevRank(b.sev))
  return findings
}

function saveReport(report) {
  fs.mkdirSync(REPORTS_DIR, { recursive: true })
  fs.writeFileSync(path.join(REPORTS_DIR, report.id + '.json'), JSON.stringify(report))
  const pdf = buildPdf(report)
  fs.writeFileSync(path.join(REPORTS_DIR, report.id + '.pdf'), pdf)
  const all = listReports()
  for (const old of all.slice(MAX_REPORTS)) { try { fs.unlinkSync(path.join(REPORTS_DIR, old.id + '.json')) } catch (e) {}; try { fs.unlinkSync(path.join(REPORTS_DIR, old.id + '.pdf')) } catch (e) {} }
}
function listReports() {
  let files = []
  try { files = fs.readdirSync(REPORTS_DIR).filter(f => f.endsWith('.json')) } catch (e) { return [] }
  const reps = files.map(f => readJSON(path.join(REPORTS_DIR, f), null)).filter(Boolean)
  reps.sort((a, b) => b.ts - a.ts)
  return reps.map(r => ({ id: r.id, ts: r.ts, iface: r.iface, cidr: r.cidr, hostsCount: r.hosts.length, critical: r.findings.filter(f => f.sev === 'critical').length, warning: r.findings.filter(f => f.sev === 'warning').length }))
}
function getReport(id) {
  if (!/^[a-z0-9]+$/.test(id)) return null
  return readJSON(path.join(REPORTS_DIR, id + '.json'), null)
}
function getReportPdfPath(id) {
  if (!/^[a-z0-9]+$/.test(id)) return null
  const p = path.join(REPORTS_DIR, id + '.pdf')
  return fs.existsSync(p) ? p : null
}
// Antes esto tragaba cualquier error de fs.unlinkSync y siempre devolvía success:true, aunque el
// archivo siguiera ahí (ej. problema de permisos) — el panel borraba "bien" pero el reporte volvía
// a aparecer. Ahora informa de verdad si no se pudo borrar.
function deleteReport(id) {
  if (!/^[a-z0-9]+$/.test(id)) return { success: false, error: 'bad_id' }
  const jf = path.join(REPORTS_DIR, id + '.json')
  const pf = path.join(REPORTS_DIR, id + '.pdf')
  for (const f of [jf, pf]) {
    try { fs.unlinkSync(f) } catch (e) { if (e.code !== 'ENOENT') return { success: false, error: e.code || e.message } }
  }
  if (fs.existsSync(jf) || fs.existsSync(pf)) return { success: false, error: 'still_exists' }
  return { success: true }
}

function buildPdf(report) {
  const l = report.lang || 'es'
  const p = new PdfLite()
  p.line(auditCatalog.ui('pdf_title', l), { size: 18, bold: true })
  p.line('Interfaz ' + report.iface + ' (' + report.cidr + ') — ' + new Date(report.ts).toLocaleString('es-AR'), { size: 10, color: [0.4, 0.4, 0.4] })
  p.line(report.hosts.length + ' ' + auditCatalog.ui('pdf_hosts', l), { size: 10, color: [0.4, 0.4, 0.4] })
  p.rule()
  const crit = report.findings.filter(f => f.sev === 'critical')
  const warn = report.findings.filter(f => f.sev === 'warning')
  if (!report.findings.length) {
    p.line(auditCatalog.ui('no_findings', l), { size: 12, bold: true, color: [0.13, 0.55, 0.13] })
  }
  if (crit.length) {
    p.line(auditCatalog.ui('critical', l) + ' (' + crit.length + ')', { size: 13, bold: true, color: [0.75, 0.1, 0.1] })
    for (const f of crit) { p.line(f.title, { size: 11, bold: true, color: [0.75, 0.1, 0.1] }); if (f.detail) p.line(f.detail, { size: 10, indent: 12, color: [0.25, 0.25, 0.25] }) }
    p.spacer(8)
  }
  if (warn.length) {
    p.line(auditCatalog.ui('warning', l) + ' (' + warn.length + ')', { size: 13, bold: true, color: [0.8, 0.5, 0.05] })
    for (const f of warn) { p.line(f.title, { size: 11, bold: true, color: [0.8, 0.5, 0.05] }); if (f.detail) p.line(f.detail, { size: 10, indent: 12, color: [0.25, 0.25, 0.25] }) }
  }
  return p.build()
}

async function scan(iface) {
  if (job && job.status === 'running') throw new Error('busy')
  const targets = await listTargets()
  const target = targets.find(t => t.iface === iface)
  if (!target) throw new Error('invalid_iface')
  job = { status: 'running', iface, cidr: target.cidr, phase: 'discovery', progress: { current: 0, total: 0 }, startedAt: Date.now() }
  ;(async () => {
    try {
      const ips = hostRange(target)
      job.progress = { current: 0, total: ips.length }
      const hosts = await discover(ips, (c, t) => { job.progress = { current: c, total: t } })
      job.phase = 'ports'
      const ports = Object.keys(PORTS).map(Number)
      let portsDone = 0
      job.progress = { current: 0, total: hosts.length * ports.length }
      for (const host of hosts) {
        host.ports = await scanHost(host, ports, () => { portsDone++; job.progress = { current: portsDone, total: hosts.length * ports.length } })
        if (host.ports.some(p => p.port === 21)) host.anonFtp = await checkAnonFtp(host.ip).catch(() => false)
        const redis = host.ports.find(p => p.port === 6379)
        host.redisOpen = !!(redis && /PONG/i.test(redis.banner || ''))
      }
      job.phase = 'analysis'
      const findings = await analyze(hosts)
      const report = { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6), ts: Date.now(), iface, cidr: target.cidr, lang: lang(), hosts, findings }
      saveReport(report)
      job = { status: 'done', iface, cidr: target.cidr, reportId: report.id, startedAt: job.startedAt, finishedAt: Date.now() }
    } catch (e) {
      job = { status: 'error', iface, error: e.message, startedAt: job ? job.startedAt : Date.now() }
    }
  })()
  return { success: true }
}

module.exports = { listTargets, scan, status, listReports, getReport, getReportPdfPath, deleteReport }

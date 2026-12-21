'use strict'
// Reportes: consumo por equipo (estados de PF), consultas DNS (tcpdump), caídas de internet/equipo
// y retención configurable. Todo en la base de analytics (SQLite).
const fs = require('fs')
const os = require('os')
const { execFile, spawn } = require('child_process')
const { getDB } = require('./db.service')

const CONF = '/usr/local/etc/coltan'
const CFG_FILE = CONF + '/reports-config.json'
const HB_FILE = '/var/db/coltanos/heartbeat'
const DEFAULTS = { usage: { enabled: true, days: 90 }, dns: { enabled: true, days: 30 }, traffic: { days: 90 }, outages: { days: 365 } }

// ─── Configuración ────────────────────────────────────────────────────────────
function clampDays(v, d) { v = parseInt(v, 10); return Number.isFinite(v) ? Math.min(730, Math.max(1, v)) : d }
function sanitize(c) {
  c = c || {}
  return {
    usage: { enabled: c.usage?.enabled !== false, days: clampDays(c.usage?.days, DEFAULTS.usage.days) },
    dns: { enabled: c.dns?.enabled !== false, days: clampDays(c.dns?.days, DEFAULTS.dns.days) },
    traffic: { days: clampDays(c.traffic?.days, DEFAULTS.traffic.days) },
    outages: { days: clampDays(c.outages?.days, DEFAULTS.outages.days) }
  }
}
let _cfg = null
function getConfig() {
  if (_cfg) return _cfg
  try { _cfg = sanitize(JSON.parse(fs.readFileSync(CFG_FILE, 'utf8'))) } catch (e) { _cfg = sanitize({}) }
  return _cfg
}
function setConfig(c) {
  const n = sanitize(c)
  fs.mkdirSync(CONF, { recursive: true })
  fs.writeFileSync(CFG_FILE, JSON.stringify(n, null, 2))
  _cfg = n
  applyDnsState()
  return n
}
function getRetention() { const c = getConfig(); return { usage: c.usage.days, dns: c.dns.days, traffic: c.traffic.days, outages: c.outages.days } }

// ─── Utilidades ───────────────────────────────────────────────────────────────
const ipOf = s => { const m = /^(\d+\.\d+\.\d+\.\d+)/.exec(s || ''); return m ? m[1] : null }
function isPrivate(ip) {
  if (!ip) return false
  const p = ip.split('.').map(Number)
  return p[0] === 10 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127)
}
function localIps() {
  const s = new Set()
  for (const l of Object.values(os.networkInterfaces())) for (const a of l || []) s.add(a.address.replace(/%.*$/, ''))
  return s
}

// ─── Consumo por equipo (estados de PF) ───────────────────────────────────────
// Devuelve [{flow, client, scope, up, down}] a partir de la salida de `pfctl -ss -vv`.
function parsePfStates(text, locals) {
  locals = locals || new Set()
  const flows = new Map()
  const lines = String(text).split('\n')
  const HDR = /^(\S+)\s+(\S+)\s+(\S+)(?:\s+\((\S+)\))?\s+(->|<-)\s+(\S+)(?:\s+\((\S+)\))?/
  let cur = null
  const commit = () => {
    if (!cur || cur.a === undefined) { cur = null; return }
    const L = cur.left, R = cur.right
    const init = cur.arrow === '->' ? L : R
    const resp = cur.arrow === '->' ? R : L
    const ii = ipOf(init), ri = ipOf(resp)
    if (!ii || !ri) { cur = null; return }
    let client, remote, up, down
    if (isPrivate(ii) && !locals.has(ii)) { client = ii; remote = ri; up = cur.a; down = cur.b }
    else if (isPrivate(ri) && !locals.has(ri)) { client = ri; remote = ii; up = cur.b; down = cur.a }
    else { cur = null; return }
    const scope = isPrivate(remote) ? 'lan' : 'wan'
    const key = cur.proto + '|' + init + '|' + resp
    const prev = flows.get(key)
    if (!prev) flows.set(key, { flow: key, client, scope, up, down })
    else { prev.up = Math.max(prev.up, up); prev.down = Math.max(prev.down, down) }
    cur = null
  }
  for (const line of lines) {
    if (line && line[0] !== ' ' && line[0] !== '\t') {
      commit()
      const m = HDR.exec(line)
      if (m) {
        // cada lado puede traer "externa (interna)" en estados con NAT: se prefiere la dirección privada
        const pick = (a, b) => { for (const x of [a, b]) { if (!x) continue; const i = ipOf(x); if (i && isPrivate(i) && !locals.has(i)) return x } return b || a }
        cur = { proto: m[2], left: pick(m[3], m[4]), right: pick(m[6], m[7]), arrow: m[5] }
      }
    } else if (cur) {
      const b = /(\d+):(\d+) bytes/.exec(line)
      if (b) { cur.a = parseInt(b[1], 10); cur.b = parseInt(b[2], 10) }
    }
  }
  commit()
  return [...flows.values()]
}

let _prevFlows = new Map()
let _bucket = new Map() // "ip|scope" -> {rx, tx}
const _usageStatus = { lastRun: null, flows: 0, error: null }

function pfStates() {
  return new Promise((resolve, reject) => {
    execFile('pfctl', ['-ss', '-vv'], { timeout: 20000, maxBuffer: 128 * 1024 * 1024 }, (err, out) => err ? reject(err) : resolve(out))
  })
}

function applySample(flows) {
  const next = new Map()
  for (const f of flows) {
    const p = _prevFlows.get(f.flow)
    const dUp = p ? (f.up >= p.up ? f.up - p.up : f.up) : f.up
    const dDown = p ? (f.down >= p.down ? f.down - p.down : f.down) : f.down
    next.set(f.flow, { up: f.up, down: f.down })
    if (dUp || dDown) {
      const k = f.client + '|' + f.scope
      const b = _bucket.get(k) || { rx: 0, tx: 0 }
      b.rx += dDown; b.tx += dUp
      _bucket.set(k, b)
    }
  }
  _prevFlows = next
}

async function sampleUsage() {
  if (!getConfig().usage.enabled) return
  try {
    const flows = parsePfStates(await pfStates(), localIps())
    // el primer muestreo solo fija la base: no cuenta lo acumulado antes de arrancar
    if (_prevFlows.size === 0 && !_usageStatus.lastRun) { _prevFlows = new Map(flows.map(f => [f.flow, { up: f.up, down: f.down }])) }
    else applySample(flows)
    _usageStatus.flows = flows.length; _usageStatus.error = null
  } catch (e) { _usageStatus.error = String(e.message || e).split('\n')[0].slice(0, 160) }
  _usageStatus.lastRun = Date.now()
}

function arpTable() {
  return new Promise(resolve => {
    execFile('arp', ['-an'], { timeout: 5000 }, (err, out) => {
      const m = {}
      if (!err) for (const l of String(out).split('\n')) {
        const x = /\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:]{17})/i.exec(l)
        if (x) m[x[1]] = x[2].toLowerCase()
      }
      resolve(m)
    })
  })
}
async function leaseNames() {
  const out = {}
  try {
    for (const l of await require('./dhcp.service').getLeases()) {
      if (l.address) out[l.address] = { name: (l.hostname || '').replace(/\.$/, ''), mac: (l.hwaddr || '').toLowerCase() }
    }
  } catch (e) {}
  return out
}

async function flushUsage() {
  if (!_bucket.size) return
  const bucket = _bucket; _bucket = new Map()
  const arp = await arpTable(), leases = await leaseNames()
  const hour = Math.floor(Date.now() / 3600000) * 3600
  try {
    const stmt = getDB().prepare(`INSERT INTO client_usage (hour, ip, scope, mac, name, rx, tx) VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(hour, ip, scope) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx,
      mac = COALESCE(excluded.mac, mac), name = COALESCE(excluded.name, name)`)
    for (const [k, v] of bucket) {
      const [ip, scope] = k.split('|')
      const ls = leases[ip] || {}
      stmt.run(hour, ip, scope, arp[ip] || ls.mac || null, ls.name || null, v.rx, v.tx)
    }
  } catch (e) { console.log('[Usage] flush error:', e.message) }
}

// ─── Consultas DNS (captura con tcpdump, no toca la configuración de Unbound) ─
let _dns = null, _dnsMap = new Map(), _dnsRestart = null
const _dnsStatus = { running: false, lastLine: null }
const DNS_RE = /^(\d+)\.\d+\s+IP6?\s+(\S+)\.\d+\s+>\s+(\S+)\.53:\s+\d+\S*\s+(?:\[[^\]]*\]\s+)?(A|AAAA|HTTPS)\?\s+(\S+)/

function parseDnsLine(line, locals) {
  const m = DNS_RE.exec(line)
  if (!m) return null
  const client = m[2], dst = m[3].replace(/%.*$/, '')
  if (!locals.has(dst) || locals.has(client)) return null
  const domain = m[5].replace(/\.$/, '').toLowerCase()
  if (!domain || /\.(arpa|local|lan|internal)$/.test(domain) || !/^[a-z0-9_.-]+$/.test(domain)) return null
  return { client, domain, qtype: m[4] }
}

function startDns() {
  if (_dns || !getConfig().dns.enabled) return
  let buf = ''
  let locals = localIps(); const refresh = setInterval(() => { locals = localIps() }, 60000)
  try {
    _dns = spawn('tcpdump', ['-n', '-l', '-tt', '-i', 'any', 'udp', 'dst', 'port', '53'], { stdio: ['ignore', 'pipe', 'ignore'] })
  } catch (e) { clearInterval(refresh); return }
  _dnsStatus.running = true
  _dns.stdout.on('data', d => {
    buf += d.toString()
    let i
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1)
      const q = parseDnsLine(line, locals)
      if (!q) continue
      _dnsStatus.lastLine = Date.now()
      const k = q.client + '\u0000' + q.domain
      const e = _dnsMap.get(k) || { A: 0, AAAA: 0, HTTPS: 0 }
      e[q.qtype]++
      _dnsMap.set(k, e)
    }
    if (buf.length > 65536) buf = ''
  })
  const gone = () => {
    clearInterval(refresh); _dnsStatus.running = false; _dns = null
    if (getConfig().dns.enabled) _dnsRestart = setTimeout(startDns, 15000)
  }
  _dns.on('error', gone); _dns.on('close', gone)
}
function stopDns() { if (_dnsRestart) { clearTimeout(_dnsRestart); _dnsRestart = null } if (_dns) { try { _dns.kill() } catch (e) {} } }
function applyDnsState() { if (getConfig().dns.enabled) startDns(); else stopDns() }

function flushDns() {
  if (!_dnsMap.size) return
  const m = _dnsMap; _dnsMap = new Map()
  const ts = Math.floor(Date.now() / 1000)
  try {
    const db = getDB()
    const stmt = db.prepare(`INSERT INTO dns_queries (domain, client_ip, query_type, queried_at, hits) VALUES (?, ?, 'A', ?, ?)`)
    db.transaction(() => {
      for (const [k, e] of m) {
        const [client, domain] = k.split('\u0000')
        stmt.run(domain, client, ts, Math.max(e.A, e.AAAA, e.HTTPS, 1))
      }
    })()
  } catch (e) { console.log('[DNS] flush error:', e.message) }
}

// ─── Caídas ───────────────────────────────────────────────────────────────────
function openOutage(kind, iface) {
  const db = getDB()
  const open = db.prepare('SELECT id FROM outages WHERE kind = ? AND COALESCE(iface, \'\') = ? AND ended_at IS NULL').get(kind, iface || '')
  if (open) return
  db.prepare('INSERT INTO outages (kind, iface, started_at) VALUES (?, ?, ?)').run(kind, iface || null, Math.floor(Date.now() / 1000))
}
function closeOutage(kind, iface) {
  getDB().prepare('UPDATE outages SET ended_at = ? WHERE kind = ? AND COALESCE(iface, \'\') = ? AND ended_at IS NULL')
    .run(Math.floor(Date.now() / 1000), kind, iface || '')
}
function recordWanEvent(evt, mwan) {
  try {
    if (!evt || !evt.iface) return
    if (evt.type === 'wan_down') {
      openOutage('wan', evt.iface)
      setTimeout(() => {
        try {
          const up = (mwan.getConfig().wans || []).filter(w => w.enabled !== false && w.status === 'up').length
          if (up === 0) openOutage('internet', null)
        } catch (e) {}
      }, 2500)
    } else if (evt.type === 'wan_up') {
      closeOutage('wan', evt.iface)
      closeOutage('internet', null)
    }
  } catch (e) {}
}
function heartbeat() {
  try { fs.mkdirSync('/var/db/coltanos', { recursive: true }); fs.writeFileSync(HB_FILE, String(Math.floor(Date.now() / 1000))) } catch (e) {}
}
function checkDowntimeAtBoot() {
  try {
    const last = parseInt(fs.readFileSync(HB_FILE, 'utf8'), 10)
    const now = Math.floor(Date.now() / 1000)
    if (last && now - last > 150) getDB().prepare('INSERT INTO outages (kind, iface, started_at, ended_at) VALUES (?, NULL, ?, ?)').run('power', last, now)
  } catch (e) {}
}

// ─── Consultas para la API ────────────────────────────────────────────────────
function range(q) {
  const now = Math.floor(Date.now() / 1000)
  const f = q.from ? Math.floor(new Date(q.from).getTime() / 1000) : now - 7 * 86400
  const t = q.to ? Math.floor(new Date(q.to).getTime() / 1000) : now
  return [Number.isFinite(f) ? f : now - 7 * 86400, Number.isFinite(t) ? t : now]
}
function usageByClient(q) {
  const [f, t] = range(q)
  const rows = getDB().prepare(`SELECT ip, MAX(mac) AS mac, MAX(name) AS name,
      SUM(CASE WHEN scope='wan' THEN rx ELSE 0 END) AS rx_wan, SUM(CASE WHEN scope='wan' THEN tx ELSE 0 END) AS tx_wan,
      SUM(CASE WHEN scope='lan' THEN rx ELSE 0 END) AS rx_lan, SUM(CASE WHEN scope='lan' THEN tx ELSE 0 END) AS tx_lan
    FROM client_usage WHERE hour BETWEEN ? AND ? GROUP BY ip ORDER BY SUM(rx + tx) DESC LIMIT 500`).all(Math.floor(f / 3600) * 3600, t)
  return rows
}
function usageOfClient(ip, q) {
  const [f, t] = range(q)
  const db = getDB()
  const series = db.prepare(`SELECT hour, SUM(rx) AS rx, SUM(tx) AS tx FROM client_usage WHERE ip = ? AND scope = 'wan' AND hour BETWEEN ? AND ? GROUP BY hour ORDER BY hour`).all(ip, Math.floor(f / 3600) * 3600, t)
  const sites = db.prepare(`SELECT domain, SUM(hits) AS hits FROM dns_queries WHERE client_ip = ? AND queried_at BETWEEN ? AND ? GROUP BY domain ORDER BY hits DESC LIMIT 40`).all(ip, f, t)
  return { series, sites }
}
function outagesList(q) {
  const [f, t] = range(q)
  const now = Math.floor(Date.now() / 1000)
  const rows = getDB().prepare('SELECT id, kind, iface, started_at, ended_at FROM outages WHERE started_at <= ? AND (ended_at IS NULL OR ended_at >= ?) ORDER BY started_at DESC LIMIT 500').all(t, f)
  const list = rows.map(r => {
    const s = Math.max(r.started_at, f), e = Math.min(r.ended_at || now, t)
    return { ...r, ongoing: !r.ended_at, seconds: Math.max(0, e - s), totalSeconds: (r.ended_at || now) - r.started_at }
  })
  const down = list.filter(r => r.kind === 'internet' || r.kind === 'power').reduce((a, r) => a + r.seconds, 0)
  const span = Math.max(1, Math.min(t, now) - f)
  return {
    outages: list,
    summary: {
      count: list.filter(r => r.kind !== 'wan').length,
      wanCount: list.filter(r => r.kind === 'wan').length,
      downSeconds: down,
      availability: Math.max(0, Math.min(100, 100 - (down * 100 / span)))
    }
  }
}
function status() {
  return { usage: { ..._usageStatus }, dns: { ..._dnsStatus }, config: getConfig() }
}

// ─── Arranque ─────────────────────────────────────────────────────────────────
function start() {
  checkDowntimeAtBoot(); heartbeat()
  setInterval(heartbeat, 30000)
  setTimeout(sampleUsage, 15000)
  setInterval(sampleUsage, 30000)
  setInterval(() => { flushUsage(); flushDns() }, 60000)
  applyDnsState()
}

module.exports = { start, getConfig, setConfig, getRetention, recordWanEvent, usageByClient, usageOfClient, outagesList, status, parsePfStates, parseDnsLine, applySample, _internals: { get bucket() { return _bucket }, flushUsage, resetBase: () => { _prevFlows = new Map(); _bucket = new Map() } } }

'use strict'
// Honeypot: puertos señuelo en el propio firewall (Telnet, FTP, RDP, SMB, VNC...). Nadie legítimo los usa, así que
// cualquier conexión es un escaneo, un equipo infectado o alguien husmeando. Se registra quién fue y se avisa por el
// centro de alertas. Opcionalmente se actúa solo: IP externa -> bloqueada; equipo de la red local -> cuarentena.
// Por defecto el firewall no deja entrar tráfico desde Internet, así que los señuelos vigilan sobre todo la red local.
const fs = require('fs')
const os = require('os')
const net = require('net')
const path = require('path')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const CFG = path.join(CONF, 'honeypot.json')
const DB_DIR = process.env.COLTAN_DB_DIR || '/var/db/coltanos'
const EVENTS = path.join(DB_DIR, 'honeypot-events.json')
const MAX_EVENTS = 500
const MAX_SOCKETS = 100

// kind: cómo se comporta el señuelo
const PRESETS = [
  { port: 23,   name: 'Telnet', kind: 'telnet' },
  { port: 2323, name: 'Telnet (alt)', kind: 'telnet' },
  { port: 21,   name: 'FTP', kind: 'ftp' },
  { port: 3389, name: 'RDP', kind: 'raw' },
  { port: 445,  name: 'SMB', kind: 'raw' },
  { port: 5900, name: 'VNC', kind: 'vnc' },
  { port: 3306, name: 'MySQL', kind: 'raw' },
  { port: 1433, name: 'SQL Server', kind: 'raw' },
  { port: 6379, name: 'Redis', kind: 'redis' }
]
const DEFAULT_PORTS = [23, 21, 3389, 445, 5900]

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }
const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
const okIp = s => { const m = V4.exec(String(s || '').trim()); return !!m && m.slice(1).every(x => +x <= 255) }
const cleanIp = ip => String(ip || '').replace(/^::ffff:/, '')
function isPrivate(ip) {
  const p = ip.split('.').map(Number)
  return p[0] === 10 || p[0] === 127 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127)
}
const printable = (buf, n) => buf.toString('latin1').replace(/[^\x20-\x7e]/g, '.').slice(0, n)

// ── configuración ───────────────────────────────────────────────────────────
const CUSTOM_KINDS = ['raw', 'telnet', 'ftp', 'vnc', 'redis']
function cleanCustom(list) {
  const out = [], seen = new Set(PRESETS.map(p => p.port))
  let pp = 0; try { pp = Number(require('../config').PORT) || 0 } catch (e) {}
  for (const x of Array.isArray(list) ? list : []) {
    const port = Number(x && x.port)
    if (!Number.isInteger(port) || port < 1 || port > 65535 || seen.has(port) || port === pp) continue
    seen.add(port)
    out.push({ port, name: String(x.name || 'Port ' + port).replace(/[^\w .\-\/]/g, '').slice(0, 24) || 'Port ' + port, kind: CUSTOM_KINDS.includes(x.kind) ? x.kind : 'raw' })
  }
  return out.slice(0, 20)
}
// Qué hacer con cada señuelo: 'alert' (solo avisar) o 'block' (avisar y bloquear/aislar). Claves: port:23, trap:web...
function cleanActions(a) {
  const out = {}
  if (a && typeof a === 'object') for (const [k, v] of Object.entries(a)) if (/^(port:\d{1,5}|trap:[a-z]{2,10})$/.test(k) && (v === 'alert' || v === 'block')) out[k] = v
  return out
}
function allPresets(c) { return [...PRESETS, ...cleanCustom((c || readJSON(CFG, {})).custom)] }
function getConfig() {
  const c = readJSON(CFG, {})
  const valid = new Set(allPresets(c).map(p => p.port))
  return {
    enabled: c.enabled === true,
    custom: cleanCustom(c.custom),
    ports: [...new Set((Array.isArray(c.ports) ? c.ports : DEFAULT_PORTS).map(Number).filter(p => valid.has(p)))],
    auto: c.auto === true,
    actions: cleanActions(c.actions),
    ignore: [...new Set((Array.isArray(c.ignore) ? c.ignore : []).map(x => String(x).trim()).filter(okIp))].slice(0, 50)
  }
}
function saveConfig(b) {
  if ((Array.isArray(b.ignore) ? b.ignore : []).map(x => String(x).trim()).filter(Boolean).some(x => !okIp(x))) throw new Error('invalid_ip')
  const cfg = { enabled: b.enabled === true, custom: cleanCustom(b.custom), ports: Array.isArray(b.ports) ? b.ports : DEFAULT_PORTS, auto: b.auto === true, actions: cleanActions(b.actions), ignore: b.ignore }
  fs.mkdirSync(CONF, { recursive: true })
  fs.writeFileSync(CFG, JSON.stringify(cfg, null, 2))
  return apply()
}

// ── eventos ─────────────────────────────────────────────────────────────────
let events = null
function load() { if (!events) { events = readJSON(EVENTS, []); if (!Array.isArray(events)) events = [] } return events }
let saveT = null
function persist() {
  if (saveT) return
  saveT = setTimeout(() => { saveT = null; try { fs.mkdirSync(DB_DIR, { recursive: true }); fs.writeFileSync(EVENTS, JSON.stringify(events || [])) } catch (e) {} }, 2000)
  if (saveT.unref) saveT.unref()
}
function getEvents() { return load().slice(0, MAX_EVENTS) }
function clearEvents() { events = []; persist(); return { success: true } }

function localIps() {
  const s = new Set()
  for (const addrs of Object.values(os.networkInterfaces())) for (const a of addrs || []) if (a.family === 'IPv4' || a.family === 4) s.add(a.address)
  return s
}

const adminIps = new Map()   // ip -> ts: equipos con sesión de administrador (nunca se bloquean)
function markAdmin(ip) { ip = cleanIp(ip); adminIps.set(ip, Date.now()); if (adminIps.size > 200) adminIps.clear() }
function isAdmin(ip) { const t = adminIps.get(ip); return !!t && Date.now() - t < 12 * 3600 * 1000 }
const autoDone = new Map()   // ip -> ts (no repetir la acción automática)
async function autoAct(ip, key) {
  const cfg = getConfig()
  const action = cfg.actions[key] || (cfg.auto ? 'block' : 'alert')
  if (action !== 'block' || isAdmin(ip) || cfg.ignore.includes(ip) || localIps().has(ip) || /^127\./.test(ip)) return
  if (autoDone.has(ip) || autoDone.size > 2000) return
  autoDone.set(ip, Date.now())
  const fw = require('./firewall.service')
  try {
    if (isPrivate(ip)) {
      const q = require('./quarantine.service')
      let entry
      try { entry = await q.add({ ip, reason: 'Honeypot' }, 'honeypot', null) } catch (e) { return }
      await fw.generateAndReload()
      await q.killStates(entry.ips)
      try { require('./alerts.service').emit('quarantine_on', { name: entry.name || entry.mac || ip, ip, user: 'honeypot' }, { key: 'q:' + entry.id }) } catch (e) {}
    } else {
      await fw.blockIP(ip, 'Honeypot')
    }
  } catch (e) { console.error('[Honeypot] auto:', e.message) }
}

function record(ip, preset, detail) {
  const now = Date.now()
  const list = load()
  const trap = preset.trap || null
  const last = list.find(e => e.ip === ip && e.port === preset.port && (e.trap || null) === trap && now - e.ts < 60000)
  if (last) { last.count++; last.ts = now; if (detail && !last.detail) last.detail = detail; else if (detail && last.detail !== detail && last.detail.length < 80) last.detail += ' | ' + detail; persist(); return }
  const priv = isPrivate(ip)
  list.unshift({ ts: now, ip, port: preset.port, service: preset.name, detail: detail || '', count: 1, local: priv, trap })
  if (list.length > MAX_EVENTS) list.length = MAX_EVENTS
  persist()
  const cfg = getConfig()
  if (cfg.ignore.includes(ip)) return
  try { require('./alerts.service').emit(priv ? 'honeypot_lan' : 'honeypot_wan', { ip, service: preset.name, port: preset.port || '-' }, { key: 'hp:' + ip }) } catch (e) {}
  autoAct(ip, trap ? 'trap:' + trap : 'port:' + preset.port)
}

// ── señuelos ────────────────────────────────────────────────────────────────
let open = 0
function handler(preset) {
  return sock => {
    const ip = cleanIp(sock.remoteAddress)
    if (open >= MAX_SOCKETS) return sock.destroy()
    open++
    sock.setTimeout(30000, () => sock.destroy())
    sock.on('error', () => {})
    sock.on('close', () => { open-- })
    const ignored = getConfig().ignore.includes(ip)
    let seen = false, stage = 0, buf = ''
    const hit = d => { record(ip, preset, d); seen = true }
    const first = () => { if (!seen && !ignored) hit('') }
    try {
      if (preset.kind === 'telnet') {
        sock.write('\r\nUbuntu 18.04.6 LTS\r\nlogin: ')
        sock.on('data', d => {
          buf += d.toString('latin1').replace(/\xff[\xfb-\xfe]./g, '')
          if (buf.length > 2048) return sock.destroy()
          let i
          while ((i = buf.search(/[\r\n]/)) >= 0) {
            const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1).replace(/^[\r\n]+/, '')
            if (stage === 0) { first(); if (!ignored) hit('user: ' + printable(Buffer.from(line, 'latin1'), 32)); stage = 1; sock.write('Password: ') }
            else { stage = 0; sock.write('\r\nLogin incorrect\r\nlogin: ') }
          }
        })
      } else if (preset.kind === 'ftp') {
        sock.write('220 FTP server (vsFTPd 3.0.3) ready.\r\n')
        sock.on('data', d => {
          buf += d.toString('latin1'); if (buf.length > 2048) return sock.destroy()
          let i
          while ((i = buf.indexOf('\n')) >= 0) {
            const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1)
            const cmd = line.split(' ')[0].toUpperCase()
            first()
            if (cmd === 'USER') { if (!ignored) hit('user: ' + printable(Buffer.from(line.slice(5), 'latin1'), 32)); sock.write('331 Please specify the password.\r\n') }
            else if (cmd === 'PASS') sock.write('530 Login incorrect.\r\n')
            else if (cmd === 'QUIT') { sock.end('221 Goodbye.\r\n') }
            else sock.write('530 Please login with USER and PASS.\r\n')
          }
        })
      } else if (preset.kind === 'vnc') {
        sock.write('RFB 003.008\n'); first()
        sock.on('data', () => sock.destroy())
      } else if (preset.kind === 'redis') {
        first()
        sock.on('data', d => { if (!ignored) hit('cmd: ' + printable(d, 40)); sock.write('-NOAUTH Authentication required.\r\n') })
      } else {
        first()
        sock.on('data', d => { if (!seen || buf.length === 0) { buf = 'x'; if (!ignored) hit('data: ' + printable(d, 40)) } })
      }
    } catch (e) { try { sock.destroy() } catch (x) {} }
  }
}

const servers = new Map()   // port -> { server, state }
function status() {
  return allPresets().map(p => ({ port: p.port, name: p.name, state: servers.has(p.port) ? servers.get(p.port).state : 'off' }))
}
function stopAll() { for (const [, s] of servers) { try { s.server.close() } catch (e) {} } servers.clear() }
function listen(preset) {
  return new Promise(resolve => {
    const srv = net.createServer({ allowHalfOpen: false }, handler(preset))
    const entry = { server: srv, state: 'failed' }
    srv.on('error', e => { entry.state = e.code === 'EADDRINUSE' ? 'busy' : 'failed'; resolve() })
    srv.listen({ port: preset.port, host: '0.0.0.0', exclusive: true }, () => { entry.state = 'listening'; resolve() })
    servers.set(preset.port, entry)
  })
}
async function apply() {
  stopAll()
  const cfg = getConfig()
  if (cfg.enabled) for (const p of allPresets(cfg)) if (cfg.ports.includes(p.port)) await listen(p)
  return { config: cfg, status: status() }
}

module.exports = { markAdmin, isAdmin, PRESETS, getConfig, saveConfig, getEvents, clearEvents, apply, status, start: apply, _record: record, _handler: handler }

'use strict'
// Lista de IPs permitidas para entrar al panel (casa, oficina, etc.).
// Se controla en cada pedido HTTP (antes del login y de los archivos estáticos). Siempre pasan: el propio equipo
// (loopback) y, si "allowLocal" está activo (por defecto), las redes de las interfaces que NO son WAN (LAN, VLAN, VPN).
// Al activar o cambiar la lista se abre una ventana de confirmación: si el administrador no confirma que sigue
// teniendo acceso, se restaura la configuración anterior sola.
const fs = require('fs')
const os = require('os')
const path = require('path')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const CFG = path.join(CONF, 'panel-access.json')
const PENDING = path.join(CONF, 'panel-access.pending.json')
const IFACES = path.join(CONF, 'interfaces.json')
const CONFIRM_SECS = 60
const MAX_ENTRIES = 200

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }
function cleanIp(ip) { return String(ip || '').replace(/^::ffff:/, '') }
const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
function ip2n(ip) { const m = V4.exec(ip); if (!m || m.slice(1).some(x => +x > 255)) return null; return ((+m[1]) * 16777216) + ((+m[2]) << 16) + ((+m[3]) << 8) + (+m[4]) }

// "1.2.3.4" o "1.2.3.0/24" -> { net, bits } | null
function parseEntry(s) {
  s = String(s || '').trim()
  const m = /^([0-9.]+)(?:\/(\d{1,2}))?$/.exec(s)
  if (!m) return null
  const n = ip2n(m[1]); if (n === null) return null
  const bits = m[2] === undefined ? 32 : +m[2]
  if (bits < 0 || bits > 32) return null
  const size = Math.pow(2, 32 - bits)
  return { net: Math.floor(n / size) * size, size, text: m[1] + (m[2] === undefined ? '' : '/' + bits) }
}

// ---- configuración (se relee solo si el archivo cambió) ----
let cache = { mtime: -1, cfg: null }
function normalize(c) {
  c = c && typeof c === 'object' ? c : {}
  const entries = []
  for (const e of Array.isArray(c.entries) ? c.entries : []) {
    const p = parseEntry(e && e.ip)
    if (p && !entries.some(x => x.ip === p.text)) entries.push({ ip: p.text, label: String((e && e.label) || '').slice(0, 60), added: e.added || null })
  }
  return { enabled: c.enabled === true, allowLocal: c.allowLocal !== false, entries: entries.slice(0, MAX_ENTRIES) }
}
function getConfig() {
  let mt = 0
  try { mt = fs.statSync(CFG).mtimeMs } catch (e) { mt = 0 }
  if (cache.cfg && cache.mtime === mt) return cache.cfg
  const cfg = normalize(readJSON(CFG, {}))
  cfg._parsed = cfg.entries.map(e => parseEntry(e.ip))
  cache = { mtime: mt, cfg }
  return cfg
}
function writeConfig(c) {
  fs.mkdirSync(CONF, { recursive: true })
  const clean = normalize(c)
  const tmp = CFG + '.tmp'
  fs.writeFileSync(tmp, JSON.stringify(clean, null, 2)); fs.renameSync(tmp, CFG)
  cache = { mtime: -1, cfg: null }
  return clean
}
function publicConfig() { const c = getConfig(); return { enabled: c.enabled, allowLocal: c.allowLocal, entries: c.entries } }

// ---- redes locales (todas las interfaces menos las WAN) ----
let localCache = { at: 0, nets: [] }
function localNets() {
  if (Date.now() - localCache.at < 30000) return localCache.nets
  const roles = readJSON(IFACES, {})
  const nets = []
  const ifs = os.networkInterfaces()
  for (const [name, addrs] of Object.entries(ifs)) {
    if (roles[name] && roles[name].role === 'WAN') continue
    for (const a of addrs || []) {
      if (a.family !== 'IPv4' && a.family !== 4) continue
      const n = ip2n(a.address), mk = ip2n(a.netmask)
      if (n === null || mk === null) continue
      const bits = 32 - Math.log2(4294967296 - mk)
      if (!Number.isInteger(bits)) continue
      const size = Math.pow(2, 32 - bits)
      nets.push({ net: Math.floor(n / size) * size, size })
    }
  }
  localCache = { at: Date.now(), nets }
  return nets
}

function inNet(n, p) { return n >= p.net && n < p.net + p.size }
function isLoopback(ip) { return ip === '::1' || /^127\./.test(ip) }

function isAllowed(rawIp, cfg) {
  cfg = cfg || getConfig()
  if (!cfg.enabled) return true
  const ip = cleanIp(rawIp)
  if (isLoopback(ip)) return true
  const n = ip2n(ip)
  if (n === null) return false
  if (cfg._parsed.some(p => p && inNet(n, p))) return true
  if (cfg.allowLocal && localNets().some(p => inNet(n, p))) return true
  return false
}

// ---- intentos rechazados (memoria, últimos 50) ----
const denied = new Map()
function noteDenied(ip) {
  ip = cleanIp(ip)
  const d = denied.get(ip) || { ip, count: 0, last: 0 }
  d.count++; d.last = Date.now()
  denied.delete(ip); denied.set(ip, d)
  if (denied.size > 50) denied.delete(denied.keys().next().value)
}
function recentDenied() { return [...denied.values()].reverse() }

// ---- ventana de confirmación ----
let timer = null
function pendingInfo() { const p = readJSON(PENDING, null); return p && p.deadline ? { deadline: p.deadline } : null }
function clearPending() { if (timer) { clearTimeout(timer); timer = null } try { fs.unlinkSync(PENDING) } catch (e) {} }
function armTimer(deadline) {
  if (timer) clearTimeout(timer)
  timer = setTimeout(revert, Math.max(1000, deadline - Date.now()))
  if (timer.unref) timer.unref()
}
function revert() {
  const p = readJSON(PENDING, null)
  if (p && p.prev) writeConfig(p.prev)
  clearPending()
}
function confirm() { const had = !!pendingInfo(); clearPending(); return had }
// Al arrancar: si quedó una ventana abierta, se respeta el tiempo que faltaba (o se revierte si ya venció).
function recover() {
  const p = readJSON(PENDING, null)
  if (!p || !p.deadline) return
  if (p.deadline <= Date.now()) revert(); else armTimer(p.deadline)
}

// Guarda una configuración nueva. `reqIp` es la IP del administrador: si queda afuera de la lista, se agrega sola.
function save(input, reqIp) {
  const prev = publicConfig()
  const next = normalize({ enabled: input.enabled === true, allowLocal: input.allowLocal !== false, entries: input.entries })
  if (Array.isArray(input.entries) && input.entries.some(e => !parseEntry(e && e.ip))) throw new Error('invalid_entry')
  const me = cleanIp(reqIp)
  let autoAdded = null
  if (next.enabled && !isLoopback(me)) {
    const probe = { enabled: true, allowLocal: next.allowLocal, _parsed: next.entries.map(e => parseEntry(e.ip)) }
    if (!isAllowed(me, probe) && ip2n(me) !== null) {
      next.entries.push({ ip: me, label: 'Current IP (auto)', added: new Date().toISOString() })
      autoAdded = me
    }
  }
  const now = new Date().toISOString()
  next.entries.forEach(e => { if (!e.added) e.added = now })
  const alreadyPending = readJSON(PENDING, null)
  const saved = writeConfig(next)
  if (saved.enabled) {
    const deadline = Date.now() + CONFIRM_SECS * 1000
    fs.writeFileSync(PENDING, JSON.stringify({ prev: alreadyPending && alreadyPending.prev ? alreadyPending.prev : prev, deadline }))
    armTimer(deadline)
  } else {
    clearPending()
  }
  return { config: saved, autoAdded, confirmSeconds: saved.enabled ? CONFIRM_SECS : 0 }
}

module.exports = { getConfig, publicConfig, isAllowed, noteDenied, recentDenied, save, confirm, recover, pendingInfo, parseEntry, cleanIp, localNets, _paths: { CFG, PENDING } }

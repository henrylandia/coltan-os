'use strict'
// Rollback automatico de cambios del firewall hechos desde el panel.
// Antes de aplicar un cambio se guarda una copia de la configuracion. El panel (el navegador del
// administrador) debe volver a conectarse por una conexion NUEVA despues del cambio: si lo logra, el cambio
// se confirma solo; si no llega en N segundos (porque la regla nueva lo dejo afuera), se restaura lo anterior.
const fs = require('fs')
const path = require('path')
const { execFile } = require('child_process')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const PF_CONF = process.env.COLTAN_PF_CONF || '/etc/pf.conf'
const DIR = path.join(CONF, 'pf-rollback')
const SETTINGS = path.join(CONF, 'rollback.json')
const PENDING = path.join(DIR, 'pending.json')
const FILES = {   // nombre de copia -> archivo real
  'firewall-rules.json': path.join(CONF, 'firewall-rules.json'),
  'blocked-ips.json': path.join(CONF, 'blocked-ips.json'),
  'port-forwards.json': path.join(CONF, 'port-forwards.json'),
  'geoblock.json': path.join(CONF, 'geoblock.json'),
  'forced-dns.json': path.join(CONF, 'forced-dns.json'),
  'quarantine.json': path.join(CONF, 'quarantine.json'),
  'pf.conf': PF_CONF
}

let pending = null      // { armedAt, deadline, appliedAt, ip, kind, missing[] }
let timer = null
let lastEvent = null    // { type: 'confirmed'|'rolled_back', at, reason }

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }

function getSettings() {
  const s = readJSON(SETTINGS, {})
  let secs = parseInt(s.seconds, 10); if (!(secs >= 30 && secs <= 300)) secs = 60
  return { enabled: s.enabled !== false, seconds: secs }
}
function setSettings(enabled, seconds) {
  let secs = parseInt(seconds, 10); if (!(secs >= 30 && secs <= 300)) throw new Error('Seconds must be between 30 and 300')
  fs.mkdirSync(CONF, { recursive: true })
  fs.writeFileSync(SETTINGS, JSON.stringify({ enabled: !!enabled, seconds: secs }) + '\n')
  return getSettings()
}

function cleanIp(ip) { return String(ip || '').replace(/^::ffff:/, '') }

// Marca el momento en que se abrio cada conexion TCP (para saber si una peticion llego por una conexion nueva)
function trackSockets(server) {
  const tag = s => { try { if (!s._coltanT) s._coltanT = Date.now() } catch (e) {} }
  server.on('connection', tag)
  server.on('secureConnection', tag)
}

function persist() { try { fs.mkdirSync(DIR, { recursive: true }); if (pending) fs.writeFileSync(PENDING, JSON.stringify(pending)) } catch (e) {} }
function clearPending() {
  if (timer) { clearTimeout(timer); timer = null }
  pending = null
  try { fs.unlinkSync(PENDING) } catch (e) {}
}

// Toma la copia ANTES de aplicar el cambio. Devuelve { created } (false si ya habia una ventana abierta).
function arm(req, kind) {
  const st = getSettings()
  const now = Date.now()
  let created = false
  if (!pending) {
    fs.mkdirSync(DIR, { recursive: true })
    const missing = []
    for (const [name, real] of Object.entries(FILES)) {
      try { fs.copyFileSync(real, path.join(DIR, name)) } catch (e) { missing.push(name); try { fs.unlinkSync(path.join(DIR, name)) } catch (x) {} }
    }
    pending = { armedAt: now, kind, missing }
    created = true
  }
  pending.deadline = now + st.seconds * 1000
  pending.appliedAt = null
  pending.ip = cleanIp(req && req.ip)
  persist()
  if (timer) clearTimeout(timer)
  timer = setTimeout(() => { rollbackNow('timeout').catch(() => {}) }, st.seconds * 1000)
  return { created }
}

// El cambio ya se aplico: desde ahora el navegador debe reconectar por una conexion nueva
function applied() { if (pending) { pending.appliedAt = Date.now(); persist() } }

// Cancela la ventana si el cambio no llego a aplicarse (error de validacion, etc.)
function discard() { clearPending() }

async function rollbackNow(reason) {
  if (!pending) return { success: false, error: 'Nothing to roll back' }
  const p = pending
  clearPending()
  try {
    for (const [name, real] of Object.entries(FILES)) {
      if (p.missing && p.missing.includes(name)) { if (name !== 'pf.conf') { try { fs.unlinkSync(real) } catch (e) {} } continue }
      try { fs.copyFileSync(path.join(DIR, name), real) } catch (e) {}
    }
    const fw = require('./firewall.service')
    if (p.kind === 'config') {
      // edicion manual del pf.conf: se vuelve a cargar el archivo restaurado
      await new Promise(r => execFile('pfctl', ['-f', PF_CONF], () => r()))
    } else {
      await fw.generateAndReload()
    }
    console.log('[Rollback] Firewall restaurado (' + reason + ')')
  } catch (e) { console.error('[Rollback] error restaurando:', e.message) }
  lastEvent = { type: 'rolled_back', at: Date.now(), reason }
  if (reason !== 'manual') { try { require('./alerts.service').emit('rollback_auto', {}, { key: 'rb:' + Date.now() }) } catch (e) {} }
  return { success: true }
}

function confirm(how) {
  if (!pending) return { success: true }
  clearPending()
  lastEvent = { type: 'confirmed', at: Date.now(), reason: how }
  return { success: true }
}

// Lo consulta el navegador cada pocos segundos. Si llega por una conexion nueva despues del cambio, confirma.
function heartbeat(req, reply) {
  if (pending) {
    reply.header('connection', 'close')   // la proxima consulta tiene que abrir una conexion nueva
    const sockT = req.raw && req.raw.socket && req.raw.socket._coltanT
    if (pending.appliedAt && cleanIp(req.ip) === pending.ip && sockT && sockT > pending.appliedAt && Date.now() - pending.appliedAt >= 2000) {
      confirm('auto')
    }
  }
  return status()
}

function status() {
  const st = getSettings()
  return {
    enabled: st.enabled, seconds: st.seconds,
    pending: !!pending,
    secondsLeft: pending ? Math.max(0, Math.ceil((pending.deadline - Date.now()) / 1000)) : 0,
    lastEvent
  }
}

// Al arrancar: si quedo un cambio sin confirmar (el panel se reinicio en medio), se restaura
async function init() {
  const p = readJSON(PENDING, null)
  if (p && p.armedAt) { pending = p; await rollbackNow('restart') }
}

module.exports = { getSettings, setSettings, trackSockets, arm, applied, discard, rollbackNow, confirm, heartbeat, status, init }

'use strict'
// File Integrity Monitoring: vigila archivos/carpetas sensibles del sistema (passwd, sudoers,
// sshd_config, cron, etc.) y avisa si algo cambia fuera de una actualizacion de Coltan OS.
//
// Clave del diseño: cada actualizacion del panel se aplica con "git am" + "pm2 restart
// coltanos-backend" (ver flujo de deploy). Un reinicio del backend es, entonces, la señal de
// que puede haber un cambio legitimo dentro de la propia instalacion de Coltan OS (APP_DIR).
// Por eso, durante los primeros minutos despues de arrancar (BOOT_GRACE_MS), los cambios
// detectados DENTRO de APP_DIR se aceptan en silencio (sin alertar) y pasan a ser la nueva base.
// Cualquier otro cambio — en APP_DIR fuera de ese periodo, o en cualquier archivo del sistema
// vigilado — queda "pendiente" y genera una alerta hasta que un admin lo revisa y lo acepta.
const fs = require('fs')
const path = require('path')
const crypto = require('crypto')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const CFG = path.join(CONF, 'fim.json')
const BASELINE_FILE = path.join(CONF, 'fim-baseline.json')
const PENDING_FILE = path.join(CONF, 'fim-pending.json')
const EVENTS_FILE = path.join(CONF, 'fim-events.json')

const APP_DIR = path.resolve(__dirname, '../../..')
const BOOT_TS = Date.now()
const BOOT_GRACE_MS = 3 * 60 * 1000
const MAX_HASH_BYTES = 10 * 1024 * 1024
const MAX_DEPTH = 8
const MAX_EVENTS = 200

const DEFAULT_PATHS = [
  { path: '/etc/passwd', recursive: false },
  { path: '/etc/master.passwd', recursive: false },
  { path: '/etc/group', recursive: false },
  { path: '/etc/sudoers', recursive: false },
  { path: '/etc/rc.conf', recursive: false },
  { path: '/etc/crontab', recursive: false },
  { path: '/etc/login.conf', recursive: false },
  { path: '/etc/ssh/sshd_config', recursive: false },
  { path: '/var/cron/tabs', recursive: true }
]

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }
function writeJSON(f, v) { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, JSON.stringify(v, null, 2)) }

function getConfig() {
  return readJSON(CFG, { enabled: false, intervalMinutes: 60, paths: DEFAULT_PATHS.slice(), ignore: [] })
}
function getBaseline() { return readJSON(BASELINE_FILE, {}) }
function saveBaseline(b) { writeJSON(BASELINE_FILE, b) }
function getPending() { return readJSON(PENDING_FILE, { addedPaths: [], removedPaths: [], modifiedPaths: [], detectedAt: null }) }
function savePending(p) { writeJSON(PENDING_FILE, p) }
function getEvents() { return readJSON(EVENTS_FILE, []) }
function pushEvent(ev) {
  const list = getEvents()
  list.unshift(ev)
  if (list.length > MAX_EVENTS) list.length = MAX_EVENTS
  writeJSON(EVENTS_FILE, list)
}

function isUnderAppDir(p) {
  return p === APP_DIR || p.startsWith(APP_DIR + path.sep)
}

function hashFile(p) {
  try { return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex') } catch (e) { return null }
}

function statEntry(p, st) {
  const size = st.size
  return { size, mtimeMs: Math.floor(st.mtimeMs), hash: size <= MAX_HASH_BYTES ? hashFile(p) : null }
}

// Recorre una entrada configurada (archivo o carpeta) y vuelca {ruta: {size,mtimeMs,hash}} en `out`.
// No sigue symlinks (evita loops y que un symlink saque la vigilancia fuera de lo pensado).
// Si `recursive` es false, solo mira el primer nivel de una carpeta (no entra en subcarpetas).
function collectPath(entry, out, ignore) {
  const root = entry.path
  const recursive = !!entry.recursive
  let rootStat
  try { rootStat = fs.lstatSync(root) } catch (e) { return }
  if (rootStat.isSymbolicLink()) return
  if (rootStat.isFile()) { out[root] = statEntry(root, rootStat); return }
  if (!rootStat.isDirectory()) return

  const visited = new Set()
  const stack = [{ p: root, depth: 0 }]
  while (stack.length) {
    const { p, depth } = stack.pop()
    if (ignore.some(pat => pat && p.includes(pat))) continue
    let s
    try { s = fs.lstatSync(p) } catch (e) { continue }
    if (s.isSymbolicLink()) continue
    if (s.isFile()) { out[p] = statEntry(p, s); continue }
    if (!s.isDirectory()) continue
    if (depth >= 1 && !recursive) continue
    if (depth > MAX_DEPTH) continue
    let real; try { real = fs.realpathSync(p) } catch (e) { real = p }
    if (visited.has(real)) continue
    visited.add(real)
    let names = []
    try { names = fs.readdirSync(p) } catch (e) { continue }
    for (const n of names) stack.push({ p: path.join(p, n), depth: depth + 1 })
  }
}

function scanAll(cfg) {
  const out = {}
  const ignore = cfg.ignore || []
  for (const entry of (cfg.paths || [])) collectPath(entry, out, ignore)
  return out
}

function diff(baseline, current) {
  const added = [], removed = [], modified = []
  for (const p of Object.keys(current)) {
    if (!(p in baseline)) { added.push(p); continue }
    const a = baseline[p], b = current[p]
    const changed = (a.hash !== null && b.hash !== null) ? (a.hash !== b.hash) : (a.size !== b.size || a.mtimeMs !== b.mtimeMs)
    if (changed) modified.push(p)
  }
  for (const p of Object.keys(baseline)) if (!(p in current)) removed.push(p)
  return { added, removed, modified }
}

function samePendingSets(a, b) {
  const eq = (x, y) => JSON.stringify([...x].sort()) === JSON.stringify([...y].sort())
  return eq(a.addedPaths, b.addedPaths) && eq(a.removedPaths, b.removedPaths) && eq(a.modifiedPaths, b.modifiedPaths)
}

async function scan() {
  const cfg = getConfig()
  if (!cfg.enabled) return { skipped: true }
  const current = scanAll(cfg)
  const baseline = getBaseline()

  if (!Object.keys(baseline).length) {
    // Primera vez: esto pasa a ser la base, no hay nada previo con que comparar todavia.
    saveBaseline(current)
    savePending({ addedPaths: [], removedPaths: [], modifiedPaths: [], detectedAt: null })
    return { first: true, total: Object.keys(current).length }
  }

  const { added, removed, modified } = diff(baseline, current)
  const inGrace = Date.now() - BOOT_TS < BOOT_GRACE_MS
  const keep = { added: [], removed: [], modified: [] }
  let autoAccepted = 0
  for (const p of added) { if (inGrace && isUnderAppDir(p)) { baseline[p] = current[p]; autoAccepted++ } else keep.added.push(p) }
  for (const p of modified) { if (inGrace && isUnderAppDir(p)) { baseline[p] = current[p]; autoAccepted++ } else keep.modified.push(p) }
  for (const p of removed) { if (inGrace && isUnderAppDir(p)) { delete baseline[p]; autoAccepted++ } else keep.removed.push(p) }
  if (autoAccepted) saveBaseline(baseline)

  const prevPending = getPending()
  const nextPending = { addedPaths: keep.added, removedPaths: keep.removed, modifiedPaths: keep.modified, detectedAt: prevPending.detectedAt }
  const total = keep.added.length + keep.removed.length + keep.modified.length
  const same = samePendingSets(prevPending, nextPending)
  if (total && !same) nextPending.detectedAt = Date.now()
  if (!total) nextPending.detectedAt = null
  savePending(nextPending)

  if (total && !same) {
    pushEvent({ ts: Date.now(), added: keep.added, removed: keep.removed, modified: keep.modified })
    try { require('./alerts.service').emit('fim_changes_detected', { count: total }, { key: 'fim:pending' }) } catch (e) {}
  }
  return { changed: total, autoAccepted }
}

function status() {
  const cfg = getConfig()
  const pending = getPending()
  let lastScanAt = null
  try { lastScanAt = fs.statSync(BASELINE_FILE).mtimeMs } catch (e) {}
  let totalFiles = 0
  const hasBaseline = fs.existsSync(BASELINE_FILE)
  if (hasBaseline) totalFiles = Object.keys(getBaseline()).length
  return {
    enabled: !!cfg.enabled,
    hasBaseline,
    lastScanAt,
    totalFiles,
    pendingCount: pending.addedPaths.length + pending.removedPaths.length + pending.modifiedPaths.length,
    pendingSince: pending.detectedAt
  }
}

function baselineNow() {
  const cfg = getConfig()
  const current = scanAll(cfg)
  saveBaseline(current)
  savePending({ addedPaths: [], removedPaths: [], modifiedPaths: [], detectedAt: null })
  try { require('./alerts.service').emit('fim_baseline_updated', {}, { key: 'fim:baseline' }) } catch (e) {}
  return { total: Object.keys(current).length }
}

function acceptPath(p) {
  const cfg = getConfig()
  const current = scanAll(cfg)
  const baseline = getBaseline()
  if (p in current) baseline[p] = current[p]; else delete baseline[p]
  saveBaseline(baseline)
  const pend = getPending()
  pend.addedPaths = pend.addedPaths.filter(x => x !== p)
  pend.removedPaths = pend.removedPaths.filter(x => x !== p)
  pend.modifiedPaths = pend.modifiedPaths.filter(x => x !== p)
  if (!pend.addedPaths.length && !pend.removedPaths.length && !pend.modifiedPaths.length) pend.detectedAt = null
  savePending(pend)
  return { ok: true }
}

function acceptAll() { return baselineNow() }

let timer = null
function start() {
  if (timer) { clearInterval(timer); timer = null }
  const cfg = getConfig()
  if (!cfg.enabled) return
  scan().catch(() => {})
  const ms = Math.max(5, parseInt(cfg.intervalMinutes) || 60) * 60 * 1000
  timer = setInterval(() => { scan().catch(() => {}) }, ms)
}

function saveConfig(patch) {
  const cur = getConfig()
  const next = { ...cur, ...patch }
  writeJSON(CFG, next)
  start()
  return next
}

module.exports = {
  getConfig, saveConfig, status, getPending, getEvents, scan, baselineNow, acceptPath, acceptAll, start,
  DEFAULT_PATHS
}

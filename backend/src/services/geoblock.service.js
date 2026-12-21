'use strict'
// Bloqueo por país: baja los rangos IP de cada país y los carga en una tabla de PF.
// Dos fuentes, se SUMAN: (1) ipdeny.com (registros oficiales RIR) y (2) DB-IP Lite country (geolocalización real,
// la que ve un VPN/proxy en otro país). Así se bloquea tanto por registro como por ubicación geográfica.
const fs = require('fs')
const path = require('path')
const https = require('https')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const CFG = path.join(CONF, 'geoblock.json')
const DIR = path.join(CONF, 'geo')
const TABLE = path.join(DIR, 'blocked.table')
const MAX_AGE = 7 * 86400 * 1000
const CC = /^[A-Z]{2}$/

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }

function getConfig() {
  const c = readJSON(CFG, {})
  return {
    enabled: c.enabled === true,
    outbound: c.outbound === true,
    countries: Array.isArray(c.countries) ? [...new Set(c.countries.filter(x => CC.test(x)))].sort() : [],
    updated: c.updated && typeof c.updated === 'object' ? c.updated : {}
  }
}
function saveConfig(c) {
  fs.mkdirSync(CONF, { recursive: true })
  const tmp = CFG + '.tmp'
  fs.writeFileSync(tmp, JSON.stringify(c, null, 2)); fs.renameSync(tmp, CFG)
}

function zoneFile(cc) { return path.join(DIR, cc.toLowerCase() + '.zone') }
function readIpdeny(cc) {
  try {
    return fs.readFileSync(zoneFile(cc), 'utf8').split('\n').map(s => s.trim()).filter(s => /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(s))
  } catch (e) { return null }
}

// ---- DB-IP (geolocalización): CSV "inicio,fin,PAÍS" → rangos → CIDR ----
const DBIP_FILE = path.join(DIR, 'dbip-country-ipv4.csv')
const DBIP_URLS = [
  'https://cdn.jsdelivr.net/npm/@ip-location-db/dbip-country/dbip-country-ipv4.csv',
  'https://raw.githubusercontent.com/sapics/ip-location-db/main/dbip-country/dbip-country-ipv4.csv'
]
let dbipCache = { mtime: 0, map: null }
function ip2n(ip) { const p = ip.split('.'); return ((+p[0]) * 16777216) + ((+p[1]) << 16) + ((+p[2]) << 8) + (+p[3]) }
function n2ip(n) { return [Math.floor(n / 16777216) % 256, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.') }
function rangeToCidrs(a, b) {
  const out = []
  while (a <= b) {
    let size = 1
    while (size < 4294967296 && a % (size * 2) === 0 && a + size * 2 - 1 <= b) size *= 2
    out.push(n2ip(a) + '/' + (32 - Math.log2(size)))
    a += size
  }
  return out
}
function dbipMap() {
  let st; try { st = fs.statSync(DBIP_FILE) } catch (e) { return null }
  if (dbipCache.map && dbipCache.mtime === st.mtimeMs) return dbipCache.map
  const map = new Map()
  const text = fs.readFileSync(DBIP_FILE, 'utf8')
  for (const line of text.split('\n')) {
    const m = /^(\d{1,3}(?:\.\d{1,3}){3}),(\d{1,3}(?:\.\d{1,3}){3}),([A-Z]{2})$/.exec(line.trim())
    if (!m) continue
    const a = ip2n(m[1]), b = ip2n(m[2])
    let arr = map.get(m[3]); if (!arr) { arr = []; map.set(m[3], arr) }
    const last = arr[arr.length - 1]
    if (last && last[1] + 1 === a) last[1] = b; else arr.push([a, b])   // une rangos contiguos
  }
  dbipCache = { mtime: st.mtimeMs, map }
  return map
}
function readDbip(cc) {
  const map = dbipMap()
  if (!map) return null
  const arr = map.get(cc.toUpperCase())
  if (!arr) return []
  const out = []
  for (const [a, b] of arr) out.push(...rangeToCidrs(a, b))
  return out
}
async function downloadDbip() {
  let text = null, lastErr
  for (const u of DBIP_URLS) {
    try { text = await fetchText(u, 60000, 64 * 1024 * 1024); break } catch (e) { lastErr = e }
  }
  if (!text) throw lastErr || new Error('dbip')
  const n = text.split('\n').filter(l => /^\d{1,3}(\.\d{1,3}){3},\d{1,3}(\.\d{1,3}){3},[A-Z]{2}$/.test(l.trim())).length
  if (n < 10000) throw new Error('dbip too small')
  fs.mkdirSync(DIR, { recursive: true })
  fs.writeFileSync(DBIP_FILE + '.tmp', text); fs.renameSync(DBIP_FILE + '.tmp', DBIP_FILE)
  return n
}

// Unión de las dos fuentes. null = no hay ninguna lista descargada para ese país.
function readZone(cc) {
  const a = readIpdeny(cc), b = readDbip(cc)
  if (a === null && (b === null || !b.length)) return null
  return [...new Set([...(a || []), ...(b || [])])]
}

function fetchText(url, timeout = 30000, maxBytes = 8 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { timeout, headers: { 'User-Agent': 'ColtanOS' } }, res => {
      if (res.statusCode !== 200) { res.resume(); return reject(new Error('HTTP ' + res.statusCode)) }
      let d = ''
      res.on('data', c => { d += c; if (d.length > maxBytes) req.destroy(new Error('too big')) })
      res.on('end', () => resolve(d))
    })
    req.on('timeout', () => req.destroy(new Error('timeout')))
    req.on('error', reject)
  })
}

async function downloadZone(cc) {
  const lc = cc.toLowerCase()
  const text = await fetchText(`https://www.ipdeny.com/ipblocks/data/aggregated/${lc}-aggregated.zone`)
  const lines = text.split('\n').map(s => s.trim()).filter(s => /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(s))
  if (!lines.length) throw new Error('empty')
  fs.mkdirSync(DIR, { recursive: true })
  fs.writeFileSync(zoneFile(cc), lines.join('\n') + '\n')
  return lines.length
}

// Descarga (con concurrencia 4) las listas que falten o estén vencidas. Devuelve los países que fallaron.
async function ensureZones(countries, force) {
  const cfg = getConfig()
  const now = Date.now()
  // Base de geolocalización (un solo archivo para todos los países)
  if (force || !fs.existsSync(DBIP_FILE) || !cfg.updated.dbip || now - cfg.updated.dbip > MAX_AGE) {
    try { await downloadDbip(); cfg.updated.dbip = Date.now() } catch (e) { /* si ya había copia, se sigue usando; si no, queda solo ipdeny */ }
  }
  const todo = countries.filter(cc => force || !readIpdeny(cc) || !cfg.updated[cc] || now - cfg.updated[cc] > MAX_AGE)
  const failed = []
  let i = 0
  const worker = async () => {
    while (i < todo.length) {
      const cc = todo[i++]
      try { await downloadZone(cc); cfg.updated[cc] = Date.now() }
      catch (e) { if (!readZone(cc) || !(readZone(cc) || []).length) failed.push(cc) }   // si ya había una copia vieja, se sigue usando
    }
  }
  await Promise.all([worker(), worker(), worker(), worker()])
  const c2 = getConfig(); c2.updated = { ...c2.updated, ...cfg.updated }; saveConfig({ ...c2 })
  return failed
}

// Escribe la tabla de PF con todos los rangos de los países elegidos. Devuelve cantidad de rangos.
function writeTable() {
  const cfg = getConfig()
  const set = new Set()
  if (cfg.enabled) for (const cc of cfg.countries) { const z = readZone(cc); if (z) z.forEach(l => set.add(l)) }
  fs.mkdirSync(DIR, { recursive: true })
  fs.writeFileSync(TABLE, [...set].join('\n') + (set.size ? '\n' : ''))
  return set.size
}

// Fragmentos para pf.conf (los usa firewall.service). Si no hay nada que bloquear devuelve vacíos.
function pfSnippets() {
  const cfg = getConfig()
  if (!cfg.enabled || !cfg.countries.length) return { options: '', rules: '' }
  const n = writeTable()
  if (!n) return { options: '', rules: '' }
  return {
    options: `set limit table-entries ${Math.max(200000, n * 2 + 100000)}\n`,
    rules: `\n# Geo-blocking (${cfg.countries.join(',')})\ntable <geo_block> persist file "${TABLE}"\nblock in quick from <geo_block> to any\n` +
      (cfg.outbound ? 'block out quick from any to <geo_block>\n' : '')
  }
}

function summary() {
  const cfg = getConfig()
  const ranges = {}
  for (const cc of cfg.countries) { const z = readZone(cc); ranges[cc] = z ? z.length : 0 }
  return { ...cfg, ranges, totalRanges: Object.values(ranges).reduce((a, b) => a + b, 0) }
}

function validate(body) {
  const countries = Array.isArray(body && body.countries) ? body.countries.map(x => String(x).toUpperCase()) : []
  if (countries.length > 250 || !countries.every(c => CC.test(c))) throw new Error('invalid_countries')
  return { enabled: body.enabled === true, outbound: body.outbound === true, countries: [...new Set(countries)].sort() }
}

// Mejor esfuerzo: país de la IP pública del equipo (para avisar si el admin se va a bloquear a sí mismo).
let _home = { at: 0, cc: null }
async function homeCountry() {
  if (Date.now() - _home.at < 3600000) return _home.cc
  try {
    const ip = JSON.parse(await fetchText('https://api.ipify.org?format=json', 5000)).ip
    const g = JSON.parse(await new Promise((res, rej) => require('http').get(`http://ip-api.com/json/${ip}?fields=countryCode`, { timeout: 5000 }, r => { let d = ''; r.on('data', c => d += c); r.on('end', () => res(d)) }).on('error', rej)))
    _home = { at: Date.now(), cc: CC.test(g.countryCode || '') ? g.countryCode : null }
  } catch (e) { _home = { at: Date.now(), cc: null } }
  return _home.cc
}

// Renovación semanal automática de las listas de los países bloqueados.
function startAutoRefresh(reload) {
  const run = async () => {
    try {
      const cfg = getConfig()
      if (!cfg.enabled || !cfg.countries.length) return
      await ensureZones(cfg.countries, false)
      await reload()
    } catch (e) { console.error('[GeoBlock] auto-refresh:', e.message) }
  }
  setTimeout(run, 10 * 60 * 1000)
  setInterval(run, 24 * 60 * 60 * 1000)
}

// ¿Cuántos rangos tiene cargados el firewall en la tabla de países? (null = la tabla no existe)
function loadedCount() {
  return new Promise(resolve => {
    require('child_process').execFile('pfctl', ['-t', 'geo_block', '-T', 'show'], { timeout: 8000, maxBuffer: 64 * 1024 * 1024 }, (err, out) => {
      if (err) return resolve(null)
      resolve(String(out).split('\n').filter(l => l.trim()).length)
    })
  })
}

// Prueba una IP: ¿la bloquea hoy el firewall? ¿qué país le asigna un servicio de geolocalización?
async function checkIp(ip) {
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip) || ip.split('.').some(n => +n > 255)) throw new Error('invalid_ip')
  const blocked = await new Promise(resolve => {
    require('child_process').execFile('pfctl', ['-t', 'geo_block', '-T', 'test', ip], { timeout: 8000 }, (err, out, errout) => {
      const t = String(out || '') + String(errout || '')
      resolve(/^1\/1/.test(t.trim()) || /\b1\/1 addresses match/.test(t) ? true : (/does not exist/i.test(t) ? null : false))
    })
  })
  let geo = null
  try {
    geo = JSON.parse(await new Promise((res, rej) => require('http').get(`http://ip-api.com/json/${ip}?fields=status,countryCode,country,isp,proxy,hosting`, { timeout: 6000 }, r => { let d = ''; r.on('data', c => d += c); r.on('end', () => res(d)) }).on('error', rej)))
    if (geo.status !== 'success') geo = null
  } catch (e) { geo = null }
  const cfg = getConfig()
  return {
    ip, blocked, active: cfg.enabled && cfg.countries.length > 0,
    countryCode: geo && geo.countryCode || null, country: geo && geo.country || null, isp: geo && geo.isp || null,
    proxy: !!(geo && (geo.proxy || geo.hosting)),
    selected: !!(geo && cfg.countries.includes(geo.countryCode))
  }
}

module.exports = { loadedCount, checkIp, getConfig, saveConfig, validate, ensureZones, writeTable, pfSnippets, summary, homeCountry, startAutoRefresh, readZone, _paths: { DIR, TABLE, CFG } }

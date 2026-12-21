'use strict'
// Bloqueo por país: baja los rangos IP de cada país (ipdeny.com, agregados) y los carga en una tabla de PF.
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
function readZone(cc) {
  try {
    return fs.readFileSync(zoneFile(cc), 'utf8').split('\n').map(s => s.trim()).filter(s => /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(s))
  } catch (e) { return null }
}

function fetchText(url, timeout = 30000) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { timeout, headers: { 'User-Agent': 'ColtanOS' } }, res => {
      if (res.statusCode !== 200) { res.resume(); return reject(new Error('HTTP ' + res.statusCode)) }
      let d = ''
      res.on('data', c => { d += c; if (d.length > 8 * 1024 * 1024) req.destroy(new Error('too big')) })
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
  const todo = countries.filter(cc => force || !readZone(cc) || !cfg.updated[cc] || now - cfg.updated[cc] > MAX_AGE)
  const failed = []
  let i = 0
  const worker = async () => {
    while (i < todo.length) {
      const cc = todo[i++]
      try { await downloadZone(cc); cfg.updated[cc] = Date.now() }
      catch (e) { if (!readZone(cc)) failed.push(cc) }   // si ya había una copia vieja, se sigue usando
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

module.exports = { getConfig, saveConfig, validate, ensureZones, writeTable, pfSnippets, summary, homeCountry, startAutoRefresh, readZone, _paths: { DIR, TABLE, CFG } }

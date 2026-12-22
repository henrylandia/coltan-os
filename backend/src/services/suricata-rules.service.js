'use strict'
// Actualización de las reglas de Suricata (Emerging Threats Open). Baja el paquete oficial, verifica su MD5, lo prueba
// con el propio Suricata (suricata -T) y recién entonces lo deja en uso (recarga en vivo, sin cortar la vigilancia).
// Si algo falla, vuelve a las reglas anteriores. Se chequea una vez por día.
const fs = require('fs')
const path = require('path')
const https = require('https')
const crypto = require('crypto')
const { execFile } = require('child_process')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const CFG = path.join(CONF, 'suricata-rules.json')
const RULES_DIR = process.env.COLTAN_RULES_DIR || '/usr/local/etc/suricata/rules'
const BACKUP_DIR = RULES_DIR + '.bak'
const SURICATA_CONF = '/usr/local/etc/suricata/suricata.yaml'
const WORK = '/var/tmp/coltan-rules'
const BASE = 'https://rules.emergingthreats.net/open'
const DAY = 24 * 3600 * 1000
const MAX_TAR = 120 * 1024 * 1024

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }
function getState() {
  const c = readJSON(CFG, {})
  return {
    auto: c.auto !== false,
    lastCheck: c.lastCheck || null, lastUpdate: c.lastUpdate || null,
    lastResult: c.lastResult || null, md5: c.md5 || null, rules: c.rules || null
  }
}
function save(patch) {
  const s = { ...getState(), ...patch }
  fs.mkdirSync(CONF, { recursive: true })
  fs.writeFileSync(CFG, JSON.stringify(s, null, 2))
  return s
}
function setAuto(v) { return save({ auto: v === true }) }

function run(cmd, args, timeout) {
  return new Promise(resolve => execFile(cmd, args, { timeout, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => resolve({ err, out: String(stdout || ''), errOut: String(stderr || '') })))
}

function get(url, redirects = 3) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { timeout: 60000, headers: { 'User-Agent': 'ColtanOS' } }, res => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirects > 0) { res.resume(); return resolve(get(new URL(res.headers.location, url).toString(), redirects - 1)) }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error('http_' + res.statusCode)) }
      resolve(res)
    })
    req.on('timeout', () => req.destroy(new Error('timeout')))
    req.on('error', reject)
  })
}
async function fetchText(url) {
  const res = await get(url); let d = ''
  for await (const c of res) { d += c; if (d.length > 4096) break }
  return d
}
async function download(url, file) {
  const res = await get(url)
  const hash = crypto.createHash('md5'); let size = 0
  await new Promise((resolve, reject) => {
    const out = fs.createWriteStream(file)
    res.on('data', c => { size += c.length; hash.update(c); if (size > MAX_TAR) { res.destroy(new Error('too_big')) } })
    res.on('error', reject); out.on('error', reject); out.on('finish', resolve)
    res.pipe(out)
  })
  return hash.digest('hex')
}

async function suricataVersion() {
  const r = await run('suricata', ['-V'], 10000)
  const m = /version\s+(\d+\.\d+\.\d+)/i.exec(r.out + r.errOut)
  return m ? m[1] : null
}
async function pickUrl(ver) {
  const cands = []
  if (ver) { cands.push('suricata-' + ver); const p = ver.split('.'); cands.push('suricata-' + p[0] + '.' + p[1] + '.0') }
  cands.push('suricata-6.0.0')
  for (const c of [...new Set(cands)]) {
    try { const md5 = (await fetchText(`${BASE}/${c}/emerging.rules.tar.gz.md5`)).trim().split(/\s+/)[0]; if (/^[0-9a-f]{32}$/i.test(md5)) return { dir: c, md5: md5.toLowerCase() } } catch (e) {}
  }
  throw new Error('no_source')
}

// Cantidad de reglas activas y fecha del juego de reglas en disco
let countCache = { at: 0, n: null, date: null }
async function rulesInfo() {
  if (Date.now() - countCache.at < 10 * 60 * 1000) return countCache
  let date = null
  try { for (const f of fs.readdirSync(RULES_DIR)) if (f.endsWith('.rules')) { const t = fs.statSync(path.join(RULES_DIR, f)).mtimeMs; if (!date || t > date) date = t } } catch (e) {}
  let n = null
  const r = await run('sh', ['-c', `cat '${RULES_DIR}'/*.rules 2>/dev/null | grep -c -E '^(alert|drop|reject|pass) '`], 60000)
  if (/^\d+$/.test(r.out.trim())) n = +r.out.trim()
  countCache = { at: Date.now(), n, date }
  return countCache
}

let busy = false
async function updateNow(force) {
  if (busy) return { success: false, error: 'busy' }
  busy = true
  const stamp = Date.now()
  const fail = (code) => { save({ lastCheck: stamp, lastResult: { ok: false, code, ts: stamp } }); emitAlert('suricata_rules_failed', { reason: code }); return { success: false, error: code } }
  try {
    const ver = await suricataVersion()
    if (!ver) return fail('no_suricata')
    let src
    try { src = await pickUrl(ver) } catch (e) { return fail('download') }
    const st = getState()
    if (!force && st.md5 === src.md5) { save({ lastCheck: stamp, lastResult: { ok: true, code: 'up_to_date', ts: stamp } }); return { success: true, upToDate: true } }

    fs.rmSync(WORK, { recursive: true, force: true }); fs.mkdirSync(WORK, { recursive: true })
    const tar = path.join(WORK, 'emerging.rules.tar.gz')
    let md5
    try { md5 = await download(`${BASE}/${src.dir}/emerging.rules.tar.gz`, tar) } catch (e) { return fail('download') }
    if (md5 !== src.md5) return fail('checksum')

    const ex = path.join(WORK, 'x'); fs.mkdirSync(ex)
    const t = await run('tar', ['-xzf', tar, '-C', ex], 120000)
    if (t.err) return fail('extract')
    const newDir = path.join(ex, 'rules')
    let files = []
    try { files = fs.readdirSync(newDir).filter(f => f.endsWith('.rules')) } catch (e) {}
    if (files.length < 10) return fail('invalid_package')

    // copia de seguridad y reemplazo
    fs.rmSync(BACKUP_DIR, { recursive: true, force: true })
    fs.mkdirSync(RULES_DIR, { recursive: true })
    const bk = await run('cp', ['-Rp', RULES_DIR, BACKUP_DIR], 60000)
    if (bk.err) return fail('backup')
    for (const f of files) fs.copyFileSync(path.join(newDir, f), path.join(RULES_DIR, f))

    // prueba con Suricata: si no las acepta, se vuelve atrás
    const test = await run('suricata', ['-T', '-c', SURICATA_CONF], 180000)
    if (test.err) {
      for (const f of files) { try { fs.rmSync(path.join(RULES_DIR, f)) } catch (e) {} }
      await run('sh', ['-c', `cp -Rp '${BACKUP_DIR}'/. '${RULES_DIR}'/`], 60000)
      return fail('rejected')
    }
    await run('pkill', ['-USR2', '-x', 'suricata'], 10000)   // recarga las reglas en vivo
    countCache = { at: 0, n: null, date: null }
    const info = await rulesInfo()
    fs.rmSync(WORK, { recursive: true, force: true })
    save({ lastCheck: stamp, lastUpdate: stamp, md5: src.md5, rules: info.n, lastResult: { ok: true, code: 'updated', ts: stamp } })
    emitAlert('suricata_rules_updated', { count: info.n == null ? '-' : info.n })
    return { success: true, updated: true, rules: info.n }
  } catch (e) {
    return fail('error')
  } finally { busy = false }
}
function emitAlert(code, params) { try { require('./alerts.service').emit(code, params, { key: code }) } catch (e) {} }

async function status() {
  const st = getState(), info = await rulesInfo()
  return { ...st, busy, rules: info.n != null ? info.n : st.rules, rulesDate: info.date }
}

let timer = null
function start() {
  if (timer) return
  const tick = () => { const s = getState(); if (s.auto && (!s.lastCheck || Date.now() - s.lastCheck > DAY)) updateNow(false).catch(() => {}) }
  setTimeout(tick, 10 * 60 * 1000).unref()
  timer = setInterval(tick, 3600 * 1000)
  if (timer.unref) timer.unref()
}

module.exports = { status, updateNow, setAuto, start, getState }

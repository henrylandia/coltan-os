'use strict'
// Centro de alertas: un unico lugar por donde pasan los eventos del sistema.
//  - Se guardan (ultimos 300) y se muestran en la campanita del panel.
//  - Segun la configuracion, tambien salen por Telegram, mail y webhook.
//  - Si un envio falla (p.ej. se cayo Internet) queda en cola y se reintenta.
const fs = require('fs')
const os = require('os')
const path = require('path')
const { execFile } = require('child_process')
const { LANGS, CATEGORIES, CODES } = require('./alert-catalog')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const STORE = path.join(CONF, 'alerts.json')
const CFG = path.join(CONF, 'alerts-config.json')
const SETTINGS = path.join(CONF, 'settings.json')
const MAX_ITEMS = 300

let items = null          // cache en memoria (mas nuevo primero)
let saveTimer = null
const lastByKey = new Map()
const outbox = []         // envios pendientes de reintento
let sentWindow = []       // marcas de tiempo de envios externos (anti-inundacion)
let suppressed = 0

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }
function lang() { try { return require('./language.service').getLang() } catch (e) { return 'es' } }
function li(l) { const i = LANGS.indexOf(l); return i < 0 ? 0 : i }

// ── almacenamiento ──────────────────────────────────────────────────────────
function load() { if (!items) { const a = readJSON(STORE, []); items = Array.isArray(a) ? a : [] } return items }
function persistSoon() {
  if (saveTimer) return
  saveTimer = setTimeout(() => {
    saveTimer = null
    try { fs.mkdirSync(CONF, { recursive: true }); fs.writeFileSync(STORE, JSON.stringify(items)) } catch (e) {}
  }, 1500)
}

// ── configuracion ───────────────────────────────────────────────────────────
function getConfig() {
  const c = readJSON(CFG, {})
  const tg = c.telegram || {}
  const cats = {}
  for (const [k, v] of Object.entries(CATEGORIES)) cats[k] = c.categories && k in c.categories ? !!c.categories[k] : v.defaultExternal
  return { telegram: { enabled: !!tg.enabled, token: tg.token || '', chatId: tg.chatId || '' }, categories: cats }
}
function extractToken(v) { const m = /\d{5,}:[A-Za-z0-9_-]{20,}/.exec(String(v || '')); return m ? m[0] : '' }
function hint(t) { return t ? t.slice(0, 4) + '…' + t.slice(-4) : '' }
// Último intento de envío por canal (en memoria; se reinicia con el proceso, como el resto del estado
// de notificaciones acá). Sirve para que el panel muestre "Último envío: OK/error" sin tener que esperar
// a que falle una alerta real para enterarse.
let lastSend = {}
function recordSend(ch, ok, error) { lastSend[ch] = { ts: Date.now(), ok, error: error ? String(error).slice(0, 200) : null } }

function getPublicConfig() {
  const c = getConfig(), s = readJSON(SETTINGS, {})
  return {
    telegram: { enabled: c.telegram.enabled, tokenSet: !!c.telegram.token, tokenHint: hint(c.telegram.token), chatId: c.telegram.chatId, lastSend: lastSend.telegram || null },
    categories: c.categories,
    labels: Object.fromEntries(Object.entries(CATEGORIES).map(([k, v]) => [k, v.label[li(lang())]])),
    email: !!(s.notifications && s.notifications.emailEnabled && s.notifications.smtpHost),
    emailLastSend: lastSend.email || null,
    webhook: !!(s.webhook && s.webhook.enabled && s.webhook.url),
    webhookLastSend: lastSend.webhook || null
  }
}
function saveConfig(body) {
  const cur = getConfig()
  const b = body || {}
  const tg = b.telegram || {}
  const out = { telegram: { enabled: cur.telegram.enabled, token: cur.telegram.token, chatId: cur.telegram.chatId }, categories: cur.categories }
  if ('enabled' in tg) out.telegram.enabled = !!tg.enabled
  if (tg.clearToken) out.telegram.token = ''
  else if (typeof tg.token === 'string' && tg.token.trim()) {
    const t = extractToken(tg.token)
    if (!t) throw new Error('The bot token does not look valid')
    out.telegram.token = t
  }
  if (typeof tg.chatId === 'string') {
    const id = tg.chatId.trim()
    if (id && !/^-?\d{3,20}$|^@[A-Za-z0-9_]{4,}$/.test(id)) throw new Error('The chat ID is not valid')
    out.telegram.chatId = id
  }
  if (b.categories && typeof b.categories === 'object') for (const k of Object.keys(CATEGORIES)) if (k in b.categories) out.categories[k] = !!b.categories[k]
  if (out.telegram.enabled && (!out.telegram.token || !out.telegram.chatId)) throw new Error('Telegram needs the bot token and the chat ID')
  fs.mkdirSync(CONF, { recursive: true })
  fs.writeFileSync(CFG, JSON.stringify(out, null, 2), { mode: 0o600 })
  return getPublicConfig()
}

// ── texto ───────────────────────────────────────────────────────────────────
function fill(tpl, params) { return tpl.replace(/\{(\w+)\}/g, (m, k) => (params && params[k] != null ? String(params[k]) : '')) }
function render(a, l) {
  const def = CODES[a.code]; const i = li(l || lang())
  if (!def) return { title: a.code, text: '' }
  return { title: def.t[i], text: fill(def.m[i], a.params) }
}
function clean(v, max) { return String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, max || 80) }

// ── emision ─────────────────────────────────────────────────────────────────
function emit(code, params, opts) {
  try {
    const def = CODES[code]; if (!def) return null
    opts = opts || {}
    const p = {}
    for (const [k, v] of Object.entries(params || {})) p[k] = clean(v, 120)
    const key = opts.key || code + ':' + Object.values(p).join('|')
    const now = Date.now()
    load()
    const prev = lastByKey.get(key)
    if (def.cooldown && prev && now - prev.ts < def.cooldown) {
      const it = items.find(x => x.id === prev.id)
      if (it) { it.count = (it.count || 1) + 1; it.ts = now; persistSoon() }
      return null
    }
    const a = { id: now.toString(36) + Math.random().toString(36).slice(2, 6), ts: now, code, params: p, sev: def.sev, cat: def.cat, count: 1, read: false }
    items.unshift(a)
    if (items.length > MAX_ITEMS) items.length = MAX_ITEMS
    lastByKey.set(key, { id: a.id, ts: now })
    persistSoon()
    if (!opts.noExternal) dispatch(a).catch(() => {})
    return a
  } catch (e) { return null }
}

function list(limit) {
  load()
  const l = lang()
  const arr = items.slice(0, Math.min(Math.max(parseInt(limit) || 30, 1), 100)).map(a => ({ id: a.id, ts: a.ts, sev: a.sev, cat: a.cat, count: a.count || 1, read: !!a.read, ...render(a, l) }))
  return { unread: items.filter(a => !a.read).length, items: arr }
}
function markRead(ids) {
  load()
  for (const a of items) if (!ids || ids === 'all' || (Array.isArray(ids) && ids.includes(a.id))) a.read = true
  persistSoon(); return { success: true }
}
function clearAll() { load(); items.length = 0; lastByKey.clear(); persistSoon(); return { success: true } }

// ── canales externos ────────────────────────────────────────────────────────
function esc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;') }
const ICON = { info: 'ℹ️', warning: '⚠️', critical: '🚨' }
function stamp(ts) { try { return new Date(ts).toLocaleString(lang() === 'es' ? 'es-AR' : lang(), { timeZoneName: 'short' }) } catch (e) { return new Date(ts).toISOString() } }

function redact(msg, token) { return token ? String(msg).split(token).join('***') : String(msg) }

async function tgCall(token, method, body, timeout) {
  const r = await fetch('https://api.telegram.org/bot' + token + '/' + method, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}), signal: AbortSignal.timeout(timeout || 10000)
  })
  const j = await r.json().catch(() => ({}))
  if (!j.ok) throw new Error(j.description || ('HTTP ' + r.status))
  return j.result
}

async function sendTelegram(a, delayed) {
  const c = getConfig().telegram
  if (!c.enabled || !c.token || !c.chatId) return
  const r = render(a)
  const text = ICON[a.sev] + ' <b>Coltan OS · ' + esc(os.hostname()) + '</b>\n<b>' + esc(r.title) + '</b>\n' + esc(r.text) + '\n<i>' + esc(stamp(a.ts)) + (delayed ? ' ⏱' : '') + '</i>'
  try { await tgCall(c.token, 'sendMessage', { chat_id: c.chatId, text, parse_mode: 'HTML', disable_web_page_preview: true }) }
  catch (e) { throw new Error(redact(e.message, c.token)) }
}

async function sendEmail(a) {
  const s = readJSON(SETTINGS, {}), n = s.notifications
  if (!n || !n.emailEnabled || !n.smtpHost || !n.emailTo) return
  const nodemailer = require('nodemailer')
  const t = nodemailer.createTransport({ host: n.smtpHost, port: parseInt(n.smtpPort) || 587, secure: parseInt(n.smtpPort) === 465, auth: { user: n.smtpUser, pass: n.smtpPass }, connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 10000 })
  const r = render(a)
  await t.sendMail({ from: n.smtpUser, to: n.emailTo, subject: 'Coltan OS [' + os.hostname() + '] — ' + r.title, text: r.text + '\n\n' + stamp(a.ts) })
}

async function sendWebhook(a) {
  const s = readJSON(SETTINGS, {}), w = s.webhook
  if (!w || !w.enabled || !w.url) return
  const r = render(a)
  const msg = ICON[a.sev] + ' Coltan OS · ' + os.hostname() + ' — ' + r.title + ': ' + r.text
  const res = await fetch(w.url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text: msg, content: msg }), signal: AbortSignal.timeout(10000) })
  if (!res.ok) throw new Error('HTTP ' + res.status)
}

const CHANNELS = { telegram: sendTelegram, email: sendEmail, webhook: sendWebhook }

function channelsOn() {
  const c = getConfig(), s = readJSON(SETTINGS, {}), on = []
  if (c.telegram.enabled && c.telegram.token && c.telegram.chatId) on.push('telegram')
  if (s.notifications && s.notifications.emailEnabled && s.notifications.smtpHost && s.notifications.emailTo) on.push('email')
  if (s.webhook && s.webhook.enabled && s.webhook.url) on.push('webhook')
  return on
}

async function dispatch(a) {
  const cfg = getConfig()
  if (cfg.categories[a.cat] === false) return
  const chans = channelsOn(); if (!chans.length) return
  // anti-inundacion: maximo 30 envios por 10 minutos
  const now = Date.now()
  sentWindow = sentWindow.filter(t => now - t < 10 * 60 * 1000)
  if (sentWindow.length >= 30) { suppressed++; return }
  sentWindow.push(now)
  for (const ch of chans) {
    try { await CHANNELS[ch](a, false); recordSend(ch, true) }
    catch (e) { recordSend(ch, false, e.message); if (outbox.length < 50) outbox.push({ ch, a, first: now, tries: 1 }); console.error('[Alerts] ' + ch + ': ' + e.message) }
  }
}

async function retryOutbox() {
  const now = Date.now()
  for (let i = outbox.length - 1; i >= 0; i--) {
    const o = outbox[i]
    if (now - o.first > 30 * 60 * 1000) { outbox.splice(i, 1); continue }   // se descarta tras 30 min
    try { await CHANNELS[o.ch](o.a, true); recordSend(o.ch, true); outbox.splice(i, 1) } catch (e) { recordSend(o.ch, false, e.message); o.tries++ }
  }
}

// Prueba directa de los canales configurados (ignora las categorias)
async function sendTest() {
  const a = { id: 't', ts: Date.now(), code: 'test', params: {}, sev: 'info', cat: 'system' }
  const res = {}
  const on = channelsOn()
  if (!on.length) return { success: false, error: 'No notification channel is enabled', results: res }
  for (const ch of on) { try { await CHANNELS[ch](a, false); res[ch] = 'ok'; recordSend(ch, true) } catch (e) { res[ch] = String(e.message).slice(0, 200); recordSend(ch, false, e.message) } }
  emit('test', {}, { key: 'test:' + Date.now(), noExternal: true })
  return { success: Object.values(res).every(v => v === 'ok'), results: res }
}

// Detecta el chat del bot: el usuario le escribe cualquier mensaje al bot y se toma el ultimo chat
async function telegramDetect(tokenIn) {
  const token = extractToken(tokenIn) || getConfig().telegram.token
  if (!token) throw new Error('Enter the bot token first')
  try {
    const me = await tgCall(token, 'getMe')
    const ups = await tgCall(token, 'getUpdates', { limit: 20, timeout: 0 })
    const msgs = (ups || []).map(u => u.message || u.channel_post || u.my_chat_member).filter(m => m && m.chat)
    if (!msgs.length) throw new Error('NO_MESSAGES')
    const chat = msgs[msgs.length - 1].chat
    return { bot: me.username, chatId: String(chat.id), name: chat.title || [chat.first_name, chat.last_name].filter(Boolean).join(' ') || chat.username || '' }
  } catch (e) {
    if (e.message === 'NO_MESSAGES') throw new Error('Send any message to your bot in Telegram, then try again')
    throw new Error(redact(e.message, token))
  }
}

// ── vigilancia de salud (disco, ZFS, certificado) ────────────────────────────
function run(cmd, args) { return new Promise(r => execFile(cmd, args, { timeout: 15000 }, (e, out) => r(e ? '' : String(out)))) }

async function healthCheck() {
  try {
    const df = await run('df', ['-k', '-t', 'zfs,ufs'])
    for (const line of df.split('\n').slice(1)) {
      const f = line.trim().split(/\s+/); if (f.length < 6) continue
      const pct = parseInt(f[4]); const mount = f[f.length - 1]
      if (pct >= 90 && !/^\/(dev|proc)/.test(mount)) emit('disk_high', { mount, pct }, { key: 'disk:' + mount })
    }
    const z = (await run('zpool', ['status', '-x'])).trim()
    if (z && !/all pools are healthy/i.test(z)) emit('zfs_unhealthy', { detail: z.replace(/\s+/g, ' ').slice(0, 160) }, { key: 'zfs' })
    const st = require('./https.service').getStatus()
    if (st.enabled && st.cert && st.cert.daysLeft <= 15) emit('cert_expiring', { days: Math.max(st.cert.daysLeft, 0) }, { key: 'cert' })
  } catch (e) {}
}

let started = false
function start() {
  if (started) return; started = true
  load()
  setInterval(() => retryOutbox().catch(() => {}), 60 * 1000)
  setInterval(() => {   // resumen si se silenciaron envios por inundacion
    if (suppressed > 0) { console.log('[Alerts] ' + suppressed + ' envios omitidos por limite'); suppressed = 0 }
  }, 10 * 60 * 1000)
  setTimeout(() => healthCheck(), 60 * 1000)
  setInterval(() => healthCheck(), 5 * 60 * 1000)
  let ver = ''
  try { const v = readJSON(path.join(__dirname, '../../../version.json'), {}); ver = 'v1.' + String(v.build || 0).padStart(4, '0') } catch (e) {}
  emit(os.uptime() < 600 ? 'system_boot' : 'panel_restarted', { version: ver }, { key: 'boot:' + Date.now() })
}

module.exports = { emit, list, markRead, clearAll, getPublicConfig, saveConfig, sendTest, telegramDetect, start, render, _retryOutbox: retryOutbox }

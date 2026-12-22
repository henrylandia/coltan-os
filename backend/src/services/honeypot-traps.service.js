'use strict'
// Señuelos y trampas del honeypot (además de los puertos de red):
//  - sitio web falso (rutas y archivos que buscan dirb/gobuster/nikto, API falsa, login falso), en puertos propios y,
//    opcionalmente, también en el puerto del panel (solo rutas que el panel no usa)
//  - credenciales y claves trampa (nadie legítimo las conoce: usarlas es una alerta segura)
//  - enlaces canary (URL única; si alguien la abre, avisa)
//  - nombres DNS señuelo (si alguien los consulta, está haciendo reconocimiento)
//  - detección de escaneo por velocidad (muchas rutas distintas en pocos segundos)
//  - tarpit: los señuelos contestan lento para hacer perder tiempo a los escáneres
// Nunca se guardan contraseñas: solo el usuario que se intentó.
const fs = require('fs')
const path = require('path')
const http = require('http')
const crypto = require('crypto')
const { spawn } = require('child_process')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const CFG = path.join(CONF, 'honeypot-traps.json')
const PUBLIC = path.join(__dirname, '../../../frontend/public')
const DEFAULT_PORTS = [8080, 8000, 8888]
const MAX_CUSTOM = 50, MAX_LINKS = 30, MAX_BODY = 8192

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }
const hp = () => require('./honeypot.service')
const rnd = n => crypto.randomBytes(n).toString('hex')
const cleanIp = ip => String(ip || '').replace(/^::ffff:/, '')
const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
const isV4 = s => { const m = V4.exec(s); return !!m && m.slice(1).every(x => +x <= 255) }
const panelPort = () => { try { return Number(require('../config').PORT) || 0 } catch (e) { return 0 } }

// ── configuración ───────────────────────────────────────────────────────────
let cache = null
function norm(c) {
  const secrets = c.secrets && c.secrets.token ? c.secrets : { token: 'ck_live_' + rnd(16), pass: rnd(8) + 'Aa1!', aws: 'AKIA' + rnd(8).toUpperCase() }
  const users = (Array.isArray(c.canaryUsers) ? c.canaryUsers : ['backup_admin', 'svc_deploy']).map(x => String(x).trim().toLowerCase()).filter(x => /^[a-z0-9_.-]{3,32}$/.test(x))
  const names = (Array.isArray(c.dnsNames) ? c.dnsNames : ['backup.local', 'admin.local', 'vpn-old.local']).map(x => String(x).trim().toLowerCase().replace(/\.$/, '')).filter(x => /^[a-z0-9.-]{3,60}$/.test(x))
  const ports = (Array.isArray(c.ports) ? c.ports : DEFAULT_PORTS).map(Number).filter(p => Number.isInteger(p) && p >= 1 && p <= 65535 && p !== panelPort())
  return {
    enabled: c.enabled === true,
    ports: [...new Set(ports)].slice(0, 10),
    onPanel: c.onPanel !== false,
    hiddenText: c.hiddenText !== false,
    tarpit: [0, 2000, 5000, 10000].includes(Number(c.tarpit)) ? Number(c.tarpit) : 0,
    scan: { enabled: !c.scan || c.scan.enabled !== false, paths: Math.min(100, Math.max(5, Number(c.scan && c.scan.paths) || 12)), seconds: Math.min(300, Math.max(5, Number(c.scan && c.scan.seconds) || 20)) },
    canaryUsers: [...new Set(users)].slice(0, 20),
    dnsEnabled: c.dnsEnabled === true,
    dnsNames: [...new Set(names)].slice(0, 30),
    custom: (Array.isArray(c.custom) ? c.custom : []).filter(x => x && typeof x.path === 'string').slice(0, MAX_CUSTOM),
    links: (Array.isArray(c.links) ? c.links : []).filter(x => x && /^[a-f0-9]{16}$/.test(String(x.token))).slice(0, MAX_LINKS),
    secrets
  }
}
function getConfig() { if (!cache) { cache = norm(readJSON(CFG, {})); if (!fs.existsSync(CFG)) { try { write(cache) } catch (e) {} } } return cache }
function write(c) { fs.mkdirSync(CONF, { recursive: true }); fs.writeFileSync(CFG, JSON.stringify(c, null, 2)); cache = c }
function publicConfig() { const c = getConfig(); const { secrets, ...rest } = c; return rest }

async function saveConfig(b) {
  const cur = getConfig()
  const next = norm({
    ...cur,
    enabled: b.enabled === true, ports: Array.isArray(b.ports) ? b.ports : cur.ports, onPanel: b.onPanel !== false,
    hiddenText: b.hiddenText !== false, tarpit: b.tarpit, scan: b.scan || cur.scan,
    canaryUsers: Array.isArray(b.canaryUsers) ? b.canaryUsers : cur.canaryUsers,
    dnsEnabled: b.dnsEnabled === true, dnsNames: Array.isArray(b.dnsNames) ? b.dnsNames : cur.dnsNames
  })
  write(next)
  return apply()
}

const RESERVED = ['/', '/index.html', '/login.html']
const RESERVED_PREFIX = ['/api/', '/pages/', '/js/', '/css/', '/img/', '/assets/', '/fonts/', '/c/']
function addCustom(b) {
  let p = String(b.path || '').trim().split('?')[0]
  if (!p.startsWith('/')) p = '/' + p
  p = p.toLowerCase()
  if (p.length > 100 || !/^\/[\w\-./~%@+]*$/.test(p)) throw new Error('invalid_path')
  if (RESERVED.includes(p) || RESERVED_PREFIX.some(x => p.startsWith(x))) throw new Error('reserved_path')
  const type = ['html', 'json', 'text', 'login'].includes(b.type) ? b.type : 'text'
  const body = String(b.body || '').slice(0, MAX_BODY)
  const status = [200, 401, 403, 404, 500].includes(Number(b.status)) ? Number(b.status) : 200
  const cfg = getConfig()
  if (cfg.custom.some(x => x.path === p)) throw new Error('exists')
  if (cfg.custom.length >= MAX_CUSTOM) throw new Error('too_many')
  write({ ...cfg, custom: [...cfg.custom, { path: p, type, status, body }] })
  return { success: true }
}
function delCustom(p) { const cfg = getConfig(); write({ ...cfg, custom: cfg.custom.filter(x => x.path !== String(p).toLowerCase()) }); return { success: true } }
function addLink(name) {
  const cfg = getConfig()
  if (cfg.links.length >= MAX_LINKS) throw new Error('too_many')
  const link = { id: rnd(4), token: rnd(8), name: String(name || '').replace(/[^\w .-]/g, '').slice(0, 40) || 'link', created: Date.now() }
  write({ ...cfg, links: [...cfg.links, link] })
  return link
}
function delLink(id) { const cfg = getConfig(); write({ ...cfg, links: cfg.links.filter(x => x.id !== id) }); return { success: true } }

// ── registro de eventos ─────────────────────────────────────────────────────
const NAMES = { web: 'Web decoy', bait: 'Web decoy', login: 'Fake login', cred: 'Canary credential', token: 'Canary token', link: 'Canary link', dns: 'DNS decoy', scan: 'Web scan' }
function rec(ip, port, trap, detail) {
  ip = cleanIp(ip)
  if (!ip || /^127\./.test(ip) || ip === '::1') return
  try {
    if (hp().getConfig().ignore.includes(ip)) return
    hp()._record(ip, { port: port || 0, name: NAMES[trap] || 'Decoy', trap }, detail)
  } catch (e) {}
}

// ── detección de escaneo ────────────────────────────────────────────────────
const seenPaths = new Map()   // ip -> [{ts, p}]
function noteRequest(ip, p, port) {
  const s = getConfig().scan
  if (!s.enabled) return
  const now = Date.now()
  let a = seenPaths.get(ip)
  if (!a) { if (seenPaths.size > 2000) seenPaths.clear(); a = []; seenPaths.set(ip, a) }
  a.push({ ts: now, p })
  while (a.length && now - a[0].ts > s.seconds * 1000) a.shift()
  if (a.length > 300) a.splice(0, a.length - 300)
  const distinct = new Set(a.map(x => x.p)).size
  if (distinct >= s.paths) { seenPaths.delete(ip); rec(ip, port, 'scan', distinct + ' paths / ' + s.seconds + 's') }
}

// ── contenido falso ─────────────────────────────────────────────────────────
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]))
function hidden(cfg) {
  if (!cfg.hiddenText) return ''
  return '<!-- TODO: remove before release - old backup credentials are in /internal/credentials.txt -->\n<div style="display:none">internal notes: staging credentials file at /internal/credentials.txt, api docs at /swagger.json</div>\n'
}
function loginPage(cfg, title, err) {
  return '<!DOCTYPE html><html><head><meta charset="utf-8"><title>' + esc(title) + '</title></head><body style="font-family:sans-serif;background:#f3f3f3"><div style="max-width:320px;margin:80px auto;background:#fff;padding:24px;border:1px solid #ccc">' +
    '<h3>' + esc(title) + '</h3>' + (err ? '<p style="color:#b00">Invalid username or password.</p>' : '') +
    '<form method="post"><p><input name="username" placeholder="Username" style="width:100%"></p><p><input name="password" type="password" placeholder="Password" style="width:100%"></p><p><button type="submit">Log in</button></p></form></div>\n' + hidden(cfg) + '</body></html>'
}
function fileBody(cfg, key) {
  const s = cfg.secrets, u = cfg.canaryUsers[0] || 'backup_admin'
  if (/\.env/.test(key)) return { t: 'text/plain', b: 'APP_ENV=production\nDB_HOST=10.0.0.5\nDB_USER=' + u + '\nDB_PASS=' + s.pass + '\nAPI_KEY=' + s.token + '\n' }
  if (key === '/.git/config') return { t: 'text/plain', b: '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote "origin"]\n\turl = git@git.internal.local:infra/portal.git\n' }
  if (key === '/.git/head') return { t: 'text/plain', b: 'ref: refs/heads/main\n' }
  if (/id_rsa$/.test(key)) return { t: 'text/plain', b: '-----BEGIN OPENSSH PRIVATE KEY-----\n' + crypto.randomBytes(120).toString('base64').replace(/(.{70})/g, '$1\n') + '\n-----END OPENSSH PRIVATE KEY-----\n' }
  if (/passwords\.txt|credentials\.txt|\.htpasswd|aws\/credentials/.test(key)) return { t: 'text/plain', b: 'admin:' + s.pass + '\n' + u + ':' + s.pass + '\napi_key=' + s.token + '\naws_access_key_id=' + s.aws + '\n' }
  if (/\.sql$/.test(key)) return { t: 'text/plain', b: '-- MySQL dump 10.13\nCREATE TABLE `users` (`id` int, `name` varchar(64), `pass` varchar(64));\nINSERT INTO `users` VALUES (1,\'' + u + '\',\'' + crypto.createHash('md5').update(s.pass).digest('hex') + '\');\n' }
  if (/\.zip$/.test(key)) return { t: 'application/zip', b: 'PK\u0003\u0004' + rnd(32) }
  if (key === '/server-status') return { t: 'text/html', b: '<html><body><h1>Apache Server Status</h1><p>Server Version: Apache/2.4.41 (Ubuntu)</p></body></html>' }
  if (key === '/web.config') return { t: 'text/xml', b: '<configuration><appSettings><add key="ApiKey" value="' + s.token + '"/></appSettings></configuration>' }
  if (/config\.(php|json)/.test(key) || key === '/wp-config.php.bak') return { t: key.endsWith('.json') ? 'application/json' : 'text/plain', b: key.endsWith('.json') ? JSON.stringify({ db: { host: '10.0.0.5', user: u, password: s.pass }, apiKey: s.token }) : '<?php\ndefine("DB_USER","' + u + '");\ndefine("DB_PASSWORD","' + s.pass + '");\n' }
  return { t: 'text/plain', b: '' }
}
function apiBody(cfg, key) {
  const s = cfg.secrets, u = cfg.canaryUsers[0] || 'backup_admin'
  if (/users/.test(key)) return { users: [{ id: 1, username: u, role: 'admin', token: s.token }, { id: 2, username: 'operator', role: 'user' }] }
  if (/swagger|openapi|api-docs/.test(key)) return { openapi: '3.0.1', info: { title: 'Internal Portal API', version: '2.3.1' }, servers: [{ url: '/api/v1' }], paths: { '/users': { get: { summary: 'List users' } }, '/config': { get: { summary: 'Get configuration' } }, '/backup': { post: { summary: 'Run backup' } } } }
  if (/env|config|debug/.test(key)) return { env: 'production', db: { host: '10.0.0.5', user: u, password: s.pass }, apiKey: s.token, debug: true }
  if (/graphql/.test(key)) return { errors: [{ message: 'Must provide query string.' }] }
  return { status: 'ok' }
}

const LOGIN_PATHS = ['/admin', '/administrator', '/login', '/login.php', '/wp-login.php', '/wp-admin', '/user/login', '/phpmyadmin', '/pma', '/phpmyadmin/index.php', '/manager/html', '/cpanel', '/webmail']
const LOGIN_PANEL = new Set(['/administrator', '/login.php', '/wp-login.php', '/wp-admin', '/phpmyadmin', '/pma', '/phpmyadmin/index.php', '/manager/html', '/cpanel', '/webmail'])
const FILE_PATHS = ['/.env', '/.env.bak', '/.git/config', '/.git/head', '/backup.zip', '/backup.sql', '/dump.sql', '/db.sql', '/config.php.bak', '/config.json', '/id_rsa', '/.ssh/id_rsa', '/passwords.txt', '/credentials.txt', '/internal/credentials.txt', '/server-status', '/.ds_store', '/web.config', '/wp-config.php.bak', '/.htpasswd', '/.aws/credentials']
const FILE_NOT_PANEL = new Set(['/config.json'])
const API_PATHS = ['/api/v1/users', '/api/users', '/api/debug', '/api/v1/config', '/api/admin', '/swagger.json', '/openapi.json', '/graphql', '/actuator', '/actuator/env', '/v2/api-docs']
const API_PANEL = new Set(['/swagger.json', '/openapi.json', '/graphql', '/actuator', '/actuator/env', '/v2/api-docs'])
const BUILTIN = {}
for (const p of LOGIN_PATHS) BUILTIN[p] = { kind: 'login', panel: LOGIN_PANEL.has(p) }
for (const p of FILE_PATHS) BUILTIN[p] = { kind: 'file', panel: !FILE_NOT_PANEL.has(p) }
for (const p of API_PATHS) BUILTIN[p] = { kind: 'api', panel: API_PANEL.has(p) }
function builtinList() { return { login: LOGIN_PATHS, file: FILE_PATHS, api: API_PATHS } }

// Devuelve { entry, key } o null
function lookup(pathname, cfg) {
  let p = pathname.toLowerCase()
  if (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1)
  const cu = cfg.custom.find(x => x.path === p)
  if (cu) return { key: p, kind: 'custom', custom: cu, panel: true }
  if (BUILTIN[p]) return { key: p, ...BUILTIN[p] }
  if (/^\/\.git\//.test(p)) return { key: p, kind: 'file', panel: true }
  let m = /^\/c\/([a-f0-9]{16})$/.exec(p)
  if (m && cfg.links.some(l => l.token === m[1])) return { key: p, kind: 'link', token: m[1], panel: true }
  if (p === '/robots.txt' || p === '/sitemap.xml' || p === '/favicon.ico') return { key: p, kind: 'quiet', panel: false }
  return null
}

function parseForm(buf) {
  const s = buf.toString('utf8')
  try { if (s.trim().startsWith('{')) { const j = JSON.parse(s); return j } } catch (e) {}
  const o = {}; try { for (const [k, v] of new URLSearchParams(s)) o[k] = v } catch (e) {}
  return o
}
const userOf = o => String(o.username || o.user || o.log || o.pma_username || o.email || o.login || '').slice(0, 40).replace(/[^\x20-\x7e]/g, '')

// Resuelve la respuesta del señuelo. Registra la visita. body = datos del POST (si hubo)
function respond(hit, cfg, ip, port, method, form) {
  const k = hit.kind
  if (k === 'quiet') {
    if (hit.key === '/robots.txt') return { s: 200, t: 'text/plain', b: 'User-agent: *\nDisallow: /internal/\nDisallow: /backup.zip\nDisallow: /admin\n' }
    if (hit.key === '/sitemap.xml') return { s: 200, t: 'text/xml', b: '<?xml version="1.0"?><urlset><url><loc>/admin</loc></url><url><loc>/swagger.json</loc></url></urlset>' }
    return { s: 404, t: 'text/plain', b: 'Not found' }
  }
  if (k === 'link') { rec(ip, port, 'link', (cfg.links.find(l => l.token === hit.token) || {}).name || ''); return { s: 200, t: 'text/html', b: '<html><body>Loading...</body></html>' } }
  if (k === 'login' || (k === 'custom' && hit.custom.type === 'login')) {
    if (method === 'POST') { rec(ip, port, 'login', 'user: ' + userOf(form || {}) + ' @' + hit.key); return { s: 200, t: 'text/html', b: loginPage(cfg, 'Administration', true) } }
    rec(ip, port, 'web', hit.key)
    return { s: 200, t: 'text/html', b: loginPage(cfg, 'Administration', false) }
  }
  if (hit.key === '/internal/credentials.txt') rec(ip, port, 'bait', hit.key + ' (hidden hint)')
  else rec(ip, port, 'web', hit.key)
  if (k === 'custom') { const c = hit.custom; return { s: c.status, t: { html: 'text/html', json: 'application/json', text: 'text/plain' }[c.type] || 'text/plain', b: c.body } }
  if (k === 'api') return { s: 200, t: 'application/json', b: JSON.stringify(apiBody(cfg, hit.key)) }
  const f = fileBody(cfg, hit.key)
  return { s: 200, t: f.t, b: f.b }
}

// ── credenciales y tokens trampa ────────────────────────────────────────────
function tokenIn(req, cfg) {
  const t = cfg.secrets.token
  const h = req.headers || {}
  const vals = [h.authorization, h['x-api-key'], h['x-auth-token'], h['x-access-token']]
  return vals.some(v => typeof v === 'string' && v.includes(t)) || (typeof req.url === 'string' && req.url.includes(t))
}
function checkRequest(req) {   // panel: tokens trampa en cabeceras
  const cfg = getConfig()
  if (!cfg.enabled) return
  if (tokenIn(req, cfg)) rec(req.ip, panelPort(), 'token', 'api key')
}
function checkLogin(ip, username) {
  const cfg = getConfig()
  if (!cfg.enabled || !username) return
  if (cfg.canaryUsers.includes(String(username).trim().toLowerCase())) rec(ip, panelPort(), 'cred', 'user: ' + String(username).slice(0, 32).replace(/[^\x20-\x7e]/g, ''))
}

// ── hook del panel (Fastify) ────────────────────────────────────────────────
// Devuelve true si respondió él. Solo toca rutas señuelo que el panel no usa.
let activePanel = 0
function panelHook(request, reply) {
  const cfg = getConfig()
  if (!cfg.enabled) return false
  checkRequest(request)
  if (!cfg.onPanel) return false
  const m = request.method
  if (m !== 'GET' && m !== 'HEAD' && m !== 'POST') return false
  const pathname = String(request.raw.url || '').split('?')[0]
  let dec = pathname; try { dec = decodeURIComponent(pathname) } catch (e) {}
  const hit = lookup(dec, cfg)
  if (!hit || !hit.panel || hit.kind === 'quiet') return false
  if (hit.kind === 'custom') { try { if (fs.existsSync(path.join(PUBLIC, dec))) return false } catch (e) {} }
  const ip = request.ip
  noteRequest(ip, hit.key, panelPort())
  const form = m === 'POST' && request.body && typeof request.body === 'object' ? request.body : {}
  const r = respond(hit, cfg, ip, panelPort(), m, form)
  reply.code(r.s).header('Content-Type', r.t + '; charset=utf-8').header('Cache-Control', 'no-store').send(m === 'HEAD' ? '' : r.b)
  return true
}
function panelNotFound(request) {   // 404 en el panel => cuenta para la detección de escaneo
  try { const cfg = getConfig(); if (cfg.enabled) noteRequest(request.ip, String(request.raw.url || '').split('?')[0].toLowerCase(), panelPort()) } catch (e) {}
}

// ── servidores web señuelo ──────────────────────────────────────────────────
const servers = new Map()   // port -> { server, state }
let delayed = 0
function webHandler(port) {
  return (req, res) => {
    const cfg = getConfig()
    const ip = cleanIp(req.socket.remoteAddress)
    const pathname = String(req.url || '/').split('?')[0]
    let dec = pathname; try { dec = decodeURIComponent(pathname) } catch (e) {}
    const send = (r) => {
      const go = () => { try { res.writeHead(r.s, { 'Content-Type': r.t + '; charset=utf-8', Server: 'Apache/2.4.41 (Ubuntu)', 'Cache-Control': 'no-store' }); res.end(req.method === 'HEAD' ? '' : r.b) } catch (e) {} delayed = Math.max(0, delayed - 1) }
      if (cfg.tarpit > 0 && delayed < 50) { delayed++; setTimeout(go, cfg.tarpit).unref() } else go()
    }
    const finish = (form) => {
      noteRequest(ip, dec.toLowerCase(), port)
      if (tokenIn(req, cfg)) rec(ip, port, 'token', 'api key')
      const hit = lookup(dec, cfg)
      if (hit) return send(respond(hit, cfg, ip, port, req.method, form))
      if (dec === '/' || dec === '/index.html') return send({ s: 200, t: 'text/html', b: '<html><head><title>Apache2 Ubuntu Default Page</title></head><body><h1>It works!</h1>' + hidden(cfg) + '</body></html>' })
      send({ s: 404, t: 'text/html', b: '<html><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>' })
    }
    if (req.method === 'POST') {
      let size = 0; const parts = []
      req.on('data', d => { size += d.length; if (size <= 4096) parts.push(d) })
      req.on('end', () => finish(parseForm(Buffer.concat(parts))))
      req.on('error', () => {})
    } else finish({})
  }
}
function startWeb(port) {
  return new Promise(resolve => {
    const srv = http.createServer(webHandler(port))
    srv.headersTimeout = 10000; srv.requestTimeout = 15000; srv.maxHeadersCount = 50
    const entry = { server: srv, state: 'failed' }
    srv.on('clientError', (e, sock) => { try { sock.destroy() } catch (x) {} })
    srv.on('error', e => { entry.state = e.code === 'EADDRINUSE' ? 'busy' : 'failed'; resolve() })
    srv.listen({ port, host: '0.0.0.0', exclusive: true }, () => { entry.state = 'listening'; resolve() })
    servers.set(port, entry)
  })
}

// ── nombres DNS señuelo ─────────────────────────────────────────────────────
const dns = new Map()   // iface -> { proc, retry }
function dnsLine(iface, line, cfg) {
  const m = /IP (\d+\.\d+\.\d+\.\d+)\.\d+ > [\d.]+\.53: .*? (?:A|AAAA|ANY|MX|TXT|CNAME|NS|SRV|PTR|SOA|HTTPS)\? (\S+?)\.? \(/.exec(line)
  if (!m) return
  const name = m[2].toLowerCase()
  if (cfg.dnsNames.some(d => name === d || name.endsWith('.' + d))) rec(m[1], 0, 'dns', name)
}
function startDns(iface) {
  if (dns.has(iface) || !/^[a-z]+[0-9.]*$/i.test(iface)) return
  const entry = { proc: null, retry: null }; dns.set(iface, entry)
  const run = () => {
    if (!dns.has(iface)) return
    let p
    try { p = spawn('tcpdump', ['-l', '-n', '-s', '200', '-i', iface, 'udp dst port 53'], { stdio: ['ignore', 'pipe', 'ignore'] }) }
    catch (e) { entry.retry = setTimeout(run, 30000); return }
    entry.proc = p
    let buf = ''
    p.stdout.on('data', d => { buf += d.toString('latin1'); if (buf.length > 65536) buf = ''; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); try { dnsLine(iface, l, getConfig()) } catch (e) {} } })
    const gone = () => { entry.proc = null; if (dns.has(iface)) entry.retry = setTimeout(run, 30000) }
    p.on('error', gone); p.on('close', gone)
  }
  run()
}
function stopDns() { for (const [k, e] of dns) { if (e.retry) clearTimeout(e.retry); if (e.proc) { try { e.proc.kill() } catch (x) {} } dns.delete(k) } }
let dnsMgr = null

function status() {
  return { web: [...servers.entries()].map(([port, s]) => ({ port, state: s.state })), dns: [...dns.keys()], panelPort: panelPort() }
}
async function apply() {
  for (const [, s] of servers) { try { s.server.close() } catch (e) {} }
  servers.clear(); stopDns()
  if (dnsMgr) { clearInterval(dnsMgr); dnsMgr = null }
  const cfg = getConfig()
  if (cfg.enabled) {
    for (const p of cfg.ports) await startWeb(p)
    if (cfg.dnsEnabled && cfg.dnsNames.length) {
      const sync = async () => {
        let lans = []; try { lans = await require('./firewall.service').getLanIfaces() } catch (e) { return }
        for (const l of lans) startDns(l)
        for (const k of [...dns.keys()]) if (!lans.includes(k)) { const e = dns.get(k); if (e.proc) { try { e.proc.kill() } catch (x) {} } if (e.retry) clearTimeout(e.retry); dns.delete(k) }
      }
      await sync(); dnsMgr = setInterval(sync, 60000); if (dnsMgr.unref) dnsMgr.unref()
    }
  }
  return { config: publicConfig(), status: status() }
}

module.exports = { getConfig, publicConfig, saveConfig, addCustom, delCustom, addLink, delLink, builtinList, status, apply, start: apply, panelHook, panelNotFound, checkLogin, checkRequest, _lookup: lookup, _respond: respond, _noteRequest: noteRequest, _dnsLine: dnsLine }

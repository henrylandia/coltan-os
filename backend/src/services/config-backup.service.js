'use strict'
// Backups de configuracion + "Time Machine":
//  - Foto automatica cada vez que cambia la configuracion (con enfriamiento de 10 min) y retencion propia.
//  - Foto de seguridad antes de cada restauracion.
//  - Copia por mail (diaria/semanal/mensual) SIEMPRE cifrada con una clave elegida por el usuario.
//  - "Que cambio": comparacion entre dos fotos o contra el estado actual (los secretos se ocultan).
const { exec } = require('child_process')
const { promisify } = require('util')
const execAsync = promisify(exec)
const fs = require('fs').promises
const fsSync = require('fs')
const path = require('path')
const nodemailer = require('nodemailer')
const crypto = require('crypto')

// ─── ENCRIPTACION AES-256-GCM ──────────────────────────────────────────────
function encryptData(plainText, password) {
  const salt = crypto.randomBytes(16)
  const key = crypto.scryptSync(password, salt, 32)
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
  const encrypted = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()])
  const authTag = cipher.getAuthTag()
  // Empaquetamos todo en un solo objeto: salt + iv + authTag + datos encriptados
  return JSON.stringify({
    encrypted: true,
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    data: encrypted.toString('base64')
  })
}

function decryptData(encryptedJson, password) {
  const payload = typeof encryptedJson === 'string' ? JSON.parse(encryptedJson) : encryptedJson
  if (!payload.encrypted) throw new Error('El archivo no esta encriptado')
  const salt = Buffer.from(payload.salt, 'base64')
  const iv = Buffer.from(payload.iv, 'base64')
  const authTag = Buffer.from(payload.authTag, 'base64')
  const data = Buffer.from(payload.data, 'base64')
  const key = crypto.scryptSync(password, salt, 32)
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv)
  decipher.setAuthTag(authTag)
  try {
    const decrypted = Buffer.concat([decipher.update(data), decipher.final()])
    return decrypted.toString('utf8')
  } catch(e) {
    throw new Error('Clave incorrecta o archivo corrupto')
  }
}

// COLTAN_ROOT solo se usa para pruebas (prefija todas las rutas del sistema)
const ROOT = process.env.COLTAN_ROOT || ''
const P = p => ROOT + p
const BACKUPS_DIR = process.env.COLTAN_BACKUPS_DIR || '/var/db/coltanos/config-backups'
const CONF = '/usr/local/etc/coltan'
const POLICY_FILE = P(CONF + '/config-backup-policy.json')
const CRONTAB = '/etc/crontab'

// Configuracion en JSON (liviana). key -> archivo
const CONFIG_FILES = [
  { key: 'interfaces',    path: CONF + '/interfaces.json' },
  { key: 'firewallRules', path: CONF + '/firewall-rules.json' },
  { key: 'blockedIps',    path: CONF + '/blocked-ips.json' },
  { key: 'portForwards',  path: CONF + '/port-forwards.json' },
  { key: 'geoblock',      path: CONF + '/geoblock.json' },
  { key: 'panelAccess',   path: CONF + '/panel-access.json' },
  { key: 'forcedDns',     path: CONF + '/forced-dns.json' },
  { key: 'netguard',      path: CONF + '/netguard.json' },
  { key: 'quarantine',    path: CONF + '/quarantine.json' },
  { key: 'honeypot',      path: CONF + '/honeypot.json' },
  { key: 'honeypotTraps', path: CONF + '/honeypot-traps.json' },
  { key: 'multiwan',      path: CONF + '/multiwan.json' },
  { key: 'wgConfig',      path: CONF + '/wg-config.json' },
  { key: 'wgPeers',       path: CONF + '/wg-peers.json' },
  { key: 'security',      path: CONF + '/security.json' },
  { key: 'blockedSites',  path: CONF + '/blocked-sites.json' },
  { key: 'blockedGroups', path: CONF + '/blocked-groups.json' },
  { key: 'customCategories', path: CONF + '/custom-categories.json' },
  { key: 'qos',           path: CONF + '/qos.json' },
  { key: 'vlans',         path: CONF + '/vlans.json' },
  { key: 'wanDns',        path: CONF + '/wan-dns.json' },
  { key: 'suricata',      path: CONF + '/suricata.json' },
  { key: 'settings',      path: CONF + '/settings.json' },
  { key: 'autoblockWhitelist', path: CONF + '/autoblock-whitelist.json' },
  // agregados con Time Machine
  { key: 'users',         path: CONF + '/users.json' },
  { key: 'language',      path: CONF + '/language.json' },
  { key: 'errorReporting', path: CONF + '/error-reporting.json' },
  { key: 'ovpnServers',   path: CONF + '/ovpn-servers.json' },
  { key: 'ovpnClients',   path: CONF + '/ovpn-clients.json' },
  { key: 'ovpnAutostart', path: CONF + '/ovpn-autostart.json' },
  { key: 'captivePortals', path: CONF + '/captive/portals.json' },
  { key: 'alertsConfig',  path: CONF + '/alerts-config.json' },
  { key: 'rollbackCfg',   path: CONF + '/rollback.json' }
]

// Archivos de texto (DHCP, DNS, claves VPN, certificado del panel...) y carpetas que se guardan tal cual.
// SOLO estas rutas se pueden escribir al restaurar (lista cerrada: un backup subido no puede escribir en otro lado).
const RAW_FILES = [
  '/usr/local/etc/kea/kea-dhcp4.conf',
  '/usr/local/etc/unbound/unbound.conf',
  '/usr/local/etc/wireguard/wg0.conf',
  '/usr/local/etc/wireguard/server_private.key',
  '/usr/local/etc/wireguard/server_public.key',
  CONF + '/https/cert.pem',
  CONF + '/https/key.pem',
  CONF + '/https/enabled'
]
const RAW_DIRS = ['/usr/local/etc/openvpn']
const MAX_RAW_FILE = 200 * 1024
const MAX_RAW_TOTAL = 4 * 1024 * 1024
const SKIP_EXT = /\.(log|pid|status|tmp|swp)$/i
const SECRET_FILE = /(\.key|key\.pem|wg0\.conf)$/i

function isAllowedRaw(p) {
  if (typeof p !== 'string' || !p.startsWith('/') || path.posix.normalize(p) !== p) return false
  if (RAW_FILES.includes(p)) return true
  return RAW_DIRS.some(d => p.startsWith(d + '/') && !SKIP_EXT.test(p))
}

async function ensureDirs() {
  await execAsync(`mkdir -p ${BACKUPS_DIR}`)
  await execAsync(`mkdir -p ${P(CONF)}`)
  try { await fs.chmod(BACKUPS_DIR, 0o700) } catch(e) {}
}

function readJsonSafe(filePath) {
  try { return JSON.parse(fsSync.readFileSync(filePath, 'utf8')) } catch(e) { return null }
}
function readTextSafe(filePath) {
  try {
    const st = fsSync.statSync(filePath)
    if (!st.isFile() || st.size > MAX_RAW_FILE) return null
    const t = fsSync.readFileSync(filePath, 'utf8')
    return t.includes('\u0000') ? null : t
  } catch(e) { return null }
}
function walk(dir, out, depth) {
  if (depth > 4) return
  let names = []
  try { names = fsSync.readdirSync(dir, { withFileTypes: true }) } catch(e) { return }
  for (const d of names) {
    const full = path.join(dir, d.name)
    if (d.isSymbolicLink()) continue
    if (d.isDirectory()) walk(full, out, depth + 1)
    else if (d.isFile() && !SKIP_EXT.test(d.name)) out.push(full)
  }
}

// ─── ESTADO ACTUAL ──────────────────────────────────────────────────────────
function collectState() {
  const config = {}
  for (const f of CONFIG_FILES) {
    const content = readJsonSafe(P(f.path))
    if (content !== null) config[f.key] = content
  }
  const files = {}
  let total = 0
  const add = (logical) => {
    const t = readTextSafe(P(logical))
    if (t === null || total + t.length > MAX_RAW_TOTAL) return
    total += t.length; files[logical] = t
  }
  RAW_FILES.forEach(add)
  for (const d of RAW_DIRS) {
    const list = []; walk(P(d), list, 0)
    list.sort().forEach(full => add(full.slice(ROOT.length)))
  }
  return { config, files }
}

// Huella del estado SIN datos que cambian solos (estado de los WAN, IP bloqueadas automaticamente)
function stripVolatile(config) {
  const c = JSON.parse(JSON.stringify(config))
  if (c.multiwan && Array.isArray(c.multiwan.wans)) {
    c.multiwan.wans = c.multiwan.wans.map(w => { const x = { ...w }; for (const k of ['status', 'failures', 'successes', 'lastCheck', 'ip', 'currentStatus']) delete x[k]; return x })
  }
  return c
}
function stateHash(config, files) {
  const c = stripVolatile(config)
  delete c.blockedIps
  const keys = Object.keys(files).sort()
  return crypto.createHash('sha256').update(JSON.stringify([c, keys.map(k => [k, files[k]])])).digest('hex')
}

async function buildConfigSnapshot() {
  const { config, files } = collectState()
  // Metadata: interfaces fisicas actuales (para el mapeo al restaurar)
  let physicalInterfaces = []
  try {
    const { stdout } = await execAsync('ifconfig -l')
    physicalInterfaces = stdout.trim().split(/\s+/).filter(n => n !== 'lo0')
  } catch(e) {}
  let hostname = 'coltanos'
  try { const { stdout } = await execAsync('hostname'); hostname = stdout.trim() } catch(e) {}
  return { version: 2, createdAt: new Date().toISOString(), hostname, physicalInterfacesAtBackupTime: physicalInterfaces, config, files }
}

// ─── CREAR ──────────────────────────────────────────────────────────────────
const PREFIX = { manual: 'config', scheduled: 'scheduled', auto: 'auto', 'pre-restore': 'prerestore' }

async function createBackup(trigger = 'manual', encryptPassword = null) {
  await ensureDirs()
  const snapshot = await buildConfigSnapshot()
  const isEncrypted = !!encryptPassword
  const filename = `coltanos-${PREFIX[trigger] || 'config'}-${snapshot.hostname}-${Date.now()}${isEncrypted ? '.enc' : ''}.json`
  const filePath = path.join(BACKUPS_DIR, filename)
  const plainJson = JSON.stringify(snapshot, null, 2)
  await fs.writeFile(filePath, isEncrypted ? encryptData(plainJson, encryptPassword) : plainJson, { mode: 0o600 })
  await applyRetention()
  return { success: true, filename, path: filePath, createdAt: snapshot.createdAt, encrypted: isEncrypted }
}

function typeOf(filename) {
  if (filename.includes('-auto-')) return 'auto'
  if (filename.includes('-scheduled-')) return 'scheduled'
  if (filename.includes('-prerestore-')) return 'pre-restore'
  return 'manual'
}

async function applyRetention() {
  const policy = await getPolicy()
  const keepAuto = Math.min(Math.max(parseInt(policy.autoRetention) || 60, 5), 500)
  const keepOther = Math.min(Math.max(parseInt(policy.retention) || 10, 1), 100)
  const files = await listBackups()   // mas reciente primero
  const drop = []
  const autos = files.filter(f => f.type === 'auto'), others = files.filter(f => f.type !== 'auto')
  drop.push(...autos.slice(keepAuto), ...others.slice(keepOther))
  for (const f of drop) { try { await fs.unlink(path.join(BACKUPS_DIR, f.filename)) } catch(e) {} }
}

// ─── MAIL ───────────────────────────────────────────────────────────────────
const MAIL_TXT = {
  en: ['Coltan OS — Configuration backup', 'The encrypted configuration backup of Coltan OS is attached. You need the backup password to restore it.'],
  es: ['Coltan OS — Backup de configuración', 'Se adjunta el backup cifrado de la configuración de Coltan OS. Para restaurarlo necesitás la clave del backup.'],
  pt: ['Coltan OS — Backup de configuração', 'Segue em anexo o backup criptografado da configuração do Coltan OS. Para restaurá-lo você precisa da senha do backup.'],
  de: ['Coltan OS — Konfigurationssicherung', 'Anbei die verschlüsselte Konfigurationssicherung von Coltan OS. Zum Wiederherstellen benötigen Sie das Backup-Passwort.'],
  fr: ['Coltan OS — Sauvegarde de la configuration', 'La sauvegarde chiffrée de la configuration de Coltan OS est jointe. Le mot de passe de la sauvegarde est nécessaire pour la restaurer.']
}

async function sendBackupByEmail(filePath, filename) {
  const notif = (readJsonSafe(P(CONF + '/settings.json')) || {}).notifications
  if (!notif || !notif.emailEnabled || !notif.smtpHost || !notif.emailTo) throw new Error('SMTP_NOT_CONFIGURED')
  const transporter = nodemailer.createTransport({
    host: notif.smtpHost, port: parseInt(notif.smtpPort) || 587, secure: parseInt(notif.smtpPort) === 465,
    auth: { user: notif.smtpUser, pass: notif.smtpPass }, connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 10000
  })
  let l = 'es'; try { l = require('./language.service').getLang() } catch(e) {}
  const t = MAIL_TXT[l] || MAIL_TXT.es
  const content = await fs.readFile(filePath, 'utf8')
  await transporter.sendMail({
    from: notif.smtpUser, to: notif.emailTo,
    subject: `${t[0]} (${require('os').hostname()})`,
    text: `${t[1]}\n\n${new Date().toLocaleString()}`,
    attachments: [{ filename, content }]
  })
}

// Crea un backup cifrado y lo manda por mail (programado o "enviar ahora")
async function emailNow() {
  const pol = await getPolicy()
  if (!pol.emailPassword) return { success: false, error: 'Set a backup password first' }
  const r = await createBackup('scheduled', pol.emailPassword)
  try { await sendBackupByEmail(r.path, r.filename) }
  catch(e) { return { success: false, error: e.message === 'SMTP_NOT_CONFIGURED' ? 'Configure and enable the email in Settings → Notifications first' : e.message } }
  return { success: true, filename: r.filename }
}

// ─── LISTAR / DESCARGAR / BORRAR ───────────────────────────────────────────
async function listBackups() {
  await ensureDirs()
  try {
    const files = await fs.readdir(BACKUPS_DIR)
    const backups = []
    for (const f of files.filter(f => f.endsWith('.json'))) {
      try {
        const stat = await fs.stat(path.join(BACKUPS_DIR, f))
        backups.push({ filename: f, size: stat.size, createdAt: stat.mtime.toISOString(), type: typeOf(f), encrypted: f.includes('.enc.') })
      } catch(e) {}
    }
    return backups.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
  } catch(e) { return [] }
}

async function getBackupContent(filename) {
  const safe = path.basename(filename)   // evita path traversal
  return await fs.readFile(path.join(BACKUPS_DIR, safe), 'utf8')
}

async function deleteBackup(filename) {
  await fs.unlink(path.join(BACKUPS_DIR, path.basename(filename)))
  return { success: true }
}

// ─── RESTORE — con mapeo de interfaces ────────────────────────────────────
function openSnapshot(snapshotJson, password) {
  const parsed = typeof snapshotJson === 'string' ? JSON.parse(snapshotJson) : snapshotJson
  let raw
  if (parsed.encrypted) {
    if (!password) { const e = new Error('ENCRYPTED'); e.encrypted = true; throw e }
    raw = decryptData(parsed, password)
  } else raw = typeof snapshotJson === 'string' ? snapshotJson : JSON.stringify(snapshotJson)
  return JSON.parse(raw)
}

async function getRestorePreview(snapshotJson, decryptPassword = null) {
  let snapshot
  try { snapshot = openSnapshot(snapshotJson, decryptPassword) }
  catch(e) {
    if (e.encrypted) return { error: 'ENCRYPTED', encrypted: true }
    return { error: e.message === 'Clave incorrecta o archivo corrupto' ? e.message : 'Archivo de backup invalido o corrupto' }
  }
  if (!snapshot.config) return { error: 'Formato de backup no reconocido' }

  const oldInterfaces = snapshot.config.interfaces || {}
  const oldIfaceList = Object.entries(oldInterfaces).map(([name, v]) => ({ name, role: v.role, description: v.description || '', vlan: !!v.vlan }))

  let currentInterfaces = []
  try {
    const { stdout } = await execAsync('ifconfig -l')
    currentInterfaces = stdout.trim().split(/\s+/).filter(n => n !== 'lo0')
  } catch(e) {}

  const needsMapping = oldIfaceList.some(o => !o.vlan) &&
    !oldIfaceList.filter(o => !o.vlan).every(o => currentInterfaces.includes(o.name))

  return {
    createdAt: snapshot.createdAt, hostname: snapshot.hostname,
    oldInterfaces: oldIfaceList, currentInterfaces, needsMapping,
    modulesIncluded: Object.keys(snapshot.config).concat(Object.keys(snapshot.files || {}).length ? ['dhcp/dns/vpn files'] : [])
  }
}

async function restoreBackup(snapshotJson, interfaceMapping, decryptPassword = null) {
  let snapshot
  try { snapshot = openSnapshot(snapshotJson, decryptPassword) }
  catch(e) {
    if (e.encrypted) return { success: false, error: 'Este backup esta encriptado, se requiere la clave' }
    return { success: false, error: e.message === 'Clave incorrecta o archivo corrupto' ? e.message : 'Archivo de backup invalido' }
  }
  if (!snapshot.config) return { success: false, error: 'Formato de backup no reconocido' }

  // Foto de seguridad del estado actual, por si hay que volver atras
  let safety = null
  try { safety = (await createBackup('pre-restore')).filename } catch(e) {}

  const config = { ...snapshot.config }

  // Aplicar el mapeo de interfaces (old_name -> new_name) a TODOS los archivos que referencien interfaces
  if (interfaceMapping && Object.keys(interfaceMapping).length > 0) {
    const remapName = (name) => interfaceMapping[name] || name
    if (config.interfaces) {
      const remapped = {}
      for (const [oldName, val] of Object.entries(config.interfaces)) {
        if (val.vlan) remapped[oldName] = { ...val, parent: remapName(val.parent) }
        else remapped[remapName(oldName)] = val
      }
      config.interfaces = remapped
    }
    if (Array.isArray(config.firewallRules)) {
      config.firewallRules = config.firewallRules.map(r => ({ ...r, interface: r.interface && r.interface !== 'any' ? remapName(r.interface) : r.interface }))
    }
    if (config.multiwan?.wans) {
      config.multiwan = { ...config.multiwan, wans: config.multiwan.wans.map(w => ({ ...w, iface: remapName(w.iface) })) }
    }
    if (config.suricata?.interfaces) {
      config.suricata = { ...config.suricata, interfaces: config.suricata.interfaces.map(remapName) }
    }
  }

  const writtenFiles = []
  for (const f of CONFIG_FILES) {
    if (config[f.key] !== undefined) {
      try {
        await execAsync(`mkdir -p ${path.dirname(P(f.path))}`)
        await fs.writeFile(P(f.path), JSON.stringify(config[f.key], null, 2))
        writtenFiles.push(f.key)
      } catch(e) { console.error(`[ConfigBackup] Error escribiendo ${f.path}:`, e.message) }
    }
  }

  // Archivos de texto (solo rutas permitidas)
  const raw = snapshot.files && typeof snapshot.files === 'object' ? snapshot.files : {}
  const rawWritten = []
  for (const [logical, content] of Object.entries(raw)) {
    if (!isAllowedRaw(logical) || typeof content !== 'string' || content.length > MAX_RAW_FILE) continue
    try {
      await execAsync(`mkdir -p ${path.dirname(P(logical))}`)
      await fs.writeFile(P(logical), content, SECRET_FILE.test(logical) ? { mode: 0o600 } : undefined)
      if (SECRET_FILE.test(logical)) await fs.chmod(P(logical), 0o600)
      rawWritten.push(logical)
    } catch(e) { console.error(`[ConfigBackup] Error escribiendo ${logical}:`, e.message) }
  }

  // Regenerar firewall y reiniciar lo que cambio
  try { await require('./firewall.service').generateAndReload() } catch(e) {}
  if (!ROOT) {
    if (rawWritten.some(p => p.includes('/kea/'))) execAsync('service kea restart 2>/dev/null || true').catch(() => {})
    if (rawWritten.some(p => p.includes('/unbound/'))) execAsync('service unbound restart 2>/dev/null || true').catch(() => {})
    if (rawWritten.some(p => p.includes('/coltan/https/') || p.endsWith('users.json')) || writtenFiles.includes('users') || writtenFiles.includes('language'))
      setTimeout(() => { exec('pm2 restart coltanos-backend 2>/dev/null', () => {}) }, 2500)
  }
  try { _lastHash = null } catch(e) {}

  return {
    success: true, restoredModules: writtenFiles.concat(rawWritten.length ? ['files:' + rawWritten.length] : []), safetyBackup: safety,
    message: 'Configuracion restaurada. Algunos servicios pueden necesitar reinicio manual (WireGuard, OpenVPN, Suricata).'
  }
}

// ─── QUE CAMBIO ─────────────────────────────────────────────────────────────
const SECRET_KEY = /"([^"]*(pass|secret|token|hash|private|psk|key)[^"]*)"\s*:\s*(.*?)(,?)$/i
function maskLine(line) {
  const m = SECRET_KEY.exec(line)
  if (!m) return line
  const tag = crypto.createHash('sha1').update(m[3]).digest('hex').slice(0, 6)
  return line.slice(0, m.index) + `"${m[1]}": "(hidden #${tag})"${m[4]}`
}

function lineDiff(a, b) {
  // LCS por programacion dinamica (acotado)
  const n = a.length, m = b.length
  if (n * m > 400000) return null
  const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1))
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1])
  const out = []
  let i = 0, j = 0
  while (i < n && j < m) {
    if (a[i] === b[j]) { out.push([' ', a[i]]); i++; j++ }
    else if (dp[i + 1][j] >= dp[i][j + 1]) { out.push(['-', a[i]]); i++ }
    else { out.push(['+', b[j]]); j++ }
  }
  while (i < n) out.push(['-', a[i++]])
  while (j < m) out.push(['+', b[j++]])
  return out
}

function contextOnly(d, ctx = 2, cap = 160) {
  const keep = new Array(d.length).fill(false)
  d.forEach((x, i) => { if (x[0] !== ' ') for (let k = Math.max(0, i - ctx); k <= Math.min(d.length - 1, i + ctx); k++) keep[k] = true })
  const out = []; let gap = false
  d.forEach((x, i) => { if (keep[i]) { gap = false; if (out.length < cap) out.push(x) } else if (!gap) { gap = true; if (out.length && out.length < cap) out.push(['…', '']) } })
  return out
}

function valueText(v, isFile, logical) {
  if (isFile) return SECRET_FILE.test(logical) ? null : String(v).split('\n').map(maskLine)
  return JSON.stringify(v, null, 2).split('\n').map(maskLine)
}

function diffStates(A, B) {
  const changes = []
  const keys = new Set([...Object.keys(A.config), ...Object.keys(B.config)])
  const cmp = (name, a, b, isFile) => {
    const sa = a === undefined ? undefined : JSON.stringify(a), sb = b === undefined ? undefined : JSON.stringify(b)
    if (sa === sb) return
    if (a === undefined) return changes.push({ name, status: 'added' })
    if (b === undefined) return changes.push({ name, status: 'removed' })
    if (isFile && SECRET_FILE.test(name)) return changes.push({ name, status: 'changed', hidden: true })
    const la = valueText(a, isFile, name), lb = valueText(b, isFile, name)
    const d = lineDiff(la, lb)
    changes.push({ name, status: 'changed', lines: d ? contextOnly(d) : null })
  }
  keys.forEach(k => cmp(k, A.config[k], B.config[k], false))
  const fk = new Set([...Object.keys(A.files || {}), ...Object.keys(B.files || {})])
  fk.forEach(k => cmp(k, (A.files || {})[k], (B.files || {})[k], true))
  return changes
}

async function diff(a, b, password) {
  const load = async (f) => {
    if (f === 'current') return collectState()
    const snap = openSnapshot(await getBackupContent(f), password || null)
    return { config: snap.config || {}, files: snap.files || {} }
  }
  try {
    const A = await load(a), B = await load(b || 'current')
    return { success: true, changes: diffStates({ config: stripVolatile(A.config), files: A.files }, { config: stripVolatile(B.config), files: B.files }) }
  } catch(e) {
    if (e.encrypted) return { success: false, error: 'ENCRYPTED' }
    return { success: false, error: e.code === 'ENOENT' ? 'Backup no encontrado' : e.message }
  }
}

// ─── POLITICA ───────────────────────────────────────────────────────────────
const DEFAULT_POLICY = {
  auto: true, autoRetention: 60, retention: 10,
  email: { enabled: false, frequency: 'daily', hour: 3 }, emailPassword: '', lastEmailKey: ''
}

async function getPolicy() {
  try {
    await ensureDirs()
    const p = JSON.parse(await fs.readFile(POLICY_FILE, 'utf8'))
    return { ...DEFAULT_POLICY, ...p, email: { ...DEFAULT_POLICY.email, ...(p.email || {}) } }
  } catch(e) { return { ...DEFAULT_POLICY, email: { ...DEFAULT_POLICY.email } } }
}

async function getPublicPolicy() {
  const p = await getPolicy()
  const files = await listBackups()
  const lastAuto = files.find(f => f.type === 'auto')
  return { auto: !!p.auto, autoRetention: p.autoRetention, retention: p.retention, email: p.email, emailPasswordSet: !!p.emailPassword, lastAutoAt: lastAuto ? lastAuto.createdAt : null, autoCount: files.filter(f => f.type === 'auto').length }
}

async function savePolicy(body) {
  const cur = await getPolicy()
  const b = body || {}
  const next = { ...cur, email: { ...cur.email } }
  if ('auto' in b) next.auto = !!b.auto
  if ('autoRetention' in b) next.autoRetention = Math.min(Math.max(parseInt(b.autoRetention) || 60, 5), 500)
  if ('retention' in b) next.retention = Math.min(Math.max(parseInt(b.retention) || 10, 1), 100)
  if (b.email && typeof b.email === 'object') {
    if ('enabled' in b.email) next.email.enabled = !!b.email.enabled
    if (['daily', 'weekly', 'monthly'].includes(b.email.frequency)) next.email.frequency = b.email.frequency
    if ('hour' in b.email) next.email.hour = Math.min(Math.max(parseInt(b.email.hour) || 0, 0), 23)
  }
  if (typeof b.emailPassword === 'string' && b.emailPassword) {
    if (b.emailPassword.length < 8) return { success: false, error: 'The backup password must have at least 8 characters' }
    next.emailPassword = b.emailPassword
  }
  if (next.email.enabled && !next.emailPassword) return { success: false, error: 'Set a backup password first' }
  await ensureDirs()
  await fs.writeFile(POLICY_FILE, JSON.stringify(next, null, 2), { mode: 0o600 })
  if (!next.auto) _lastHash = null
  return { success: true, policy: await getPublicPolicy() }
}

// ─── TIME MACHINE: foto automatica ante cambios + mail programado ─────────────
let _lastHash = null, _lastAutoAt = 0, _timer = null

async function newestAutoHash() {
  try {
    const f = (await listBackups()).find(x => x.type === 'auto' && !x.encrypted) || (await listBackups()).find(x => !x.encrypted)
    if (!f) return null
    const snap = JSON.parse(await getBackupContent(f.filename))
    _lastAutoAt = new Date(f.createdAt).getTime()
    return stateHash(snap.config || {}, snap.files || {})
  } catch(e) { return null }
}

async function tick() {
  try {
    const pol = await getPolicy()
    if (pol.auto) {
      if (_lastHash === null) _lastHash = (await newestAutoHash()) || ''
      const { config, files } = collectState()
      if (Object.keys(config).length) {
        const h = stateHash(config, files)
        if (h !== _lastHash && Date.now() - _lastAutoAt >= 10 * 60 * 1000) {
          await createBackup('auto')
          _lastHash = h; _lastAutoAt = Date.now()
          console.log('[TimeMachine] Foto automatica guardada')
        }
      }
    }
    // mail programado
    const e = pol.email
    if (e.enabled && pol.emailPassword) {
      const now = new Date()
      const dayKey = now.getFullYear() + '-' + (now.getMonth() + 1) + '-' + now.getDate()
      const due = e.frequency === 'daily' || (e.frequency === 'weekly' && now.getDay() === 0) || (e.frequency === 'monthly' && now.getDate() === 1)
      if (due && now.getHours() >= e.hour && pol.lastEmailKey !== dayKey) {
        const r = await emailNow()
        const p2 = await getPolicy(); p2.lastEmailKey = dayKey   // se marca igual para no reintentar en bucle todo el dia
        await fs.writeFile(POLICY_FILE, JSON.stringify(p2, null, 2), { mode: 0o600 })
        console.log('[TimeMachine] Mail programado:', r.success ? 'enviado' : r.error)
      }
    }
  } catch(e) { console.error('[TimeMachine]', e.message) }
}

// Se llama al arrancar el panel
async function start() {
  if (_timer) return
  // el backup programado viejo usaba cron: se quita esa linea (ahora lo hace el propio panel)
  try {
    let ct = await fs.readFile(CRONTAB, 'utf8')
    if (ct.includes('# coltan-config-backup')) await fs.writeFile(CRONTAB, ct.split('\n').filter(l => !l.includes('# coltan-config-backup')).join('\n').trim() + '\n')
  } catch(e) {}
  setTimeout(() => tick(), 20 * 1000)
  _timer = setInterval(() => tick(), 60 * 1000)
}

module.exports = {
  createBackup, listBackups, getBackupContent, deleteBackup,
  getRestorePreview, restoreBackup,
  getPolicy: getPublicPolicy, savePolicy, diff, emailNow, start,
  _collectState: collectState, _stateHash: stateHash, _tick: tick
}

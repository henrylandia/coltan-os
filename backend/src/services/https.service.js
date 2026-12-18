'use strict'
// HTTPS del panel (puerto 3000). Certificado propio autofirmado (con las IP/nombres que se quieran)
// o certificado subido por el usuario (.pem + .key). Si algo falla al arrancar, el panel vuelve a HTTP.
const fs = require('fs')
const os = require('os')
const path = require('path')
const tls = require('tls')
const crypto = require('crypto')
const { execFileSync } = require('child_process')

const DIR = process.env.COLTAN_HTTPS_DIR || '/usr/local/etc/coltan/https'
const CERT = path.join(DIR, 'cert.pem')
const KEY = path.join(DIR, 'key.pem')
const FLAG = path.join(DIR, 'enabled')   // si existe, el panel arranca en HTTPS

let active = false
let lastError = null

function ensureDir() { fs.mkdirSync(DIR, { recursive: true, mode: 0o700 }) }

// Valida el par cert/key y devuelve los datos del certificado. Lanza Error con mensaje claro.
function validate(certPem, keyPem) {
  let key, cert
  if (/ENCRYPTED/.test(String(keyPem))) throw new Error('The private key is password-protected (not supported)')
  try { key = crypto.createPrivateKey(keyPem) }
  catch (e) { throw new Error('The private key is not valid') }
  try { cert = new crypto.X509Certificate(certPem) }
  catch (e) { throw new Error('The certificate is not valid (expected PEM format)') }
  if (!cert.checkPrivateKey(key)) throw new Error('The certificate and the private key do not match')
  if (new Date(cert.validTo) < new Date()) throw new Error('The certificate has expired')
  try { tls.createSecureContext({ cert: certPem, key: keyPem }) }
  catch (e) { throw new Error('The certificate cannot be used by the server: ' + e.message) }
  return info(cert)
}

function info(cert) {
  const san = (cert.subjectAltName || '').split(',').map(s => s.trim().replace(/^(DNS|IP Address):/, '')).filter(Boolean)
  const validTo = new Date(cert.validTo)
  const cn = (/CN=([^\n,]+)/.exec(cert.subject) || [])[1] || ''
  return {
    subject: cn,
    issuer: (/CN=([^\n,]+)/.exec(cert.issuer) || [])[1] || cert.issuer.replace(/\n/g, ' '),
    selfSigned: cert.subject === cert.issuer,
    san,
    validFrom: new Date(cert.validFrom).toISOString(),
    validTo: validTo.toISOString(),
    daysLeft: Math.floor((validTo - Date.now()) / 86400000),
    fingerprint: cert.fingerprint256
  }
}

function readFiles() { return { cert: fs.readFileSync(CERT, 'utf8'), key: fs.readFileSync(KEY, 'utf8') } }

// Se llama al arrancar el servidor (sincrono). Devuelve opciones https o null (=> HTTP).
function loadOptions() {
  lastError = null
  if (!fs.existsSync(FLAG)) return null
  try {
    const f = readFiles()
    validate(f.cert, f.key)
    return { key: f.key, cert: f.cert }
  } catch (e) {
    lastError = e.message
    console.error('[HTTPS] No se pudo activar, el panel arranca en HTTP:', e.message)
    return null
  }
}
function setActive(v) { active = !!v }
function isActive() { return active }

function getStatus() {
  const st = { enabled: fs.existsSync(FLAG), active, hasCert: false, cert: null, error: lastError }
  try {
    const f = readFiles()
    st.hasCert = true
    st.cert = info(new crypto.X509Certificate(f.cert))
  } catch (e) {}
  st.defaultHosts = defaultHosts()
  return st
}

function defaultHosts() {
  const out = []
  try {
    const h = os.hostname(); if (h) out.push(h)
    const ifs = os.networkInterfaces()
    for (const k of Object.keys(ifs)) for (const a of ifs[k]) if (a.family === 'IPv4' && !a.internal) out.push(a.address)
  } catch (e) {}
  out.push('127.0.0.1')
  return [...new Set(out)]
}

const RE_IP = /^\d{1,3}(\.\d{1,3}){3}$/
const RE_HOST = /^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/

function save(cert, key) {
  ensureDir()
  fs.writeFileSync(KEY, key, { mode: 0o600 })
  fs.writeFileSync(CERT, cert, { mode: 0o644 })
}

function generateSelfSigned(hosts) {
  hosts = (Array.isArray(hosts) && hosts.length ? hosts : defaultHosts()).map(s => String(s).trim()).filter(Boolean)
  hosts = [...new Set(hosts)].slice(0, 30)
  if (!hosts.length) throw new Error('Enter at least one IP or name')
  const ips = [], dns = []
  for (const h of hosts) {
    if (RE_IP.test(h) && h.split('.').every(n => +n <= 255)) ips.push(h)
    else if (!/^[\d.]+$/.test(h) && RE_HOST.test(h)) dns.push(h)
    else throw new Error('Invalid IP or name: ' + h)
  }
  const cn = dns[0] || ips[0]
  const alt = [...dns.map((d, i) => `DNS.${i + 1} = ${d}`), ...ips.map((p, i) => `IP.${i + 1} = ${p}`)].join('\n')
  ensureDir()
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'coltan-https-'))
  try {
    const cnf = path.join(tmp, 'o.cnf')
    fs.writeFileSync(cnf, `[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
O = Coltan OS
CN = ${cn}
[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt
[alt]
${alt}
`)
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
      '-days', '825', '-keyout', path.join(tmp, 'k.pem'), '-out', path.join(tmp, 'c.pem'), '-config', cnf],
      { stdio: 'pipe', timeout: 20000 })
    const cert = fs.readFileSync(path.join(tmp, 'c.pem'), 'utf8'), key = fs.readFileSync(path.join(tmp, 'k.pem'), 'utf8')
    const i = validate(cert, key)
    save(cert, key)
    return i
  } finally { try { fs.rmSync(tmp, { recursive: true, force: true }) } catch (e) {} }
}

function saveUploaded(cert, key) {
  cert = String(cert || '').trim() + '\n'; key = String(key || '').trim() + '\n'
  if (cert.length > 200000 || key.length > 50000) throw new Error('File too large')
  const i = validate(cert, key)
  save(cert, key)
  return i
}

function enable() {
  const f = readFiles()               // lanza si no hay certificado
  validate(f.cert, f.key)
  ensureDir(); fs.writeFileSync(FLAG, '1\n')
}
function disable() { try { fs.unlinkSync(FLAG) } catch (e) {} }

module.exports = { loadOptions, setActive, isActive, getStatus, generateSelfSigned, saveUploaded, enable, disable, validate }

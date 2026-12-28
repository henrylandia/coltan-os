'use strict'
// Reporte de instalacion: una unica vez por equipo, si hay Internet, avisa que
// Coltan OS se instalo (host, version, fecha). No manda nada sensible (sin
// contraseñas, sin configuracion, sin IPs de LAN) — solo lo necesario para
// llevar un registro de instalaciones. Si falla (sin Internet, bloqueado),
// no rompe nada y se reintenta solo en el proximo arranque.
const fs = require('fs')
const os = require('os')
const path = require('path')
const https = require('https')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const MARK = path.join(CONF, 'install-reported.json')
const REPORT_HOST = 'coltanos.com'
const REPORT_PATH = '/install_report.php'

function getVersion() {
  try {
    const v = JSON.parse(fs.readFileSync(path.join(__dirname, '../../../version.json'), 'utf8'))
    return 'v1.' + String(v.build || 0).padStart(4, '0')
  } catch (e) { return 'unknown' }
}

function alreadyReported() {
  try { return fs.existsSync(MARK) } catch (e) { return false }
}

function markReported() {
  try {
    fs.mkdirSync(CONF, { recursive: true })
    fs.writeFileSync(MARK, JSON.stringify({ reportedAt: new Date().toISOString() }, null, 2))
  } catch (e) {}
}

function sendReport() {
  const payload = JSON.stringify({
    hostname: os.hostname(),
    version: getVersion(),
    installedAt: new Date().toISOString()
  })

  const options = {
    hostname: REPORT_HOST,
    path: REPORT_PATH,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) },
    timeout: 8000
  }

  try {
    const req = https.request(options, (res) => {
      res.on('data', () => {})
      res.on('end', () => { if (res.statusCode >= 200 && res.statusCode < 300) markReported() })
    })
    req.on('error', () => {})      // sin Internet o bloqueado: falla en silencio, reintenta en el proximo arranque
    req.on('timeout', () => req.destroy())
    req.write(payload)
    req.end()
  } catch (e) {}
}

// Se llama al arrancar el backend. Espera unos segundos para darle tiempo
// a la red a levantar (WAN recien configurada en el primer boot).
function start() {
  if (alreadyReported()) return
  setTimeout(sendReport, 8000)
}

module.exports = { start }

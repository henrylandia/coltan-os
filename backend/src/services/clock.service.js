'use strict'
// Reloj del equipo y acceso a GitHub: errores claros y correccion automatica de hora
const { exec } = require('child_process')
const { promisify } = require('util')
const fs = require('fs')
const execAsync = promisify(exec)
const REPO = 'https://github.com/henrylandia/coltan-os.git'

const NTP_CONF = '# Coltan OS\n' +
  'pool 0.freebsd.pool.ntp.org iburst\n' +
  'pool 1.freebsd.pool.ntp.org iburst\n' +
  'restrict default limited kod nomodify notrap noquery nopeer\n' +
  'restrict source limited kod nomodify notrap noquery\n' +
  'restrict 127.0.0.1\n' +
  'restrict ::1\n' +
  'driftfile /var/db/ntpd.drift\n'

const rawOf = (e) => String((e && e.stdout) || '') + String((e && e.stderr) || '') + String((e && e.message) || '')
const short = (t) => (String(t).split('\n').map(s => s.trim()).filter(Boolean)[0] || 'error desconocido').slice(0, 200)

function friendly(raw) {
  const t = String(raw || '')
  if (/not yet valid|expired/i.test(t)) return 'El reloj del equipo está desfasado y no se pudo corregir.'
  if (/resolve host|name resolution|does not resolve/i.test(t)) return 'No se pudo resolver github.com: revise el DNS y la salida a internet del equipo.'
  if (/timed out|timeout|refused|failed to connect|unreachable|no route|couldn.t connect/i.test(t)) return 'Sin conexión con GitHub: revise la salida a internet del equipo.'
  return 'No se pudo consultar GitHub: ' + short(t)
}

async function gitFetch() {
  const run = () => execAsync(`cd /opt/coltanos && timeout 60 git fetch ${REPO} main 2>&1`, { timeout: 70000 })
  try { await run(); return { ok: true } } catch (e) {
    let raw = rawOf(e)
    if (/not yet valid|expired/i.test(raw)) {
      let synced = false
      try { await execAsync('timeout 20 sntp -S pool.ntp.org 2>&1', { timeout: 25000 }); synced = true } catch (e2) {}
      if (synced) {
        try { await run(); return { ok: true, clockFixed: true } } catch (e3) { raw = rawOf(e3) }
        return { ok: false, message: 'El reloj estaba desfasado y se corrigió, pero falló la conexión: ' + friendly(raw) }
      }
      return { ok: false, message: 'El reloj del equipo está desfasado y no se pudo corregir (revise que tenga salida a internet y UDP 123 abierto).' }
    }
    return { ok: false, message: friendly(raw) }
  }
}

// Equipos viejos: pasar a ntpd con sincronizacion al arrancar (idempotente)
async function ensureNtp() {
  try {
    const get = async (k) => { try { return String((await execAsync(`sysrc -n ${k} 2>/dev/null`)).stdout).trim() } catch (e) { return '' } }
    if ((await get('ntpd_enable')) === 'YES') return
    if (!fs.existsSync('/etc/ntp.conf')) fs.writeFileSync('/etc/ntp.conf', NTP_CONF)
    if ((await get('openntpd_enable')) === 'YES') {
      await execAsync('service openntpd onestop 2>/dev/null || true')
      await execAsync('sysrc openntpd_enable=NO 2>/dev/null || true')
    }
    await execAsync('sysrc ntpd_enable=YES ntpd_sync_on_start=YES')
    execAsync('service ntpd onestart 2>&1 || true').catch(() => {})
  } catch (e) { console.error('[Clock]', e.message) }
}

module.exports = { gitFetch, ensureNtp }

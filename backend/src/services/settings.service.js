'use strict'

const { exec } = require('child_process')
const { promisify } = require('util')
const execAsync = promisify(exec)
const fs = require('fs').promises
const fsSync = require('fs')
const { execFile } = require('child_process')

const ZONEINFO = process.env.COLTAN_ZONEINFO || '/usr/share/zoneinfo'
const LOCALTIME = process.env.COLTAN_LOCALTIME || '/etc/localtime'
const TZ_NAME_FILE = process.env.COLTAN_TZNAME || '/var/db/zoneinfo'

// Nombre de la zona horaria del sistema (p.ej. America/Argentina/Buenos_Aires) o null si no se puede saber
function currentTzName() {
  try { const n = fsSync.readFileSync(TZ_NAME_FILE, 'utf8').trim(); if (n) return n } catch(e) {}
  try { const l = fsSync.readlinkSync(LOCALTIME); const i = l.indexOf('zoneinfo/'); if (i >= 0) return l.slice(i + 9) } catch(e) {}
  return null
}
// Node guarda la zona horaria al arrancar: se la fijamos con TZ para que los textos (alertas, mails) salgan en hora local
function applyTimezoneEnv() { const n = currentTzName(); if (n) process.env.TZ = n; return n }

let _tzList = null
function listTimezones() {
  if (_tzList) return _tzList
  const out = []
  const SKIP = new Set(['posix', 'right', 'Etc', 'SystemV', 'posixrules', 'localtime', 'leapseconds', 'Factory'])
  const walk = (dir, prefix, depth) => {
    let ents = []; try { ents = fsSync.readdirSync(dir, { withFileTypes: true }) } catch(e) { return }
    for (const e of ents) {
      if (SKIP.has(e.name) || e.name.includes('.') ) continue
      if (e.isDirectory() && depth < 3) walk(dir + '/' + e.name, prefix + e.name + '/', depth + 1)
      else if (e.isFile()) out.push(prefix + e.name)
    }
  }
  walk(ZONEINFO, '', 0)
  _tzList = out.sort()
  return _tzList
}

const SETTINGS_FILE = '/usr/local/etc/coltan/settings.json'
const UPDATE_LOG = '/var/log/coltan-update.log'

async function ensureDir() {
  await execAsync('mkdir -p /usr/local/etc/coltan')
}

async function getSettings() {
  try {
    await ensureDir()
    const content = await fs.readFile(SETTINGS_FILE, 'utf8')
    return JSON.parse(content)
  } catch(e) {
    return {
      notifications: { emailEnabled: false, smtpHost: '', smtpPort: 587, smtpUser: '', smtpPass: '', emailTo: '' },
      webhook: { enabled: false, url: '' }
    }
  }
}

async function saveSettings(settings) {
  await ensureDir()
  await fs.writeFile(SETTINGS_FILE, JSON.stringify(settings, null, 2))
  return { success: true }
}

async function getSystemInfo() {
  try {
    const [hostname, timezone, freebsdVersion, nodeVersion, uptime] = await Promise.all([
      execAsync('hostname').then(r => r.stdout.trim()),
      execAsync('date +%Z').then(r => r.stdout.trim()),
      execAsync('uname -r').then(r => r.stdout.trim()),
      execAsync('node --version').then(r => r.stdout.trim()),
      execAsync('sysctl -n kern.boottime').then(async r => {
        const match = r.stdout.match(/sec = (\d+)/)
        if (match) {
          const up = Math.floor(Date.now()/1000) - parseInt(match[1])
          const d = Math.floor(up/86400), h = Math.floor((up%86400)/3600), m = Math.floor((up%3600)/60)
          return `${d}d ${h}h ${m}m`
        }
        return 'N/A'
      }),
    ])
    let serverTime = ''
    try { serverTime = new Intl.DateTimeFormat('sv-SE', { dateStyle: 'short', timeStyle: 'medium', timeZoneName: 'short' }).format(new Date()) } catch(e) {}
    return { hostname, timezone, timezoneName: currentTzName(), serverTime, freebsdVersion, nodeVersion, uptime, coltanVersion: '0.1.0' }
  } catch(e) { return {} }
}

async function setHostname(hostname) {
  if (!/^[A-Za-z0-9]([A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$/.test(String(hostname || ''))) return { success: false, error: 'Invalid hostname' }
  try {
    await execAsync(`hostname ${hostname}`)
    await execAsync(`sysrc hostname="${hostname}"`)
    return { success: true }
  } catch(e) { return { success: false, error: e.message } }
}

async function setTimezone(timezone) {
  const tz = String(timezone || '')
  if (!/^[A-Za-z0-9_+-]+(\/[A-Za-z0-9_+-]+){0,2}$/.test(tz)) return { success: false, error: 'Invalid timezone' }
  try {
    const st = await fs.stat(ZONEINFO + '/' + tz)
    if (!st.isFile()) return { success: false, error: 'Invalid timezone' }
  } catch(e) { return { success: false, error: 'Invalid timezone' } }
  try {
    await new Promise((res, rej) => execFile('ln', ['-sf', ZONEINFO + '/' + tz, LOCALTIME], e => e ? rej(e) : res()))
    try { await fs.writeFile(TZ_NAME_FILE, tz + '\n') } catch(e) {}   // igual que tzsetup de FreeBSD
    applyTimezoneEnv()
    return { success: true, timezone: tz }
  } catch(e) { return { success: false, error: e.message } }
}

async function getDNS() {
  try {
    const content = await fs.readFile('/etc/resolv.conf', 'utf8')
    return content.split('\n').filter(l => l.startsWith('nameserver')).map(l => l.replace('nameserver', '').trim())
  } catch(e) { return [] }
}

async function setDNS(servers) {
  try {
    await fs.writeFile('/etc/resolv.conf', servers.map(s => `nameserver ${s}`).join('\n') + '\n')
    return { success: true }
  } catch(e) { return { success: false, error: e.message } }
}

async function getInterfaces() {
  try {
    const { stdout } = await execAsync('ifconfig')
    const interfaces = []
    const blocks = stdout.split(/^(?=\S)/m)
    for (const block of blocks) {
      if (!block.trim()) continue
      const nameMatch = block.match(/^(\S+):/)
      if (!nameMatch) continue
      const name = nameMatch[1]
      if (name === 'lo0') continue
      const statusMatch = block.match(/status: (\S+)/)
      const status = statusMatch ? statusMatch[1] : 'unknown'
      const ipv4Match = block.match(/inet (\d+\.\d+\.\d+\.\d+)/)
      const ip = ipv4Match ? ipv4Match[1] : null
      const netmaskMatch = block.match(/netmask (0x[0-9a-f]+)/)
      let netmask = '255.255.255.0'
      if (netmaskMatch) {
        const hex = parseInt(netmaskMatch[1], 16)
        netmask = [(hex>>24)&255,(hex>>16)&255,(hex>>8)&255,hex&255].join('.')
      }
      const macMatch = block.match(/ether ([\da-f:]+)/)
      const mac = macMatch ? macMatch[1] : null
      const mediaMatch = block.match(/media: (.+)/)
      const media = mediaMatch ? mediaMatch[1].split('\n')[0].trim() : null
      interfaces.push({ name, status, ip, netmask, mac, media })
    }
    return interfaces
  } catch(e) { return [] }
}

async function getNetworkConfig() {
  try {
    const interfaces = await getInterfaces()
    const gwResult = await execAsync('sysrc defaultrouter').catch(() => ({ stdout: '=' }))
    const gateway = gwResult.stdout.split('=')[1]?.trim() || ''
    return { interfaces, gateway }
  } catch(e) { return { interfaces: [], gateway: '' } }
}

async function setInterfaceConfig(iface, ip, netmask, gateway, isDefault) {
  try {
    await execAsync(`sysrc ifconfig_${iface}="inet ${ip} netmask ${netmask}"`)
    if (gateway && isDefault) {
      await execAsync(`sysrc defaultrouter="${gateway}"`)
    }
    // Apply IP change without restarting the whole network
    // Only update the specific interface IP without restart
    // Changes take effect on next reboot or manual restart
    return { success: true, warning: 'Cambios guardados en rc.conf. Aplicar manualmente con: service netif restart (cuidado: puede interrumpir conexión)' }
  } catch(e) { return { success: false, error: e.message } }
}

async function updatePackages() {
  try {
    await fs.writeFile(UPDATE_LOG, `[${new Date().toISOString()}] Starting pkg upgrade...\n`)
    exec(`pkg upgrade -y >> ${UPDATE_LOG} 2>&1`, (err) => {
      const status = err ? 'FAILED' : 'SUCCESS'
      fs.appendFile(UPDATE_LOG, `\n[${new Date().toISOString()}] Update ${status}\n`).catch(() => {})
    })
    return { success: true, message: 'Update started in background. Check log for progress.' }
  } catch(e) { return { success: false, error: e.message } }
}

async function getUpdateLog() {
  try { return await fs.readFile(UPDATE_LOG, 'utf8') } catch(e) { return 'No update log yet' }
}

module.exports = {
  getSettings, saveSettings, getSystemInfo,
  setHostname, setTimezone, getDNS, setDNS,
  getInterfaces, getNetworkConfig, setInterfaceConfig,
  updatePackages, getUpdateLog,
  applyTimezoneEnv, listTimezones
}

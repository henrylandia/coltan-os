'use strict'
// Modo cuarentena: aísla un equipo de la red. No puede salir a Internet, ni ver a los demás equipos, ni entrar al
// firewall o al panel. Opcionalmente se le permite hablar solo con algunos destinos (IP o red). El equipo se identifica
// por su MAC: si el DHCP le cambia la IP, la cuarentena lo sigue (se revisa cada 30 segundos).
const fs = require('fs')
const os = require('os')
const path = require('path')
const crypto = require('crypto')
const { execFile } = require('child_process')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const CFG = path.join(CONF, 'quarantine.json')
const MAX = 200

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\/\d{1,2})?$/
function okEntry(s, allowCidr) {
  const m = V4.exec(String(s || '').trim()); if (!m) return false
  if ([m[1], m[2], m[3], m[4]].some(x => +x > 255)) return false
  if (m[5]) return allowCidr && +m[5].slice(1) <= 32
  return true
}
const okMac = s => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(String(s || '').trim())
const clean = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f<>"'`]/g, ' ').trim().slice(0, n)

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }
function getEntries() {
  const c = readJSON(CFG, {})
  return (Array.isArray(c.entries) ? c.entries : []).filter(e => e && e.id).map(e => ({
    id: String(e.id), mac: okMac(e.mac) ? e.mac.toLowerCase() : null,
    ips: (Array.isArray(e.ips) ? e.ips : []).filter(x => okEntry(x, false)),
    name: clean(e.name, 60), reason: clean(e.reason, 120),
    allow: (Array.isArray(e.allow) ? e.allow : []).filter(x => okEntry(x, true)),
    since: e.since || null, by: clean(e.by, 40)
  }))
}
function saveEntries(entries) {
  fs.mkdirSync(CONF, { recursive: true })
  const tmp = CFG + '.tmp'
  fs.writeFileSync(tmp, JSON.stringify({ entries }, null, 2)); fs.renameSync(tmp, CFG)
}

// ── descubrimiento de equipos ───────────────────────────────────────────────
function arpTable() {
  return new Promise(resolve => {
    execFile('arp', ['-an'], { timeout: 5000 }, (err, out) => {
      const list = []
      if (!err) for (const l of String(out).split('\n')) {
        const x = /\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:]{17})(?: on (\S+))?/i.exec(l)
        if (x) list.push({ ip: x[1], mac: x[2].toLowerCase(), iface: x[3] || '' })
      }
      resolve(list)
    })
  })
}
async function leaseInfo() {
  const out = {}
  try { for (const l of await require('./dhcp.service').getLeases()) if (l.address) out[l.address] = { name: (l.hostname || '').replace(/\.$/, ''), mac: (l.hwaddr || '').toLowerCase() } } catch (e) {}
  return out
}
async function devices() {
  const [arp, leases] = await Promise.all([arpTable(), leaseInfo()])
  const q = getEntries()
  const mine = localIps()
  return arp.filter(a => !mine.has(a.ip)).map(a => ({
    ip: a.ip, mac: a.mac, iface: a.iface, name: (leases[a.ip] && leases[a.ip].name) || '',
    quarantined: q.some(e => e.ips.includes(a.ip) || (e.mac && e.mac === a.mac))
  })).sort((x, y) => x.ip.split('.').reduce((s, v) => s * 256 + +v, 0) - y.ip.split('.').reduce((s, v) => s * 256 + +v, 0))
}
function localIps() {
  const s = new Set(['127.0.0.1'])
  for (const addrs of Object.values(os.networkInterfaces())) for (const a of addrs || []) if (a.family === 'IPv4' || a.family === 4) s.add(a.address)
  return s
}

// ── altas y bajas ───────────────────────────────────────────────────────────
// `by` es quien lo pidió (para el registro). `requesterIp` evita aislarse a sí mismo.
async function add(b, by, requesterIp) {
  const ip = clean(b.ip, 20), mac = clean(b.mac, 20).toLowerCase()
  if (!ip && !mac) throw new Error('need_target')
  if (ip && !okEntry(ip, false)) throw new Error('invalid_ip')
  if (mac && !okMac(mac)) throw new Error('invalid_mac')
  const allow = (Array.isArray(b.allow) ? b.allow : []).map(x => String(x).trim()).filter(Boolean)
  if (allow.some(x => !okEntry(x, true))) throw new Error('invalid_allow')
  const arp = await arpTable()
  let m = mac || null, ips = ip ? [ip] : []
  if (ip && !m) { const f = arp.find(a => a.ip === ip); if (f) m = f.mac }
  if (m) for (const a of arp) if (a.mac === m && !ips.includes(a.ip)) ips.push(a.ip)
  if (!ips.length) throw new Error('not_found')
  const mine = localIps()
  const req = String(requesterIp || '').replace(/^::ffff:/, '')
  if (ips.some(x => mine.has(x))) throw new Error('self_firewall')
  if (ips.includes(req)) throw new Error('self_admin')
  const entries = getEntries()
  if (entries.length >= MAX) throw new Error('too_many')
  if (entries.some(e => (m && e.mac === m) || e.ips.some(x => ips.includes(x)))) throw new Error('already')
  const leases = await leaseInfo()
  const entry = {
    id: crypto.randomBytes(4).toString('hex'), mac: m, ips,
    name: clean(b.name, 60) || (leases[ips[0]] && leases[ips[0]].name) || '', reason: clean(b.reason, 120),
    allow: [...new Set(allow)].slice(0, 20), since: new Date().toISOString(), by: clean(by, 40)
  }
  saveEntries([...entries, entry])
  return entry
}
function remove(id) {
  const entries = getEntries()
  const e = entries.find(x => x.id === id)
  if (!e) return null
  saveEntries(entries.filter(x => x.id !== id))
  return e
}

// ── reglas de PF ────────────────────────────────────────────────────────────
function pfRules() {
  const entries = getEntries().filter(e => e.ips.length)
  if (!entries.length) return ''
  let out = '\n# Quarantine: isolated devices\n'
  for (const e of entries) {
    const set = e.ips.length === 1 ? e.ips[0] : '{ ' + e.ips.join(', ') + ' }'
    out += `# ${e.name.replace(/[^\w .-]/g, '') || e.mac || e.ips[0]}\n`
    if (e.allow.length) out += `pass in quick from ${set} to { ${e.allow.join(', ')} } keep state\n`
    out += `block in quick from ${set} to any\nblock out quick from any to ${set}\n`
  }
  return out
}

// PF no corta las conexiones ya abiertas al cambiar las reglas: hay que borrar sus estados
function killStates(ips) {
  return Promise.all((ips || []).filter(ip => okEntry(ip, false)).flatMap(ip => [['-k', ip], ['-k', '0.0.0.0/0', '-k', ip]]).map(args =>
    new Promise(resolve => execFile('pfctl', args, { timeout: 5000 }, () => resolve()))))
}

// Si la MAC cambió de IP (DHCP), actualiza la lista y vuelve a generar las reglas.
let syncT = null, running = false
async function syncOnce(reload) {
  if (running) return false
  running = true
  try {
    const entries = getEntries()
    if (!entries.some(e => e.mac)) return false
    const arp = await arpTable()
    const mine = localIps()
    let changed = false
    for (const e of entries) {
      if (!e.mac) continue
      const found = arp.filter(a => a.mac === e.mac && !mine.has(a.ip)).map(a => a.ip)
      // la IP vieja se suelta (el DHCP puede dársela a otro equipo); si el equipo no aparece en ARP se conserva la última
      const next = [...new Set(found)].slice(0, 8)
      if (next.length && (next.length !== e.ips.length || next.some(x => !e.ips.includes(x)))) { e.ips = next; changed = true }
    }
    if (changed) { saveEntries(entries); if (reload) await reload(); await killStates(entries.flatMap(e => e.ips)) }
    return changed
  } catch (e) { return false } finally { running = false }
}
function startSync(reload) {
  if (syncT) return
  syncT = setInterval(() => { syncOnce(reload) }, 30000)
  if (syncT.unref) syncT.unref()
}

module.exports = { killStates, getEntries, devices, add, remove, pfRules, syncOnce, startSync, _paths: { CFG } }

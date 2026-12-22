'use strict'
// Cuarentena. Dos niveles:
//  1) Por equipo: aísla un equipo puntual (sin Internet, sin ver la red, sin entrar al firewall/panel). Lo sigue por MAC.
//  2) Por red (interfaz LAN o VLAN): "modo cuarentena". Solo los equipos APROBADOS pueden usar esa red; cualquier equipo
//     nuevo queda en cuarentena hasta que alguien lo apruebe. Al activarlo se elige si los equipos que ya están
//     conectados se aprueban solos o también pasan a cuarentena.
const fs = require('fs')
const os = require('os')
const path = require('path')
const crypto = require('crypto')
const { execFile } = require('child_process')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const CFG = path.join(CONF, 'quarantine.json')
const MAX = 200
const MAX_APPROVED = 1000

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\/\d{1,2})?$/
function okEntry(s, allowCidr) {
  const m = V4.exec(String(s || '').trim()); if (!m) return false
  if ([m[1], m[2], m[3], m[4]].some(x => +x > 255)) return false
  if (m[5]) return allowCidr && +m[5].slice(1) <= 32
  return true
}
const okMac = s => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(String(s || '').trim())
const okIface = s => /^[a-z]+[0-9.]*$/i.test(String(s || ''))
const clean = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f<>"'`]/g, ' ').trim().slice(0, n)
const ip2n = ip => ip.split('.').reduce((s, v) => s * 256 + +v, 0)

// ── archivo de configuración ────────────────────────────────────────────────
function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }
function readAll() {
  const c = readJSON(CFG, {})
  const entries = (Array.isArray(c.entries) ? c.entries : []).filter(e => e && e.id).map(e => ({
    id: String(e.id), mac: okMac(e.mac) ? e.mac.toLowerCase() : null,
    ips: (Array.isArray(e.ips) ? e.ips : []).filter(x => okEntry(x, false)),
    name: clean(e.name, 60), reason: clean(e.reason, 120),
    allow: (Array.isArray(e.allow) ? e.allow : []).filter(x => okEntry(x, true)),
    since: e.since || null, by: clean(e.by, 40)
  }))
  const nets = {}
  for (const [iface, n] of Object.entries(c.nets && typeof c.nets === 'object' ? c.nets : {})) {
    if (!okIface(iface) || !n) continue
    nets[iface] = {
      enabled: n.enabled === true, since: n.since || null,
      approved: (Array.isArray(n.approved) ? n.approved : []).filter(a => a && okMac(a.mac)).map(a => ({ mac: a.mac.toLowerCase(), name: clean(a.name, 60), since: a.since || null })).slice(0, MAX_APPROVED),
      ips: (Array.isArray(n.ips) ? n.ips : []).filter(x => okEntry(x, false)).slice(0, 2000),
      keepIps: (Array.isArray(n.keepIps) ? n.keepIps : []).filter(x => okEntry(x, false)).slice(0, 5)
    }
  }
  return { entries, nets }
}
function writeAll(all) {
  fs.mkdirSync(CONF, { recursive: true })
  const tmp = CFG + '.tmp'
  fs.writeFileSync(tmp, JSON.stringify({ entries: all.entries, nets: all.nets }, null, 2)); fs.renameSync(tmp, CFG)
}
function getEntries() { return readAll().entries }
function saveEntries(entries) { const a = readAll(); a.entries = entries; writeAll(a) }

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
  try {
    for (const l of await require('./dhcp.service').getLeases()) {
      if (!l.address) continue
      if (l.expire && +l.expire * 1000 < Date.now()) { delete out[l.address]; continue }   // concesión vencida
      out[l.address] = { name: (l.hostname || '').replace(/\.$/, ''), mac: (l.hwaddr || '').toLowerCase() }
    }
  } catch (e) {}
  return out
}
function localIps() {
  const s = new Set(['127.0.0.1'])
  for (const addrs of Object.values(os.networkInterfaces())) for (const a of addrs || []) if (a.family === 'IPv4' || a.family === 4) s.add(a.address)
  return s
}
function ifaceNet(iface) {
  for (const a of os.networkInterfaces()[iface] || []) {
    if (a.family !== 'IPv4' && a.family !== 4) continue
    const mask = ip2n(a.netmask), ip = ip2n(a.address)
    return { ip: a.address, net: (ip & mask) >>> 0, mask: mask >>> 0 }
  }
  return null
}
const inIface = (iface, ip) => { const n = ifaceNet(iface); return !!n && ((ip2n(ip) & n.mask) >>> 0) === n.net }

async function devices() {
  const [arp, leases] = await Promise.all([arpTable(), leaseInfo()])
  const q = getEntries()
  const mine = localIps()
  return arp.filter(a => !mine.has(a.ip)).map(a => ({
    ip: a.ip, mac: a.mac, iface: a.iface, name: (leases[a.ip] && leases[a.ip].name) || '',
    quarantined: q.some(e => e.ips.includes(a.ip) || (e.mac && e.mac === a.mac))
  })).sort((x, y) => ip2n(x.ip) - ip2n(y.ip))
}

// Equipos vistos en una interfaz (ARP + concesiones DHCP de esa red): [{ip, mac, name}]
async function ifaceDevices(iface) {
  const [arp, leases] = await Promise.all([arpTable(), leaseInfo()])
  const mine = localIps()
  const byMac = new Map()
  for (const a of arp) if (a.iface === iface && !mine.has(a.ip)) byMac.set(a.mac, { ip: a.ip, mac: a.mac, name: (leases[a.ip] && leases[a.ip].name) || '' })
  for (const [ip, l] of Object.entries(leases)) {
    if (!okMac(l.mac) || mine.has(ip) || !inIface(iface, ip) || byMac.has(l.mac)) continue
    byMac.set(l.mac, { ip, mac: l.mac, name: l.name || '' })
  }
  return [...byMac.values()].sort((x, y) => ip2n(x.ip) - ip2n(y.ip))
}

// ── cuarentena por equipo ───────────────────────────────────────────────────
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

// ── cuarentena por red ──────────────────────────────────────────────────────
// Activa/desactiva el modo en una interfaz. includeCurrent=true: los equipos conectados ahora quedan aprobados;
// false: también pasan a cuarentena (solo queda aprobado el equipo del administrador, para no dejarlo afuera).
async function setNet(iface, enabled, includeCurrent, requesterIp) {
  if (!okIface(iface) || !ifaceNet(iface)) throw new Error('bad_iface')
  const all = readAll()
  if (!enabled) {
    const n = all.nets[iface]
    if (n) { n.enabled = false; n.keepIps = []; writeAll(all) }
    return { ips: [] }
  }
  const devs = await ifaceDevices(iface)
  const req = String(requesterIp || '').replace(/^::ffff:/, '')
  const prev = all.nets[iface] || { approved: [] }
  const approved = new Map(prev.approved.map(a => [a.mac, a]))
  const now = new Date().toISOString()
  for (const d of devs) if (includeCurrent || d.ip === req) if (!approved.has(d.mac)) approved.set(d.mac, { mac: d.mac, name: d.name, since: now })
  const keepIps = inIface(iface, req) && okEntry(req, false) ? [req] : []
  all.nets[iface] = { enabled: true, since: now, approved: [...approved.values()], ips: [], keepIps }
  all.nets[iface].ips = computeIps(all.nets[iface], devs)
  writeAll(all)
  return { ips: all.nets[iface].ips, pending: devs.filter(d => !approved.has(d.mac)) }
}
function computeIps(net, devs) {
  const ips = new Set(net.keepIps)
  const ok = new Set(net.approved.map(a => a.mac))
  for (const d of devs) if (ok.has(d.mac)) ips.add(d.ip)
  return [...ips]
}
async function approve(iface, mac, name) {
  const all = readAll(); const n = all.nets[iface]
  if (!n || !n.enabled) throw new Error('bad_iface')
  const devs = await ifaceDevices(iface)
  const list = mac === 'all' ? devs : devs.filter(d => d.mac === String(mac).toLowerCase())
  if (!list.length) throw new Error('not_found')
  const have = new Set(n.approved.map(a => a.mac)); const now = new Date().toISOString()
  for (const d of list) if (!have.has(d.mac)) n.approved.push({ mac: d.mac, name: clean(name, 60) || d.name, since: now })
  n.ips = computeIps(n, devs)
  writeAll(all)
  return list.map(d => d.ip)
}
async function revoke(iface, mac, requesterIp) {
  const all = readAll(); const n = all.nets[iface]
  if (!n || !n.enabled) throw new Error('bad_iface')
  mac = String(mac).toLowerCase()
  const devs = await ifaceDevices(iface)
  const d = devs.find(x => x.mac === mac)
  const req = String(requesterIp || '').replace(/^::ffff:/, '')
  if (d && d.ip === req) throw new Error('self_admin')
  n.approved = n.approved.filter(a => a.mac !== mac)
  n.ips = computeIps(n, devs)
  writeAll(all)
  return d ? [d.ip] : []
}
async function netsStatus(lans) {
  const all = readAll()
  const out = []
  for (const iface of lans) {
    const n = all.nets[iface]
    const info = ifaceNet(iface)
    const item = { iface, ip: info ? info.ip : null, enabled: !!(n && n.enabled), approved: n ? n.approved : [], pending: [] }
    if (item.enabled) {
      const devs = await ifaceDevices(iface), ok = new Set(n.approved.map(a => a.mac))
      item.pending = devs.filter(d => !ok.has(d.mac))
      item.devices = devs
    }
    out.push(item)
  }
  return out
}

// ── reglas de PF ────────────────────────────────────────────────────────────
function pfRules() {
  const all = readAll()
  let out = ''
  const entries = all.entries.filter(e => e.ips.length)
  if (entries.length) {
    out += '\n# Quarantine: isolated devices\n'
    for (const e of entries) {
      const set = e.ips.length === 1 ? e.ips[0] : '{ ' + e.ips.join(', ') + ' }'
      out += `# ${e.name.replace(/[^\w .-]/g, '') || e.mac || e.ips[0]}\n`
      if (e.allow.length) out += `pass in quick from ${set} to { ${e.allow.join(', ')} } keep state\n`
      out += `block in quick from ${set} to any\nblock out quick from any to ${set}\n`
    }
  }
  for (const [iface, n] of Object.entries(all.nets)) {
    if (!n.enabled || !ifaceNet(iface)) continue
    const t = 'qa_' + iface.replace(/[^a-z0-9]/gi, '_')
    out += `\n# Quarantine mode on ${iface}: only approved devices\n`
    out += n.ips.length ? `table <${t}> persist { ${n.ips.join(', ')} }\n` : `table <${t}> persist\n`
    out += `pass in quick on ${iface} inet proto udp from any port 68 to any port 67 keep state\n`
    out += `pass in quick on ${iface} inet from <${t}> to any keep state\n`
    out += `block in quick on ${iface} inet all\n`
  }
  return out
}

// PF no corta las conexiones ya abiertas al cambiar las reglas: hay que borrar sus estados
function killStates(ips) {
  return Promise.all((ips || []).filter(ip => okEntry(ip, false)).flatMap(ip => [['-k', ip], ['-k', '0.0.0.0/0', '-k', ip]]).map(args =>
    new Promise(resolve => execFile('pfctl', args, { timeout: 5000 }, () => resolve()))))
}

// Mantiene las IP al día: un equipo (por MAC) puede cambiar de IP por DHCP.
let syncT = null, running = false
async function syncOnce(reload) {
  if (running) return false
  running = true
  try {
    const all = readAll()
    const hasNets = Object.values(all.nets).some(n => n.enabled)
    if (!all.entries.some(e => e.mac) && !hasNets) return false
    const arp = await arpTable()
    const mine = localIps()
    let changed = false
    for (const e of all.entries) {
      if (!e.mac) continue
      // la IP vieja se suelta (el DHCP puede dársela a otro equipo); si el equipo no aparece en ARP se conserva la última
      const next = [...new Set(arp.filter(a => a.mac === e.mac && !mine.has(a.ip)).map(a => a.ip))].slice(0, 8)
      if (next.length && (next.length !== e.ips.length || next.some(x => !e.ips.includes(x)))) { e.ips = next; changed = true }
    }
    for (const [iface, n] of Object.entries(all.nets)) {
      if (!n.enabled) continue
      const devs = await ifaceDevices(iface)
      const next = computeIps(n, devs).sort()
      if (next.join(',') !== [...n.ips].sort().join(',')) { n.ips = next; changed = true }
    }
    if (changed) { writeAll(all); if (reload) await reload() }
    return changed
  } catch (e) { return false } finally { running = false }
}
function startSync(reload) {
  if (syncT) return
  syncT = setInterval(() => { syncOnce(reload) }, 15000)
  if (syncT.unref) syncT.unref()
}

module.exports = { killStates, getEntries, devices, add, remove, pfRules, syncOnce, startSync, setNet, approve, revoke, netsStatus, ifaceDevices, _paths: { CFG } }

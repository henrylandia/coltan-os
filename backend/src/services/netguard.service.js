'use strict'
// Vigilancia de la red local: IP duplicada, suplantación (ARP spoofing) del propio firewall y servidores DHCP falsos.
// Captura pasiva con tcpdump (formato pcap por stdout, solo ARP y respuestas DHCP) en cada interfaz LAN/VLAN, más una
// sonda DHCP activa cada 5 minutos (un DISCOVER con la bandera de broadcast, para que cualquier servidor falso conteste
// de forma visible). No modifica nada de la red; solo avisa por el centro de alertas.
const fs = require('fs')
const os = require('os')
const path = require('path')
const dgram = require('dgram')
const crypto = require('crypto')
const { spawn } = require('child_process')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const CFG = path.join(CONF, 'netguard.json')
const DB_DIR = process.env.COLTAN_DB_DIR || '/var/db/coltanos'
const EVENTS = path.join(DB_DIR, 'netguard-events.json')
const MAX_EVENTS = 200
const FLIP_WINDOW = 10 * 60 * 1000
const PROBE_EVERY = 5 * 60 * 1000

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }
const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
const okIp = s => { const m = V4.exec(String(s || '').trim()); return !!m && m.slice(1).every(x => +x <= 255) }

// ── configuración ───────────────────────────────────────────────────────────
function getConfig() {
  const c = readJSON(CFG, {})
  const list = a => [...new Set((Array.isArray(a) ? a : []).map(x => String(x).trim()).filter(okIp))].slice(0, 50)
  return { enabled: c.enabled !== false, trustedDhcp: list(c.trustedDhcp), ignoreIps: list(c.ignoreIps) }
}
function saveConfig(b) {
  const bad = x => (Array.isArray(x) ? x : []).map(v => String(v).trim()).filter(Boolean).some(v => !okIp(v))
  if (bad(b.trustedDhcp) || bad(b.ignoreIps)) throw new Error('invalid_ip')
  const prev = getConfig()
  const cfg = { enabled: b.enabled !== false, trustedDhcp: b.trustedDhcp, ignoreIps: b.ignoreIps }
  fs.mkdirSync(CONF, { recursive: true })
  fs.writeFileSync(CFG, JSON.stringify(cfg, null, 2))
  const n = getConfig()
  if (prev.enabled !== n.enabled) { if (n.enabled) start(); else stop() }
  return n
}

// ── eventos ─────────────────────────────────────────────────────────────────
let events = null
function loadEvents() { if (!events) events = readJSON(EVENTS, []); if (!Array.isArray(events)) events = []; return events }
let saveT = null
function persist() {
  if (saveT) return
  saveT = setTimeout(() => { saveT = null; try { fs.mkdirSync(DB_DIR, { recursive: true }); fs.writeFileSync(EVENTS, JSON.stringify(events || [])) } catch (e) {} }, 2000)
  if (saveT.unref) saveT.unref()
}
function addEvent(kind, iface, data, alertCode, alertParams, alertKey) {
  const ev = { ts: Date.now(), kind, iface, ...data }
  loadEvents().unshift(ev)
  if (events.length > MAX_EVENTS) events.length = MAX_EVENTS
  persist()
  try { require('./alerts.service').emit(alertCode, alertParams, { key: alertKey }) } catch (e) {}
  return ev
}
function getEvents() { return loadEvents().slice(0, MAX_EVENTS) }
function clearEvents() { events = []; persist(); return { success: true } }

// ── datos del propio equipo ─────────────────────────────────────────────────
let localCache = { at: 0, ips: new Set(), macs: new Set(), ifaces: {} }
function localInfo() {
  if (Date.now() - localCache.at < 30000) return localCache
  const ips = new Set(), macs = new Set(), ifaces = {}
  for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
    for (const a of addrs || []) {
      if (a.mac && a.mac !== '00:00:00:00:00:00') macs.add(a.mac.toLowerCase())
      if (a.family === 'IPv4' || a.family === 4) { ips.add(a.address); if (!ifaces[name]) ifaces[name] = { ip: a.address, mask: a.netmask, mac: (a.mac || '').toLowerCase() } }
    }
  }
  localCache = { at: Date.now(), ips, macs, ifaces }
  return localCache
}

// ── lector de pcap (stream que escribe tcpdump -w -) ─────────────────────────
class PcapReader {
  constructor(onPacket) { this.buf = Buffer.alloc(0); this.le = true; this.hdr = false; this.link = 0; this.onPacket = onPacket }
  feed(chunk) {
    this.buf = Buffer.concat([this.buf, chunk])
    if (!this.hdr) {
      if (this.buf.length < 24) return
      const m = this.buf.readUInt32LE(0)
      if (m === 0xa1b2c3d4 || m === 0xa1b23c4d) this.le = true
      else if (m === 0xd4c3b2a1 || m === 0x4d3cb2a1) this.le = false
      else { this.buf = Buffer.alloc(0); return }
      this.link = this.le ? this.buf.readUInt32LE(20) : this.buf.readUInt32BE(20)
      this.buf = this.buf.slice(24); this.hdr = true
    }
    while (this.buf.length >= 16) {
      const caplen = this.le ? this.buf.readUInt32LE(8) : this.buf.readUInt32BE(8)
      if (caplen > 65535) { this.buf = Buffer.alloc(0); this.hdr = false; return }
      if (this.buf.length < 16 + caplen) break
      const pkt = this.buf.slice(16, 16 + caplen)
      this.buf = this.buf.slice(16 + caplen)
      if (this.link === 1) { try { this.onPacket(pkt) } catch (e) {} }
    }
  }
}

const macStr = (b, o) => [...b.slice(o, o + 6)].map(x => x.toString(16).padStart(2, '0')).join(':')
const ipStr = (b, o) => b[o] + '.' + b[o + 1] + '.' + b[o + 2] + '.' + b[o + 3]

// ── análisis ────────────────────────────────────────────────────────────────
const arpState = new Map()   // iface -> Map(ip -> { last, macs: Map(mac -> ts) })
const iface_status = new Map() // iface -> { running, lastPacket, lastProbe }

function handleArp(iface, ethSrc, arp) {
  if (arp.length < 28) return
  const mac = macStr(arp, 8), ip = ipStr(arp, 14)
  if (ip === '0.0.0.0' || ip === '255.255.255.255' || mac === '00:00:00:00:00:00' || mac === 'ff:ff:ff:ff:ff:ff') return
  const cfg = getConfig()
  if (cfg.ignoreIps.includes(ip)) return
  const li = localInfo()
  // 1) alguien dice ser una IP del propio firewall con otra MAC
  if (li.ips.has(ip)) {
    if (!li.macs.has(mac)) addEvent('arp_spoof', iface, { ip, mac }, 'arp_spoof', { ip, mac, iface }, 'arpspoof:' + ip + ':' + mac)
    return
  }
  // 2) dos MAC distintas peleándose por la misma IP (A, B, A dentro de 10 minutos)
  let m = arpState.get(iface); if (!m) { m = new Map(); arpState.set(iface, m) }
  const now = Date.now()
  let e = m.get(ip); if (!e) { e = { last: null, macs: new Map() }; m.set(ip, e) }
  for (const [k, t] of e.macs) if (now - t > FLIP_WINDOW) e.macs.delete(k)
  if (e.last && e.last !== mac && e.macs.has(mac)) {
    const a = e.last, b = mac
    addEvent('ip_conflict', iface, { ip, mac, other: a }, 'ip_conflict', { ip, mac1: b, mac2: a, iface }, 'ipconf:' + ip + ':' + [a, b].sort().join(','))
  }
  e.macs.set(mac, now); e.last = mac
  if (m.size > 5000) m.delete(m.keys().next().value)
}

function handleDhcp(iface, ethSrc, ipSrc, bootp) {
  if (bootp.length < 241 || bootp[0] !== 2) return
  if (bootp.readUInt32BE(236) !== 0x63825363) return
  const yiaddr = ipStr(bootp, 16)
  let type = 0, server = null, router = null, dns = null
  for (let i = 240; i < bootp.length;) {
    const c = bootp[i]
    if (c === 255) break
    if (c === 0) { i++; continue }
    const l = bootp[i + 1]; if (i + 2 + l > bootp.length) break
    if (c === 53) type = bootp[i + 2]
    else if (c === 54 && l >= 4) server = ipStr(bootp, i + 2)
    else if (c === 3 && l >= 4) router = ipStr(bootp, i + 2)
    else if (c === 6 && l >= 4) dns = ipStr(bootp, i + 2)
    i += 2 + l
  }
  if (type !== 2 && type !== 5) return   // solo OFFER y ACK
  const li = localInfo(), cfg = getConfig()
  const who = [ipSrc, server].filter(Boolean)
  if (who.some(x => li.ips.has(x) || cfg.trustedDhcp.includes(x))) return
  if (li.macs.has(ethSrc)) return
  addEvent('rogue_dhcp', iface, { ip: ipSrc, mac: ethSrc, offered: yiaddr, router, dns }, 'rogue_dhcp', { ip: ipSrc, mac: ethSrc, offered: yiaddr, iface }, 'rogue:' + ipSrc + ':' + ethSrc)
}

function handlePacket(iface, pkt) {
  if (pkt.length < 14) return
  const st = iface_status.get(iface); if (st) st.lastPacket = Date.now()
  let off = 12, type = pkt.readUInt16BE(off)
  if (type === 0x8100 && pkt.length >= 18) { off += 4; type = pkt.readUInt16BE(off) }
  const eth = macStr(pkt, 6), body = pkt.slice(off + 2)
  if (type === 0x0806) return handleArp(iface, eth, body)
  if (type === 0x0800 && body.length >= 28) {
    const ihl = (body[0] & 15) * 4
    if (body[9] !== 17 || body.length < ihl + 8) return
    const sport = body.readUInt16BE(ihl), dport = body.readUInt16BE(ihl + 2)
    if (sport === 67 && dport === 68) handleDhcp(iface, eth, ipStr(body, 12), body.slice(ihl + 8))
  }
}

// ── sonda DHCP activa ───────────────────────────────────────────────────────
function buildDiscover(mac) {
  const b = Buffer.alloc(300)
  b[0] = 1; b[1] = 1; b[2] = 6
  crypto.randomBytes(4).copy(b, 4)
  b.writeUInt16BE(0x8000, 10)
  mac.copy(b, 28)
  b.writeUInt32BE(0x63825363, 236)
  const opts = [53, 1, 1, 61, 7, 1, ...mac, 55, 5, 1, 3, 6, 15, 51, 12, 12, ...Buffer.from('coltan-probe'), 255]
  Buffer.from(opts).copy(b, 240)
  return b
}
function bcastOf(ip, mask) {
  const a = ip.split('.').map(Number), m = mask.split('.').map(Number)
  return a.map((x, i) => (x | (~m[i] & 255))).join('.')
}
function probeIface(iface) {
  return new Promise(resolve => {
    const info = localInfo().ifaces[iface]
    if (!info) return resolve(false)
    const mac = Buffer.from('02' + crypto.randomBytes(5).toString('hex'), 'hex')
    const s = dgram.createSocket({ type: 'udp4', reuseAddr: true })
    const done = v => { try { s.close() } catch (e) {} resolve(v) }
    s.on('error', () => done(false))
    const send = () => {
      try { s.setBroadcast(true) } catch (e) {}
      s.send(buildDiscover(mac), 67, bcastOf(info.ip, info.mask), err => done(!err))
    }
    s.bind({ address: info.ip, port: 68, exclusive: false }, send)
  })
}
async function probeAll() {
  const out = []
  for (const iface of captures.keys()) {
    const ok = await probeIface(iface)
    const st = iface_status.get(iface); if (st) st.lastProbe = Date.now()
    out.push({ iface, sent: ok })
  }
  return out
}

// ── capturas ────────────────────────────────────────────────────────────────
const captures = new Map()   // iface -> { proc, retry }
let manager = null, prober = null

function startCapture(iface) {
  if (captures.has(iface) || !/^[a-z]+[0-9.]*$/i.test(iface)) return
  const entry = { proc: null, retry: null }
  captures.set(iface, entry)
  const st = { running: false, lastPacket: null, lastProbe: null }
  iface_status.set(iface, st)
  const run = () => {
    if (!captures.has(iface)) return
    const rd = new PcapReader(pkt => handlePacket(iface, pkt))
    let p
    try { p = spawn('tcpdump', ['-n', '-U', '-s', '600', '-i', iface, '-w', '-', 'arp or (udp src port 67 and udp dst port 68)'], { stdio: ['ignore', 'pipe', 'ignore'] }) }
    catch (e) { entry.retry = setTimeout(run, 30000); return }
    entry.proc = p; st.running = true
    p.stdout.on('data', d => rd.feed(d))
    const gone = () => { st.running = false; entry.proc = null; if (captures.has(iface)) entry.retry = setTimeout(run, 30000) }
    p.on('error', gone); p.on('close', gone)
  }
  run()
}
function stopCapture(iface) {
  const e = captures.get(iface); if (!e) return
  captures.delete(iface); iface_status.delete(iface)
  if (e.retry) clearTimeout(e.retry)
  if (e.proc) { try { e.proc.kill() } catch (x) {} }
}
async function syncIfaces() {
  let lans = []
  try { lans = await require('./firewall.service').getLanIfaces() } catch (e) { return }
  for (const l of lans) startCapture(l)
  for (const k of [...captures.keys()]) if (!lans.includes(k)) stopCapture(k)
}
function start() {
  if (manager || !getConfig().enabled) return
  syncIfaces()
  manager = setInterval(syncIfaces, 60000)
  setTimeout(() => { probeAll().catch(() => {}) }, 20000).unref()
  prober = setInterval(() => { probeAll().catch(() => {}) }, PROBE_EVERY)
  if (manager.unref) manager.unref()
}
function stop() {
  if (manager) { clearInterval(manager); manager = null }
  if (prober) { clearInterval(prober); prober = null }
  for (const k of [...captures.keys()]) stopCapture(k)
}
function status() { return [...iface_status.entries()].map(([iface, s]) => ({ iface, ...s })) }

module.exports = { getConfig, saveConfig, getEvents, clearEvents, start, stop, status, probeAll, PcapReader, handlePacket, buildDiscover, _state: { arpState } }

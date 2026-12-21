'use strict'
// Herramientas de red del Dashboard: chequeo de puertos.
const fs = require('fs').promises
const https = require('https')
const net = require('net')
const { execFile } = require('child_process')

const PF_FILE = '/usr/local/etc/coltan/port-forwards.json'

function httpsJson(url, { method = 'GET', body = null, timeout = 8000 } = {}) {
  return new Promise((resolve) => {
    let done = false
    const fin = (v) => { if (!done) { done = true; resolve(v) } }
    try {
      const u = new URL(url)
      const req = https.request({
        hostname: u.hostname, path: u.pathname + u.search, method, timeout,
        headers: body ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } : {}
      }, (res) => {
        let d = ''
        res.on('data', c => { d += c; if (d.length > 20000) req.destroy() })
        res.on('end', () => { try { fin(JSON.parse(d)) } catch (e) { fin(null) } })
      })
      req.on('timeout', () => { req.destroy(); fin(null) })
      req.on('error', () => fin(null))
      if (body) req.write(body)
      req.end()
    } catch (e) { fin(null) }
  })
}

async function publicIp() {
  const r = await httpsJson('https://api.ipify.org?format=json', { timeout: 5000 })
  return r && /^[0-9a-fA-F:.]{3,45}$/.test(r.ip || '') ? r.ip : null
}

// ¿Hay algo escuchando en el propio equipo?
function localListening(port, proto) {
  return new Promise((resolve) => {
    execFile('sockstat', ['-46l', '-p', String(port)], { timeout: 4000 }, (err, out) => {
      if (err) return resolve({ listening: false, process: null, checked: false })
      const lines = String(out).split('\n').slice(1).filter(Boolean)
      for (const l of lines) {
        const c = l.trim().split(/\s+/)
        // USER COMMAND PID FD PROTO LOCAL FOREIGN
        if (c.length >= 6 && c[4].toLowerCase().startsWith(proto)) {
          return resolve({ listening: true, process: c[1], checked: true })
        }
      }
      resolve({ listening: false, process: null, checked: true })
    })
  })
}

async function forwardsFor(port, proto) {
  try {
    const list = JSON.parse(await fs.readFile(PF_FILE, 'utf8'))
    return list.filter(p => {
      if (p.enabled === false) return false
      if (p.protocol && p.protocol !== 'both' && p.protocol !== proto) return false
      const m = String(p.extPort).match(/^(\d+)\s*[:\-]\s*(\d+)$/)
      return m ? (port >= +m[1] && port <= +m[2]) : Number(p.extPort) === port
    }).map(p => ({ intIP: p.intIP, intPort: p.intPort, description: p.description || '' }))
  } catch (e) { return [] }
}

// Prueba desde internet (servicio externo gratuito, mejor esfuerzo).
async function externalProbe(ip, port) {
  const r = await httpsJson('https://portchecker.io/api/v1/query', {
    method: 'POST', body: JSON.stringify({ host: ip, ports: [port] }), timeout: 10000
  })
  const row = r && Array.isArray(r.check) ? r.check.find(c => Number(c.port) === port) : null
  if (!row) return null
  return row.status === true
}

// Conexión directa a la IP pública desde el propio equipo (puede fallar por hairpin NAT).
function selfConnect(ip, port) {
  return new Promise((resolve) => {
    const s = net.connect({ host: ip, port, timeout: 3000 })
    s.on('connect', () => { s.destroy(); resolve(true) })
    s.on('timeout', () => { s.destroy(); resolve(false) })
    s.on('error', () => resolve(false))
  })
}

async function portCheck(port, proto) {
  port = Number(port)
  proto = proto === 'udp' ? 'udp' : 'tcp'
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('invalid_port')
  const ip = await publicIp()
  const [local, forwards] = await Promise.all([localListening(port, proto), forwardsFor(port, proto)])
  let external = null, via = null
  if (proto === 'tcp' && ip) {
    external = await externalProbe(ip, port)
    via = 'external'
    if (external === null) { external = await selfConnect(ip, port); via = 'self' }
  }
  return { port, proto, ip, local, forwards, external, via }
}

module.exports = { portCheck }

'use strict'

const { exec } = require('child_process')
const { promisify } = require('util')
const execAsync = promisify(exec)
const fs = require('fs')
let _natSig = null

const MULTIWAN_FILE = '/usr/local/etc/coltan/multiwan.json'
const IFACES_FILE   = '/usr/local/etc/coltan/interfaces.json'

// Config por defecto
const DEFAULT_CONFIG = {
  enabled: false,
  mode: 'failover', // 'failover' | 'loadbalance'
  checkTarget: '8.8.8.8',
  checkInterval: 10,   // segundos
  failThreshold: 3,    // fallos consecutivos antes de failover
  recoverThreshold: 5, // pings ok consecutivos para recuperar
  wans: []
  // wans: [{ iface, gateway, weight, priority, enabled, status, failures, successes }]
}

let monitorInterval = null
let wanStates = {} // { iface: { failures, successes, status: 'up'|'down' } }
let alertCallback = null // función para emitir alertas al dashboard

function getConfig() {
  try {
    const c = JSON.parse(fs.readFileSync(MULTIWAN_FILE, 'utf8'))
    const m = { ...DEFAULT_CONFIG, ...c }
    // migrar los valores por defecto viejos (60 s / 3 / 2) a los nuevos
    if (m.checkInterval === 60 && m.failThreshold === 3 && m.recoverThreshold === 2) { m.checkInterval = 10; m.recoverThreshold = 5 }
    return m
  } catch(e) { return { ...DEFAULT_CONFIG } }
}

function saveConfig(config) {
  fs.writeFileSync(MULTIWAN_FILE, JSON.stringify(config, null, 2))
}

function getIfaceRoles() {
  try { return JSON.parse(fs.readFileSync(IFACES_FILE, 'utf8')) } catch(e) { return {} }
}

// Obtener gateway de una interfaz (lease DHCP propio o ruta default que sale por ella)
async function getIfaceGateway(iface) {
  if (!/^[a-z]+[0-9]+$/.test(String(iface))) return ''
  const fsx = require('fs')
  try {
    const txt = fsx.readFileSync(`/var/db/dhclient.leases.${iface}`, 'utf8')
    const m = [...txt.matchAll(/option routers ([0-9.]+)[,;]/g)]
    if (m.length) return m[m.length - 1][1]
  } catch (e) {}
  try {
    const { stdout } = await execAsync(`netstat -rn -f inet | awk '$1=="default" && $4=="${iface}" {print $2}' | head -1`)
    return stdout.trim()
  } catch (e) { return '' }
}

// Ping por una WAN concreta (ruta host temporal por el gateway de esa WAN)
let _routeChain = Promise.resolve()
function withHostRoute(ip, gw, fn) {
  const run = async () => {
    if (!gw) return fn()
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(String(gw))) throw new Error('Gateway inválido')
    await execAsync(`route -n delete -host ${ip} 2>/dev/null || true`)
    await execAsync(`route -n add -host ${ip} ${gw} 2>&1`)
    try { return await fn() } finally { await execAsync(`route -n delete -host ${ip} 2>/dev/null || true`).catch(() => {}) }
  }
  const p = _routeChain.then(run, run)
  _routeChain = p.catch(() => {})
  return p
}

async function pingVia(iface, gateway, target, count = 1, tSec) {
  if (!/^[a-z]+[0-9]+$/.test(String(iface))) throw new Error('Interfaz inválida')
  if (!/^[A-Za-z0-9._-]{1,253}$/.test(String(target))) throw new Error('Destino inválido')
  count = Math.min(Math.max(parseInt(count, 10) || 1, 1), 10)
  const src = await getIfaceIP(iface)
  if (!src) throw new Error(`La interfaz ${iface} no tiene IP`)
  let ip = String(target)
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
    try { ip = (await require('dns').promises.lookup(ip, { family: 4 })).address } catch (e) { throw new Error(`No se pudo resolver ${target}`) }
  }
  return withHostRoute(ip, gateway, async () => {
    let out = '', ok = false
    try {
      const tt = tSec || (count * 3 + 2)
      const r = await execAsync(`ping -S ${src} -c ${count} -t ${tt} ${ip} 2>&1`, { timeout: (tt + 4) * 1000 })
      out = r.stdout; ok = true
    } catch (e) { out = ((e.stdout || '') + (e.stderr || '')) || e.message; ok = false }
    return { ok, output: String(out).trim(), ip, src, via: gateway || null }
  })
}

async function pingTest(iface, target, count = 4) {
  try {
    const wan = (getConfig().wans || []).find(w => w.iface === iface)
    let gw = wan && wan.gateway
    if (!gw) gw = await getIfaceGateway(iface)
    const r = await pingVia(iface, gw || null, target, count)
    return { success: true, ...r }
  } catch (e) { return { success: false, error: e.message } }
}

// Ping check para una WAN específica (por su propio gateway)
async function pingCheck(iface, target) {
  try {
    const cfg = getConfig()
    const wan = (cfg.wans || []).find(w => w.iface === iface)
    const targets = (Array.isArray(cfg.checkTargets) && cfg.checkTargets.length)
      ? cfg.checkTargets
      : [...new Set([target, '8.8.8.8', '8.8.4.4', '1.1.1.1'].filter(Boolean))]
    for (const t of targets) {
      try {
        const r = await pingVia(iface, wan && wan.gateway, t, 1, 3)
        if (r.ok) return true
      } catch (e) {}
    }
    return false
  } catch (e) { return false }
}

// Obtener IP de una interfaz
async function getIfaceIP(iface) {
  try {
    const { stdout } = await execAsync(`ifconfig ${iface} | grep "inet " | awk '{print $2}' | head -1`)
    return stdout.trim()
  } catch(e) { return '' }
}

// Aplicar tabla de rutas para failover
async function applyFailoverRoutes(config) {
 const upWans = config.wans
   .filter(w => w.enabled && w.gateway && wanStates[w.iface]?.status === 'up')
   .sort((a, b) => a.priority - b.priority)
 if (upWans.length === 0) { console.log('[MultiWAN] Sin WANs activas disponibles'); return }
 const primary = upWans[0]
 const ok = await setDefaultGw(primary.gateway)
 console.log(ok ? `[MultiWAN] Ruta default → ${primary.gateway} via ${primary.iface}` : `[MultiWAN] No se pudo cambiar la ruta a ${primary.gateway}; se mantiene la anterior`)
}

// Aplicar balanceo de carga con PF
async function applyLoadBalanceRoutes(config) {
  const upWans = config.wans
    .filter(w => w.enabled && w.gateway && wanStates[w.iface]?.status === 'up')

  if (upWans.length === 0) {
    console.log('[MultiWAN] Sin WANs activas para balanceo')
    return
  }

  if (upWans.length === 1) {
    // Solo una WAN activa — failover implícito
    await applyFailoverRoutes(config)
    return
  }

  console.log(`[MultiWAN] Load Balance — ${upWans.length} WANs activas`)

  // En FreeBSD usamos PF con múltiples tablas y round-robin
  // Generamos reglas NAT por cada WAN con peso
  try {
    const { generateAndReload } = require('./firewall.service')
    await generateAndReload()
    console.log('[MultiWAN] PF recargado con balanceo de carga')
  } catch(e) {
    console.error('[MultiWAN] Error recargando PF:', e.message)
  }
}

// Monitor loop principal
let _monRunning = false
async function monitorLoop() {
  if (_monRunning) return
  _monRunning = true
  try { await _monitorLoopInner() } finally { _monRunning = false }
}

async function _monitorLoopInner() {
  const config = getConfig()
  if (config.wans.length === 0) return

  for (const wan of config.wans) {
    if (!wan.enabled) continue

    if (wan.autoGw) {
      const g = await getIfaceGateway(wan.iface)
      if (g && g !== wan.gateway) { wan.gateway = g; console.log(`[MultiWAN] Gateway de ${wan.iface}: ${g}`) }
    }
    if (!wanStates[wan.iface]) {
      wanStates[wan.iface] = { failures: 0, successes: 0, status: 'unknown' }
    }

    const prevStatus = wanStates[wan.iface].status
    const ok = await pingCheck(wan.iface, config.checkTarget)

    if (ok) {
      wanStates[wan.iface].failures = 0
      wanStates[wan.iface].successes++
      if (prevStatus !== 'up' && (prevStatus === 'unknown' || wanStates[wan.iface].successes >= config.recoverThreshold)) {
        wanStates[wan.iface].status = 'up'
        console.log(`[MultiWAN] ${wan.iface} RECUPERADA`)
        if (alertCallback) alertCallback({ type: 'wan_up', iface: wan.iface })
        if (config.enabled) await applyRoutes(config)
      }
    } else {
      wanStates[wan.iface].successes = 0
      wanStates[wan.iface].failures++
      if (prevStatus !== 'down' && wanStates[wan.iface].failures >= config.failThreshold) {
        wanStates[wan.iface].status = 'down'
        console.log(`[MultiWAN] ${wan.iface} CAIDA`)
        if (alertCallback) alertCallback({ type: 'wan_down', iface: wan.iface })
        if (config.enabled) await applyRoutes(config)
      }
    }

    // Actualizar estado en el archivo de config para que el panel lo lea
    wan.status = wanStates[wan.iface].status
    wan.failures = wanStates[wan.iface].failures
    wan.successes = wanStates[wan.iface].successes
    wan.lastCheck = new Date().toISOString()
  }

  // Guardar estado actualizado
  saveConfig(config)
 if (config.enabled) { try { await healDefaultRoute(config) } catch (e) { console.error('[MultiWAN] heal:', e.message) } }
 { // recargar el firewall (NAT por WAN) solo si cambio el conjunto de WANs o el modo
   const natSig = JSON.stringify([config.mode, config.wans.filter(w => w.enabled).map(w => w.iface).sort()])
   if (natSig !== _natSig) {
     const first = _natSig === null
     _natSig = natSig
     if (!first || config.wans.length >= 2) { try { await require('./firewall.service').generateAndReload() } catch (e) { console.error('[MultiWAN] reload NAT:', e.message) } }
   }
 }
}

// ─── RUTA POR DEFECTO SEGURA Y AUTORREPARABLE ───────────────────────────────
async function currentDefaultGw() {
  try {
    const o = await execAsync('route -n get default 2>/dev/null')
    const m = String((o && o.stdout) || o || '').match(/gateway:\s*(\d+\.\d+\.\d+\.\d+)/)
    return m ? m[1] : null
  } catch (e) { return null }
}

async function setDefaultGw(gw) {
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(String(gw))) return false
  const prev = await currentDefaultGw()
  if (prev === gw) return true
  try { await execAsync(`route -n change default ${gw}`) } catch (e) {
    try { await execAsync(`route -n add default ${gw}`) } catch (e2) {}
  }
  const now = await currentDefaultGw()
  if (now === gw) return true
  // No se pudo: restaurar la anterior para no dejar al equipo sin salida
  if (prev && now !== prev) { try { await execAsync(`route -n add default ${prev}`) } catch (e) {} }
  return false
}

async function healDefaultRoute(config) {
  const up = (config.wans || [])
    .filter(w => w.enabled && w.gateway && wanStates[w.iface]?.status === 'up')
    .sort((a, b) => a.priority - b.priority)
  if (!up.length) return
  const cur = await currentDefaultGw()
  const desired = up[0].gateway

  if (config.mode === 'failover') {
    if (cur !== desired && await setDefaultGw(desired)) console.log(`[MultiWAN] Ruta default reparada → ${desired}`)
  } else if (!cur || !up.some(w => w.gateway === cur)) {
    if (await setDefaultGw(desired)) console.log(`[MultiWAN] Ruta default reparada → ${desired}`)
  }
}


async function applyRoutes(config) {
  if (config.mode === 'failover') {
    await applyFailoverRoutes(config)
  } else {
    await applyLoadBalanceRoutes(config)
  }
}

// API pública
// Primera vez: agregar la WAN principal por defecto
async function ensureMainWan() {
  const config = getConfig()
  if (config.seeded) return config
  if ((config.wans || []).length > 0) { config.seeded = true; saveConfig(config); return config }
  const roles = getIfaceRoles()
  const main = Object.keys(roles).find(k => roles[k] && roles[k].role === 'WAN' && !roles[k].vlan)
  if (!main) return config
  const gw = await getIfaceGateway(main)
  config.wans = [{
    iface: main, gateway: gw, autoGw: true, priority: 1, weight: 1,
    enabled: true, status: 'unknown', failures: 0, successes: 0, lastCheck: null
  }]
  config.seeded = true
  saveConfig(config)
  wanStates[main] = { failures: 0, successes: 0, status: 'unknown' }
  return config
}

async function getStatus() {
  const config = await ensureMainWan()
  if ((config.wans || []).some(w => w.enabled && (!wanStates[w.iface] || wanStates[w.iface].status === 'unknown'))) monitorLoop().catch(() => {})
  const ifaces = getIfaceRoles()
  // Enriquecer con IPs actuales
  for (const wan of config.wans) {
    wan.ip = await getIfaceIP(wan.iface)
    wan.currentStatus = wanStates[wan.iface]?.status || 'unknown'
    if (ifaces[wan.iface] && ifaces[wan.iface].vlan) { wan.vlanTag = ifaces[wan.iface].tag; wan.parent = ifaces[wan.iface].parent }
  }
  return { config, wanStates, availableIfaces: Object.keys(ifaces).filter(k => !(ifaces[k] && ifaces[k].vlan)), ifaceInfo: ifaces }
}

async function addWan(iface, gateway, priority = 1, weight = 1, opts = {}) {
  const fsx = require('fs')
  const { vlanTag, ip, netmask } = opts || {}
  const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/
  if (!/^[a-z]+[0-9]+$/.test(String(iface))) return { success: false, error: 'Interfaz inválida' }
  if (gateway && !IPV4.test(gateway)) return { success: false, error: 'Gateway inválido' }
  if (ip && !IPV4.test(ip)) return { success: false, error: 'IP inválida' }
  const mask = netmask || '255.255.255.0'
  if (!IPV4.test(mask)) return { success: false, error: 'Máscara inválida' }
  const readRoles = () => { try { return JSON.parse(fsx.readFileSync(IFACES_FILE, 'utf8')) } catch (e) { return {} } }

  let target = iface
  if (vlanTag !== undefined && vlanTag !== null && vlanTag !== '') {
    const tag = parseInt(vlanTag, 10)
    if (!(tag >= 1 && tag <= 4094)) return { success: false, error: 'Tag VLAN inválido (1-4094)' }
    const name = `vlan${tag}`
    const roles = readRoles()
    if (roles[name] && roles[name].parent && roles[name].parent !== iface) {
      return { success: false, error: `La VLAN ${tag} ya existe sobre ${roles[name].parent}` }
    }
    await execAsync(`ifconfig ${iface} up 2>/dev/null || true`)
    await execAsync(`ifconfig ${name} create vlan ${tag} vlandev ${iface} 2>/dev/null || true`)
    await execAsync(`sysrc -x ifconfig_${name}_ip 2>/dev/null || true`)
    if (ip) {
      await execAsync(`ifconfig ${name} inet ${ip} netmask ${mask} 2>/dev/null || true`)
      await execAsync(`sysrc ifconfig_${name}="vlan ${tag} vlandev ${iface} inet ${ip} netmask ${mask}" 2>/dev/null`)
    } else {
      await execAsync(`sysrc ifconfig_${name}="DHCP vlan ${tag} vlandev ${iface}" 2>/dev/null`)
    }
    await execAsync(`ifconfig ${name} up 2>/dev/null || true`)
    if (!ip) execAsync(`(dhclient -b ${name} >/dev/null 2>&1 &)`).catch(() => {})
    roles[name] = { ...(roles[name] || {}), role: 'WAN', description: `WAN VLAN ${tag}`, vlan: true, tag, parent: iface }
    fsx.writeFileSync(IFACES_FILE, JSON.stringify(roles, null, 2))
    target = name
  } else if (ip) {
    await execAsync(`ifconfig ${iface} inet ${ip} netmask ${mask} 2>/dev/null || true`)
    await execAsync(`sysrc ifconfig_${iface}="inet ${ip} netmask ${mask}" 2>/dev/null`)
 } else {
   let hasIp = false
   try { const o = await execAsync(`ifconfig ${iface} 2>/dev/null`); hasIp = /inet \d+\.\d+\.\d+\.\d+/.test((o && o.stdout) || o || '') } catch (e) {}
   if (!hasIp) {
     await execAsync(`ifconfig ${iface} up 2>/dev/null || true`)
     await execAsync(`sysrc ifconfig_${iface}="DHCP" 2>/dev/null`)
     execAsync(`(dhclient -b ${iface} >/dev/null 2>&1 &)`).catch(() => {})
   }
 }

  const config = getConfig()
  if (config.wans.find(w => w.iface === target)) {
    return { success: false, error: 'Esta interfaz ya está configurada como WAN' }
  }
  const ifaces = getIfaceRoles()
  if (!ifaces[target]) return { success: false, error: 'Interfaz no encontrada' }
  const gw = gateway || await getIfaceGateway(target)
  config.wans.push({
    iface: target, gateway: gw, autoGw: !gateway, priority, weight,
    enabled: true, status: 'unknown',
    failures: 0, successes: 0, lastCheck: null
  })
  saveConfig(config)
  wanStates[target] = { failures: 0, successes: 0, status: 'unknown' }
  return { success: true, iface: target }
}

async function removeWan(iface) {
  if (!/^[a-z]+[0-9]+$/.test(String(iface))) return { success: false, error: 'Interfaz inválida' }
  const fsx = require('fs')
  const config = getConfig()
  config.wans = config.wans.filter(w => w.iface !== iface)
  delete wanStates[iface]
  saveConfig(config)
  try {
    const roles = JSON.parse(fsx.readFileSync(IFACES_FILE, 'utf8'))
    if (roles[iface] && roles[iface].vlan && roles[iface].role === 'WAN') {
      await execAsync(`pkill -f "dhclient: ${iface}$" 2>/dev/null || true`)
      await execAsync(`ifconfig ${iface} destroy 2>/dev/null || true`)
      await execAsync(`sysrc -x ifconfig_${iface} 2>/dev/null || true`)
      await execAsync(`sysrc -x ifconfig_${iface}_ip 2>/dev/null || true`)
      await execAsync(`rm -f /var/db/dhclient.leases.${iface}`)
      delete roles[iface]
      fsx.writeFileSync(IFACES_FILE, JSON.stringify(roles, null, 2))
    }
  } catch (e) { console.error('[MultiWAN] limpieza VLAN:', e.message) }
  return { success: true }
}

async function updateConfig(updates) {
  const config = { ...getConfig(), ...updates }
  saveConfig(config)
  if (config.enabled) {
    await applyRoutes(config)
  }
  return { success: true, config }
}

function setAlertCallback(cb) { alertCallback = cb }

function startMonitor() {
  if (monitorInterval) return
  const config = getConfig()
  if (!config.enabled) console.log('[MultiWAN] Módulo inactivo: solo monitoreo, sin tocar rutas')
  console.log(`[MultiWAN] Monitor iniciado — modo: ${config.mode}, intervalo: ${config.checkInterval}s`)
  // Inicializar estados
  config.wans.forEach(w => {
    wanStates[w.iface] = { failures: 0, successes: 0, status: 'unknown' }
  })
  // Primera verificación inmediata
  monitorLoop()
  monitorInterval = setInterval(monitorLoop, config.checkInterval * 1000)
}

function stopMonitor() {
  if (monitorInterval) { clearInterval(monitorInterval); monitorInterval = null }
  console.log('[MultiWAN] Monitor detenido')
}

// ─── SITIOS FIJOS (destino -> WAN preferida, con respaldo automatico) ─────────
const PIN_CACHE_FILE = '/usr/local/etc/coltan/pinned-cache.json'
const PIN_TTL = 24 * 3600 * 1000
const PIN_IP_RE = /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/
const PIN_HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/
let _pinSig = null
let _pinTick = 0

function loadPinCache() { try { return JSON.parse(fs.readFileSync(PIN_CACHE_FILE, 'utf8')) } catch (e) { return {} } }
function savePinCache(c) { try { fs.writeFileSync(PIN_CACHE_FILE, JSON.stringify(c)) } catch (e) {} }

function normPin(t) {
  t = String(t || '').trim().toLowerCase()
  if (/^https?:\/\//.test(t)) t = t.replace(/^https?:\/\//, '').replace(/[\/?#].*$/, '')
  t = t.replace(/^\*\./, '').replace(/:\d+$/, '')
  return t
}

function pinKind(t) {
  if (typeof t !== 'string') return null
  if (PIN_IP_RE.test(t)) {
    const parts = t.split('/'), oct = parts[0].split('.')
    if (oct.some(o => parseInt(o, 10) > 255)) return null
    if (parts[1] !== undefined && parseInt(parts[1], 10) > 32) return null
    return 'ip'
  }
  return PIN_HOST_RE.test(t) ? 'host' : null
}

// WAN a usar: la elegida si esta arriba; si no, la mejor otra que este arriba
function pickWan(p, config) {
  const wans = (config.wans || [])
    .filter(w => w.enabled !== false && w.gateway && w.status === 'up' &&
      /^[a-z]+[0-9]+$/.test(String(w.iface)) && /^(\d{1,3}\.){3}\d{1,3}$/.test(String(w.gateway)))
    .sort((a, b) => (a.priority || 1) - (b.priority || 1))
  return wans.find(w => w.iface === p.wan) || wans[0] || null
}

function getPinnedRules() {
  const config = getConfig()
  if ((config.wans || []).length < 2) return []
  const cache = loadPinCache(), now = Date.now(), groups = {}
  for (const p of (config.pinned || [])) {
    if (p.enabled === false) continue
    const kind = pinKind(p.target); if (!kind) continue
    const w = pickWan(p, config); if (!w) continue
    const g = groups[w.iface] || (groups[w.iface] = { iface: w.iface, gateway: w.gateway, addrs: new Set() })
    if (kind === 'ip') g.addrs.add(p.target)
    else Object.entries(cache[p.target] || {}).forEach(([ip, t]) => { if (now - t < PIN_TTL) g.addrs.add(ip) })
  }
  return Object.values(groups)
    .map(g => ({ iface: g.iface, gateway: g.gateway, addrs: [...g.addrs].sort() }))
    .filter(g => g.addrs.length)
    .sort((a, b) => a.iface.localeCompare(b.iface))
}

function listPinned() {
  const config = getConfig(), cache = loadPinCache()
  let roles = {}; try { roles = getIfaceRoles() || {} } catch (e) {}
  const pinned = (config.pinned || []).map(p => {
    const kind = pinKind(p.target), eff = pickWan(p, config)
    return {
      id: p.id, target: p.target, wan: p.wan, enabled: p.enabled !== false, kind,
      using: eff ? eff.iface : null,
      ips: kind === 'host' ? Object.keys(cache[p.target] || {}).length : 1
    }
  })
  const wans = (config.wans || []).map(w => ({
    iface: w.iface, status: w.status,
    vlanTag: (roles[w.iface] && roles[w.iface].vlan) ? roles[w.iface].tag : null
  }))
  return { pinned, wans }
}

async function refreshPinned(force, resolve) {
  try {
    const config = getConfig()
    if (resolve) {
      const hosts = [...new Set((config.pinned || []).filter(p => p.enabled !== false).map(p => p.target).filter(t => pinKind(t) === 'host'))]
      const cache = loadPinCache(), now = Date.now(), dns = require('dns').promises
      for (const hn of hosts) {
        try { const ips = await dns.resolve4(hn); cache[hn] = cache[hn] || {}; ips.forEach(ip => { cache[hn][ip] = now }) } catch (e) {}
        Object.keys(cache[hn] || {}).forEach(ip => { if (now - cache[hn][ip] > PIN_TTL) delete cache[hn][ip] })
      }
      Object.keys(cache).forEach(k => { if (!hosts.includes(k)) delete cache[k] })
      savePinCache(cache)
    }
    const sig = JSON.stringify(getPinnedRules())
    const firstEmpty = (_pinSig === null && sig === '[]')
    if (force || (sig !== _pinSig && !firstEmpty)) {
      _pinSig = sig
      await require('./firewall.service').generateAndReload()
    } else if (_pinSig === null) {
      _pinSig = sig
    }
  } catch (e) { console.error('[Pinned]', e.message) }
}

async function addPinned(target, wan) {
  const t = normPin(target)
  if (!pinKind(t)) return { success: false, error: 'Destino inválido (use dominio, IP o rango CIDR)' }
  const config = getConfig()
  if (!(config.wans || []).find(w => w.iface === wan)) return { success: false, error: 'WAN inválida' }
  config.pinned = config.pinned || []
  if (config.pinned.find(p => p.target === t)) return { success: false, error: 'Ese destino ya está en la lista' }
  const id = Date.now().toString(36) + Math.random().toString(36).slice(2, 6)
  config.pinned.push({ id, target: t, wan, enabled: true })
  saveConfig(config)
  await refreshPinned(true, true)
  return { success: true, id }
}

async function updatePinned(id, patch) {
  const config = getConfig()
  const p = (config.pinned || []).find(x => x.id === id)
  if (!p) return { success: false, error: 'No encontrado' }
  if (patch.wan !== undefined) {
    if (!(config.wans || []).find(w => w.iface === patch.wan)) return { success: false, error: 'WAN inválida' }
    p.wan = patch.wan
  }
  if (patch.enabled !== undefined) p.enabled = !!patch.enabled
  saveConfig(config)
  await refreshPinned(true, true)
  return { success: true }
}

async function removePinned(id) {
  const config = getConfig()
  const n = (config.pinned || []).length
  config.pinned = (config.pinned || []).filter(x => x.id !== id)
  if (config.pinned.length === n) return { success: false, error: 'No encontrado' }
  saveConfig(config)
  await refreshPinned(true, true)
  return { success: true }
}

setTimeout(() => refreshPinned(false, true), 20000).unref()
setInterval(() => { _pinTick++; refreshPinned(false, _pinTick % 5 === 0) }, 60000).unref()


module.exports = {
  listPinned, addPinned, updatePinned, removePinned, getPinnedRules, refreshPinned,
  pingTest,
  getStatus, addWan, removeWan, updateConfig,
  startMonitor, stopMonitor, setAlertCallback, getConfig
}

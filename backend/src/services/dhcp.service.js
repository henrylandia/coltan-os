'use strict'

const { exec } = require('child_process')
const { promisify } = require('util')
const execAsync = promisify(exec)
const fs = require('fs').promises
const net = require('net')

const KEA_CONF = '/usr/local/etc/kea/kea-dhcp4.conf'
const LEASES_FILE = '/var/db/kea/dhcp4.leases'
const CTRL_SOCKET = '/var/run/kea/kea4-ctrl-socket'

async function getStatus() {
  try {
    const { stdout } = await execAsync('service kea status 2>/dev/null')
    return { running: stdout.includes('DHCPv4 server: active') }
  } catch(e) { return { running: false } }
}

// El canal de control de Kea (socket unix) es lo unico que permite borrar o "vaciar"
// leases sin tocar el archivo por abajo del servidor en caliente (eso corre el riesgo
// de que Kea lo pise de nuevo al hacer flush de su estado en memoria). Si la config
// existente no lo tiene (instalaciones viejas), se agrega solo, una vez.
function ensureControlSocket(config) {
  if (config.Dhcp4['control-socket']) return config
  config.Dhcp4['control-socket'] = { 'socket-type': 'unix', 'socket-name': CTRL_SOCKET }
  return config
}

async function getConfig() {
  try {
    const content = await fs.readFile(KEA_CONF, 'utf8')
    let config = JSON.parse(content)
    const before = JSON.stringify(config)
    config = ensureControlSocket(config)
    if (JSON.stringify(config) !== before) await fs.writeFile(KEA_CONF, JSON.stringify(config, null, 2))
    return config
  } catch(e) {
    return { Dhcp4: {
      'interfaces-config': { interfaces: [] },
      'lease-database': { type: 'memfile', persist: true, name: LEASES_FILE },
      'control-socket': { 'socket-type': 'unix', 'socket-name': CTRL_SOCKET },
      subnet4: [], 'option-data': []
    } }
  }
}

// Manda un comando al canal de control de Kea (requiere que este corriendo y escuchando
// en CTRL_SOCKET). Protocolo: un JSON por linea, Kea responde con otro JSON y cierra.
function sendKeaCommand(command, args) {
  return new Promise(resolve => {
    const client = net.createConnection(CTRL_SOCKET)
    let data = ''
    let settled = false
    const finish = (result) => { if (!settled) { settled = true; client.destroy(); resolve(result) } }
    client.setTimeout(3000)
    client.on('connect', () => client.end(JSON.stringify({ command, arguments: args || {} })))
    client.on('data', chunk => { data += chunk })
    client.on('end', () => {
      try { finish(JSON.parse(data)) }
      catch(e) { finish({ result: 1, text: 'Respuesta invalida de Kea' }) }
    })
    client.on('timeout', () => finish({ result: 1, text: 'Timeout hablando con Kea (esta corriendo?)' }))
    client.on('error', (e) => finish({ result: 1, text: e.message }))
  })
}

async function saveConfig(config) {
  await fs.writeFile(KEA_CONF, JSON.stringify(config, null, 2))
}

async function getSubnets() {
  const config = await getConfig()
  return config.Dhcp4.subnet4 || []
}

async function addSubnet(data) {
  const config = await getConfig()
  const subnets = config.Dhcp4.subnet4 || []

  // Check duplicate by subnet prefix OR by interface
  const ifaceBase = data.subnet.split('.').slice(0,3).join('.')
  const duplicate = subnets.find(s => {
    const sBase = s.subnet.split('.').slice(0,3).join('.')
    return s.subnet === data.subnet || sBase === ifaceBase
  })
  if (duplicate) {
    // Remove duplicate and recreate — user wants to reconfigure
    config.Dhcp4.subnet4 = subnets.filter(s => s.id !== duplicate.id)
  }

  // Use provided DNS or fall back to interface IP
  let dnsServer = data.dns || data.gateway || '8.8.8.8'

  const newId = Math.floor(Math.random() * 4000000) + 1
  const subnet = {
    id: newId,
    subnet: data.subnet,
    interface: data.interface,
    pools: [{ pool: `${data.poolStart} - ${data.poolEnd}` }],
    'option-data': [
      { name: 'routers', data: data.gateway },
      { name: 'domain-name-servers', data: dnsServer },
      { name: 'domain-name', data: 'local' }
    ],
    'valid-lifetime': parseInt(data.leaseTime) || 86400,
    reservations: []
  }

  // Update interface list
  if (!config.Dhcp4['interfaces-config'].interfaces.includes(data.interface)) {
    config.Dhcp4['interfaces-config'].interfaces.push(data.interface)
  }

  config.Dhcp4.subnet4.push(subnet)
  await saveConfig(config)
  restartKea() // non-blocking
  return { success: true, subnet }
}

async function deleteSubnet(id) {
  const config = await getConfig()
  config.Dhcp4.subnet4 = (config.Dhcp4.subnet4 || []).filter(s => s.id !== parseInt(id))
  // Clean up interfaces if no subnets left
  if (config.Dhcp4.subnet4.length === 0) {
    config.Dhcp4['interfaces-config'].interfaces = []
  }
  await saveConfig(config)
  restartKea() // non-blocking
  return { success: true }
}

async function addReservation(subnetId, mac, ip, hostname) {
  const config = await getConfig()
  const subnet = config.Dhcp4.subnet4.find(s => s.id === parseInt(subnetId))
  if (!subnet) return { success: false, error: 'Subnet not found' }
  if (!subnet.reservations) subnet.reservations = []
  // Check duplicate MAC
  if (subnet.reservations.find(r => r['hw-address'] === mac)) {
    return { success: false, error: 'MAC address already has a reservation' }
  }
  subnet.reservations.push({ 'hw-address': mac, 'ip-address': ip, hostname: hostname || '' })
  await saveConfig(config)
  restartKea() // non-blocking
  return { success: true }
}

async function deleteReservation(subnetId, mac) {
  const config = await getConfig()
  const subnet = config.Dhcp4.subnet4.find(s => s.id === parseInt(subnetId))
  if (!subnet) return { success: false, error: 'Subnet not found' }
  subnet.reservations = (subnet.reservations || []).filter(r => r['hw-address'] !== mac)
  await saveConfig(config)
  restartKea() // non-blocking
  return { success: true }
}

async function getLeases() {
  try {
    const files = ['/var/db/kea/dhcp4.leases.2', '/var/db/kea/dhcp4.leases.1', '/var/db/kea/dhcp4.leases']
    let content = ''
    for (const f of files) {
      try {
        const c = await fs.readFile(f, 'utf8')
        const rows = c.trim().split('\n').filter(l => l && !l.startsWith('#') && !l.startsWith('address'))
        if (rows.length > 0) { content = c; break }
      } catch(e) {}
    }
    if (!content) return []
    const lines = content.trim().split('\n').filter(l => l && !l.startsWith('#'))
    if (lines.length < 2) return []
    const headers = lines[0].split(',')
    return lines.slice(1).map(line => {
      const values = line.split(',')
      const obj = {}
      headers.forEach((h, i) => obj[h.trim()] = values[i]?.trim())
      return obj
    }).filter(l => l.address)
  } catch(e) { return [] }
}

// Kicker un solo lease (ej. boton "X" en la ventana de leases activos de un subnet).
async function deleteLease(ip) {
  const result = await sendKeaCommand('lease4-del', { 'ip-address': ip })
  if (result.result === 0) return { success: true }
  return { success: false, error: result.text || 'No se pudo borrar el lease' }
}

// "Clear Leases" de un subnet puntual (boton dentro de la misma ventana). lease4-wipe
// borra todos los leases activos de ese subnet-id sin afectar a los demas subnets.
async function clearSubnetLeases(subnetId) {
  const result = await sendKeaCommand('lease4-wipe', { 'subnet-id': parseInt(subnetId) })
  // Kea devuelve result:3 ("empty") cuando no habia ningun lease para borrar -- no es un error.
  if (result.result === 0 || result.result === 3) return { success: true }
  return { success: false, error: result.text || 'No se pudieron borrar los leases' }
}

// Cambia el lease time (valid-lifetime) de un subnet ya creado, sin tener que borrarlo
// y recrearlo. hours llega desde el modal de edicion del lado del panel.
async function updateSubnetLeaseTime(id, hours) {
  const config = await getConfig()
  const subnet = (config.Dhcp4.subnet4 || []).find(s => s.id === parseInt(id))
  if (!subnet) return { success: false, error: 'Subnet not found' }
  const seconds = parseInt(hours) * 3600
  if (!seconds || seconds < 60) return { success: false, error: 'Lease time invalido' }
  subnet['valid-lifetime'] = seconds
  await saveConfig(config)
  restartKea() // non-blocking
  return { success: true }
}

// Verifica que las interfaces referenciadas en la config de Kea existan fisicamente
// y las limpia automaticamente si fueron removidas del hardware (evita que Kea falle al arrancar)
async function pruneMissingInterfaces() {
  try {
    const { stdout } = await execAsync('ifconfig -l')
    const realIfaces = stdout.trim().split(/\s+/)
    const config = await getConfig()
    const before = JSON.stringify(config)

    // Limpiar interfaces-config
    config.Dhcp4['interfaces-config'].interfaces =
      (config.Dhcp4['interfaces-config'].interfaces || []).filter(i => realIfaces.includes(i.replace('*','')))

    // Limpiar subnets cuya interfaz ya no existe (si el subnet especifica 'interface')
    config.Dhcp4.subnet4 = (config.Dhcp4.subnet4 || []).filter(s => {
      if (!s.interface) return true // subnets sin interface explicita se resuelven por routing, se dejan
      return realIfaces.includes(s.interface)
    })

    if (JSON.stringify(config) !== before) {
      await saveConfig(config)
      console.log('[DHCP] Interfaces inexistentes removidas de la configuracion de Kea')
      return true
    }
    return false
  } catch(e) {
    console.error('[DHCP] Error verificando interfaces:', e.message)
    return false
  }
}

async function startKea() {
  await pruneMissingInterfaces()
  try { await execAsync('service kea start 2>/dev/null'); return { success: true } }
  catch(e) { return { success: false, error: e.message } }
}

async function stopKea() {
  try { await execAsync('service kea stop 2>/dev/null'); return { success: true } }
  catch(e) { return { success: false, error: e.message } }
}

async function restartKea() {
  await pruneMissingInterfaces()
  try { await execAsync('service kea restart 2>/dev/null') } catch(e) {}
}

module.exports = { getStatus, getConfig, saveConfig, getSubnets, addSubnet, deleteSubnet, addReservation, deleteReservation, getLeases, deleteLease, clearSubnetLeases, updateSubnetLeaseTime, startKea, stopKea, restartKea, pruneMissingInterfaces }

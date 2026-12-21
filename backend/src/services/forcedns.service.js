'use strict'
// DNS forzado: todo lo que los equipos de la LAN/VLAN mandan al puerto 53 (a cualquier servidor) se redirige al DNS del
// propio firewall (Unbound), y opcionalmente se bloquean DNS-over-TLS (853) y los servidores DNS-over-HTTPS conocidos.
// Así nadie puede saltarse el bloqueador de DNS ni los reportes cambiando el DNS del equipo o del navegador.
const fs = require('fs')
const path = require('path')
const dgram = require('dgram')
const { execFile } = require('child_process')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const CFG = path.join(CONF, 'forced-dns.json')

// Resolvedores públicos con DoH/DoT conocidos (el puerto 443 hacia estas IPs se bloquea)
const DOH_SERVERS = [
  '8.8.8.8', '8.8.4.4',                                                  // Google
  '1.1.1.1', '1.0.0.1', '1.1.1.2', '1.0.0.2', '1.1.1.3', '1.0.0.3',      // Cloudflare
  '104.16.248.249', '104.16.249.249',                                    // cloudflare-dns.com / Mozilla
  '9.9.9.9', '149.112.112.112', '9.9.9.10', '149.112.112.10', '9.9.9.11', '149.112.112.11',   // Quad9
  '208.67.222.222', '208.67.220.220', '208.67.222.123', '208.67.220.123',   // OpenDNS
  '94.140.14.14', '94.140.15.15', '94.140.14.15', '94.140.15.16',        // AdGuard
  '185.228.168.9', '185.228.169.9', '185.228.168.10', '185.228.169.11',  // CleanBrowsing
  '194.242.2.2', '194.242.2.3', '194.242.2.4',                           // Mullvad
  '8.26.56.26', '8.20.247.20'                                            // Comodo
]

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }
const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\/\d{1,2})?$/
function validEntry(s) {
  const m = V4.exec(String(s || '').trim()); if (!m) return false
  if ([m[1], m[2], m[3], m[4]].some(x => +x > 255)) return false
  return !m[5] || +m[5].slice(1) <= 32
}

function getConfig() {
  const c = readJSON(CFG, {})
  return {
    enabled: c.enabled === true,
    blockDot: c.blockDot !== false,
    blockDoh: c.blockDoh !== false,
    exempt: [...new Set((Array.isArray(c.exempt) ? c.exempt : []).map(x => String(x).trim()).filter(validEntry))].slice(0, 100),
    ifaces: Array.isArray(c.ifaces) ? c.ifaces.filter(x => /^[a-z]+[0-9.]*$/i.test(x)) : []   // interfaces verificadas al aplicar
  }
}
function saveConfig(c) {
  fs.mkdirSync(CONF, { recursive: true })
  const tmp = CFG + '.tmp'
  fs.writeFileSync(tmp, JSON.stringify(c, null, 2)); fs.renameSync(tmp, CFG)
}
function validate(b) {
  const exempt = Array.isArray(b.exempt) ? b.exempt.map(x => String(x).trim()).filter(Boolean) : []
  if (exempt.some(x => !validEntry(x))) throw new Error('invalid_exempt')
  return { enabled: b.enabled === true, blockDot: b.blockDot !== false, blockDoh: b.blockDoh !== false, exempt: [...new Set(exempt)].slice(0, 100) }
}

function ifaceIp(name) {
  return new Promise(resolve => {
    execFile('ifconfig', [name], { timeout: 5000 }, (err, out) => {
      const m = !err && /inet (\d+\.\d+\.\d+\.\d+)/.exec(String(out))
      resolve(m ? m[1] : null)
    })
  })
}

// Consulta DNS real al Unbound del firewall por la IP de esa interfaz. true = responde (no REFUSED).
function probeResolver(ip, timeout = 4000) {
  return new Promise(resolve => {
    const id = Math.floor(Math.random() * 65535)
    const q = Buffer.concat([
      Buffer.from([id >> 8, id & 255, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]),
      Buffer.from([7]), Buffer.from('example'), Buffer.from([3]), Buffer.from('com'), Buffer.from([0, 0, 1, 0, 1])
    ])
    const sock = dgram.createSocket('udp4')
    let done = false
    const fin = v => { if (done) return; done = true; clearTimeout(t); try { sock.close() } catch (e) {} resolve(v) }
    const t = setTimeout(() => fin(false), timeout)
    sock.on('error', () => fin(false))
    sock.on('message', msg => {
      if (msg.length < 12 || ((msg[0] << 8) | msg[1]) !== id) return
      fin((msg[3] & 15) !== 5)   // RCODE 5 = REFUSED (no permite esa red)
    })
    sock.bind(0, ip, () => { sock.send(q, 53, ip, err => { if (err) fin(false) }) })
  })
}

// Verifica qué interfaces LAN tienen un DNS que responde; devuelve { ok:[nombres], failed:[{name, ip, reason}] }
async function verifyLans(lans) {
  const ok = [], failed = []
  for (const name of lans) {
    const ip = await ifaceIp(name)
    if (!ip) { failed.push({ name, ip: null, reason: 'no_ip' }); continue }
    if (await probeResolver(ip)) ok.push(name); else failed.push({ name, ip, reason: 'no_dns' })
  }
  return { ok, failed }
}

// Fragmentos para pf.conf. `lans` = interfaces LAN actuales. Si está apagado devuelve vacíos.
async function pfSnippets(lans) {
  const cfg = getConfig()
  const empty = { rdr: '', filter: '' }
  if (!cfg.enabled) return empty
  const act = lans.filter(l => cfg.ifaces.includes(l))
  if (!act.length) return empty
  let rdr = '\n# Forced DNS: all port 53 traffic goes to the firewall resolver\n'
  const ex = cfg.exempt.length ? 'from ! <dns_exempt>' : 'from any'
  if (cfg.exempt.length) rdr += `table <dns_exempt> persist { ${cfg.exempt.join(', ')} }\n`
  const ips = {}
  for (const l of act) { ips[l] = await ifaceIp(l) }
  const used = act.filter(l => ips[l])
  if (!used.length) return empty
  for (const l of used) rdr += `rdr pass on ${l} inet proto { tcp udp } ${ex} to ! ${ips[l]} port 53 -> ${ips[l]} port 53\n`
  let filter = ''
  if (cfg.blockDot || cfg.blockDoh) {
    filter += '\n# Forced DNS: block DNS-over-TLS / DNS-over-HTTPS bypass\n'
    const fx = cfg.exempt.length ? 'from ! <dns_exempt>' : 'from any'
    if (cfg.blockDoh) filter += `table <doh_servers> persist { ${DOH_SERVERS.join(', ')} }\n`
    for (const l of used) {
      if (cfg.blockDot) filter += `block in quick on ${l} proto { tcp udp } ${fx} to any port 853\n`
      if (cfg.blockDoh) filter += `block in quick on ${l} proto { tcp udp } ${fx} to <doh_servers> port 443\n`
    }
  }
  return { rdr, filter }
}

module.exports = { getConfig, saveConfig, validate, verifyLans, pfSnippets, ifaceIp, probeResolver, DOH_SERVERS, _paths: { CFG } }

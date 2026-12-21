'use strict'
// Ayudante del menu de consola de Coltan OS (usa los mismos datos y servicios que el panel)
const fs = require('fs')
const path = require('path')
const { execSync } = require('child_process')

const CONF = process.env.COLTAN_CONF || '/usr/local/etc/coltan'
const ROOT = process.env.COLTAN_ROOT || '/opt/coltanos'
const cmd = process.argv[2]

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }

const FACTORY = {
  'vlans.json': '[]', 'qos.json': '[]', 'firewall-rules.json': '[]', 'blocked-ips.json': '[]',
  'blocked-sites.json': '[]', 'blocked-groups.json': '[]', 'custom-categories.json': '[]',
  'suricata.json': '{"enabled":false,"autoBlock":false,"interfaces":[],"rules":[]}',
  'security.json': '{"ssh":{"enabled":true,"port":22},"webui":{"port":3000}}',
  'settings.json': '{"notifications":{},"webhook":{}}',
  'panel-access.json': '{"enabled":false,"allowLocal":true,"entries":[]}'
}

async function main() {
  if (cmd === 'ifaces') {
    const roles = readJSON(path.join(CONF, 'interfaces.json'), {})
    let names = []
    try { names = execSync('ifconfig -l', { encoding: 'utf8' }).trim().split(/\s+/) } catch (e) {}
    names = names.filter(n => /^[a-z]+[0-9]+$/.test(n) && !/^(lo|pflog|pfsync|enc|tun|tap|epair|bridge)/.test(n))
    for (const n of names) {
      let ip = '-', st = ''
      try {
        const o = execSync('ifconfig ' + n, { encoding: 'utf8' })
        const m = o.match(/inet (\d+\.\d+\.\d+\.\d+)/); if (m) ip = m[1]
        const s = o.match(/status: (.+)/); if (s) st = s[1].trim()
      } catch (e) {}
      const role = (roles[n] && roles[n].role) || '-'
      console.log([n, role, ip, st === 'active' ? 'activa' : (st === 'no carrier' ? 'sin cable' : st)].join('|'))
    }
  } else if (cmd === 'lan-ip') {
    const roles = readJSON(path.join(CONF, 'interfaces.json'), {})
    const lan = Object.keys(roles).find(k => roles[k] && roles[k].role === 'LAN')
    if (lan) { try { const o = execSync('ifconfig ' + lan, { encoding: 'utf8' }).match(/inet (\d+\.\d+\.\d+\.\d+)/); if (o) console.log(o[1]) } catch (e) {} }
  } else if (cmd === 'version') {
    const v = readJSON(path.join(ROOT, 'version.json'), {})
    const d = (v.date || '').split('-').reverse().join('-')
    console.log('v1.' + String(v.build || 0).padStart(4, '0') + (d ? '  (' + d + ')' : ''))
  } else if (cmd === 'reset-pass') {
    const req = require('module').createRequire(path.join(ROOT, 'backend/src/services/auth.service.js'))
    const bcrypt = req('bcrypt')
    const f = path.join(CONF, 'users.json')
    const users = readJSON(f, [])
    const hash = await bcrypt.hash('Coltan', 10)
    const u = users.find(x => x.username === 'admin')
    if (u) { u.password = hash; u.mustChange = true; delete u.totp }
    else users.push({ id: Math.max(0, ...users.map(x => x.id || 0)) + 1, username: 'admin', password: hash, role: 'admin', mustChange: true })
    fs.mkdirSync(CONF, { recursive: true })
    fs.writeFileSync(f, JSON.stringify(users, null, 2))
    console.log('OK')
  } else if (cmd === 'ssh-on' || cmd === 'ssh-off') {
    const svc = require(path.join(ROOT, 'backend/src/services/ssh-access.service.js'))
    const r = await svc.setRootLogin(cmd === 'ssh-on')
    console.log(r && r.success === false ? 'ERROR ' + (r.error || '') : 'OK')
  } else if (cmd === 'access-status' || cmd === 'access-off') {
    const f = path.join(CONF, 'panel-access.json')
    const c = readJSON(f, {})
    if (cmd === 'access-status') console.log(c.enabled === true ? 'on' : 'off')
    else {
      c.enabled = false
      fs.mkdirSync(CONF, { recursive: true })
      fs.writeFileSync(f, JSON.stringify(c, null, 2) + '\n')
      try { fs.unlinkSync(path.join(CONF, 'panel-access.pending.json')) } catch (e) {}
      console.log('OK')
    }
  } else if (cmd === 'factory') {
    fs.mkdirSync(CONF, { recursive: true })
    for (const k of Object.keys(FACTORY)) fs.writeFileSync(path.join(CONF, k), FACTORY[k] + '\n')
    for (const k of ['users.json', 'multiwan.json', 'cron-token.txt']) { try { fs.unlinkSync(path.join(CONF, k)) } catch (e) {} }
    try { await require(path.join(ROOT, 'backend/src/services/firewall.service.js')).generateAndReload() } catch (e) {}
    console.log('OK')
  } else {
    console.error('uso: menu-helper.js ifaces|lan-ip|version|reset-pass|ssh-on|ssh-off|access-status|access-off|factory')
    process.exit(2)
  }
}
main().then(() => process.exit(0)).catch(e => { console.error('ERROR ' + e.message); process.exit(1) })

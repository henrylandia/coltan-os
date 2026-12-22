'use strict'

const {
  getStatus, getConfig, saveConfig, enablePF, disablePF, getPFRules,
  getRules, addRule, updateRule, deleteRule, toggleRule, reorderRules,
  getBlockedIPs, blockIP, unblockIP, unblockMultiple, getIPGeo,
  getPortForwards, addPortForward, deletePortForward,
  generateAndReload
} = require('../services/firewall.service')
const rb = require('../services/rollback.service')
const geo = require('../services/geoblock.service')
const fdns = require('../services/forcedns.service')
const quar = require('../services/quarantine.service')

// Aplica un cambio de firewall con red de seguridad: si despues del cambio el panel deja de ser alcanzable
// desde el equipo del administrador, se restaura la configuracion anterior (ver rollback.service.js)
async function guarded(req, kind, fn) {
  if (!rb.getSettings().enabled) return fn()
  const { created } = rb.arm(req, kind)
  let res
  try { res = await fn() } catch (e) { if (created) rb.discard(); throw e }
  if (res && res.success === false && created) rb.discard()
  else {
    rb.applied()
    try { require('../services/alerts.service').emit('firewall_changed', { user: req.user && req.user.username, ip: req.ip }, { key: 'fw:' + Date.now() }) } catch (e) {}
  }
  return res
}

async function firewallRoutes(fastify, options) {

  // ── Bloqueo por país ──────────────────────────────────────────────────────
  fastify.get('/api/geoblock', { onRequest: [fastify.authenticate] }, async () => ({ ...geo.summary(), homeCountry: await geo.homeCountry() }))

  fastify.post('/api/geoblock', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    let cfg
    try { cfg = geo.validate(req.body || {}) } catch (e) { return reply.code(400).send({ success: false, error: 'Invalid countries' }) }
    const failed = cfg.enabled ? await geo.ensureZones(cfg.countries, false) : []
    if (failed.length) return { success: false, error: 'Could not download the IP lists for: ' + failed.join(', '), failed }
    const prev = geo.getConfig()
    return await guarded(req, 'rules', async () => {
      geo.saveConfig({ ...prev, ...cfg })
      let r
      try { r = await generateAndReload() } catch (e) { r = { success: false, error: String(e.message || e).slice(0, 200) } }
      if (r && r.success === false) { geo.saveConfig(prev); try { await generateAndReload() } catch (e2) {} return r }
      // verificar que el firewall realmente cargó la tabla (pfctl -f falla en silencio)
      if (cfg.enabled && cfg.countries.length && geo.summary().totalRanges > 0) {
        const n = await geo.loadedCount()
        if (!n) { geo.saveConfig(prev); try { await generateAndReload() } catch (e2) {} return { success: false, error: 'The firewall did not load the country list' } }
      }
      return { success: true, ...geo.summary() }
    })
  })

  fastify.get('/api/geoblock/check', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    try { return await geo.checkIp(String(req.query.ip || '').trim()) }
    catch (e) { return reply.code(400).send({ error: 'Invalid IP' }) }
  })

  fastify.post('/api/geoblock/refresh', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    const cfg = geo.getConfig()
    if (!cfg.countries.length) return { success: true }
    const failed = await geo.ensureZones(cfg.countries, true)
    if (cfg.enabled) await generateAndReload()
    return { success: failed.length === 0, failed, ...geo.summary() }
  })

  // ── Cuarentena de equipos ─────────────────────────────────────────────────
  fastify.get('/api/quarantine', { onRequest: [fastify.authenticate] }, async () => {
    const lans = await require('../services/firewall.service').getLanIfaces()
    return { entries: quar.getEntries(), devices: await quar.devices(), nets: await quar.netsStatus(lans) }
  })

  // Modo cuarentena por red: solo los equipos aprobados usan la interfaz
  const netErr = { bad_iface: 'Invalid network', not_found: 'The device was not found on the network', self_admin: 'You cannot isolate the device you are using' }
  async function netAction(req, reply, fn) {
    return await guarded(req, 'rules', async () => {
      let kill
      try { kill = await fn() } catch (e) { return reply.code(400).send({ success: false, error: netErr[e.message] || 'Error' }) }
      let r
      try { r = await generateAndReload() } catch (e) { r = { success: false, error: String(e.message || e).slice(0, 200) } }
      if (r && r.success === false) return r
      await quar.killStates(kill || [])
      return { success: true }
    })
  }
  fastify.post('/api/quarantine/net', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    const b = req.body || {}
    return netAction(req, reply, async () => {
      const r = await quar.setNet(String(b.iface || ''), b.enabled === true, b.includeCurrent !== false, req.ip)
      return (r.pending || []).map(d => d.ip)
    })
  })
  fastify.post('/api/quarantine/net/approve', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    const b = req.body || {}
    return netAction(req, reply, async () => { await quar.approve(String(b.iface || ''), String(b.mac || ''), b.name); return [] })
  })
  fastify.post('/api/quarantine/net/revoke', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    const b = req.body || {}
    return netAction(req, reply, async () => quar.revoke(String(b.iface || ''), String(b.mac || ''), req.ip))
  })

  fastify.post('/api/quarantine', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    const messages = { need_target: 'Choose a device', invalid_ip: 'Invalid IP address', invalid_mac: 'Invalid MAC address', invalid_allow: 'Invalid IP or network', not_found: 'The device was not found on the network', self_firewall: 'You cannot isolate the firewall itself', self_admin: 'You cannot isolate the device you are using', already: 'That device is already in quarantine', too_many: 'Too many devices in quarantine' }
    return await guarded(req, 'rules', async () => {
      let entry
      try { entry = await quar.add(req.body || {}, req.user && req.user.username, req.ip) }
      catch (e) { return reply.code(400).send({ success: false, error: messages[e.message] || 'Error' }) }
      let r
      try { r = await generateAndReload() } catch (e) { r = { success: false, error: String(e.message || e).slice(0, 200) } }
      if (r && r.success === false) { quar.remove(entry.id); try { await generateAndReload() } catch (e2) {} return r }
      await quar.killStates(entry.ips)
      try { require('../services/alerts.service').emit('quarantine_on', { name: entry.name || entry.mac || entry.ips[0], ip: entry.ips[0], user: req.user && req.user.username }, { key: 'q:' + entry.id }) } catch (e) {}
      return { success: true, entry }
    })
  })

  fastify.delete('/api/quarantine/:id', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await guarded(req, 'rules', async () => {
      const e = quar.remove(String(req.params.id))
      if (!e) return reply.code(404).send({ success: false, error: 'Not found' })
      let r
      try { r = await generateAndReload() } catch (er) { r = { success: false, error: String(er.message || er).slice(0, 200) } }
      try { require('../services/alerts.service').emit('quarantine_off', { name: e.name || e.mac || e.ips[0], ip: e.ips[0], user: req.user && req.user.username }, { key: 'q:off:' + e.id }) } catch (er) {}
      return r && r.success === false ? r : { success: true }
    })
  })

  // ── DNS forzado ───────────────────────────────────────────────────────────
  fastify.get('/api/forced-dns', { onRequest: [fastify.authenticate] }, async () => {
    const lans = await require('../services/firewall.service').getLanIfaces()
    const list = []
    for (const n of lans) list.push({ name: n, ip: await fdns.ifaceIp(n) })
    return { ...fdns.getConfig(), lans: list, dohCount: fdns.DOH_SERVERS.length }
  })

  fastify.post('/api/forced-dns', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    let cfg
    try { cfg = fdns.validate(req.body || {}) } catch (e) { return reply.code(400).send({ success: false, error: 'Invalid IP or network' }) }
    const prev = fdns.getConfig()
    let skipped = []
    if (cfg.enabled) {
      // solo se redirige en las interfaces donde el DNS del firewall realmente responde
      const lans = await require('../services/firewall.service').getLanIfaces()
      const v = await fdns.verifyLans(lans)
      if (!v.ok.length) return { success: false, error: 'The firewall DNS (Unbound) does not answer on any local network', failed: v.failed }
      cfg.ifaces = v.ok; skipped = v.failed
    } else cfg.ifaces = []
    return await guarded(req, 'rules', async () => {
      fdns.saveConfig(cfg)
      let r
      try { r = await generateAndReload() } catch (e) { r = { success: false, error: String(e.message || e).slice(0, 200) } }
      if (r && r.success === false) { fdns.saveConfig(prev); try { await generateAndReload() } catch (e2) {} return r }
      return { success: true, ifaces: cfg.ifaces, skipped }
    })
  })

  // Status
  fastify.get('/api/firewall/status', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await getStatus()
  })

  fastify.post('/api/firewall/enable', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await enablePF()
  })

  fastify.post('/api/firewall/disable', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await disablePF()
  })

  // Config
  fastify.get('/api/firewall/config', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return { config: await getConfig() }
  })

  fastify.post('/api/firewall/config', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    const { config } = req.body
    if (!config) return reply.code(400).send({ error: 'config required' })
    return await guarded(req, 'config', () => saveConfig(config))
  })

  fastify.get('/api/firewall/rules/active', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return { rules: await getPFRules() }
  })

  // Reload
  fastify.post('/api/firewall/reload', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await guarded(req, 'rules', () => generateAndReload())
  })

  // Custom rules
  fastify.get('/api/firewall/rules', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return { rules: await getRules() }
  })

  fastify.post('/api/firewall/rules', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await guarded(req, 'rules', () => addRule(req.body))
  })

  fastify.put('/api/firewall/rules/:id', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await guarded(req, 'rules', () => updateRule(req.params.id, req.body))
  })

  fastify.post('/api/firewall/rules/reorder', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await guarded(req, 'rules', () => reorderRules(req.body.ids))
  })

  fastify.delete('/api/firewall/rules/:id', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await guarded(req, 'rules', () => deleteRule(req.params.id))
  })

  fastify.post('/api/firewall/rules/:id/toggle', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await guarded(req, 'rules', () => toggleRule(req.params.id))
  })

  // Blocked IPs
  fastify.get('/api/firewall/blocked-ips', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return { ips: await getBlockedIPs() }
  })

  fastify.post('/api/firewall/blocked-ips', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    const { ip, description } = req.body
    if (!ip) return reply.code(400).send({ error: 'ip required' })
    return await guarded(req, 'rules', () => blockIP(ip, description))
  })

  fastify.delete('/api/firewall/blocked-ips/:ip', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await guarded(req, 'rules', () => unblockIP(req.params.ip))
  })

  fastify.post('/api/firewall/blocked-ips/bulk-delete', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    const { ips } = req.body
    if (!ips || !Array.isArray(ips) || ips.length === 0) return reply.code(400).send({ error: 'ips array required' })
    return await guarded(req, 'rules', () => unblockMultiple(ips))
  })

  fastify.get('/api/firewall/blocked-ips/:ip/geo', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await getIPGeo(req.params.ip)
  })

  // Port forwarding
  fastify.get('/api/firewall/port-forwards', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return { forwards: await getPortForwards() }
  })

  fastify.post('/api/firewall/port-forwards', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    const { protocol, extPort, intIP, intPort, description, wan } = req.body
    if (!extPort || !intIP || !intPort) return reply.code(400).send({ error: 'extPort, intIP and intPort required' })
    return await guarded(req, 'rules', () => addPortForward({ protocol, extPort, intIP, intPort, description, wan }))
  })

  fastify.put('/api/firewall/port-forwards/:id', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    const { protocol, extPort, intIP, intPort, description, wan } = req.body
    return await guarded(req, 'rules', async () => {
      await deletePortForward(req.params.id)
      return await addPortForward({ protocol, extPort, intIP, intPort, description, wan })
    })
  })

  fastify.delete('/api/firewall/port-forwards/:id', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await guarded(req, 'rules', () => deletePortForward(req.params.id))
  })

  // ── Rollback automatico ──
  const auth = { onRequest: [fastify.authenticate] }
  fastify.get('/api/firewall/rollback', auth, async (req, reply) => rb.heartbeat(req, reply))
  fastify.post('/api/firewall/rollback/confirm', auth, async () => rb.confirm('manual'))
  fastify.post('/api/firewall/rollback/revert', auth, async () => rb.rollbackNow('manual'))
  fastify.get('/api/firewall/rollback/settings', auth, async () => rb.getSettings())
  fastify.post('/api/firewall/rollback/settings', auth, async (req, reply) => {
    try { return { success: true, ...rb.setSettings(req.body && req.body.enabled, req.body && req.body.seconds) } }
    catch (e) { return reply.code(400).send({ error: e.message }) }
  })

}

module.exports = firewallRoutes

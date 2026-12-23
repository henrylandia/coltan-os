'use strict'
const fs = require('fs')
const path = require('path')
const qg = require('../services/quarantine-guest.service')
const quar = require('../services/quarantine.service')
const totp = require('../services/totp.service')
const { generateAndReload } = require('../services/firewall.service')

const GUEST_PAGE = path.join(__dirname, '../../../frontend/public/pages/quarantine-guest.html')

function baseUrl(req) {
  const proto = req.headers['x-forwarded-proto'] || ((req.raw.socket && req.raw.socket.encrypted) ? 'https' : 'http')
  return proto + '://' + req.headers.host
}

async function guestAuth(request, reply) {
  try { await request.jwtVerify() } catch (e) { return reply.code(401).send({ error: 'Unauthorized' }) }
  const u = request.user
  if (!u || u.scope !== 'quarantine_guest' || !qg.tokenStillValid(u.slug)) {
    return reply.code(401).send({ error: 'Unauthorized' })
  }
}

async function quarantineGuestRoutes(fastify) {
  // La pagina siempre se sirve igual, sea cual sea el slug (valido o no): el link en si no delata
  // nada por HTTP, solo el login (clave + slug) decide si entra.
  fastify.get('/q/:slug', async (req, reply) => {
    reply.type('text/html')
    return fs.createReadStream(GUEST_PAGE)
  })

  fastify.post('/api/quarantine-guest/login', async (req, reply) => {
    const b = req.body || {}
    const slug = String(b.slug || '').slice(0, 64)
    const password = String(b.password || '').slice(0, 200)
    const key = 'qguest:' + req.ip
    if (totp.tooMany(key, 8)) return reply.code(429).send({ error: 'Too many attempts, try again in 5 minutes' })
    const ok = await qg.verifyLogin(slug, password).catch(() => false)
    if (!ok) { totp.fail(key); return reply.code(401).send({ error: 'Invalid credentials' }) }
    totp.ok(key)
    try { require('../services/alerts.service').emit('quarantine_guest_login', { ip: req.ip }, { key: 'qg:login:' + Date.now() }) } catch (e) {}
    const token = fastify.jwt.sign({ scope: 'quarantine_guest', slug }, { expiresIn: '4h' })
    return { token }
  })

  fastify.get('/api/quarantine-guest/devices', { onRequest: [guestAuth] }, async () => {
    const all = await quar.devices()
    return { entries: quar.getEntries(), candidates: all.filter(d => !d.quarantined) }
  })

  fastify.post('/api/quarantine-guest/block', { onRequest: [guestAuth] }, async (req, reply) => {
    const messages = { need_target: 'Choose a device', invalid_ip: 'Invalid IP address', invalid_mac: 'Invalid MAC address', not_found: 'The device was not found on the network', self_firewall: 'You cannot isolate the firewall itself', self_admin: 'You cannot isolate this device', already: 'That device is already in quarantine', too_many: 'Too many devices in quarantine' }
    const b = req.body || {}
    let entry
    try { entry = await quar.add({ ip: b.ip, mac: b.mac, reason: b.reason || 'Panel externo' }, 'guest', req.ip) }
    catch (e) { return reply.code(400).send({ success: false, error: messages[e.message] || 'Error' }) }
    let r
    try { r = await generateAndReload() } catch (e) { r = { success: false, error: String(e.message || e).slice(0, 200) } }
    if (r && r.success === false) { quar.remove(entry.id); try { await generateAndReload() } catch (e2) {} return r }
    await quar.killStates(entry.ips)
    try { require('../services/alerts.service').emit('quarantine_on', { name: entry.name || entry.mac || entry.ips[0], ip: entry.ips[0], user: 'Panel externo' }, { key: 'q:' + entry.id }) } catch (e) {}
    return { success: true, entry }
  })

  fastify.post('/api/quarantine-guest/release/:id', { onRequest: [guestAuth] }, async (req, reply) => {
    const e = quar.remove(String(req.params.id))
    if (!e) return reply.code(404).send({ success: false, error: 'Not found' })
    let r
    try { r = await generateAndReload() } catch (er) { r = { success: false, error: String(er.message || er).slice(0, 200) } }
    try { require('../services/alerts.service').emit('quarantine_off', { name: e.name || e.mac || e.ips[0], ip: e.ips[0], user: 'Panel externo' }, { key: 'q:off:' + e.id }) } catch (er) {}
    return r && r.success === false ? r : { success: true }
  })

  // ── Administracion (sesion normal del panel) ───────────────────────────────
  fastify.get('/api/quarantine-guest/admin/status', { onRequest: [fastify.authenticate] }, async (req) => {
    const st = qg.status()
    return { ...st, url: st.enabled && st.slug ? baseUrl(req) + '/q/' + st.slug : '' }
  })
  fastify.post('/api/quarantine-guest/admin/activate', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    try {
      const { slug } = await qg.activate((req.body || {}).password)
      try { require('../services/alerts.service').emit('quarantine_guest_activated', { user: req.user && req.user.username }, { key: 'qg:act:' + Date.now() }) } catch (e) {}
      return { success: true, url: baseUrl(req) + '/q/' + slug }
    } catch (e) {
      return reply.code(400).send({ success: false, error: e.message === 'weak_password' ? 'Password must be at least 6 characters' : 'Error' })
    }
  })
  fastify.post('/api/quarantine-guest/admin/deactivate', { onRequest: [fastify.authenticate] }, async (req) => {
    qg.deactivate()
    try { require('../services/alerts.service').emit('quarantine_guest_deactivated', { user: req.user && req.user.username }, { key: 'qg:deact:' + Date.now() }) } catch (e) {}
    return { success: true }
  })
}
module.exports = quarantineGuestRoutes

'use strict'
const svc = require('../services/honeypot.service')

async function honeypotRoutes(fastify) {
  const auth = { onRequest: [fastify.authenticate] }

  const traps = require('../services/honeypot-traps.service')
  fastify.get('/api/honeypot', auth, async () => ({ ...svc.getConfig(), status: svc.status(), events: svc.getEvents() }))

  fastify.get('/api/honeypot/traps', auth, async () => ({ ...traps.publicConfig(), status: traps.status(), builtin: traps.builtinList() }))
  fastify.post('/api/honeypot/traps', auth, async (req) => {
    const r = await traps.saveConfig(req.body || {})
    return { success: true, ...r.config, status: r.status }
  })
  fastify.post('/api/honeypot/traps/custom', auth, async (req, reply) => {
    try { traps.addCustom(req.body || {}); return { success: true, ...traps.publicConfig() } }
    catch (e) { return reply.code(400).send({ success: false, error: e.message }) }
  })
  fastify.delete('/api/honeypot/traps/custom', auth, async (req) => { traps.delCustom((req.query || {}).path); return { success: true } })
  fastify.post('/api/honeypot/traps/link', auth, async (req, reply) => {
    try { return { success: true, link: traps.addLink((req.body || {}).name) } }
    catch (e) { return reply.code(400).send({ success: false, error: e.message }) }
  })
  fastify.delete('/api/honeypot/traps/link/:id', auth, async (req) => traps.delLink(String(req.params.id)))

  fastify.post('/api/honeypot', auth, async (req, reply) => {
    try {
      const b = req.body || {}
      const r = await svc.saveConfig({ enabled: b.enabled === true, ports: b.ports, custom: b.custom, auto: b.auto === true, ignore: b.ignore })
      return { success: true, ...r.config, status: r.status }
    } catch (e) { return reply.code(400).send({ success: false, error: 'Invalid IP address' }) }
  })

  fastify.delete('/api/honeypot/events', auth, async () => svc.clearEvents())
}
module.exports = honeypotRoutes

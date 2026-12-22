'use strict'
const svc = require('../services/honeypot.service')

async function honeypotRoutes(fastify) {
  const auth = { onRequest: [fastify.authenticate] }

  fastify.get('/api/honeypot', auth, async () => ({ ...svc.getConfig(), status: svc.status(), events: svc.getEvents() }))

  fastify.post('/api/honeypot', auth, async (req, reply) => {
    try {
      const b = req.body || {}
      const r = await svc.saveConfig({ enabled: b.enabled === true, ports: b.ports, auto: b.auto === true, ignore: b.ignore })
      return { success: true, ...r.config, status: r.status }
    } catch (e) { return reply.code(400).send({ success: false, error: 'Invalid IP address' }) }
  })

  fastify.delete('/api/honeypot/events', auth, async () => svc.clearEvents())
}
module.exports = honeypotRoutes

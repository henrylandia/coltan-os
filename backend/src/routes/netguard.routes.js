'use strict'
const svc = require('../services/netguard.service')

async function netguardRoutes(fastify) {
  const auth = { onRequest: [fastify.authenticate] }

  fastify.get('/api/netguard', auth, async () => ({ ...svc.getConfig(), status: svc.status(), events: svc.getEvents() }))

  fastify.post('/api/netguard', auth, async (req, reply) => {
    try {
      const b = req.body || {}
      const cfg = svc.saveConfig({ enabled: b.enabled !== false, trustedDhcp: b.trustedDhcp, ignoreIps: b.ignoreIps })
      return { success: true, ...cfg }
    } catch (e) { return reply.code(400).send({ success: false, error: 'Invalid IP address' }) }
  })

  fastify.post('/api/netguard/probe', auth, async () => ({ success: true, results: await svc.probeAll() }))
  fastify.delete('/api/netguard/events', auth, async () => svc.clearEvents())
}
module.exports = netguardRoutes

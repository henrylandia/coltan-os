'use strict'
const svc = require('../services/panel-access.service')

async function panelAccessRoutes(fastify) {
  const auth = { onRequest: [fastify.authenticate] }

  fastify.get('/api/panel-access', auth, async (req) => {
    return { ...svc.publicConfig(), yourIp: svc.cleanIp(req.ip), pending: svc.pendingInfo(), denied: svc.recentDenied(), localNets: svc.localNets().length }
  })

  fastify.post('/api/panel-access', auth, async (req, reply) => {
    try {
      const b = req.body || {}
      const r = svc.save({ enabled: b.enabled === true, allowLocal: b.allowLocal !== false, entries: Array.isArray(b.entries) ? b.entries : [] }, req.ip)
      return { success: true, ...r, pending: svc.pendingInfo() }
    } catch (e) {
      return reply.code(400).send({ success: false, error: e.message === 'invalid_entry' ? 'Invalid IP or network' : e.message })
    }
  })

  // El panel llama a esto después de aplicar: si llega, el administrador sigue teniendo acceso
  fastify.post('/api/panel-access/confirm', auth, async () => ({ success: true, confirmed: svc.confirm() }))
}
module.exports = panelAccessRoutes

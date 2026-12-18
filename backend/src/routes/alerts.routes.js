'use strict'
const alerts = require('../services/alerts.service')

module.exports = async function (fastify) {
  const auth = { onRequest: [fastify.authenticate] }
  fastify.get('/api/alerts', auth, async (req) => alerts.list(req.query && req.query.limit))
  fastify.post('/api/alerts/read', auth, async (req) => alerts.markRead(req.body && req.body.ids ? req.body.ids : 'all'))
  fastify.post('/api/alerts/clear', auth, async () => alerts.clearAll())
  fastify.get('/api/alerts/config', auth, async () => alerts.getPublicConfig())
  fastify.post('/api/alerts/config', auth, async (req, reply) => {
    try { return { success: true, ...alerts.saveConfig(req.body) } }
    catch (e) { return reply.code(400).send({ error: e.message }) }
  })
  fastify.post('/api/alerts/test', auth, async () => alerts.sendTest())
  fastify.post('/api/alerts/telegram/detect', auth, async (req, reply) => {
    try { return { success: true, ...(await alerts.telegramDetect(req.body && req.body.token)) } }
    catch (e) { return reply.code(400).send({ error: e.message }) }
  })
}

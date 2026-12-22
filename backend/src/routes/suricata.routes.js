'use strict'
const {
  getSettings, saveSettings, getInterfaces,
  getStatus, start, stop,
  getAlerts, clearAlerts, getAlertStats
} = require('../services/suricata.service')
async function suricataRoutes(fastify, options) {
  const rules = require('../services/suricata-rules.service')
  fastify.get('/api/suricata/rules', { onRequest: [fastify.authenticate] }, async () => await rules.status())
  fastify.post('/api/suricata/rules/update', { onRequest: [fastify.authenticate] }, async () => await rules.updateNow(true))
  fastify.post('/api/suricata/rules/auto', { onRequest: [fastify.authenticate] }, async (req) => { rules.setAuto((req.body || {}).auto === true); return { success: true } })
  fastify.get('/api/suricata/status', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await getStatus()
  })
  fastify.get('/api/suricata/settings', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await getSettings()
  })
  fastify.post('/api/suricata/settings', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await saveSettings(req.body)
  })
  fastify.get('/api/suricata/interfaces', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return { interfaces: await getInterfaces() }
  })
  fastify.post('/api/suricata/start', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    const settings = req.body
    if (!settings.interface) return reply.code(400).send({ error: 'interface required' })
    return await start(settings)
  })
  fastify.post('/api/suricata/stop', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await stop()
  })
  fastify.get('/api/suricata/alerts', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    const limit = parseInt(req.query.limit) || 50
    const category = req.query.category || null
    return { alerts: await getAlerts(limit, category) }
  })
  fastify.get('/api/suricata/alerts/stats', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await getAlertStats()
  })
  fastify.post('/api/suricata/alerts/clear', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    return await clearAlerts()
  })
}
module.exports = suricataRoutes

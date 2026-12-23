'use strict'
const svc = require('../services/fim.service')

async function fimRoutes(fastify) {
  const auth = { onRequest: [fastify.authenticate] }

  fastify.get('/api/fim', auth, async () => ({ ...svc.getConfig(), status: svc.status(), pending: svc.getPending(), events: svc.getEvents() }))

  fastify.post('/api/fim', auth, async (req, reply) => {
    try {
      const b = req.body || {}
      const patch = {}
      if (typeof b.enabled === 'boolean') patch.enabled = b.enabled
      if (b.intervalMinutes) patch.intervalMinutes = Math.max(5, parseInt(b.intervalMinutes) || 60)
      if (Array.isArray(b.paths)) {
        patch.paths = b.paths
          .map(p => ({ path: String((p && p.path) || '').trim(), recursive: !!(p && p.recursive) }))
          .filter(p => p.path.startsWith('/'))
        if (!patch.paths.length) return reply.code(400).send({ success: false, error: 'No hay rutas válidas' })
      }
      if (Array.isArray(b.ignore)) patch.ignore = b.ignore.map(x => String(x || '').trim()).filter(Boolean)
      const config = svc.saveConfig(patch)
      return { success: true, ...config, status: svc.status() }
    } catch (e) { return reply.code(500).send({ success: false, error: e.message }) }
  })

  fastify.post('/api/fim/scan', auth, async () => ({ success: true, result: await svc.scan(), status: svc.status() }))

  fastify.post('/api/fim/baseline', auth, async () => ({ success: true, result: svc.baselineNow(), status: svc.status() }))

  fastify.post('/api/fim/accept', auth, async (req, reply) => {
    const path = (req.body || {}).path
    if (!path) return reply.code(400).send({ success: false, error: 'Falta la ruta' })
    svc.acceptPath(String(path))
    return { success: true, status: svc.status(), pending: svc.getPending() }
  })

  fastify.post('/api/fim/accept-all', auth, async () => ({ success: true, result: svc.acceptAll(), status: svc.status() }))

  fastify.get('/api/fim/defaults', auth, async () => ({ paths: svc.DEFAULT_PATHS }))
}
module.exports = fimRoutes

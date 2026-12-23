'use strict'
const audit = require('../services/audit.service')

async function auditRoutes(fastify) {
  const auth = { onRequest: [fastify.authenticate] }
  fastify.get('/api/audit/targets', auth, async () => await audit.listTargets())
  fastify.get('/api/audit/status', auth, async () => audit.status())
  fastify.post('/api/audit/scan', auth, async (req, reply) => {
    const iface = req.body && req.body.iface
    if (!iface) return reply.code(400).send({ error: 'missing_iface' })
    try { return await audit.scan(iface) }
    catch (e) {
      if (e.message === 'busy') return reply.code(409).send({ error: 'busy' })
      return reply.code(400).send({ error: e.message })
    }
  })
  fastify.get('/api/audit/reports', auth, async () => audit.listReports())
  fastify.get('/api/audit/reports/:id', auth, async (req, reply) => {
    const r = audit.getReport(req.params.id)
    if (!r) return reply.code(404).send({ error: 'not_found' })
    return r
  })
  // Sin fastify.authenticate estandar porque el link de descarga (<a href>) no puede mandar headers.
  // Verificamos el JWT manualmente desde el query param ?token= (igual que config-backup).
  fastify.get('/api/audit/reports/:id/pdf', async (req, reply) => {
    const token = req.query.token
    if (!token) return reply.code(401).send({ error: 'Token requerido' })
    try { fastify.jwt.verify(token) }
    catch (e) { return reply.code(401).send({ error: 'Token invalido' }) }
    const p = audit.getReportPdfPath(req.params.id)
    if (!p) return reply.code(404).send({ error: 'not_found' })
    const fs = require('fs')
    reply.header('Content-Disposition', `attachment; filename="coltan-audit-${req.params.id}.pdf"`)
    reply.type('application/pdf')
    return fs.createReadStream(p)
  })
  fastify.delete('/api/audit/reports/:id', auth, async (req, reply) => {
    const r = audit.deleteReport(req.params.id)
    if (!r.success) return reply.code(500).send(r)
    return r
  })
}
module.exports = auditRoutes

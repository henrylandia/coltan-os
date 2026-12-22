'use strict'
const audit = require('../services/audit.service')

async function auditRoutes(fastify) {
  const auth = { onRequest: [fastify.authenticate] }
  fastify.get('/api/audit', auth, async () => audit.getLast() || await audit.run())
  fastify.post('/api/audit/run', auth, async () => await audit.run())
}
module.exports = auditRoutes

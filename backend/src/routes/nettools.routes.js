'use strict'
const { portCheck } = require('../services/nettools.service')

async function nettoolsRoutes(fastify) {
  fastify.post('/api/tools/port-check', { onRequest: [fastify.authenticate] }, async (request, reply) => {
    try {
      const { port, proto } = request.body || {}
      return await portCheck(port, proto)
    } catch (e) {
      return reply.code(400).send({ error: e.message === 'invalid_port' ? 'Invalid port' : 'Error' })
    }
  })
}
module.exports = nettoolsRoutes

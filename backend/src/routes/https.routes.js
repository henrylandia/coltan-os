'use strict'
const https = require('../services/https.service')
const { exec } = require('child_process')

// El cambio de HTTP/HTTPS se aplica reiniciando el panel (pm2 lo vuelve a levantar)
function restartSoon() {
  setTimeout(() => { exec('pm2 restart coltanos-backend 2>/dev/null', () => process.exit(0)) }, 1200)
}
module.exports = async function (fastify) {
  const auth = { onRequest: [fastify.authenticate] }

  fastify.get('/api/https', auth, async () => https.getStatus())

  fastify.post('/api/https/generate', auth, async (req, reply) => {
    try { return { success: true, cert: https.generateSelfSigned(req.body && req.body.hosts) } }
    catch (e) { return reply.code(400).send({ error: e.message }) }
  })

  fastify.post('/api/https/upload', auth, async (req, reply) => {
    try { return { success: true, cert: https.saveUploaded(req.body && req.body.cert, req.body && req.body.key) } }
    catch (e) { return reply.code(400).send({ error: e.message }) }
  })

  fastify.post('/api/https/enable', auth, async (req, reply) => {
    try { https.enable() } catch (e) { return reply.code(400).send({ error: 'There is no valid certificate. Generate or upload one first.' }) }
    restartSoon()
    return { success: true, restarting: true }
  })

  fastify.post('/api/https/disable', auth, async () => {
    https.disable()
    restartSoon()
    return { success: true, restarting: true }
  })
}

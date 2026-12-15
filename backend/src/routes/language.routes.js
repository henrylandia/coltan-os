'use strict'
const lang = require('../services/language.service')

module.exports = async function (fastify) {
  // Publico: el login tambien necesita saber el idioma
  fastify.get('/api/language', async () => ({ lang: lang.getLang(), langs: lang.LANGS }))
  fastify.post('/api/language', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    try { return { success: true, lang: lang.setLang(req.body && req.body.lang) } }
    catch (e) { return reply.code(400).send({ error: e.message }) }
  })
}

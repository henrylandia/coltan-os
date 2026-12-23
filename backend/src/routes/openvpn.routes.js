'use strict'

const {
  getCertificates, getCAInfo, downloadCert, revokeCert, removeCertificate,
  getServers, addServer, deleteServer, startServer, stopServer, getServerStatus, getAllStatus,
  getClients, addClient, deleteClient, getClientOVPN,
  get2FAStatus, start2FASetup, confirm2FASetup, disable2FA, setServerTwoFactor
} = require('../services/openvpn.service')

async function openvpnRoutes(fastify, options) {

  // ── Servers ──────────────────────────────────────────────────────────────

  fastify.get('/api/openvpn/servers', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    return { servers: await getAllStatus() }
  })

  fastify.post('/api/openvpn/servers', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    const { name, port, proto, network, netmask, type, dns1, dns2, siteNetwork, siteMask } = req.body
    if (!name || !port) return reply.code(400).send({ error: 'name and port required' })
    return await addServer({ name, port, proto, network, netmask, type, dns1, dns2, siteNetwork, siteMask })
  })

  fastify.delete('/api/openvpn/servers/:id', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    return await deleteServer(req.params.id)
  })

  fastify.post('/api/openvpn/servers/:id/start', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    return await startServer(req.params.id)
  })

  fastify.post('/api/openvpn/servers/:id/stop', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    return await stopServer(req.params.id)
  })

  fastify.get('/api/openvpn/servers/:id/status', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    return await getServerStatus(req.params.id)
  })

  fastify.post('/api/openvpn/servers/:id/2fa', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    const result = await setServerTwoFactor(req.params.id, !!(req.body && req.body.require))
    if (result.error) return reply.code(400).send(result)
    return result
  })

  // ── Certificates ─────────────────────────────────────────────────────────

  fastify.get('/api/openvpn/certificates', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    return { certificates: await getCertificates() }
  })

  fastify.get('/api/openvpn/certificates/ca-info', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    return { info: await getCAInfo() }
  })

  fastify.get('/api/openvpn/certificates/download', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    const { name, type } = req.query
    if (!name || !type) return reply.code(400).send({ error: 'name and type required' })
    const content = await downloadCert(name, type)
    if (!content) return reply.code(404).send({ error: 'Certificate not found' })
    return { content, name, type }
  })

  fastify.post('/api/openvpn/certificates/create', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    const { name, type } = req.body
    if (!name) return reply.code(400).send({ error: 'name required' })
    try {
      const { createClientCert } = require('../services/openvpn.service')
      const safeName = await createClientCert(name)
      return { success: true, safeName }
    } catch(e) {
      return { success: false, error: e.message }
    }
  })

  fastify.post('/api/openvpn/certificates/revoke', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    const { name } = req.body
    if (!name) return reply.code(400).send({ error: 'name required' })
    try {
      await revokeCert(name)
      return { success: true }
    } catch(e) {
      return { success: false, error: e.message }
    }
  })

  // Borrado real (revoca si hace falta + saca de la lista + saca el cliente asociado si lo hubiera).
  // A diferencia de /revoke, esto funciona tambien sobre un certificado que ya estaba revocado.
  fastify.post('/api/openvpn/certificates/delete', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    const { name } = req.body
    if (!name) return reply.code(400).send({ error: 'name required' })
    try {
      const result = await removeCertificate(name)
      return result
    } catch(e) {
      return { success: false, error: e.message }
    }
  })

  // ── Clients ───────────────────────────────────────────────────────────────

  fastify.get('/api/openvpn/clients', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    return { clients: await getClients() }
  })

  fastify.post('/api/openvpn/clients', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    const { name, serverId } = req.body
    if (!name) return reply.code(400).send({ error: 'name required' })
    return await addClient(name, serverId)
  })

  fastify.delete('/api/openvpn/clients/:id', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    return await deleteClient(req.params.id)
  })

  fastify.get('/api/openvpn/clients/:id/ovpn', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    const serverIP = req.query.serverIP || req.hostname
    const config = await getClientOVPN(req.params.id, serverIP)
    if (!config) return reply.code(404).send({ error: 'Client not found' })
    return { config }
  })

  // ── Client 2FA (TOTP) ────────────────────────────────────────────────────

  fastify.get('/api/openvpn/clients/:id/2fa', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    const result = await get2FAStatus(req.params.id)
    if (result.error) return reply.code(404).send(result)
    return result
  })

  fastify.post('/api/openvpn/clients/:id/2fa/setup', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    const result = await start2FASetup(req.params.id)
    if (result.error) return reply.code(400).send(result)
    return result
  })

  fastify.post('/api/openvpn/clients/:id/2fa/enable', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    const result = await confirm2FASetup(req.params.id, req.body && req.body.code)
    if (result.error) return reply.code(400).send(result)
    return result
  })

  fastify.post('/api/openvpn/clients/:id/2fa/disable', {
    onRequest: [fastify.authenticate]
  }, async (req, reply) => {
    const result = await disable2FA(req.params.id)
    if (result.error) return reply.code(400).send(result)
    return result
  })

}

module.exports = openvpnRoutes

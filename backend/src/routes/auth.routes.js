'use strict'

const { findUser, validatePassword, changePassword } = require('../services/auth.service')
const bcrypt = require('bcrypt')
const totp = require('../services/totp.service')

async function authRoutes(fastify, options) {

  // POST /api/auth/login
  fastify.post('/api/auth/login', async (request, reply) => {
    const { username, password, code } = request.body
    if (!username || !password) {
      return reply.code(400).send({ error: 'Username and password required' })
    }
    const pwKey = 'pw:' + request.ip + ':' + username
    const alerts = require('../services/alerts.service')
    if (totp.tooMany(pwKey, 10)) { alerts.emit('login_locked', { user: username, ip: request.ip }); return reply.code(429).send({ error: 'Too many attempts, try again in 5 minutes' }) }
    const user = await findUser(username)
    if (!user) { totp.fail(pwKey); alerts.emit('login_failed', { user: username, ip: request.ip }); return reply.code(401).send({ error: 'Invalid credentials' }) }
    const valid = await validatePassword(password, user.password)
    if (!valid) { totp.fail(pwKey); alerts.emit('login_failed', { user: username, ip: request.ip }); return reply.code(401).send({ error: 'Invalid credentials' }) }
    totp.ok(pwKey)
    if (user.totp && user.totp.enabled) {
      if (!code) return reply.send({ needTotp: true })
      const key = 'login:' + user.username
      if (totp.tooMany(key)) { alerts.emit('login_locked', { user: username, ip: request.ip }); return reply.code(429).send({ error: 'Too many attempts, try again in 5 minutes' }) }
      if (totp.verify(user.totp.secret, code)) totp.ok(key)
      else if (totp.useRecovery(user, code)) { totp.saveUser(user); totp.ok(key) }
      else { totp.fail(key); alerts.emit('login_failed', { user: username, ip: request.ip }); return reply.code(401).send({ error: 'Invalid verification code' }) }
    }
    alerts.emit('login_ok', { user: user.username, ip: request.ip })
    const token = fastify.jwt.sign({
      id: user.id,
      username: user.username,
      role: user.role
    })
    return reply.send({ token, mustChangePassword: !!user.mustChange, user: { id: user.id, username: user.username, role: user.role } })
  })

  // GET /api/auth/me
  fastify.get('/api/auth/me', {
    onRequest: [fastify.authenticate]
  }, async (request, reply) => {
    return { user: request.user }
  })

  // POST /api/auth/logout
  fastify.post('/api/auth/logout', async (request, reply) => {
    return { message: 'Logged out successfully' }
  })

  // POST /api/auth/change-password
  fastify.post('/api/auth/change-password', {
    onRequest: [fastify.authenticate]
  }, async (request, reply) => {
    const { currentPassword, newPassword } = request.body
    if (!currentPassword || !newPassword) {
      return reply.code(400).send({ error: 'currentPassword and newPassword required' })
    }
    const user = await findUser(request.user.username)
    if (!user) return reply.code(404).send({ error: 'User not found' })
    const valid = await validatePassword(currentPassword, user.password)
    if (!valid) return reply.code(401).send({ error: 'Current password is incorrect' })
    await changePassword(request.user.username, newPassword)
    return { success: true, message: 'Password changed successfully' }
  })

  // ── 2FA (TOTP) ──
  const auth = { onRequest: [fastify.authenticate] }
  fastify.get('/api/auth/2fa', auth, async (request) => {
    const user = await findUser(request.user.username)
    return { enabled: !!(user && user.totp && user.totp.enabled), recoveryLeft: user && user.totp && user.totp.recovery ? user.totp.recovery.length : 0 }
  })
  fastify.post('/api/auth/2fa/setup', auth, async (request, reply) => {
    const user = await findUser(request.user.username)
    if (!user) return reply.code(404).send({ error: 'User not found' })
    if (user.totp && user.totp.enabled) return reply.code(400).send({ error: '2FA is already enabled' })
    const secret = totp.newSecret()
    user.totp = { secret, enabled: false }
    totp.saveUser(user)
    return { secret, uri: totp.uri(user.username, secret, 'Coltan OS ' + require('os').hostname()) }
  })
  fastify.post('/api/auth/2fa/enable', auth, async (request, reply) => {
    const user = await findUser(request.user.username)
    if (!user || !user.totp || !user.totp.secret) return reply.code(400).send({ error: 'Start the setup first' })
    const key = '2fa:' + user.username
    if (totp.tooMany(key)) return reply.code(429).send({ error: 'Too many attempts, try again in 5 minutes' })
    if (!totp.verify(user.totp.secret, request.body && request.body.code)) { totp.fail(key); return reply.code(400).send({ error: 'Invalid verification code' }) }
    totp.ok(key)
    const codes = totp.newRecoveryCodes()
    user.totp.enabled = true
    user.totp.recovery = totp.hashCodes(codes)
    totp.saveUser(user)
    return { success: true, recoveryCodes: codes }
  })
  fastify.post('/api/auth/2fa/disable', auth, async (request, reply) => {
    const user = await findUser(request.user.username)
    if (!user || !user.totp || !user.totp.enabled) return reply.code(400).send({ error: '2FA is not enabled' })
    const { password, code } = request.body || {}
    const key = '2fa:' + user.username
    if (totp.tooMany(key)) return reply.code(429).send({ error: 'Too many attempts, try again in 5 minutes' })
    const okPass = password && await validatePassword(password, user.password)
    const okCode = totp.verify(user.totp.secret, code) || totp.useRecovery(user, code)
    if (!okPass || !okCode) { totp.fail(key); return reply.code(401).send({ error: 'Incorrect password or verification code' }) }
    totp.ok(key)
    delete user.totp
    totp.saveUser(user)
    return { success: true }
  })

}

module.exports = authRoutes

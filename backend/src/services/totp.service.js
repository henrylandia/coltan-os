'use strict'
// 2FA TOTP (RFC 6238) compatible con Google Authenticator / Authy / Microsoft Authenticator
const crypto = require('crypto')
const fs = require('fs')
const USERS_FILE = '/usr/local/etc/coltan/users.json'
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

function b32enc(buf) {
  let bits = 0, val = 0, out = ''
  for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5 } }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31]
  return out
}
function b32dec(s) {
  let bits = 0, val = 0; const out = []
  for (const c of s.replace(/=+$/, '').toUpperCase()) {
    const i = B32.indexOf(c); if (i < 0) continue
    val = (val << 5) | i; bits += 5
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8 }
  }
  return Buffer.from(out)
}
function hotp(secret, counter) {
  const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(counter))
  const h = crypto.createHmac('sha1', b32dec(secret)).update(b).digest()
  const o = h[h.length - 1] & 15
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]
  return String(n % 1000000).padStart(6, '0')
}
function verify(secret, code) {
  code = String(code || '').replace(/\s/g, '')
  if (!/^\d{6}$/.test(code) || !secret) return false
  const c = Math.floor(Date.now() / 30000)
  for (let d = -1; d <= 1; d++) {
    const a = Buffer.from(hotp(secret, c + d)), b = Buffer.from(code)
    if (crypto.timingSafeEqual(a, b)) return true
  }
  return false
}
function newSecret() { return b32enc(crypto.randomBytes(20)) }
function uri(user, secret, issuer) {
  const i = encodeURIComponent(issuer || 'Coltan OS')
  return 'otpauth://totp/' + i + ':' + encodeURIComponent(user) + '?secret=' + secret + '&issuer=' + i + '&algorithm=SHA1&digits=6&period=30'
}
const sha = s => crypto.createHash('sha256').update(s).digest('hex')
function newRecoveryCodes() {
  const codes = []
  for (let i = 0; i < 8; i++) { const r = crypto.randomBytes(5).toString('hex'); codes.push(r.slice(0, 5) + '-' + r.slice(5)) }
  return codes
}
function hashCodes(codes) { return codes.map(sha) }
// consume un codigo de recuperacion; devuelve true si era valido
function useRecovery(user, code) {
  if (!user.totp || !Array.isArray(user.totp.recovery)) return false
  const h = sha(String(code || '').trim().toLowerCase())
  const i = user.totp.recovery.indexOf(h)
  if (i < 0) return false
  user.totp.recovery.splice(i, 1)
  return true
}
function saveUser(user) {
  const users = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'))
  const i = users.findIndex(u => u.username === user.username)
  if (i >= 0) { users[i] = user; fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2)) }
}
// limite de intentos: 5 fallos / 5 min por usuario
const fails = new Map()
function tooMany(key, max) { const a = (fails.get(key) || []).filter(t => Date.now() - t < 300000); fails.set(key, a); return a.length >= (max || 5) }
function fail(key) { const a = fails.get(key) || []; a.push(Date.now()); fails.set(key, a) }
function ok(key) { fails.delete(key) }
module.exports = { verify, newSecret, uri, newRecoveryCodes, hashCodes, useRecovery, saveUser, tooMany, fail, ok, hotp }

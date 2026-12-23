'use strict'
// Panel de cuarentena para terceros: una persona de la empresa (sin usuario del panel) entra con un
// link al azar + una sola clave (sin usuario) y puede liberar o aislar equipos. El link se re-genera
// cada vez que se activa, asi nunca es el mismo.
const fs = require('fs')
const path = require('path')
const crypto = require('crypto')
const bcrypt = require('bcrypt')

const CONF = process.env.COLTAN_CONF_DIR || '/usr/local/etc/coltan'
const CFG = path.join(CONF, 'quarantine-guest.json')

function readJSON(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) { return d } }
function writeJSON(f, v) { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, JSON.stringify(v, null, 2)) }

function getConfig() { return readJSON(CFG, { enabled: false, passwordHash: '', slug: '' }) }

function status() {
  const c = getConfig()
  return { enabled: !!c.enabled, hasPassword: !!c.passwordHash, slug: c.enabled ? c.slug : '' }
}

// Activa (o re-activa) el panel externo: siempre genera un slug nuevo al azar y fija la clave nueva.
async function activate(password) {
  const pw = String(password || '')
  if (pw.length < 6) throw new Error('weak_password')
  const slug = crypto.randomBytes(16).toString('base64url')
  const passwordHash = await bcrypt.hash(pw, 10)
  writeJSON(CFG, { enabled: true, passwordHash, slug })
  return { slug }
}

function deactivate() {
  const c = getConfig()
  writeJSON(CFG, { enabled: false, passwordHash: c.passwordHash || '', slug: '' })
}

async function verifyLogin(slug, password) {
  const c = getConfig()
  if (!c.enabled || !c.slug || !c.passwordHash) return false
  if (!slug || slug !== c.slug) return false
  try { return await bcrypt.compare(String(password || ''), c.passwordHash) } catch (e) { return false }
}

// El token del invitado lleva adentro el slug con el que entro. Si el admin genera un link nuevo o
// desactiva el panel, el slug guardado cambia (o desaparece) y el token viejo deja de servir al toque,
// sin necesidad de llevar una lista de tokens revocados.
function tokenStillValid(slug) {
  const c = getConfig()
  return !!(c.enabled && c.slug && slug && slug === c.slug)
}

module.exports = { status, activate, deactivate, verifyLogin, tokenStillValid }

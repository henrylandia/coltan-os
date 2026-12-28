'use strict'
// La zona horaria del sistema se aplica al proceso (Node la lee una sola vez al arrancar)
try { require('./services/settings.service').applyTimezoneEnv() } catch (e) {}
// HTTPS opcional (certificado en /usr/local/etc/coltan/https). Si falla, arranca en HTTP.
const httpsSvc = require('./services/https.service')
const httpsOpts = httpsSvc.loadOptions()
httpsSvc.setActive(!!httpsOpts)
const fastify = require('fastify')(httpsOpts ? { logger: true, https: httpsOpts } : { logger: true })
require('./services/rollback.service').trackSockets(fastify.server)
// Lista de IPs permitidas para el panel: se controla en TODOS los pedidos (login, archivos, API, websocket)
const panelAccess = require('./services/panel-access.service')
fastify.addHook('onRequest', async (request, reply) => {
  if (panelAccess.isAllowed(request.ip)) return
  panelAccess.noteDenied(request.ip)
  reply.code(403).header('Content-Type', 'text/plain; charset=utf-8').send('403 Forbidden')
})
// Honeypot: señuelos web en el panel (rutas que el panel no usa) y claves trampa
const hpTraps = require('./services/honeypot-traps.service')
fastify.addHook('onRequest', async (request, reply) => {
  try { if (hpTraps.panelHook(request, reply)) return reply } catch (e) {}
})
// Un administrador con sesión válida nunca es bloqueado por el honeypot
fastify.addHook('onResponse', async (request, reply) => {
  if (request.user) { try { require('./services/honeypot.service').markAdmin(request.ip) } catch (e) {} }
})
const path = require('path')
const fs = require('fs')
const config = require('./config')
const { initDefaultAdmin } = require('./services/auth.service')

// Helper: solo registra una ruta si el archivo existe fisicamente en disco.
function registerIfExists(fastifyInstance, relPath) {
  const fullPath = path.join(__dirname, relPath.replace('./', '') + '.js')
  if (fs.existsSync(fullPath)) {
    fastifyInstance.register(require(relPath))
    return true
  }
  return false
}

// Helper: require condicional de un service, devuelve null si no existe
function requireIfExists(relPath) {
  const fullPath = path.join(__dirname, relPath.replace('./', '') + '.js')
  if (fs.existsSync(fullPath)) return require(relPath)
  return null
}

// Plugins
fastify.register(require('@fastify/formbody'))
// Handle empty JSON body gracefully
fastify.addHook('preValidation', async (request, reply) => {
  if (request.method === 'POST' && request.url === '/api/auth/login' && request.body) { try { hpTraps.checkLogin(request.ip, request.body.username) } catch (e) {} }
  if (!request.body && (request.method === 'DELETE' || request.method === 'POST' || request.method === 'PUT')) {
    request.body = {}
  }
})
// JWT plugin
fastify.register(require('@fastify/jwt'), {
  secret: config.JWT_SECRET,
  sign: { expiresIn: config.JWT_EXPIRES }
})
// Authenticate decorator
fastify.decorate('authenticate', async function(request, reply) {
  try {
    await request.jwtVerify()
  } catch (err) {
    return reply.code(401).send({ error: 'Unauthorized' })
  }
  // Un token del panel de cuarentena para terceros (scope: 'quarantine_guest') nunca debe servir
  // para el resto del panel, aunque la firma del JWT sea valida.
  if (request.user && request.user.scope === 'quarantine_guest') {
    return reply.code(401).send({ error: 'Unauthorized' })
  }
})
// Panel access log hook (analytics)
fastify.addHook('onResponse', async (request, reply) => {
  try {
    const collectors = requireIfExists('./services/collectors.service')
    if (!collectors) return
    const user = request.user?.username || null
    const ip = request.headers['x-forwarded-for'] || request.ip
    if (request.url.startsWith('/api/') && request.method !== 'GET') {
      collectors.logPanelAccess(user, ip, request.method, request.url, reply.statusCode, reply.elapsedTime)
    }
  } catch(e) {}
})

// Serve frontend
fastify.register(require('@fastify/static'), {
  root: path.join(__dirname, '../../frontend/public'),
  prefix: '/'
})

// ── Rutas del panel ──────────────────────────────────────────────────────────
fastify.register(require('./routes/auth.routes'))
fastify.register(require('./routes/metrics.routes'))
fastify.register(require('./routes/network.routes'))
fastify.register(require('./routes/firewall.routes'))
fastify.register(require('./routes/zfs.routes'))
fastify.register(require('./routes/backup.routes'))
fastify.register(require('./routes/settings.routes'))
fastify.register(require('./routes/dashboard.routes'))
fastify.register(require('./routes/nettools.routes'))
fastify.register(require('./routes/dhcp.routes'))
fastify.register(require('./routes/interfaces.routes'))
fastify.register(require('./routes/wireguard.routes'))
fastify.register(require('./routes/openvpn.routes'))
fastify.register(require('./routes/suricata.routes'))
fastify.register(require('./routes/vlans.routes'))
fastify.register(require('./routes/multiwan.routes'))
fastify.register(require('./routes/error-reporting.routes'))
fastify.register(require('./routes/config-backup.routes'))
fastify.register(require('./routes/ssh-access.routes'))
fastify.register(require('./routes/language.routes'))
fastify.register(require('./routes/https.routes'))
fastify.register(require('./routes/alerts.routes'))
fastify.register(require('./routes/panel-access.routes'))
fastify.register(require('./routes/netguard.routes'))
fastify.register(require('./routes/honeypot.routes'))
fastify.register(require('./routes/audit.routes'))
  fastify.register(require('./routes/console.routes'))
fastify.register(require('./routes/quarantine-guest.routes'))
fastify.register(require('./routes/fim.routes'))

// ── Modulos adicionales (se registran si el archivo existe) ───────────────
registerIfExists(fastify, './routes/sites.routes')
registerIfExists(fastify, './routes/security.routes')
registerIfExists(fastify, './routes/qos.routes')
registerIfExists(fastify, './routes/reports.routes')

// Public health
fastify.get('/api/health', async (request, reply) => {
  return {
    status: 'ok',
    uptime: process.uptime(),
    timestamp: new Date().toISOString()
  }
})
// Protected routes
fastify.register(async function(fastify) {
  fastify.addHook('onRequest', fastify.authenticate)
  fastify.get('/api/status', async (request, reply) => {
    return {
      name: 'Coltan OS',
      version: '0.1.0',
      status: 'online',
      user: request.user.username
    }
  })
})

// Inicializar captura global de errores no manejados
require('./services/error-reporting.service').initGlobalHandlers()

const start = async () => {
  try {
    await initDefaultAdmin()
    await fastify.listen({ port: config.PORT, host: config.HOST })
    console.log(`Coltan OS running on port ${config.PORT} (${httpsOpts ? 'HTTPS' : 'HTTP'})`)

    // Si el panel se reinicio con un cambio de firewall sin confirmar, se restaura la configuracion anterior
    try { await require('./services/rollback.service').init() } catch(e) { console.error('[Rollback] init:', e.message) }

    // Lista de IPs permitidas: si quedó una confirmación pendiente, se respeta o se revierte
    try { panelAccess.recover() } catch(e) { console.error('[PanelAccess] recover:', e.message) }

    // Vigilancia de red: IP duplicada, suplantación ARP y DHCP falso
    try { require('./services/honeypot.service').start() } catch(e) { console.error('[Honeypot] start:', e.message) }
    try { hpTraps.start() } catch(e) { console.error('[HoneypotTraps] start:', e.message) }
    try { require('./services/netguard.service').start() } catch(e) { console.error('[NetGuard] start:', e.message) }

    // Centro de alertas (campanita + Telegram/mail/webhook)
    try { require('./services/alerts.service').start() } catch(e) { console.error('[Alerts] start:', e.message) }

    // Reporte de instalacion (unica vez, si hay Internet): registro interno de instalaciones
    try { require('./services/install-report.service').start() } catch(e) { console.error('[InstallReport] start:', e.message) }

    // Time Machine: fotos automaticas de la configuracion y mail programado
    try { require('./services/config-backup.service').start() } catch(e) { console.error('[TimeMachine] start:', e.message) }

    // File Integrity Monitoring: vigila archivos sensibles del sistema
    try { require('./services/fim.service').start() } catch(e) { console.error('[FIM] start:', e.message) }

    // OpenVPN 2FA: deja listo el script verificador (auth-user-pass-verify) por si algun servidor lo requiere
    try { require('./services/openvpn.service').ensureDir() } catch(e) { console.error('[OpenVPN 2FA] start:', e.message) }

    // Si hay portal cautivo activo, su proxy debe apuntar al panel con el esquema correcto (http/https)
    try { const cp = requireIfExists('./services/captive.service'); if (cp && cp.refreshProxy) cp.refreshProxy() } catch(e) {}

    // Restore VLANs after reboot
    const { restoreVLANs } = require('./services/vlans.service')
    try { const r = await restoreVLANs(); console.log('[VLANs] Restored:', r.restored) } catch(e) {}

    // ── Tareas en segundo plano ───────────────────────────────────────────
    const sitesService = requireIfExists('./services/sites.service')
    if (sitesService) {
      setInterval(async () => {
        try {
          const result = await sitesService.refreshDNS()
          console.log('[Sites] DNS refresh:', result.updated, 'domains updated')
        } catch(e) {}
      }, 60 * 60 * 1000) // cada hora
    }

    const qosService = requireIfExists('./services/qos.service')
    if (qosService) {
      try { await qosService.restoreQoS(); console.log('[QoS] Rules restored') } catch(e) {}
    }

    // Captive portal session cleanup 
    const captiveService = requireIfExists('./services/captive.service')
    if (captiveService) {
      setInterval(async () => {
        try { await captiveService.cleanExpiredSessions() } catch(e) {}
      }, 60 * 1000)
    }

    // Suricata auto-block watcher 
    const { startWatcher } = require('./services/suricata-autoblock')
    startWatcher()

    // Sincroniza la config de Suricata con esta version (tras un update). Si falla, no afecta al backend.
    try { require('./services/suricata.service').syncConfig() } catch (e) {}
    try { require('./services/suricata-rules.service').start() } catch (e) { console.error('[SuricataRules] start:', e.message) }
    try { require('./services/console-menu.service').ensure() } catch (e) {}
    setTimeout(() => { try { require('./services/clock.service').ensureNtp() } catch (e) {} }, 30000)
    try { require('./services/logrotate.service').start() } catch (e) {}


    // MultiWAN monitor
    const mwan = require('./services/multiwan.service')
    mwan.setAlertCallback(evt => {
      try {
        const alerts = require('./services/alerts.service')
        try { require('./services/usage.service').recordWanEvent(evt, mwan) } catch(e) {}
        if (evt.type === 'wan_up') return alerts.emit('wan_up', { iface: evt.iface }, { key: 'wan_up:' + evt.iface })
        if (evt.type === 'wan_down') setTimeout(() => {
          try {
            const up = (mwan.getConfig().wans || []).filter(w => w.enabled !== false && w.status === 'up').length
            alerts.emit(up === 0 ? 'wan_down_all' : 'wan_down', { iface: evt.iface }, { key: 'wan_down:' + evt.iface })
          } catch(e) {}
        }, 2500)
      } catch(e) {}
    })
    mwan.startMonitor()
    try { require('./services/quarantine.service').startSync(() => require('./services/firewall.service').generateAndReload()) } catch(e) {}
    try { require('./services/geoblock.service').startAutoRefresh(() => require('./services/firewall.service').generateAndReload()) } catch(e) {}

    // DNS Blocker: scheduler de actualizacion automatica cada 24hs
    const { startAutoUpdateScheduler } = require('./services/security.service')
    startAutoUpdateScheduler()

    // Analytics collectors
    const collectorsService = requireIfExists('./services/collectors.service')
    if (collectorsService) {
      collectorsService.startCollectors()
    }
  } catch (err) {
    fastify.log.error(err)
    process.exit(1)
  }
}
start()

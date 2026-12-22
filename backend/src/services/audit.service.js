'use strict'
// Coltan Audit: revisa la propia configuración del sistema y devuelve una lista de hallazgos (qué está bien,
// qué podría mejorarse y qué es realmente riesgoso), con un puntaje general. No escanea la red de afuera ni
// cambia nada: solo lee el estado de los módulos que ya existen en el panel.
const fs = require('fs')

const WEIGHT = { critical: 22, warning: 9, info: 2 }
const DAY = 24 * 3600 * 1000

function safe(fn, fallback) { try { return fn() } catch (e) { return fallback } }
async function safeAsync(fn, fallback) { try { return await fn() } catch (e) { return fallback } }

function readUsers() {
  try { return JSON.parse(fs.readFileSync('/usr/local/etc/coltan/users.json', 'utf8')) } catch (e) { return [] }
}

async function run() {
  const findings = []
  const ok = (id, title) => findings.push({ id, sev: 'ok', title })
  const add = (id, sev, title, detail, fix) => findings.push({ id, sev, title, detail, fix })

  // ── acceso y autenticación ────────────────────────────────────────────────
  const users = readUsers()
  if (users.some(u => u.mustChange)) add('default_pass', 'critical', 'Hay una clave de fábrica sin cambiar', 'Un usuario del panel todavía tiene la contraseña inicial.', 'Configuración → Seguridad → Acceso: cambiar la clave')
  else ok('default_pass', 'Ninguna clave de fábrica sin cambiar')

  if (!users.some(u => u.totp && u.totp.enabled)) add('totp', 'info', 'El doble factor (2FA) está apagado', 'Ningún usuario del panel tiene 2FA activado.', 'Configuración → Seguridad → Acceso: activar 2FA')
  else ok('totp', '2FA activado en al menos un usuario')

  const ssh = await safeAsync(() => require('./ssh-access.service').getStatus(), null)
  if (ssh) { if (ssh.rootLogin) add('ssh_root', 'warning', 'El acceso SSH como root está habilitado', 'Cualquiera con la clave de root puede entrar por SSH.', 'Configuración → Seguridad → Acceso: desactivar SSH root'); else ok('ssh_root', 'SSH como root deshabilitado') }

  const https = safe(() => require('./https.service').getStatus(), null)
  if (https) {
    if (!https.active) add('https', 'warning', 'El panel no usa HTTPS', 'El panel se sirve sin cifrar la conexión.', 'Configuración → Sistema → Panel seguro: activar HTTPS')
    else {
      ok('https', 'Panel servido por HTTPS')
      if (https.cert && https.cert.validTo) {
        const days = Math.round((new Date(https.cert.validTo).getTime() - Date.now()) / DAY)
        if (days < 30) add('cert_expiry', days < 0 ? 'critical' : 'warning', days < 0 ? 'El certificado del panel ya venció' : 'El certificado del panel vence pronto', days < 0 ? 'Venció hace ' + Math.abs(days) + ' días.' : 'Vence en ' + days + ' días.', 'Configuración → Sistema → Panel seguro: renovar el certificado')
      }
    }
  }

  const pa = safe(() => require('./panel-access.service').getConfig(), null)
  if (pa) { if (!pa.enabled) add('panel_access', 'info', 'La lista de IPs permitidas al panel está apagada', 'Cualquier IP con la clave correcta puede intentar entrar al panel.', 'Seguridad → Acceso al panel: activarla'); else ok('panel_access', 'Lista de IPs permitidas al panel activa') }

  const rb = safe(() => require('./rollback.service').status(), null)
  if (rb) { if (!rb.enabled) add('rollback', 'info', 'La reversión automática del firewall está apagada', 'Un cambio de firewall con error podría dejarte afuera sin forma de revertirlo solo.', 'Configuración → Seguridad → Protección: activarla'); else ok('rollback', 'Reversión automática del firewall activa') }

  // ── detección y defensa ──────────────────────────────────────────────────
  const dnsSt = await safeAsync(() => require('./security.service').getStatus(), null)
  if (dnsSt) { if (!dnsSt.unbound.running) add('dns_blocker', 'warning', 'El bloqueador de DNS está detenido', 'No se están filtrando dominios de publicidad ni de malware.', 'Seguridad → Bloqueador DNS: activarlo'); else ok('dns_blocker', 'Bloqueador de DNS activo') }

  const sur = await safeAsync(() => require('./suricata.service').getStatus(), null)
  if (sur) { if (!sur.running) add('ids', 'warning', 'El IDS/IPS (Suricata) está detenido', 'No se están inspeccionando los paquetes en busca de ataques conocidos.', 'Seguridad → IDS/IPS: iniciarlo'); else ok('ids', 'IDS/IPS activo') }

  const rules = await safeAsync(() => require('./suricata-rules.service').status(), null)
  if (rules) {
    if (!rules.lastUpdate) add('ids_rules', 'warning', 'Las reglas del IDS/IPS nunca se actualizaron', 'Se están usando las reglas que trajo la instalación.', 'Seguridad → IDS/IPS → Configuración: Actualizar ahora')
    else if (Date.now() - rules.lastUpdate > 14 * DAY) add('ids_rules', 'warning', 'Las reglas del IDS/IPS están desactualizadas', 'Hace más de dos semanas que no se actualizan.', 'Seguridad → IDS/IPS → Configuración: Actualizar ahora')
    else ok('ids_rules', 'Reglas del IDS/IPS al día')
  }

  const ng = safe(() => require('./netguard.service').getConfig(), null)
  if (ng) { if (!ng.enabled) add('netguard', 'info', 'La vigilancia de red está apagada', 'No se detectarían IP duplicadas, ARP spoofing ni DHCP falso.', 'Seguridad → Vigilancia de red: activarla'); else ok('netguard', 'Vigilancia de red activa') }

  const hp = safe(() => require('./honeypot.service').getConfig(), null)
  const hpt = safe(() => require('./honeypot-traps.service').getConfig(), null)
  if (hp || hpt) { if (!(hp && hp.enabled) && !(hpt && hpt.enabled)) add('honeypot', 'info', 'El honeypot está apagado', 'No hay señuelos activos para detectar escaneos o intrusos.', 'Seguridad → Honeypot: activarlo'); else ok('honeypot', 'Honeypot activo') }

  // ── avisos y backups ──────────────────────────────────────────────────────
  const alertsCfg = safe(() => require('./alerts.service').getPublicConfig(), null)
  if (alertsCfg) { if (!alertsCfg.telegram.enabled && !alertsCfg.email && !alertsCfg.webhook) add('notify', 'warning', 'No hay ninguna notificación externa configurada', 'Si pasa algo, solo te enterás si entrás al panel.', 'Configuración → Notificaciones: configurar Telegram, correo o webhook'); else ok('notify', 'Hay notificaciones externas configuradas') }

  const bk = await safeAsync(() => require('./config-backup.service').getPolicy(), null)
  if (bk) { if (!bk.auto) add('backup', 'info', 'Los backups automáticos de la configuración están apagados', 'Si algo se rompe, no hay una copia reciente para restaurar.', 'Backup: activar backups automáticos'); else ok('backup', 'Backups automáticos activos') }

  // ── puntaje ───────────────────────────────────────────────────────────────
  let score = 100
  for (const f of findings) if (f.sev !== 'ok') score -= WEIGHT[f.sev] || 0
  score = Math.max(0, Math.min(100, score))
  const order = { critical: 0, warning: 1, info: 2, ok: 3 }
  findings.sort((a, b) => order[a.sev] - order[b.sev])
  const label = score >= 90 ? 'Excelente' : score >= 70 ? 'Bueno' : score >= 45 ? 'Regular' : 'Débil'
  return { score, label, ts: Date.now(), findings }
}

let last = null
async function runAndCache() { last = await run(); return last }
function getLast() { return last }

module.exports = { run: runAndCache, getLast }

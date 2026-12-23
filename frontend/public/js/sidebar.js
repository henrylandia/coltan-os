
// Interceptor global — detecta 401 y redirige al login
const _originalFetch = window.fetch
window.fetch = async function(...args) {
  const res = await _originalFetch(...args)
  if (res.status === 401) {
    localStorage.removeItem('coltan_token')
    localStorage.removeItem('coltan_user')
    window.location.href = '/login.html'
    return res
  }
  return res
}


// Estado de "panel lateral colapsado (solo iconos)". Se guarda en localStorage para que, al cerrar
// sesion y volver a entrar (o entrar desde otra pagina), quede como lo dejamos la ultima vez.
function sidebarCollapsed() { return localStorage.getItem('coltan_sidebar_collapsed') === '1' }
function toggleSidebar() {
  const c = !sidebarCollapsed()
  localStorage.setItem('coltan_sidebar_collapsed', c ? '1' : '0')
  const sb = document.querySelector('.sidebar')
  if (sb) sb.classList.toggle('collapsed', c)
}

function loadSidebar(activePage) {
  const collapsed = sidebarCollapsed() ? ' collapsed' : ''
  const sidebar = `
    <div class="sidebar${collapsed}">
      <div class="sidebar-brand">
        <i class="bi bi-cpu"></i>
        <span class="nav-label">Coltan OS</span>
      </div>
      <nav class="sidebar-nav">
        <a href="/" class="nav-item ${activePage === 'dashboard' ? 'active' : ''}" title="Dashboard">
          <i class="bi bi-speedometer2"></i> <span class="nav-label">Dashboard</span>
        </a>
        <a href="/pages/networking.html" class="nav-item ${activePage === 'networking' ? 'active' : ''}" title="Networking">
          <i class="bi bi-ethernet"></i> <span class="nav-label">Networking</span>
        </a>
        <a href="/pages/firewall.html" class="nav-item ${activePage === 'firewall' ? 'active' : ''}" title="Firewall">
          <i class="bi bi-shield-check"></i> <span class="nav-label">Firewall</span>
        </a>
        <a href="/pages/multiwan.html" class="nav-item ${activePage === 'multiwan' ? 'active' : ''}" title="Multi-WAN">
          <i class="bi bi-diagram-2"></i> <span class="nav-label">Multi-WAN</span>
        </a>
        <a href="/pages/sites.html" class="nav-item ${activePage === 'sites' ? 'active' : ''}" title="Site Blocking">
          <i class="bi bi-shield-x"></i> <span class="nav-label">Site Blocking</span>
        </a>
        <a href="/pages/security.html" class="nav-item ${activePage === 'security' ? 'active' : ''}" title="Security">
          <i class="bi bi-shield-fill"></i> <span class="nav-label">Security</span>
        </a>
        <a href="/pages/qos.html" class="nav-item ${activePage === 'qos' ? 'active' : ''}" title="QoS">
          <i class="bi bi-speedometer"></i> <span class="nav-label">QoS</span>
        </a>
        <div class="nav-group">
          <div class="nav-group-title"><i class="bi bi-lock"></i> <span class="nav-label">VPN</span></div>
          <a href="/pages/wireguard.html" class="nav-item nav-sub ${activePage === 'wireguard' ? 'active' : ''}" title="WireGuard">
            <i class="bi bi-shield-lock"></i> <span class="nav-label">WireGuard</span>
          </a>
          <a href="/pages/openvpn.html" class="nav-item nav-sub ${activePage === 'openvpn' ? 'active' : ''}" title="OpenVPN">
            <i class="bi bi-lock-fill"></i> <span class="nav-label">OpenVPN</span>
          </a>
        </div>
        <a href="/pages/backup.html" class="nav-item ${activePage === 'backup' ? 'active' : ''}" title="Backup">
          <i class="bi bi-cloud-arrow-up"></i> <span class="nav-label">Backup</span>
        </a>
        <a href="/pages/reports.html" class="nav-item ${activePage === 'reports' ? 'active' : ''}" title="Reportes">
          <i class="bi bi-file-bar-graph"></i> <span class="nav-label">Reportes</span>
        </a>
        <a href="/pages/settings.html" class="nav-item ${activePage === 'settings' ? 'active' : ''}" title="Settings">
          <i class="bi bi-gear"></i> <span class="nav-label">Settings</span>
        </a>
      </nav>
    </div>
  `
  document.body.insertAdjacentHTML('afterbegin', sidebar)
}
function loadTopbar(title) {
  const user = JSON.parse(localStorage.getItem('coltan_user') || '{}')
  const topbar = `
    <div class="topbar">
      <div style="display:flex;align-items:center;gap:14px">
        <span id="sidebar-toggle" title="Mostrar/ocultar menú" onclick="toggleSidebar()"><i class="bi bi-list" style="font-size:1.3rem"></i></span>
        <div class="topbar-title">${title}</div>
      </div>
      <div class="topbar-info">
        <span id="nettools-toggle" title="Herramientas de red" onclick="openNettoolsModal()"><i class="bi bi-speedometer2"></i></span>
        <span id="theme-toggle" title="Theme" onclick="toggleTheme()"><i id="theme-icon" class="bi bi-moon-stars"></i></span>
        <span id="alert-bell" title="Alerts" style="position:relative;cursor:pointer;margin-right:18px" onclick="toggleAlerts(event)"><i class="bi bi-bell" style="font-size:1.15rem"></i><span id="alert-badge" style="display:none;position:absolute;top:-7px;right:-9px;background:#dc2626;color:#fff;border-radius:10px;font-size:0.62rem;padding:1px 5px;min-width:16px;text-align:center"></span></span>
        <span class="status-dot online"></span>
        <span id="username">${user.username || 'admin'}</span>
        <span class="ms-3" id="clock"></span>
        <button onclick="logout()" class="ms-3 topbar-btn">
          <i class="bi bi-box-arrow-right"></i> Logout
        </button>
      </div>
    </div>
  `
  document.querySelector('.main-content').insertAdjacentHTML('afterbegin', topbar)
  if (window.coltanSetTheme) coltanSetTheme(document.documentElement.getAttribute('data-theme'))
}
function logout() {
  localStorage.removeItem('coltan_token')
  localStorage.removeItem('coltan_user')
  window.location.href = '/login.html'
}
function startClock() {
  function update() {
    const el = document.getElementById('clock')
    if (el) el.textContent = new Date().toLocaleTimeString()
  }
  setInterval(update, 1000)
  update()
}

// ── Rollback automatico del firewall: aviso con cuenta regresiva ─────────────
// Despues de un cambio de firewall, esta consulta (por una conexion nueva) le demuestra al servidor que el
// administrador sigue teniendo acceso y el cambio se confirma solo. Si no llega, el servidor restaura lo anterior.
;(function () {
  if (!localStorage.getItem('coltan_token')) return
  var box = null, left = 0, waiting = false, tick = null
  function el(t, st, txt) { var e = document.createElement(t); if (st) e.style.cssText = st; if (txt != null) e.textContent = txt; return e }
  function btn(txt, bg, fn) { var b = el('button', 'margin-left:10px;border:0;border-radius:6px;padding:4px 12px;font-size:0.8rem;color:#fff;background:' + bg, txt); b.onclick = fn; return b }
  function api(path, method) {
    return fetch('/api/firewall/rollback' + path, { method: method || 'GET', headers: { 'Authorization': 'Bearer ' + localStorage.getItem('coltan_token'), 'Content-Type': 'application/json' }, body: method === 'POST' ? '{}' : undefined })
  }
  function hide() { if (box) { box.remove(); box = null } if (tick) { clearInterval(tick); tick = null } }
  function show(color) {
    hide()
    box = el('div', 'position:fixed;left:50%;bottom:24px;transform:translateX(-50%);z-index:99999;background:var(--bg-card);border:1px solid ' + color + ';border-radius:10px;padding:12px 18px;color:var(--text-primary);font-size:0.9rem;box-shadow:0 6px 24px rgba(0,0,0,.5);max-width:92vw')
    document.body.appendChild(box)
    return box
  }
  function note(msg, color, secs) { var b = show(color); b.appendChild(el('span', '', msg)); if (secs) setTimeout(function () { if (box === b) hide() }, secs * 1000); else b.appendChild(btn('OK', '#475569', hide)) }
  function countdown() {
    var b = show('#f59e0b'), n = el('b', '', String(left))
    b.appendChild(el('span', '', 'Firewall change applied. Checking that you still have access. Automatic rollback in'))
    b.appendChild(document.createTextNode(' ')); b.appendChild(n); b.appendChild(document.createTextNode(' ')); b.appendChild(el('span', '', 's'))
    b.appendChild(btn('Keep change', '#16a34a', function () { api('/confirm', 'POST').then(poll) }))
    b.appendChild(btn('Revert now', '#dc2626', function () { api('/revert', 'POST').then(poll) }))
    tick = setInterval(function () { left = Math.max(0, left - 1); n.textContent = String(left) }, 1000)
  }
  function poll() {
    api('').then(function (r) { return r.json() }).then(function (d) {
      var seen = parseInt(localStorage.getItem('coltan_rb_seen') || '0', 10)
      if (d.pending) {
        waiting = true
        if (!box || !tick) { left = d.secondsLeft; countdown() } else left = d.secondsLeft
      } else {
        if (box && waiting) hide()
        if (d.lastEvent && d.lastEvent.at > seen) {
          if (d.lastEvent.type === 'rolled_back') {
            localStorage.setItem('coltan_rb_seen', String(d.lastEvent.at))
            note(d.lastEvent.reason === 'manual' ? 'The previous firewall configuration was restored.' : 'The last firewall change cut your access and was reverted automatically.', '#dc2626')
          } else if (waiting) {
            localStorage.setItem('coltan_rb_seen', String(d.lastEvent.at))
            note('Change confirmed. You still have access.', '#16a34a', 4)
          }
        }
        waiting = false
      }
      setTimeout(poll, d.pending ? 3000 : 6000)
    }).catch(function () { setTimeout(poll, 3000) })
  }
  window.addEventListener('load', function () { setTimeout(poll, 800) })
})()

// ── Centro de alertas: campanita + globo flotante ────────────────────────────
;(function () {
  if (!localStorage.getItem('coltan_token')) return
  var data = { unread: 0, items: [] }, pop = null, prevUnread = null
  var SEV = { info: ['bi-info-circle', '#60a5fa'], warning: ['bi-exclamation-triangle', '#f59e0b'], critical: ['bi-shield-exclamation', '#ef4444'] }
  var st = document.createElement('style')
  st.textContent = '@keyframes coltanShake{0%,100%{transform:rotate(0)}20%{transform:rotate(14deg)}40%{transform:rotate(-12deg)}60%{transform:rotate(8deg)}80%{transform:rotate(-6deg)}}.bell-shake i{animation:coltanShake .7s ease 4;transform-origin:50% 0}'
  document.head.appendChild(st)
  function el(t, css, txt) { var e = document.createElement(t); if (css) e.style.cssText = css; if (txt != null) e.textContent = txt; return e }
  function api(path, method, body) {
    return fetch('/api/alerts' + path, { method: method || 'GET', headers: { 'Authorization': 'Bearer ' + localStorage.getItem('coltan_token'), 'Content-Type': 'application/json' }, body: method === 'POST' ? JSON.stringify(body || {}) : undefined }).then(function (r) { return r.json() })
  }
  function fmt(ts) { try { var d = new Date(ts), n = new Date(); return d.toDateString() === n.toDateString() ? d.toLocaleTimeString() : d.toLocaleString() } catch (e) { return '' } }
  function badge() {
    var b = document.getElementById('alert-badge'); if (!b) return
    b.style.display = data.unread ? 'block' : 'none'; b.textContent = data.unread > 99 ? '99+' : String(data.unread)
  }
  function btn(txt, fn) { var b = el('button', 'background:none;border:0;color:#60a5fa;font-size:0.78rem;cursor:pointer;padding:0 0 0 12px', txt); b.onclick = fn; return b }
  function render() {
    if (!pop) return
    pop.textContent = ''
    var head = el('div', 'display:flex;align-items:center;padding:12px 14px;border-bottom:1px solid var(--border)')
    head.appendChild(el('b', 'flex:1', 'Alerts'))
    head.appendChild(btn('Mark all as read', function () { api('/read', 'POST', { ids: 'all' }).then(refresh) }))
    head.appendChild(btn('Clear all', function () { api('/clear', 'POST').then(refresh) }))
    pop.appendChild(head)
    var body = el('div', 'overflow-y:auto;max-height:60vh')
    if (!data.items.length) body.appendChild(el('div', 'padding:28px;text-align:center;color:#64748b;font-size:0.9rem', 'No alerts'))
    data.items.forEach(function (a) {
      var s = SEV[a.sev] || SEV.info
      var row = el('div', 'display:flex;gap:10px;padding:10px 14px;border-bottom:1px solid var(--border);' + (a.read ? 'opacity:.6' : 'background:rgba(96,165,250,.06);border-left:3px solid ' + s[1]))
      var ic = el('i', 'color:' + s[1] + ';font-size:1.1rem;margin-top:2px'); ic.className = 'bi ' + s[0]
      var tx = el('div', 'flex:1;min-width:0')
      var t = el('div', 'font-weight:600;font-size:0.85rem', a.title); if (a.count > 1) t.appendChild(el('span', 'color:var(--text-muted);font-weight:400', '  ×' + a.count))
      tx.appendChild(t); tx.appendChild(el('div', 'font-size:0.8rem;color:var(--text-primary);word-break:break-word', a.text)); tx.appendChild(el('div', 'font-size:0.7rem;color:#64748b;margin-top:2px', fmt(a.ts)))
      row.appendChild(ic); row.appendChild(tx); body.appendChild(row)
    })
    pop.appendChild(body)
    var foot = el('div', 'padding:8px 14px;border-top:1px solid var(--border);text-align:right')
    var cfg = el('a', 'color:#60a5fa;font-size:0.78rem;text-decoration:none', 'Notification settings'); cfg.href = '/pages/settings.html#notifications'
    foot.appendChild(cfg); pop.appendChild(foot)
  }
  function refresh() {
    return api('?limit=30').then(function (d) {
      if (!d || !d.items) return
      var grew = prevUnread !== null && d.unread > prevUnread && d.items.some(function (a) { return !a.read && a.sev === 'critical' })
      prevUnread = d.unread; data = d; badge(); render()
      var bell = document.getElementById('alert-bell'); if (bell && grew) { bell.classList.add('bell-shake'); setTimeout(function () { bell.classList.remove('bell-shake') }, 3200) }
    }).catch(function () {})
  }
  function closePop() {
    if (!pop) return
    pop.remove(); pop = null
    if (data.unread) api('/read', 'POST', { ids: 'all' }).then(refresh)   // al cerrar, lo visto queda como leido
  }
  window.toggleAlerts = function (ev) {
    if (ev) ev.stopPropagation()
    if (pop) { closePop(); return }
    pop = el('div', 'position:fixed;top:56px;right:16px;width:390px;max-width:94vw;z-index:99998;background:var(--bg-card);border:1px solid var(--border);border-radius:12px;color:var(--text-primary);box-shadow:0 10px 36px rgba(15,23,42,.25)')
    pop.onclick = function (e) { e.stopPropagation() }
    document.body.appendChild(pop); render(); refresh()
  }
  document.addEventListener('click', closePop)
  window.addEventListener('load', function () { setTimeout(refresh, 600); setInterval(refresh, 10000) })
})()

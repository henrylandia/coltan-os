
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


function loadSidebar(activePage) {
  const sidebar = `
    <div class="sidebar">
      <div class="sidebar-brand">
        <i class="bi bi-cpu"></i>
        <span>Coltan OS</span>
      </div>
      <nav class="sidebar-nav">
        <a href="/" class="nav-item ${activePage === 'dashboard' ? 'active' : ''}">
          <i class="bi bi-speedometer2"></i> Dashboard
        </a>
        <a href="/pages/networking.html" class="nav-item ${activePage === 'networking' ? 'active' : ''}">
          <i class="bi bi-ethernet"></i> Networking
        </a>
        <a href="/pages/firewall.html" class="nav-item ${activePage === 'firewall' ? 'active' : ''}">
          <i class="bi bi-shield-check"></i> Firewall
        </a>
        <a href="/pages/multiwan.html" class="nav-item ${activePage === 'multiwan' ? 'active' : ''}">
          <i class="bi bi-diagram-2"></i> Multi-WAN
        </a>
        <a href="/pages/sites.html" class="nav-item ${activePage === 'sites' ? 'active' : ''}">
          <i class="bi bi-shield-x"></i> Site Blocking
        </a>
        <a href="/pages/security.html" class="nav-item ${activePage === 'security' ? 'active' : ''}">
          <i class="bi bi-shield-fill"></i> Security
        </a>
        <a href="/pages/qos.html" class="nav-item ${activePage === 'qos' ? 'active' : ''}">
          <i class="bi bi-speedometer"></i> QoS
        </a>
        <div class="nav-group">
          <div class="nav-group-title"><i class="bi bi-lock"></i> VPN</div>
          <a href="/pages/wireguard.html" class="nav-item nav-sub ${activePage === 'wireguard' ? 'active' : ''}">
            <i class="bi bi-shield-lock"></i> WireGuard
          </a>
          <a href="/pages/openvpn.html" class="nav-item nav-sub ${activePage === 'openvpn' ? 'active' : ''}">
            <i class="bi bi-lock-fill"></i> OpenVPN
          </a>
        </div>
        <a href="/pages/backup.html" class="nav-item ${activePage === 'backup' ? 'active' : ''}">
          <i class="bi bi-cloud-arrow-up"></i> Backup
        </a>
        <a href="/pages/reports.html" class="nav-item ${activePage === 'reports' ? 'active' : ''}">
          <i class="bi bi-file-bar-graph"></i> Reportes
        </a>
        <a href="/pages/settings.html" class="nav-item ${activePage === 'settings' ? 'active' : ''}">
          <i class="bi bi-gear"></i> Settings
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
      <div class="topbar-title">${title}</div>
      <div class="topbar-info">
        <span class="status-dot online"></span>
        <span id="username">${user.username || 'admin'}</span>
        <span class="ms-3" id="clock"></span>
        <button onclick="logout()" class="ms-3 btn btn-sm" style="background:#2d3148;color:#e2e8f0;border:none;border-radius:6px;padding:4px 12px;font-size:0.8rem;">
          <i class="bi bi-box-arrow-right"></i> Logout
        </button>
      </div>
    </div>
  `
  document.querySelector('.main-content').insertAdjacentHTML('afterbegin', topbar)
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
    box = el('div', 'position:fixed;left:50%;bottom:24px;transform:translateX(-50%);z-index:99999;background:#1a1d2e;border:1px solid ' + color + ';border-radius:10px;padding:12px 18px;color:#e2e8f0;font-size:0.9rem;box-shadow:0 6px 24px rgba(0,0,0,.5);max-width:92vw')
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

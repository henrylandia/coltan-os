(function () {
  'use strict'
  var API = '/api/multiwan'
  var card = null
  var tick = 0

  function authHeaders(hasBody) {
    var H = (typeof h !== 'undefined') ? h : null
    var base = H ? (typeof H.headers === 'function' ? H.headers() : H.headers) : null
    var o = {}
    if (base) for (var k in base) o[k] = base[k]
    if (hasBody) o['Content-Type'] = 'application/json'; else delete o['Content-Type']
    return o
  }
  function api(method, path, body) {
    return fetch(API + path, { method: method, headers: authHeaders(!!body), body: body ? JSON.stringify(body) : undefined })
      .then(function (r) { return r.json().catch(function () { return {} }) })
      .catch(function () { return { success: false, error: 'Sin conexión con el panel' } })
  }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] }) }
  function $(s) { return card.querySelector(s) }
  function wanLabel(w) { return w.iface + (w.vlanTag ? ' · VLAN ' + w.vlanTag : '') }
  function opts(wans, sel) {
    return wans.map(function (w) { return '<option value="' + esc(w.iface) + '"' + (w.iface === sel ? ' selected' : '') + '>' + esc(wanLabel(w)) + '</option>' }).join('')
  }
  function msg(t, err) {
    var m = $('#pin-msg'); if (!m) return
    m.className = 'small mb-2 ' + (err ? 'text-danger' : 'text-success')
    m.textContent = t
    setTimeout(function () { if (m.textContent === t) m.textContent = '' }, 5000)
  }

  var HTML = '' +
    '<div>' +
    '<style>#pinned-card table,#pinned-card th,#pinned-card td{background:transparent !important;color:var(--text-primary) !important;border-color:var(--border) !important;--bs-table-bg:transparent;--bs-table-color:var(--text-primary);--bs-table-striped-bg:transparent;--bs-table-hover-bg:transparent}#pinned-card th{color:var(--text-muted) !important;font-size:0.76rem;font-weight:600;text-transform:uppercase}#pinned-card .text-muted{color:var(--text-muted) !important}#pinned-card code{color:var(--text-primary)}</style>' +
    '<div style="font-size:0.95rem;font-weight:700;color:var(--text-primary);margin-bottom:6px"><i class="bi bi-pin-angle me-2"></i>Sitios fijos por WAN</div>' +
    '<div class="text-muted small mb-3">Los destinos de esta lista salen siempre por la WAN elegida. Si esa WAN cae, pasan solos a la otra y vuelven cuando se recupera. Acepta dominio, IP o rango (CIDR). En sitios con muchas IP (CDN) conviene agregar también sus rangos.</div>' +
    '<div class="row g-2 mb-2">' +
    '<div class="col-md-6"><input id="pin-target" class="form-control form-control-sm" placeholder="ej: netflix.com  ·  8.8.8.0/24  ·  1.2.3.4"></div>' +
    '<div class="col-md-3"><select id="pin-wan" class="form-select form-select-sm"></select></div>' +
    '<div class="col-md-3"><button id="pin-add" class="btn btn-sm btn-primary w-100">Agregar</button></div>' +
    '</div>' +
    '<div id="pin-msg" class="small mb-2"></div>' +
    '<div class="table-responsive"><table class="table table-sm align-middle mb-0"><thead><tr>' +
    '<th>Destino</th><th>WAN principal</th><th>Saliendo por</th><th>IPs</th><th>Activo</th><th></th>' +
    '</tr></thead><tbody id="pin-body"></tbody></table></div>' +
    '</div>'

  function render(d) {
    var wans = d.wans || [], list = d.pinned || []
    var ws = $('#pin-wan'), cur = ws.value
    ws.innerHTML = opts(wans, cur)
    if (!list.length) { $('#pin-body').innerHTML = '<tr><td colspan="6" class="text-muted small">Todavía no hay sitios fijos.</td></tr>'; return }
    $('#pin-body').innerHTML = list.map(function (p) {
      var ow = wans.slice()
      if (!ow.some(function (w) { return w.iface === p.wan })) ow.unshift({ iface: p.wan })
      var using
      if (!p.enabled) using = '<span class="text-muted">—</span>'
      else if (!p.using) using = '<span class="badge bg-secondary">ruta normal</span>'
      else if (p.using === p.wan) using = '<span class="badge bg-success">' + esc(p.using) + '</span>'
      else using = '<span class="badge bg-warning text-dark">' + esc(p.using) + ' (respaldo)</span>'
      return '<tr>' +
        '<td><code>' + esc(p.target) + '</code></td>' +
        '<td><select class="form-select form-select-sm pin-sel" data-id="' + esc(p.id) + '" style="min-width:130px">' + opts(ow, p.wan) + '</select></td>' +
        '<td>' + using + '</td>' +
        '<td>' + esc(p.ips) + '</td>' +
        '<td><div class="form-check form-switch"><input class="form-check-input pin-tg" type="checkbox" data-id="' + esc(p.id) + '"' + (p.enabled ? ' checked' : '') + '></div></td>' +
        '<td class="text-end"><button class="btn btn-sm btn-outline-danger pin-del" data-id="' + esc(p.id) + '">Quitar</button></td>' +
        '</tr>'
    }).join('')
  }

  function load() {
    if (!card) return
    api('GET', '/pinned').then(function (d) { if (d && d.pinned) render(d) })
  }

  function add() {
    var t = $('#pin-target').value.trim(), w = $('#pin-wan').value
    if (!t) return msg('Escriba un destino', true)
    if (!w) return msg('Elija una WAN', true)
    $('#pin-add').disabled = true
    api('POST', '/pinned', { target: t, wan: w }).then(function (r) {
      $('#pin-add').disabled = false
      if (r && r.success) { $('#pin-target').value = ''; msg('Agregado', false); load() }
      else msg((r && (r.error || r.message)) || 'Error', true)
    })
  }

  function mount() {
    if (document.getElementById('pinned-card')) { card = document.getElementById('pinned-card'); return }
    var anchor = document.getElementById('ping-tool')
    if (!anchor) { card = null; return }
    card = document.createElement('div')
    card.className = 'mt-4 p-3'
    card.style.cssText = 'background:var(--bg-card);border:1px solid var(--border);border-radius:12px'
    card.id = 'pinned-card'
    card.innerHTML = HTML
    anchor.parentNode.insertBefore(card, anchor.nextSibling)
    $('#pin-add').addEventListener('click', add)
    $('#pin-target').addEventListener('keydown', function (e) { if (e.key === 'Enter') add() })
    card.addEventListener('change', function (e) {
      var t = e.target, id = t.getAttribute && t.getAttribute('data-id')
      if (!id) return
      if (t.classList.contains('pin-sel')) api('POST', '/pinned/' + id, { wan: t.value }).then(load)
      if (t.classList.contains('pin-tg')) api('POST', '/pinned/' + id, { enabled: t.checked }).then(load)
    })
    card.addEventListener('click', function (e) {
      var t = e.target
      if (t.classList && t.classList.contains('pin-del')) api('DELETE', '/pinned/' + t.getAttribute('data-id')).then(load)
    })
    load()
  }

  if (window.__pinnedTimer) clearInterval(window.__pinnedTimer)
  window.__pinnedTimer = setInterval(function () {
    mount()
    tick++
    if (card && document.body.contains(card) && tick % 5 === 0) {
      var a = document.activeElement
      if (!(a && card.contains(a))) load()
    }
  }, 3000)
  mount()
})()

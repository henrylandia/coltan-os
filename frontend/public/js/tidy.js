// Ordena las pantallas largas: dentro de un contenedor marcado con data-subtabs, cada tarjeta (o grupo de tarjetas
// con el mismo data-sub) pasa a ser una pestaña tipo "pastilla". Solo se ve una a la vez, con una transición suave.
(function () {
  var CSS = '.sub-pills{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 16px}' +
    '.sub-pill{display:inline-flex;align-items:center;gap:7px;padding:7px 14px;border-radius:999px;border:1px solid var(--border);background:var(--bg-card);color:var(--text-muted);font-size:.84rem;font-weight:500;cursor:pointer;transition:all .18s ease;max-width:280px;white-space:nowrap}' +
    '.sub-pill span{overflow:hidden;text-overflow:ellipsis}' +
    '.sub-pill:hover{color:var(--text-primary);border-color:var(--accent);transform:translateY(-1px)}' +
    '.sub-pill.active{background:var(--accent);border-color:var(--accent);color:#fff;box-shadow:0 2px 10px rgba(79,142,247,.30)}' +
    '.sub-hidden{display:none!important}' +
    '.sub-in{animation:subIn .24s ease both}' +
    '@keyframes subIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}' +
    '@media (prefers-reduced-motion:reduce){.sub-in{animation:none}.sub-pill{transition:none}}'
  function style() { var s = document.createElement('style'); s.textContent = CSS; document.head.appendChild(s) }
  function iconOf(h) { if (!h) return ''; var i = h.querySelector('i.bi'); if (!i) return ''; var c = [].slice.call(i.classList).filter(function (x) { return /^bi-/.test(x) })[0]; return c || '' }
  function build(box, idx) {
    var kids = [].slice.call(box.children).filter(function (c) { return c.matches('.settings-card,.acc-card') && c.style.display !== 'none' })
    var groups = [], map = {}
    kids.forEach(function (c) {
      var h = c.querySelector('h6,h5,.section-title')
      var label = c.getAttribute('data-sub') || (h ? h.textContent.replace(/\s+/g, ' ').trim() : '')
      if (!label) return
      var g = map[label]
      if (!g) { g = map[label] = { label: label, icon: c.getAttribute('data-icon') || iconOf(h), cards: [] }; groups.push(g) }
      else if (!g.icon) g.icon = c.getAttribute('data-icon') || iconOf(h)
      g.cards.push(c)
    })
    if (groups.length < 2) return
    var key = 'tidy:' + location.pathname + ':' + (box.id || idx)
    var cur = 0
    try { var sv = sessionStorage.getItem(key); if (sv !== null && groups[+sv]) cur = +sv } catch (e) {}
    var bar = document.createElement('div'); bar.className = 'sub-pills'
    function show(n, anim) {
      cur = n
      groups.forEach(function (g, i) {
        g.btn.classList.toggle('active', i === n)
        g.cards.forEach(function (c) { c.classList.toggle('sub-hidden', i !== n); if (i === n && anim) { c.classList.remove('sub-in'); void c.offsetWidth; c.classList.add('sub-in') } })
      })
      try { sessionStorage.setItem(key, String(n)) } catch (e) {}
    }
    groups.forEach(function (g, i) {
      var b = document.createElement('button'); b.type = 'button'; b.className = 'sub-pill'
      if (g.icon) { var ic = document.createElement('i'); ic.className = 'bi ' + g.icon; b.appendChild(ic) }
      var sp = document.createElement('span'); sp.textContent = g.label; b.appendChild(sp)
      b.onclick = function () { show(i, true) }
      g.btn = b; bar.appendChild(b)
    })
    box.insertBefore(bar, kids[0])
    show(cur, false)
  }
  function init() { style(); [].slice.call(document.querySelectorAll('[data-subtabs]')).forEach(build) }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init()
})()

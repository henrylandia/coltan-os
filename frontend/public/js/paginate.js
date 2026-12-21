// Paginación automática: cualquier lista (tabla, filas, tarjetas) con más de 50 elementos
// se muestra de a 50 por página con su navegador. No requiere cambios en cada pantalla.
;(function () {
  'use strict'
  var PAGE = 50
  var SKIP = /^(SELECT|DATALIST|OPTGROUP|OPTION|PRE|CODE|SVG|CANVAS|TEXTAREA|SCRIPT|STYLE|BODY|HTML|HEAD|TR|THEAD|TFOOT|COLGROUP|TABLE)$/
  var pending = new Set(), timer = null

  function eligible(e) {
    return e && e.nodeType === 1 && !SKIP.test(e.tagName) && !e.hasAttribute('data-no-paginate') &&
      !(e.classList && e.classList.contains('pg-bar')) && !(e.closest && e.closest('[data-no-paginate]'))
  }
  function units(e) {
    var out = []
    for (var i = 0; i < e.children.length; i++) {
      var c = e.children[i]
      if (c.classList.contains('pg-bar')) continue
      if (c.style && c.style.display === 'none') continue          // lo oculta un filtro de la pantalla
      if (c.hidden) continue
      if (c.classList.contains('bar-fill') && out.length) { out[out.length - 1].push(c); continue }
      out.push([c])
    }
    return out
  }
  function t(s) { return s }
  function mk(tag, cls, txt) { var x = document.createElement(tag); if (cls) x.className = cls; if (txt != null) x.textContent = txt; return x }

  function bar(e, st, pages, total) {
    var anchor = e.tagName === 'TBODY' ? (e.closest('table') || e) : e
    var b = st.bar
    if (!b || b.previousElementSibling !== anchor) {
      if (b && b.parentNode) b.parentNode.removeChild(b)
      b = st.bar = mk('div', 'pg-bar')
      anchor.parentNode.insertBefore(b, anchor.nextSibling)
    }
    b.textContent = ''
    function btn(label, title, target, off) {
      var x = mk('button', 'pg-btn', label); x.type = 'button'; x.title = title; x.disabled = off
      x.onclick = function (ev) { ev.preventDefault(); st.page = target; apply(e) }
      return x
    }
    b.appendChild(btn('«', 'Primera página', 0, st.page === 0))
    b.appendChild(btn('‹', 'Anterior', st.page - 1, st.page === 0))
    var info = mk('span', 'pg-info')
    info.appendChild(mk('span', '', 'Página')); info.appendChild(document.createTextNode(' '))
    info.appendChild(mk('b', '', String(st.page + 1))); info.appendChild(document.createTextNode(' '))
    info.appendChild(mk('span', '', 'de')); info.appendChild(document.createTextNode(' '))
    info.appendChild(mk('b', '', String(pages))); info.appendChild(document.createTextNode(' · '))
    info.appendChild(mk('b', '', String(total))); info.appendChild(document.createTextNode(' '))
    info.appendChild(mk('span', '', 'resultados'))
    b.appendChild(info)
    b.appendChild(btn('›', 'Siguiente', st.page + 1, st.page >= pages - 1))
    b.appendChild(btn('»', 'Última página', pages - 1, st.page >= pages - 1))
  }

  function apply(e) {
    var st = e.__pg || (e.__pg = { page: 0, bar: null })
    var i, j
    for (i = 0; i < e.children.length; i++) e.children[i].classList.remove('pg-hide')
    var u = units(e)
    if (u.length <= PAGE) {
      if (st.bar && st.bar.parentNode) st.bar.parentNode.removeChild(st.bar)
      st.bar = null; st.page = 0
      return
    }
    var pages = Math.ceil(u.length / PAGE)
    if (st.page >= pages) st.page = pages - 1
    if (st.page < 0) st.page = 0
    for (i = 0; i < u.length; i++) {
      if (Math.floor(i / PAGE) === st.page) continue
      for (j = 0; j < u[i].length; j++) u[i][j].classList.add('pg-hide')
    }
    bar(e, st, pages, u.length)
  }

  function consider(e) { if (eligible(e) && (e.__pg || e.childElementCount > PAGE)) pending.add(e) }
  function scan(root) {
    if (!root || root.nodeType !== 1) return
    consider(root)
    if (root.classList.contains('pg-bar')) return
    var all = root.getElementsByTagName('*')
    for (var i = 0; i < all.length; i++) if (all[i].childElementCount > PAGE) consider(all[i])
  }
  function flush() {
    timer = null
    var list = Array.from(pending); pending.clear()
    list.forEach(function (e) { if (e.isConnected || e.__pg) { try { apply(e) } catch (x) {} } })
  }
  function schedule() { if (!timer) timer = setTimeout(flush, 40) }

  var mo = new MutationObserver(function (recs) {
    for (var i = 0; i < recs.length; i++) {
      var r = recs[i]
      if (r.type === 'childList') {
        if (r.target.classList && r.target.classList.contains('pg-bar')) continue
        consider(r.target)
        for (var j = 0; j < r.addedNodes.length; j++) {
          var n = r.addedNodes[j]
          if (n.nodeType === 1 && !(n.classList && n.classList.contains('pg-bar'))) scan(n)
        }
      } else if (r.target.parentElement) consider(r.target.parentElement)
    }
    if (pending.size) schedule()
  })
  mo.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['style', 'hidden'] })
  document.addEventListener('DOMContentLoaded', function () { scan(document.body); schedule() })
})()

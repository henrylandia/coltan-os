/* Coltan OS - motor de idiomas (en, es, pt, de, fr). Traduce el DOM en vivo. */
(function () {
  'use strict'
  var LANGS = { en: 'English', es: 'Español', pt: 'Português (Brasil)', de: 'Deutsch', fr: 'Français' }
  var lang = null
  try { lang = localStorage.getItem('coltan_lang') } catch (e) {}
  if (!LANGS[lang]) {
    try {
      var x = new XMLHttpRequest(); x.open('GET', '/api/language', false); x.send()
      if (x.status === 200) lang = JSON.parse(x.responseText).lang
    } catch (e) {}
  }
  if (!LANGS[lang]) lang = 'es'
  try { localStorage.setItem('coltan_lang', lang) } catch (e) {}
  document.documentElement.setAttribute('lang', lang)

  window.ColtanI18n = {
    langs: LANGS, lang: lang,
    set: function (l, cb) {
      try { localStorage.setItem('coltan_lang', l) } catch (e) {}
      var t = ''; try { t = localStorage.getItem('coltan_token') || '' } catch (e) {}
      fetch('/api/language', { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + t }, body: JSON.stringify({ lang: l }) })
        .then(function (r) { return r.json() }).then(function (j) { if (cb) cb(j); location.reload() })
        .catch(function () { location.reload() })
    }
  }

  // Si otro navegador cambio el idioma en el servidor, sincronizar
  try {
    fetch('/api/language').then(function (r) { return r.json() }).then(function (j) {
      if (j && LANGS[j.lang] && j.lang !== lang) { try { localStorage.setItem('coltan_lang', j.lang) } catch (e) {} location.reload() }
    }).catch(function () {})
  } catch (e) {}

  // Cargar diccionario (sincrono, antes de pintar)
  var d = null
  try {
    var q = new XMLHttpRequest(); q.open('GET', '/js/i18n/' + lang + '.js', false); q.send()
    if (q.status === 200) { (0, eval)(q.responseText); d = window.__I18N_DICT }
  } catch (e) {}
  if (!d) return
  var X = d.x || {}, F = d.f || {}
  var pats = [], frags = []
  Object.keys(X).forEach(function (k) {
    if (/\{\d+\}/.test(k)) {
      var re = '^' + k.replace(/[.*+?^$()|[\]\\]/g, '\\$&').replace(/\{(\d+)\}/g, '(.+?)') + '$'
      pats.push({ re: new RegExp(re), t: X[k], n: k.length })
    }
  })
  pats.sort(function (a, b) { return b.n - a.n })
  Object.keys(F).forEach(function (k) { frags.push([k, F[k]]) })
  frags.sort(function (a, b) { return b[0].length - a[0].length })

  var cache = {}
  function tr(s) {
    var m = s.match(/^(\s*)([\s\S]*?)(\s*)$/)
    var core = m[2].replace(/ /g, ' ').replace(/\s+/g, ' ')
    if (!core) return s
    var r = cache[core]
    if (r === undefined) {
      r = X[core]
      if (r === undefined) {
        for (var i = 0; i < pats.length; i++) {
          var mm = core.match(pats[i].re)
          if (mm) { r = pats[i].t.replace(/\{(\d+)\}/g, function (_, n) { var v = mm[+n + 1]; return v === undefined ? '' : (X[v] !== undefined ? X[v] : v) }); break }
        }
      }
      if (r === undefined) {
        var out = core, ch = false
        for (var j = 0; j < frags.length; j++) {
          if (out.indexOf(frags[j][0]) !== -1) { out = out.split(frags[j][0]).join(frags[j][1]); ch = true }
        }
        r = ch ? out : null
      }
      if (core.length < 400) cache[core] = r
    }
    return r === null ? s : m[1] + r + m[3]
  }
  window.coltanT = function (s) { return typeof s === 'string' ? tr(s) : s }

  var SKIP = { SCRIPT: 1, STYLE: 1, TEXTAREA: 1, PRE: 1, CODE: 1, KBD: 1, SAMP: 1, NOSCRIPT: 1 }
  var ATTRS = ['placeholder', 'title', 'aria-label', 'alt', 'data-bs-original-title']
  var seen = new WeakMap()
  function doText(n) {
    var p = n.parentNode
    if (!p || SKIP[p.nodeName]) return
    var v = n.nodeValue
    var rec = seen.get(n)
    if (rec && rec === v) return
    var o = tr(v)
    if (o !== v) { n.nodeValue = o }
    seen.set(n, n.nodeValue)
  }
  var aseen = new WeakMap()
  function doEl(e) {
    if (e.nodeType !== 1 || SKIP[e.nodeName]) return
    for (var i = 0; i < ATTRS.length; i++) {
      var a = ATTRS[i], v = e.getAttribute(a)
      if (v) {
        var key = a + '|' + v
        if (aseen.get(e) === key) continue
        var o = tr(v)
        if (o !== v) e.setAttribute(a, o)
        aseen.set(e, a + '|' + e.getAttribute(a))
      }
    }
    if (e.nodeName === 'INPUT' && (e.type === 'button' || e.type === 'submit') && e.value) { var ov = tr(e.value); if (ov !== e.value) e.value = ov }
  }
  function walk(root) {
    if (root.nodeType === 3) return doText(root)
    if (root.nodeType !== 1 || SKIP[root.nodeName]) return
    doEl(root)
    var w = document.createTreeWalker(root, 5, { acceptNode: function (n) { return n.nodeType === 1 && SKIP[n.nodeName] ? 2 : 1 } })
    var n
    while ((n = w.nextNode())) { n.nodeType === 3 ? doText(n) : doEl(n) }
  }
  function run() { walk(document.documentElement); document.title = tr(document.title) }
  var busy = false
  var mo = new MutationObserver(function (list) {
    if (busy) return
    busy = true
    try {
      for (var i = 0; i < list.length; i++) {
        var r = list[i]
        if (r.type === 'characterData') doText(r.target)
        else if (r.type === 'attributes') doEl(r.target)
        else for (var j = 0; j < r.addedNodes.length; j++) walk(r.addedNodes[j])
      }
    } finally { busy = false }
    var t = document.title, o = tr(t); if (o !== t) document.title = o
  })
  function start() {
    run()
    mo.observe(document.documentElement, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS })
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start()

  // alert / confirm / prompt
  ;['alert', 'confirm', 'prompt'].forEach(function (f) {
    var orig = window[f]
    window[f] = function (m, def) { return orig.call(window, typeof m === 'string' ? tr(m) : m, def) }
  })
})()

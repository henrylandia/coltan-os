// Tema claro/oscuro. Se carga en <head> para evitar el parpadeo. Por defecto: claro.
;(function () {
  var t = 'light'
  try { t = localStorage.getItem('coltan_theme') === 'dark' ? 'dark' : 'light' } catch (e) {}
  var d = document.documentElement
  d.setAttribute('data-theme', t); d.setAttribute('data-bs-theme', t)
  window.coltanSetTheme = function (n) {
    n = n === 'dark' ? 'dark' : 'light'
    try { localStorage.setItem('coltan_theme', n) } catch (e) {}
    d.setAttribute('data-theme', n); d.setAttribute('data-bs-theme', n)
    var i = document.getElementById('theme-icon')
    if (i) i.className = 'bi ' + (n === 'dark' ? 'bi-sun' : 'bi-moon-stars')
  }
  window.toggleTheme = function () { window.coltanSetTheme(d.getAttribute('data-theme') === 'dark' ? 'light' : 'dark') }
})()

/* Coltan OS - consola retro (ventana flotante, fosforo verde) */
(function () {
  if (window.openRetroConsole) return

  var CSS = [
    '.rc-ov{position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,.72);z-index:99999;display:flex;align-items:center;justify-content:center}',
    '.rc-win{position:relative;width:min(900px,94vw);height:min(560px,82vh);background:#010a01;border:2px solid #2eff2e;',
    'box-shadow:0 0 34px rgba(46,255,46,.38),inset 0 0 46px rgba(0,70,0,.65);display:flex;flex-direction:column;overflow:hidden;',
    "font-family:'Courier New','Lucida Console',monospace;color:#33ff33;text-shadow:0 0 6px rgba(51,255,51,.75);animation:rcflick 5s infinite}",
    '.rc-win:after{content:"";position:absolute;top:0;left:0;right:0;bottom:0;pointer-events:none;',
    'background:repeating-linear-gradient(to bottom,rgba(0,0,0,0) 0,rgba(0,0,0,0) 2px,rgba(0,0,0,.2) 3px)}',
    '@keyframes rcflick{0%,100%{opacity:1}48%{opacity:1}50%{opacity:.955}52%{opacity:1}}',
    '.rc-bar{background:#2eff2e;color:#001a00;text-shadow:none;padding:3px 10px;font-weight:bold;display:flex;justify-content:space-between;letter-spacing:2px;font-size:13px}',
    '.rc-bar button{background:none;border:none;color:#001a00;font:inherit;cursor:pointer;padding:0 4px}',
    '.rc-body{flex:1;overflow-y:auto;padding:10px 14px 14px;font-size:15px;line-height:1.35;white-space:pre-wrap;word-break:break-all;cursor:text}',
    '.rc-body::-webkit-scrollbar{width:10px}.rc-body::-webkit-scrollbar-track{background:#021402}.rc-body::-webkit-scrollbar-thumb{background:#1c9c1c}',
    '.rc-line{display:flex;align-items:baseline}',
    '.rc-prompt{white-space:pre;flex:none}',
    '.rc-in{flex:1;min-width:0;background:transparent;border:none;outline:none;color:#33ff33;font:inherit;text-shadow:inherit;caret-color:#33ff33;padding:0}',
    '.rc-dim{opacity:.7}'
  ].join('\n')

  var BANNER = [
    '+------------------------------------------------+',
    '|    C O L T A N   O S    T E R M I N A L        |',
    '|    ROOT SHELL  -  EVERY COMMAND IS LOGGED      |',
    '|    ESC = CLOSE    CTRL+L = CLEAR    UP/DOWN    |',
    '+------------------------------------------------+',
    ''
  ].join('\n')

  var ov = null, body = null, line = null, input = null, promptEl = null, bar = null
  var cwd = '/root', hist = [], hidx = 0, busy = false

  function mk(tag, cls) { var e = document.createElement(tag); if (cls) e.className = cls; return e }

  function headers() {
    var base = {}
    try { if (typeof h !== 'undefined' && h && h.headers) base = h.headers } catch (e) {}
    var out = {}
    for (var k in base) out[k] = base[k]
    out['Content-Type'] = 'application/json'
    return out
  }

  function print(text, cls) {
    var d = mk('div', cls)
    d.textContent = text
    body.insertBefore(d, line)
    body.scrollTop = body.scrollHeight
  }

  function setPrompt() { promptEl.textContent = 'root@coltan:' + cwd + '# ' }

  function focusInput() { if (input && !input.disabled) input.focus() }

  function close() {
    if (!ov) return
    document.removeEventListener('keydown', onDocKey, true)
    ov.style.display = 'none'
  }

  function onDocKey(e) {
    if (!ov || ov.style.display === 'none') return
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close() }
  }

  async function run(cmd) {
    print(promptEl.textContent + cmd)
    var c = cmd.trim()
    if (!c) return
    if (c === 'clear' || c === 'cls') { while (body.firstChild !== line) body.removeChild(body.firstChild); return }
    if (c === 'exit' || c === 'quit') { close(); return }
    busy = true
    input.disabled = true
    promptEl.style.visibility = 'hidden'
    try {
      var res = await fetch('/api/system/console', {
        method: 'POST', headers: headers(), body: JSON.stringify({ cmd: cmd, cwd: cwd })
      })
      var d = await res.json()
      if (res.status === 401) print('ERROR: SESION NO VALIDA - VOLVE A INGRESAR AL PANEL')
      else if (d.error) print('ERROR: ' + d.error)
      else {
        if (d.output && d.output.trim() !== '') print(d.output.replace(/\n+$/, ''))
        if (d.cwd) cwd = d.cwd
        if (d.timedOut) print('[TIEMPO MAXIMO EXCEDIDO: 30 s]', 'rc-dim')
      }
    } catch (err) {
      print('ERROR DE CONEXION')
    }
    busy = false
    input.disabled = false
    promptEl.style.visibility = 'visible'
    setPrompt()
    focusInput()
    body.scrollTop = body.scrollHeight
  }

  function onKey(e) {
    if (busy) return
    if (e.key === 'Enter') {
      e.preventDefault()
      var cmd = input.value
      input.value = ''
      if (cmd.trim()) { hist.push(cmd); hidx = hist.length }
      run(cmd)
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      if (hist.length) { hidx = Math.max(0, hidx - 1); input.value = hist[hidx] || '' }
    } else if (e.key === 'ArrowDown') {
      e.preventDefault()
      if (hist.length) { hidx = Math.min(hist.length, hidx + 1); input.value = hist[hidx] || '' }
    } else if (e.ctrlKey && (e.key === 'l' || e.key === 'L')) {
      e.preventDefault()
      while (body.firstChild !== line) body.removeChild(body.firstChild)
    } else if (e.ctrlKey && (e.key === 'c' || e.key === 'C')) {
      e.preventDefault()
      print(promptEl.textContent + input.value + '^C')
      input.value = ''
    }
  }

  function build() {
    var st = mk('style'); st.textContent = CSS; document.head.appendChild(st)
    ov = mk('div', 'rc-ov')
    var win = mk('div', 'rc-win')
    bar = mk('div', 'rc-bar')
    var t = mk('span'); t.textContent = 'COLTAN OS TERMINAL'
    var x = mk('button'); x.textContent = '[ X ]'; x.title = 'Cerrar (Esc)'
    x.onclick = close
    bar.appendChild(t); bar.appendChild(x)
    body = mk('div', 'rc-body')
    line = mk('div', 'rc-line')
    promptEl = mk('span', 'rc-prompt')
    input = mk('input', 'rc-in')
    input.type = 'text'; input.autocomplete = 'off'; input.spellcheck = false
    input.setAttribute('autocapitalize', 'off'); input.setAttribute('autocorrect', 'off')
    input.addEventListener('keydown', onKey)
    line.appendChild(promptEl); line.appendChild(input)
    body.appendChild(line)
    body.addEventListener('click', function () { if (!window.getSelection().toString()) focusInput() })
    win.appendChild(bar); win.appendChild(body)
    ov.appendChild(win)
    document.body.appendChild(ov)
    print(BANNER)
    setPrompt()
  }

  window.openRetroConsole = function () {
    if (!ov) build()
    ov.style.display = 'flex'
    document.addEventListener('keydown', onDocKey, true)
    setPrompt()
    setTimeout(focusInput, 30)
  }
})()

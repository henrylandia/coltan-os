// Herramientas de red (test de velocidad + verificar puerto), accesibles desde el icono del header
// (al lado del tema claro/oscuro) en cualquier pagina del panel. Antes vivian solo en el Dashboard
// como una tarjeta mas; ahora son una ventana aparte disponible desde todos lados.
;(function () {
  function token() { return localStorage.getItem('coltan_token') }
  if (!token()) return   // pagina de login, etc: no hay sesion, no inyectamos nada

  function authHeaders() { return { 'Authorization': 'Bearer ' + token() } }

  // ── estilos (inyectados una sola vez; si la pagina ya definia estas clases, las reglas son
  // identicas asi que no genera conflicto, solo se repiten) ──────────────────────────────────
  var style = document.createElement('style')
  style.textContent = `
    #nettools-toggle, #sidebar-toggle { cursor: pointer; display: flex; align-items: center; }
    .btn-speedtest {
      background: rgba(79,142,247,0.15); border: 1px solid rgba(79,142,247,0.3);
      color: var(--accent); padding: 10px 20px; border-radius: 10px;
      font-size: 0.82rem; font-weight: 600; cursor: pointer; white-space: nowrap;
    }
    .btn-speedtest:hover { background: rgba(79,142,247,0.25); }
    .btn-speedtest:disabled { opacity: 0.5; cursor: default; }
    .float-modal {
      display: none; position: fixed; top: 0; left: 0; right: 0; bottom: 0;
      background: rgba(0,0,0,0.6); z-index: 9999; align-items: center; justify-content: center;
    }
    .float-modal.open { display: flex; }
    .float-modal-inner {
      background: var(--bg-card); border: 1px solid var(--border); border-radius: 16px;
      padding: 24px; min-width: 480px; max-width: 90vw; max-height: 80vh; overflow-y: auto;
    }
    .float-modal-title {
      font-size: 1rem; font-weight: 700; color: var(--text-primary);
      margin-bottom: 16px; display: flex; align-items: center; justify-content: space-between;
    }
    .float-modal-close { cursor: pointer; color: var(--text-muted); font-size: 1.2rem; }
    .float-modal-close:hover { color: var(--text-primary); }
    .geo-row {
      display: flex; align-items: center; justify-content: space-between;
      padding: 6px 0; border-bottom: 1px solid var(--border); font-size: 0.82rem;
    }
    .geo-row:last-child { border-bottom: none; }
    .nettools-tabs { display: flex; gap: 8px; margin-bottom: 16px }
    .nettools-tab {
      flex: 1; background: var(--bg-dark); border: 1px solid var(--border); color: var(--text-muted);
      padding: 8px 14px; border-radius: 8px; font-size: 0.82rem; font-weight: 600; cursor: pointer;
    }
    .nettools-tab.active { background: rgba(79,142,247,0.15); border-color: rgba(79,142,247,0.3); color: var(--accent) }
  `
  document.head.appendChild(style)

  // ── HTML del modal (una sola ventana con 2 pestañas) ───────────────────────────────────────
  var modalHtml = `
  <div class="float-modal" id="nettools-modal">
    <div class="float-modal-inner" style="min-width:420px;width:460px">
      <div class="float-modal-title">
        <span><i class="bi bi-speedometer2 me-2"></i>Herramientas de red</span>
        <span class="float-modal-close" onclick="closeNettoolsModal()">✕</span>
      </div>
      <div class="nettools-tabs">
        <button class="nettools-tab active" id="nt-tab-speed" onclick="ntSwitch('speed')">Test de velocidad</button>
        <button class="nettools-tab" id="nt-tab-port" onclick="ntSwitch('port')">Test de puertos</button>
      </div>

      <div id="nt-pane-speed" style="text-align:center">
        <div style="font-size:0.78rem;color:var(--text-muted)">IP Pública</div>
        <div id="speed-ip" style="font-family:monospace;font-weight:600;color:var(--text-primary);margin-bottom:6px">—</div>
        <svg id="speed-gauge" viewBox="0 0 300 250" style="width:100%;max-width:340px">
          <path id="g-bg" fill="none" stroke="var(--border)" stroke-width="16" stroke-linecap="round"/>
          <path id="g-val" fill="none" stroke="#22c55e" stroke-width="16" stroke-linecap="round" style="transition:stroke .3s"/>
          <g id="g-ticks"></g>
          <g id="g-needle" style="transition:transform .25s ease-out;transform-origin:150px 150px">
            <line x1="150" y1="150" x2="150" y2="62" stroke="var(--text-primary)" stroke-width="3" stroke-linecap="round"/>
          </g>
          <circle cx="150" cy="150" r="8" fill="var(--text-primary)"/>
          <text id="g-num" x="150" y="212" text-anchor="middle" font-size="30" font-weight="700" fill="var(--text-primary)">0</text>
        </svg>
        <div style="font-size:0.8rem;color:var(--text-muted);margin-top:-8px">Mbps</div>
        <div id="speed-phase" style="min-height:20px;font-size:0.8rem;color:var(--text-muted);margin:6px 0 10px"></div>
        <div style="display:flex;gap:10px;justify-content:center;margin-bottom:14px">
          <button class="btn-speedtest" id="btn-dl" onclick="runSpeed('down')"><i class="bi bi-arrow-down me-1"></i>Probar bajada</button>
          <button class="btn-speedtest" id="btn-ul" onclick="runSpeed('up')"><i class="bi bi-arrow-up me-1"></i>Probar subida</button>
        </div>
        <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px">
          <div style="background:var(--bg-dark);border-radius:8px;padding:8px"><div style="font-size:0.7rem;color:var(--text-muted)">Latencia</div><div id="r-ping" style="font-weight:700;font-family:monospace;font-size:0.82rem;white-space:nowrap">—</div></div>
          <div style="background:var(--bg-dark);border-radius:8px;padding:8px"><div style="font-size:0.7rem;color:var(--text-muted)">Jitter</div><div id="r-jit" style="font-weight:700;font-family:monospace;font-size:0.82rem;white-space:nowrap">—</div></div>
          <div style="background:var(--bg-dark);border-radius:8px;padding:8px"><div style="font-size:0.7rem;color:#22c55e">Bajada</div><div id="r-dl" style="font-weight:700;font-family:monospace;font-size:0.82rem;white-space:nowrap">—</div></div>
          <div style="background:var(--bg-dark);border-radius:8px;padding:8px"><div style="font-size:0.7rem;color:#f59e0b">Subida</div><div id="r-ul" style="font-weight:700;font-family:monospace;font-size:0.82rem;white-space:nowrap">—</div></div>
        </div>
      </div>

      <div id="nt-pane-port" style="display:none">
        <div style="display:flex;gap:8px;margin-bottom:14px">
          <input id="pc-port" type="number" min="1" max="65535" placeholder="443" style="flex:1;background:var(--bg-dark);border:1px solid var(--border);color:var(--text-primary);border-radius:8px;padding:8px 12px" onkeydown="if(event.key==='Enter')runPortCheck()">
          <select id="pc-proto" style="background:var(--bg-dark);border:1px solid var(--border);color:var(--text-primary);border-radius:8px;padding:8px"><option value="tcp">TCP</option><option value="udp">UDP</option></select>
          <button class="btn-speedtest" id="pc-btn" onclick="runPortCheck()">Verificar</button>
        </div>
        <div id="pc-result"></div>
      </div>
    </div>
  </div>`

  function inject() { document.body.insertAdjacentHTML('beforeend', modalHtml) }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', inject)
  else inject()

  // ── abrir / cerrar / pestañas ───────────────────────────────────────────────────────────────
  window.openNettoolsModal = async function () {
    document.getElementById('nettools-modal').classList.add('open')
    if (!document.getElementById('g-ticks').innerHTML) gaugeInit()
    try {
      const r = await fetch('/api/metrics/public-ip', { headers: authHeaders() })
      const d = await r.json()
      document.getElementById('speed-ip').textContent = d.ip || '—'
    } catch (e) {}
  }
  window.closeNettoolsModal = function () {
    if (SPEED.ctrl) SPEED.ctrl.abort()
    document.getElementById('nettools-modal').classList.remove('open')
  }
  document.addEventListener('click', function (e) {
    const m = document.getElementById('nettools-modal')
    if (m && e.target === m) window.closeNettoolsModal()
  })
  window.ntSwitch = function (which) {
    document.getElementById('nt-tab-speed').classList.toggle('active', which === 'speed')
    document.getElementById('nt-tab-port').classList.toggle('active', which === 'port')
    document.getElementById('nt-pane-speed').style.display = which === 'speed' ? 'block' : 'none'
    document.getElementById('nt-pane-port').style.display = which === 'port' ? 'block' : 'none'
    if (which === 'port') { document.getElementById('pc-result').innerHTML = ''; document.getElementById('pc-port').focus() }
  }

  // ── gauge (velocimetro SVG) ──────────────────────────────────────────────────────────────────
  const SPEED = { ctrl: null, busy: false }
  const G_MAX = 1000
  const G_START = 150, G_SWEEP = 240 // grados
  function gFrac(v) { return Math.min(1, Math.log10(1 + Math.max(0, v)) / Math.log10(1 + G_MAX)) }
  function gPt(frac, r) {
    const a = (G_START + G_SWEEP * frac) * Math.PI / 180
    return [150 + r * Math.cos(a), 150 + r * Math.sin(a)]
  }
  function gArc(f0, f1, r) {
    const [x0, y0] = gPt(f0, r), [x1, y1] = gPt(f1, r)
    const large = (f1 - f0) * G_SWEEP > 180 ? 1 : 0
    return `M${x0.toFixed(1)} ${y0.toFixed(1)} A${r} ${r} 0 ${large} 1 ${x1.toFixed(1)} ${y1.toFixed(1)}`
  }
  function gaugeInit() {
    document.getElementById('g-bg').setAttribute('d', gArc(0, 1, 110))
    let t = ''
    ;[0, 1, 5, 10, 50, 100, 250, 500, 1000].forEach(v => {
      const [x, y] = gPt(gFrac(v), 128)
      t += `<text x="${x.toFixed(1)}" y="${y.toFixed(1)}" text-anchor="middle" dominant-baseline="middle" font-size="9" fill="var(--text-muted)">${v}</text>`
    })
    document.getElementById('g-ticks').innerHTML = t
    gaugeSet(0, '#22c55e')
  }
  function gaugeSet(v, color) {
    const f = gFrac(v)
    const val = document.getElementById('g-val')
    val.setAttribute('d', f > 0.002 ? gArc(0, f, 110) : '')
    if (color) val.setAttribute('stroke', color)
    document.getElementById('g-needle').style.transform = `rotate(${G_START + G_SWEEP * f + 90}deg)`
    document.getElementById('g-num').textContent = v >= 100 ? v.toFixed(0) : v.toFixed(1)
  }
  function speedPhase(txt) { document.getElementById('speed-phase').textContent = txt || '' }
  function speedBusy(b) {
    SPEED.busy = b
    document.getElementById('btn-dl').disabled = b
    document.getElementById('btn-ul').disabled = b
  }
  const CF = 'https://speed.cloudflare.com/'
  async function measurePing() {
    const t = []
    for (let i = 0; i < 8; i++) {
      const t0 = performance.now()
      try { await fetch(`${CF}__down?bytes=0&r=${Math.random()}`, { cache: 'no-store', signal: SPEED.ctrl.signal }) } catch (e) { if (SPEED.ctrl.signal.aborted) throw e; continue }
      t.push(performance.now() - t0)
    }
    if (!t.length) return null
    t.shift() // el primero incluye handshake TLS
    const min = Math.min(...t)
    const jit = t.length > 1 ? t.slice(1).reduce((a, v, i) => a + Math.abs(v - t[i]), 0) / (t.length - 1) : 0
    return { ping: min, jitter: jit }
  }
  // Ventana deslizante: mide Mbps reales de los ultimos ~1,5 s; descarta el arranque (2 s)
  function makeMeter(durationMs, warmMs) {
    const t0 = performance.now(); let bytes = 0; const samples = []
    let lastT = t0, lastB = 0, shown = 0
    return {
      add(n) { bytes += n },
      tick() {
        const now = performance.now()
        const inst = ((bytes - lastB) * 8) / ((now - lastT) / 1000) / 1e6
        lastT = now; lastB = bytes
        if (now - t0 > warmMs) samples.push({ t: now, b: bytes })
        shown = shown ? shown * 0.6 + inst * 0.4 : inst
        return { shown, done: now - t0 >= durationMs }
      },
      result() {
        if (samples.length < 2) return 0
        const a = samples[0], z = samples[samples.length - 1]
        return ((z.b - a.b) * 8) / ((z.t - a.t) / 1000) / 1e6
      }
    }
  }
  async function dlWorker(meter, stop) {
    while (!stop.v) {
      const res = await fetch(`${CF}__down?bytes=25000000&r=${Math.random()}`, { cache: 'no-store', signal: SPEED.ctrl.signal })
      const rd = res.body.getReader()
      while (!stop.v) { const { done, value } = await rd.read(); if (done) break; meter.add(value.length) }
      try { await rd.cancel() } catch (e) {}
    }
  }
  function ulWorker(meter, stop) {
    return new Promise((resolve) => {
      const body = new Uint8Array(2000000)
      const loop = () => {
        if (stop.v || SPEED.ctrl.signal.aborted) return resolve()
        const x = new XMLHttpRequest(); let last = 0
        x.open('POST', `${CF}__up?r=${Math.random()}`)
        x.upload.onprogress = e => { meter.add(e.loaded - last); last = e.loaded }
        x.onload = x.onerror = loop
        SPEED.ctrl.signal.addEventListener('abort', () => x.abort(), { once: true })
        x.send(body)
      }
      loop()
    })
  }
  window.runSpeed = async function (kind) {
    if (SPEED.busy) return
    SPEED.ctrl = new AbortController(); speedBusy(true)
    const color = kind === 'down' ? '#22c55e' : '#f59e0b'
    gaugeSet(0, color)
    try {
      speedPhase('Midiendo latencia...')
      const p = await measurePing()
      if (p) {
        document.getElementById('r-ping').textContent = p.ping.toFixed(0) + ' ms'
        document.getElementById('r-jit').textContent = p.jitter.toFixed(0) + ' ms'
      }
      speedPhase(kind === 'down' ? 'Midiendo bajada...' : 'Midiendo subida...')
      const meter = makeMeter(10000, 2000), stop = { v: false }
      const n = kind === 'down' ? 6 : 4
      const workers = []
      for (let i = 0; i < n; i++) workers.push((kind === 'down' ? dlWorker(meter, stop) : ulWorker(meter, stop)).catch(() => {}))
      await new Promise(res => {
        const iv = setInterval(() => {
          const r = meter.tick()
          gaugeSet(r.shown, color)
          if (r.done || SPEED.ctrl.signal.aborted) { clearInterval(iv); res() }
        }, 200)
      })
      stop.v = true
      const final = meter.result()
      gaugeSet(final, color)
      document.getElementById(kind === 'down' ? 'r-dl' : 'r-ul').textContent = final.toFixed(1) + ' Mbps'
      speedPhase('Listo')
    } catch (e) { speedPhase(SPEED.ctrl.signal.aborted ? '' : 'Error midiendo velocidad') }
    speedBusy(false)
  }

  // ── verificar puerto ─────────────────────────────────────────────────────────────────────────
  function pcRow(label, state, extra) {
    const col = state === true ? '#22c55e' : state === false ? '#f87171' : '#f59e0b'
    const ico = state === true ? 'check-circle-fill' : state === false ? 'x-circle-fill' : 'question-circle-fill'
    const txt = state === true ? 'Sí' : state === false ? 'No' : 'No se pudo comprobar'
    return `<div class="geo-row"><span style="color:var(--text-primary)">${label}</span><span style="color:${col};font-weight:600"><i class="bi bi-${ico} me-1"></i><span>${txt}</span>${extra ? ` <span style="font-family:monospace;font-weight:400;color:var(--text-muted)">${extra}</span>` : ''}</span></div>`
  }
  window.runPortCheck = async function () {
    const port = parseInt(document.getElementById('pc-port').value, 10)
    const proto = document.getElementById('pc-proto').value
    const out = document.getElementById('pc-result')
    if (!(port >= 1 && port <= 65535)) { out.innerHTML = '<div style="color:#f87171">Puerto inválido (1-65535)</div>'; return }
    const btn = document.getElementById('pc-btn'); btn.disabled = true
    out.innerHTML = '<div style="color:var(--text-muted)">Comprobando...</div>'
    try {
      const res = await fetch('/api/tools/port-check', { method: 'POST', headers: { ...authHeaders(), 'Content-Type': 'application/json' }, body: JSON.stringify({ port, proto }) })
      const d = await res.json()
      if (!res.ok) throw new Error(d.error || 'error')
      const fw = d.forwards && d.forwards.length ? d.forwards.map(f => `→ ${f.intIP}:${f.intPort}`).join(', ') : ''
      let html = `<div style="font-size:0.78rem;color:var(--text-muted);margin-bottom:6px">IP Pública: <span style="font-family:monospace;color:var(--text-primary)">${d.ip || '—'}</span> · ${proto.toUpperCase()} ${port}</div>`
      html += pcRow('Hay un servicio escuchando en este equipo', d.local.checked ? d.local.listening : null, d.local.process || '')
      html += pcRow('Hay una redirección de puerto (Port Forward)', d.forwards.length > 0, fw)
      html += proto === 'udp'
        ? '<div style="margin-top:8px;font-size:0.78rem;color:var(--text-muted)">UDP no se puede comprobar desde internet.</div>'
        : pcRow('Abierto desde internet', d.external, d.via === 'self' ? '(prueba local)' : '')
      out.innerHTML = html
    } catch (e) { out.innerHTML = '<div style="color:#f87171">Error comprobando el puerto</div>' }
    btn.disabled = false
  }
})()

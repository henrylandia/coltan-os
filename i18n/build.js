// Genera frontend/public/js/i18n/<lang>.js a partir de strings.json + tr_*.txt
// Formato tr: idx¦en¦es¦pt¦de¦fr   ("=" misma que el origen, "-" sin traduccion, prefijo "~" = fragmento)
const fs = require('fs'), path = require('path')
const dir = __dirname
const strings = JSON.parse(fs.readFileSync(path.join(dir, 'strings.json'), 'utf8'))
const LANGS = ['en', 'es', 'pt', 'de', 'fr']
const out = {}; LANGS.forEach(l => out[l] = { x: {}, f: {} })
for (const f of fs.readdirSync(dir).filter(f => /^tr_\d+\.txt$/.test(f)).sort()) {
  for (const line of fs.readFileSync(path.join(dir, f), 'utf8').split('\n')) {
    if (!line.trim()) continue
    const p = line.split('¦')
    let idx = p[0], frag = false
    if (idx[0] === '~') { frag = true; idx = idx.slice(1) }
    idx = parseInt(idx, 10)
    if (p.length < 6 || isNaN(idx) || !strings[idx]) continue
    const src = strings[idx]
    LANGS.forEach((l, i) => {
      let t = p[i + 1]
      if (t === undefined || t === '') return
      if (t === '=') t = src
      if (t === src) return
      out[l][frag ? 'f' : 'x'][src] = t
    })
  }
}
// extra.txt: lineas 'origen¦en¦es¦pt¦de¦fr' (agregar aca toda cadena nueva; prefijo ~ = fragmento)
if (fs.existsSync(path.join(dir, 'extra.txt'))) for (const line of fs.readFileSync(path.join(dir, 'extra.txt'), 'utf8').split('\n')) {
  if (!line.trim()) continue
  const p = line.split('¦'); let src = p[0], frag = false
  if (src[0] === '~') { frag = true; src = src.slice(1) }
  if (p.length < 6) continue
  LANGS.forEach((l, i) => { let t = p[i + 1]; if (!t) return; if (t === '=') t = src; if (t === src) return; out[l][frag ? 'f' : 'x'][src] = t })
}
fs.mkdirSync(path.join(dir, '../frontend/public/js/i18n'), { recursive: true })
for (const l of LANGS) {
  const js = '/* generado por i18n/build.js */\nwindow.__I18N_DICT=' + JSON.stringify(out[l]) + ';\n'
  fs.writeFileSync(path.join(dir, '../frontend/public/js/i18n/' + l + '.js'), js)
  console.log(l, Object.keys(out[l].x).length, 'exactas', Object.keys(out[l].f).length, 'fragmentos', js.length + ' bytes')
}

// Extrae textos de interfaz (espanol) de las paginas del panel
const fs = require('fs'), path = require('path')
const ROOT = '/home/claude/coltan-os/frontend/public'
const files = [
  ...fs.readdirSync(ROOT + '/pages').map(f => 'pages/' + f),
  'index.html', 'login.html', 'js/sidebar.js', 'js/multiwan-pinned.js'
]
const found = new Map() // texto -> Set(archivos)
const num = (t) => { let n = 0; return t.replace(/\{0\}/g, () => '{' + (n++) + '}') }
const add = (t, f) => {
  t = num(t)
  t = t.replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim()
  if (!t) return
  if (!/[A-Za-zÁÉÍÓÚáéíóúñÑüÜ]{2}/.test(t.replace(/\{\d+\}/g, ''))) return
  if (t.replace(/\{\d+\}/g, '').trim().length < 2) return
  if (/^(\{\d+\}\s*)+$/.test(t)) return
  if (/^\$\{|^</.test(t) || /(?:class|style|data-id|type|value|src|href)\s*=\s*["']/.test(t) || /^[A-Za-z_]+\/[A-Za-z_]+$/.test(t) || /^\s*[A-Z]{1,3}$/.test(t)) return
  if (/=>|function\s*\(|\bconst\b|\breturn\b|\.\w+\(|;\s*$|^\s*[.#]\w/.test(t)) return
  if (/^\/|^https?:|^[\w./:#?&=%-]+$/.test(t) && !/[A-ZÁÉÍÓÚ]/.test(t[0])) return
  if (/[{};]/.test(t) && /:/.test(t)) return
  if (!found.has(t)) found.set(t, new Set())
  found.get(t).add(f)
}
const attrs = (s, f) => { const re = /\b(?:placeholder|title|aria-label|alt|data-bs-original-title)\s*=\s*(?:"([^"]*)"|'([^']*)')/g; let m; while ((m = re.exec(s))) add(m[1] || m[2] || '', f) }
const htmlText = (s, f) => {
  s = s.replace(/<!--[\s\S]*?-->/g, ' ')
  attrs(s, f)
  s.split(/<[^>]*>/).forEach(seg => add(seg.replace(/\$\{[^}]*\}/g, '{0}'), f))
}
for (const f of files) {
  const src = fs.readFileSync(path.join(ROOT, f), 'utf8')
  let html = src, scripts = []
  if (f.endsWith('.js')) { html = ''; scripts.push(src) }
  else {
    html = src.replace(/<style[\s\S]*?<\/style>/g, ' ').replace(/<script[^>]*>([\s\S]*?)<\/script>/g, (_, c) => { scripts.push(c); return ' ' })
  }
  if (html) htmlText(html, f)
  for (let code of scripts) {
    code = code.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`\\])\/\/[^\n]*/g, '$1')
    const re = /`((?:\\.|[^`\\])*)`|'((?:\\.|[^'\\\n])*)'|"((?:\\.|[^"\\\n])*)"/g
    let m
    while ((m = re.exec(code))) {
      const body = (m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3])
      if (body === undefined) continue
      if (/<[a-zA-Z\/]/.test(body)) { htmlText(body, f); continue }
      const t = body.replace(/\$\{[^}]*\}/g, '{0}')
      const plain = t.replace(/\{\d+\}/g, '')
      if (/[áéíóúñÁÉÍÓÚÑ¿¡]/.test(t) || /\s/.test(plain.trim()) || /^[A-ZÁÉÍÓÚ][a-záéíóúñ]+$/.test(t)) add(t, f)
    }
  }
}

const bfiles = []
const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) { if (e.name !== 'node_modules') walk(p) } else if (e.name.endsWith('.js')) bfiles.push(p) } }
walk('/home/claude/coltan-os/backend/src')
for (const p of bfiles) {
  const code = fs.readFileSync(p, 'utf8')
  const rel = 'backend/' + path.relative('/home/claude/coltan-os/backend/src', p)
  const re = /(?:\b(?:error|message|msg|mensaje|detail)\s*:\s*|new Error\(\s*|reply\.send\(\s*)(?:'((?:\\.|[^'\\\n])*)'|"((?:\\.|[^"\\\n])*)"|`((?:\\.|[^`\\])*)`)/g
  let m
  while ((m = re.exec(code))) {
    const b = m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3]
    if (b === undefined) continue
    const t = b.replace(/\$\{[^}]*\}/g, '{0}')
    if (/[áéíóúñÁÉÍÓÚÑ¿¡]/.test(t) || /\s/.test(t.replace(/\{\d+\}/g, '').trim())) add(t, rel)
  }
}
const list = [...found.keys()].sort()
fs.writeFileSync('strings.json', JSON.stringify(list, null, 1))
console.log('total textos:', list.length, ' caracteres:', list.join('').length)
const perFile = {}; for (const [t, fs_] of found) for (const f of fs_) perFile[f] = (perFile[f] || 0) + 1
console.log(perFile)

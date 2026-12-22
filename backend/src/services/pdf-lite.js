'use strict'
// Generador de PDF minimalista, sin dependencias externas. Alcanza para un reporte de texto con títulos,
// colores y ajuste de línea; no soporta imágenes ni tipografías propias (usa Helvetica, que trae el lector).
const PAGE_W = 612, PAGE_H = 792, MARGIN = 50
const USABLE_W = PAGE_W - MARGIN * 2

function esc(s) { return String(s).replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)').replace(/[\r\n]+/g, ' ') }
// Ancho promedio aproximado por carácter (Helvetica normal/negrita), suficiente para ajustar líneas.
function wrap(text, size, bold, maxWidth) {
  const avg = size * (bold ? 0.62 : 0.52)
  const maxChars = Math.max(10, Math.floor(maxWidth / avg))
  const words = String(text).split(/\s+/)
  const lines = []
  let cur = ''
  for (const w of words) {
    const cand = cur ? cur + ' ' + w : w
    if (cand.length > maxChars && cur) { lines.push(cur); cur = w } else cur = cand
  }
  if (cur) lines.push(cur)
  return lines.length ? lines : ['']
}

class PdfLite {
  constructor() { this.pages = [[]]; this.y = PAGE_H - MARGIN }
  _newPage() { this.pages.push([]); this.y = PAGE_H - MARGIN }
  _ensure(h) { if (this.y - h < MARGIN) this._newPage() }
  line(text, { size = 10, bold = false, color = [0.1, 0.1, 0.12], indent = 0, gapAfter = 4 } = {}) {
    const wrapped = wrap(text, size, bold, USABLE_W - indent)
    for (const w of wrapped) {
      this._ensure(size * 1.35)
      const page = this.pages[this.pages.length - 1]
      page.push({ text: w, size, bold, color, x: MARGIN + indent, y: this.y })
      this.y -= size * 1.35
    }
    this.y -= gapAfter
  }
  rule() { this._ensure(8); this.y -= 8 }
  spacer(h) { this._ensure(h); this.y -= h }

  build() {
    const objs = []
    const add = (s) => { objs.push(s); return objs.length }
    const catalogId = add('')
    const pagesId = add('')
    const fontId = add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>')
    const fontBId = add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>')
    const kids = []
    for (const page of this.pages) {
      let stream = ''
      for (const it of page) {
        const f = it.bold ? 'F2' : 'F1'
        const [r, g, b] = it.color
        stream += `${r} ${g} ${b} rg\nBT /${f} ${it.size} Tf ${it.x} ${it.y} Td (${esc(it.text)}) Tj ET\n`
      }
      const streamId = add(`<< /Length ${Buffer.byteLength(stream, 'latin1')} >>\nstream\n${stream}endstream`)
      const pageId = add(`<< /Type /Page /Parent ${pagesId} 0 R /Resources << /Font << /F1 ${fontId} 0 R /F2 ${fontBId} 0 R >> >> /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Contents ${streamId} 0 R >>`)
      kids.push(pageId)
    }
    objs[pagesId - 1] = `<< /Type /Pages /Kids [${kids.map(k => k + ' 0 R').join(' ')}] /Count ${kids.length} >>`
    objs[catalogId - 1] = `<< /Type /Catalog /Pages ${pagesId} 0 R >>`

    let out = '%PDF-1.4\n'
    const offsets = [0]
    objs.forEach((body, i) => { offsets.push(Buffer.byteLength(out, 'latin1')); out += `${i + 1} 0 obj\n${body}\nendobj\n` })
    const xrefStart = Buffer.byteLength(out, 'latin1')
    out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`
    for (let i = 1; i <= objs.length; i++) out += String(offsets[i]).padStart(10, '0') + ' 00000 n \n'
    out += `trailer\n<< /Size ${objs.length + 1} /Root ${catalogId} 0 R >>\nstartxref\n${xrefStart}\n%%EOF`
    return Buffer.from(out, 'latin1')
  }
}

module.exports = { PdfLite }

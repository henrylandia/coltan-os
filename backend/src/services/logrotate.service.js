'use strict'
// Rotacion simple de los logs de pm2 (evita que llenen el disco). Sin dependencias externas.
const fs = require('fs')
const path = require('path')
const DIR = '/root/.pm2/logs'
const MAX = 10 * 1024 * 1024   // 10 MB

function rotateOnce() {
  let files = []
  try { files = fs.readdirSync(DIR).filter(f => f.endsWith('.log')) } catch (e) { return 0 }
  let n = 0
  for (const f of files) {
    const p = path.join(DIR, f)
    try {
      if (fs.statSync(p).size <= MAX) continue
      fs.copyFileSync(p, p + '.1')   // conserva la ultima rotacion
      fs.truncateSync(p, 0)          // pm2 escribe en modo append: sigue sin problemas
      n++
    } catch (e) {}
  }
  return n
}
function start() {
  rotateOnce()
  setInterval(rotateOnce, 3600 * 1000).unref()
}
module.exports = { start, rotateOnce }

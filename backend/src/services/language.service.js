'use strict'
const fs = require('fs')
const FILE = '/usr/local/etc/coltan/language.json'
const LANGS = ['en', 'es', 'pt', 'de', 'fr']

function getLang() {
  try {
    const l = JSON.parse(fs.readFileSync(FILE, 'utf8')).lang
    if (LANGS.includes(l)) return l
  } catch (e) {}
  return 'es'
}
function setLang(l) {
  if (!LANGS.includes(l)) throw new Error('Idioma invalido')
  fs.mkdirSync('/usr/local/etc/coltan', { recursive: true })
  fs.writeFileSync(FILE, JSON.stringify({ lang: l }) + '\n')
  return l
}
module.exports = { getLang, setLang, LANGS }

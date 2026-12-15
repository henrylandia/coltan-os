// Genera scripts/menu/<lang>.sh traduciendo scripts/coltan-menu.sh (ejecutar tras cambiar el menu o la tabla)
const fs = require('fs'), path = require('path')
const dir = __dirname
const src = fs.readFileSync(path.join(dir, '../coltan-menu.sh'), 'utf8')
const rows = fs.readFileSync(path.join(dir, 'table.txt'), 'utf8').split('\n').filter(Boolean).map(l => l.split('¦'))
const LANGS = ['en', 'pt', 'de', 'fr'], YES = { en: 'y|Y|yes|YES', pt: 's|S|sim|SIM', de: 'j|J|ja|JA', fr: 'o|O|oui|OUI' }, LET = { en: 'y', pt: 's', de: 'j', fr: 'o' }
rows.sort((a, b) => b[0].length - a[0].length)
LANGS.forEach((l, li) => {
  let s = src
  for (const r of rows) {
    if (!s.includes(r[0])) { console.log('ABORTA: no encontrado en menu:', JSON.stringify(r[0])); process.exit(1) }
    s = s.split(r[0]).join('\u0001' + r[li + 1].replace(/\$/g, '\u0002') + '\u0003')
  }
  s = s.replace(/\u0001/g, '').replace(/\u0003/g, '').replace(/\u0002/g, '$')
  s = s.replace('[s/N]', '[' + LET[l] + '/N]').replace('s|S|si|SI|Si', YES[l])
  s = s.replace('# Coltan OS - menu de consola', '# (generado por scripts/menu/build.js, NO editar) Coltan OS - menu de consola [' + l + ']')
  fs.writeFileSync(path.join(dir, l + '.sh'), s)
})
console.log('ok')

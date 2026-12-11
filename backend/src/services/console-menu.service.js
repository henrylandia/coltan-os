'use strict'
// Engancha el menu de consola en el login FISICO de root (no SSH). Idempotente.
const fs = require('fs')

const START = '# >>> coltan-menu >>>'
const END = '# <<< coltan-menu <<<'
const BLOCK = START + '\n' +
  'case "$(tty 2>/dev/null)" in\n' +
  '  /dev/ttyv*|/dev/ttyu*|/dev/console)\n' +
  '    [ -x /opt/coltanos/scripts/coltan-menu.sh ] && /opt/coltanos/scripts/coltan-menu.sh ;;\n' +
  'esac\n' + END + '\n'

function ensure() {
  try {
    for (const f of ['coltan-menu.sh', 'menu-helper.js']) {
      try { fs.chmodSync('/opt/coltanos/scripts/' + f, 0o755) } catch (e) {}
    }
    try {
      if (!fs.existsSync('/usr/local/sbin/coltan-menu')) fs.symlinkSync('/opt/coltanos/scripts/coltan-menu.sh', '/usr/local/sbin/coltan-menu')
    } catch (e) {}
    const p = '/root/.profile'
    let cur = ''
    try { cur = fs.readFileSync(p, 'utf8') } catch (e) {}
    if (!cur.includes(START)) fs.appendFileSync(p, '\n' + BLOCK)
  } catch (e) {
    console.error('[Menu] no se pudo instalar el menu de consola:', e.message)
  }
}

module.exports = { ensure }

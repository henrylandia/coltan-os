const fs = require('fs')
const f = '/opt/coltanos/version.json'
let v = { build: 0 }
try { v = JSON.parse(fs.readFileSync(f, 'utf8')) } catch (e) {}
v.build = (parseInt(v.build, 10) || 0) + 1
v.date = new Date().toLocaleDateString('en-CA', { timeZone: 'America/Argentina/Buenos_Aires' })
fs.writeFileSync(f, JSON.stringify(v, null, 2) + '\n')

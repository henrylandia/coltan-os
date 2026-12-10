const { spawn } = require('child_process')
const fs = require('fs')

module.exports = async function (fastify) {
  fastify.post('/api/system/console', { onRequest: [fastify.authenticate] }, async (req, reply) => {
    const { cmd, cwd } = req.body || {}
    if (typeof cmd !== 'string' || !cmd.trim() || cmd.length > 4000) return reply.code(400).send({ error: 'Comando inválido' })
    const dir = (typeof cwd === 'string' && /^\/[A-Za-z0-9_.\/ -]{0,200}$/.test(cwd)) ? cwd : '/root'
    const user = (req.user && (req.user.username || req.user.name)) || 'admin'
    try { fs.appendFileSync('/var/log/coltan-console.log', `${new Date().toISOString()} ${user} ${cmd.replace(/\n/g, ' ⏎ ')}\n`) } catch (e) {}
    const script = 'exec 2>&1\ncd "$CWD" 2>/dev/null || cd /root\n' + cmd + '\necho\necho "__COLTAN_CWD__$PWD"\n'
    return await new Promise((resolve) => {
      let out = '', timedOut = false
      const child = spawn('/bin/sh', ['-c', script], {
        env: { ...process.env, CWD: dir, TERM: 'dumb', HOME: '/root' },
        stdio: ['ignore', 'pipe', 'pipe']
      })
      const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL') }, 30000)
      const add = (d) => { if (out.length < 200000) out += d.toString() }
      child.stdout.on('data', add)
      child.stderr.on('data', add)
      child.on('close', (code) => {
        clearTimeout(timer)
        let newCwd = dir
        const m = out.match(/__COLTAN_CWD__(.*)\s*$/)
        if (m) { newCwd = m[1].trim() || dir; out = out.slice(0, m.index) }
        resolve({ output: out.replace(/\s+$/, '') + '\n', cwd: newCwd, code, timedOut })
      })
    })
  })
}

// Cross-platform Python runner for VitePress site scripts (tries python3, then python).
import { spawnSync } from 'node:child_process'

const args = process.argv.slice(2)
if (args.length === 0) {
  console.error('Usage: node scripts/run-py.mjs <script.py> [args...]')
  process.exit(2)
}

const candidates = process.platform === 'win32' ? ['python', 'python3'] : ['python3', 'python']
for (const bin of candidates) {
  const res = spawnSync(bin, args, { stdio: 'inherit' })
  if (res.error && res.error.code === 'ENOENT') continue
  // Windows Microsoft Store app-execution aliases exit with 9009 when Python is not installed.
  if (process.platform === 'win32' && res.status === 9009) continue
  process.exit(res.status ?? 1)
}

console.error('Neither python3 nor python was found on PATH.')
process.exit(1)

// Sync ../kb into site/kb before dev/build.
// Windows junctions break Vite's module resolution for VitePress pages,
// so we copy instead. Copies only when the source tree is newer.
import { existsSync, rmSync, cpSync, statSync, lstatSync, readdirSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const siteRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const kbLink = path.join(siteRoot, 'kb')
const kbSource = path.resolve(siteRoot, '..', 'kb')

function treeSummary(dir, base = dir) {
  const files = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      files.push(...treeSummary(full, base))
    } else {
      const st = statSync(full)
      files.push(`${path.relative(base, full).replace(/\\/g, '/')}:${st.size}:${Math.trunc(st.mtimeMs)}`)
    }
  }
  files.sort()
  return files
}

// Windows junctions break Vite's module resolution for VitePress pages:
// treat any symlink/junction as stale and rebuild as a real directory.
const isLink = () => {
  try {
    return lstatSync(kbLink).isSymbolicLink()
  } catch {
    return false
  }
}

const needsCopy = () => {
  if (!existsSync(kbLink) || isLink()) return true
  try {
    const st = statSync(kbLink)
    if (!st.isDirectory()) return true
  } catch {
    return true
  }
  const src = treeSummary(kbSource)
  const dst = treeSummary(kbLink)
  if (src.length !== dst.length) return true
  for (let i = 0; i < src.length; i += 1) {
    if (src[i] !== dst[i]) return true
  }
  return false
}

if (needsCopy()) {
  rmSync(kbLink, { recursive: true, force: true })
  cpSync(kbSource, kbLink, { recursive: true, force: true })
  console.log(`synced kb/ -> ${kbLink}`)
} else {
  console.log('kb/ is up to date')
}

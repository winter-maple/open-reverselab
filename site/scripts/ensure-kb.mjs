// Sync ../kb into site/kb before dev/build.
// Windows junctions break Vite's module resolution for VitePress pages,
// so we copy Markdown files only instead. Copies only when the source tree is newer.
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  rmSync,
  statSync,
  utimesSync,
} from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const defaultSiteRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)))

function resolvePaths(argv) {
  let siteRoot = defaultSiteRoot
  let kbSource = null
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--site-dir') {
      const value = argv[++i]
      if (!value || value.startsWith('--')) {
        console.error('error: --site-dir requires a directory path')
        process.exit(2)
      }
      siteRoot = path.resolve(value)
    } else if (arg.startsWith('--site-dir=')) {
      const value = arg.slice('--site-dir='.length)
      if (!value) {
        console.error('error: --site-dir requires a directory path')
        process.exit(2)
      }
      siteRoot = path.resolve(value)
    } else if (arg === '--kb-source') {
      const value = argv[++i]
      if (!value || value.startsWith('--')) {
        console.error('error: --kb-source requires a directory path')
        process.exit(2)
      }
      kbSource = path.resolve(value)
    } else if (arg.startsWith('--kb-source=')) {
      const value = arg.slice('--kb-source='.length)
      if (!value) {
        console.error('error: --kb-source requires a directory path')
        process.exit(2)
      }
      kbSource = path.resolve(value)
    }
  }
  return {
    kbLink: path.join(siteRoot, 'kb'),
    kbSource: kbSource || path.resolve(siteRoot, '..', 'kb'),
  }
}

const { kbLink, kbSource } = resolvePaths(process.argv.slice(2))

if (!existsSync(kbSource) || !statSync(kbSource).isDirectory()) {
  console.error(`error: kb source directory not found: ${kbSource}`)
  process.exit(1)
}

function treeSummary(dir, base = dir, { flagUnexpected = false } = {}) {
  const files = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) {
      if (flagUnexpected) files.push(`__SYMLINK__:${path.relative(base, path.join(dir, entry.name)).replace(/\\/g, '/')}`)
      continue
    }
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      files.push(...treeSummary(full, base, { flagUnexpected }))
    } else if (entry.isFile() && entry.name.endsWith('.md')) {
      const st = statSync(full)
      files.push(`${path.relative(base, full).replace(/\\/g, '/')}:${st.size}:${Math.trunc(st.mtimeMs / 1000)}`)
    } else if (flagUnexpected) {
      files.push(`__EXTRA__:${path.relative(base, full).replace(/\\/g, '/')}`)
    }
  }
  files.sort()
  return files
}

function copyMarkdownTree(srcDir, dstDir) {
  for (const entry of readdirSync(srcDir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue
    const srcFull = path.join(srcDir, entry.name)
    const dstFull = path.join(dstDir, entry.name)
    if (entry.isDirectory()) {
      copyMarkdownTree(srcFull, dstFull)
    } else if (entry.isFile() && entry.name.endsWith('.md')) {
      mkdirSync(path.dirname(dstFull), { recursive: true })
      const st = statSync(srcFull)
      copyFileSync(srcFull, dstFull)
      utimesSync(dstFull, st.atimeMs / 1000, st.mtimeMs / 1000)
    }
  }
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
  const dst = treeSummary(kbLink, kbLink, { flagUnexpected: true })
  if (src.length !== dst.length) return true
  for (let i = 0; i < src.length; i += 1) {
    if (src[i] !== dst[i]) return true
  }
  return false
}

if (needsCopy()) {
  rmSync(kbLink, { recursive: true, force: true })
  mkdirSync(kbLink, { recursive: true })
  copyMarkdownTree(kbSource, kbLink)
  console.log(`synced kb/ (.md only) -> ${kbLink}`)
} else {
  console.log('kb/ is up to date')
}

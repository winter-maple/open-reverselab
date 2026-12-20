// Generate English-locale stubs for the knowledge base: site/en/kb/**.
//
// The KB content stays Chinese (site pages only — the main repo is untouched),
// but the /en/ locale needs real pages so the English site chrome (nav,
// sidebar, search) wraps the KB. Each stub is a VitePress markdown include that
// pulls the original file's body via `@/kb/...` (VitePress only resolves
// srcDir-relative includes when prefixed with `@`):
//
//   site/en/kb/ctf-website/README.md  ->  <!-- @include: @/kb/ctf-website/README.md -->
//
// Run AFTER scripts/ensure-kb.mjs (site/kb must exist). Files in site/en/kb
// that no longer exist under site/kb are removed, keeping the copy in sync.
// Optional override for isolated testing: `--site-dir <dir>` or `REVERSELAB_SITE_DIR`.
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, rmdirSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const defaultSiteRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)))

function resolveSiteRoot(argv, env) {
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--site-dir') {
      const value = argv[i + 1]
      if (!value || value.startsWith('--')) {
        console.error('error: --site-dir requires a directory path')
        process.exit(2)
      }
      return path.resolve(value)
    }
    if (arg.startsWith('--site-dir=')) {
      const value = arg.slice('--site-dir='.length)
      if (!value) {
        console.error('error: --site-dir requires a directory path')
        process.exit(2)
      }
      return path.resolve(value)
    }
  }
  if (env.REVERSELAB_SITE_DIR && env.REVERSELAB_SITE_DIR.trim()) {
    return path.resolve(env.REVERSELAB_SITE_DIR.trim())
  }
  return defaultSiteRoot
}

const siteRoot = resolveSiteRoot(process.argv.slice(2), process.env)
const kbDir = path.join(siteRoot, 'kb')
const enKbDir = path.join(siteRoot, 'en', 'kb')

function collectMdFiles(dir, base = dir) {
  const out = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      out.push(...collectMdFiles(full, base))
    } else if (entry.isFile() && entry.name.endsWith('.md')) {
      out.push(path.relative(base, full).split(path.sep).join('/'))
    }
  }
  return out
}

function decodeYamlScalar(match) {
  if (!match) return ''
  if (match[1] !== undefined) {
    try {
      return JSON.parse(`"${match[1]}"`).trim()
    } catch {
      return match[1]
        .replace(/\\(["\\/bfnrt])/g, (_, ch) => {
          const map = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' }
          return map[ch] ?? ch
        })
        .trim()
    }
  }
  if (match[2] !== undefined) {
    return match[2].replace(/''/g, "'").trim()
  }
  return (match[3] ?? '').trim()
}

function extractEnFrontmatter(mdText) {
  const normalized = mdText.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n')
  if (!/^---[ \t]*\n/.test(normalized)) return null
  const rest = normalized.replace(/^---[ \t]*\n/, '')
  const closeMatch = rest.match(/\n---[ \t]*(?:\n|$)/)
  if (!closeMatch || closeMatch.index === undefined) return null
  const fm = rest.slice(0, closeMatch.index)
  const titleMatch = fm.match(/^title_en:\s*(?:"((?:\\.|[^"\\\n])*)"|'((?:''|[^'\n])*)'|(.+))$/m)
  const titleEn = decodeYamlScalar(titleMatch)

  let summaryEn = ''
  const blockMatch = fm.match(/^summary_en:\s*[>|][+-]?[ \t]*\n((?:[ \t]+.*\n?)+)/m)
  if (blockMatch) {
    summaryEn = blockMatch[1]
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .join(' ')
  } else {
    const inlineMatch = fm.match(/^summary_en:\s*(?:"((?:\\.|[^"\\\n])*)"|'((?:''|[^'\n])*)'|(.+))$/m)
    summaryEn = decodeYamlScalar(inlineMatch)
  }

  if (!titleEn && !summaryEn) return null
  const lines = ['---']
  if (titleEn) lines.push(`title: ${JSON.stringify(titleEn)}`)
  if (summaryEn) lines.push(`description: ${JSON.stringify(summaryEn)}`)
  lines.push('---', '')
  return lines.join('\n')
}

if (!existsSync(kbDir)) {
  console.error(`site/kb not found (${kbDir}) — run scripts/ensure-kb.mjs first`)
  process.exit(1)
}

const sourceFiles = collectMdFiles(kbDir)
const sourceSet = new Set(sourceFiles)
let written = 0

for (const rel of sourceFiles) {
  const srcPath = path.join(kbDir, rel)
  const stubPath = path.join(enKbDir, rel)
  mkdirSync(path.dirname(stubPath), { recursive: true })
  const srcText = readFileSync(srcPath, 'utf-8')
  const fmPrefix = extractEnFrontmatter(srcText) ?? ''
  const include = `${fmPrefix}<!-- @include: @/kb/${rel.split(path.sep).join('/')} -->\n`
  let needsWrite = true
  if (existsSync(stubPath)) {
    try {
      needsWrite = readFileSync(stubPath, 'utf-8') !== include
    } catch {
      needsWrite = true
    }
  }
  if (needsWrite) {
    writeFileSync(stubPath, include, 'utf-8')
    written++
  }
}

// Remove stubs whose source KB file is gone, and prune empty orphan directories.
let removed = 0
const walk = (dir) => {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isSymbolicLink()) {
      rmSync(full, { force: true })
      removed++
      continue
    }
    if (entry.isDirectory()) {
      walk(full)
      if (readdirSync(full).length === 0) {
        rmdirSync(full)
      }
    } else {
      const rel = path.relative(enKbDir, full).split(path.sep).join('/')
      if (!sourceSet.has(rel)) {
        rmSync(full, { force: true })
        removed++
      }
    }
  }
}
if (existsSync(enKbDir)) walk(enKbDir)

console.log(`en/kb stubs: ${sourceFiles.length} files (${written} written, ${removed} removed)`)

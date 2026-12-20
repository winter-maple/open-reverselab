import { readFileSync, readdirSync, statSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'

const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const root = path.join(site, '.vitepress/dist')
const basePath = (process.env.VITEPRESS_BASE || '').split('/').filter(Boolean).join('/')
const base = basePath ? `/${basePath}/` : '/'
const file = (name) => {
  try {
    return statSync(name).isFile()
  } catch {
    return false
  }
}

const isRepoOutsideLink = (href) =>
  /(?:^|\/)(?:scripts|tools|cases|boards|templates|samples|exports|notes|reports|patches|projects|docs|mcps|reverselab_core|\.github)(?:\/|$)/.test(href) ||
  /(?:^|\/)(?:CLAUDE|AGENTS|AI-USAGE|PUBLICATION|CONTRIBUTING|USAGE|PRODUCT|START|CHANGELOG)\.md$/i.test(href)

function htmlFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory()
      ? htmlFiles(path.join(dir, entry.name))
      : entry.name.endsWith('.html')
        ? [path.join(dir, entry.name)]
        : []
  )
}

const errors = new Set()
let checked = 0
const pages = htmlFiles(root)
assert.ok(pages.length > 0, `No built HTML pages under ${root}; run vitepress build first`)

for (const page of pages) {
  const html = readFileSync(page, 'utf8')
  for (const match of html.matchAll(/<(?:a|img|script|link)\b[^>]*?\s(?:href|src)="([^"]+)"/g)) {
    const href = match[1].replaceAll('&amp;', '&')
    if (/^(?:[a-z][a-z0-9+.-]*:|\/\/|#)/i.test(href)) continue
    if (isRepoOutsideLink(href)) continue
    const url = new URL(href, `https://site.invalid${base}${path.relative(root, page).split(path.sep).join('/')}`)
    let relative
    try {
      relative = decodeURIComponent(url.pathname)
    } catch {
      errors.add(`${path.relative(root, page)} -> ${href} (malformed percent-encoding)`)
      continue
    }
    if (!relative.startsWith(base)) {
      errors.add(`${path.relative(root, page)} -> ${href} (outside site base)`)
      continue
    }
    const target = path.join(root, relative.slice(base.length))
    checked++
    if (!file(target) && !file(`${target}.html`) && !file(path.join(target, 'index.html'))) {
      errors.add(`${path.relative(root, page)} -> ${href}`)
    }
  }
}
if (errors.size) {
  console.error([...errors].slice(0, 40).join('\n'))
  throw new Error(`${errors.size} broken internal links in built site`)
}
console.log(`Checked ${checked} internal links across ${pages.length} pages; no missing targets.`)

// Every canonical KB page must render its <h1> heading in both zh and en locales.
const kbPages = htmlFiles(path.join(root, 'kb'))
assert.ok(kbPages.length >= 200, `Expected >=200 built KB pages, found ${kbPages.length}`)
for (const page of kbPages) {
  const relative = path.relative(root, page)
  const heading = readFileSync(page, 'utf8').match(/<h1\b[^>]*>([\s\S]*?)<\/h1>/)?.[1]
  assert.ok(heading, `Missing KB article heading: ${relative}`)
  const translated = path.join(root, 'en', relative)
  assert.ok(file(translated), `Missing English KB page: ${relative}`)
  const englishHeading = readFileSync(translated, 'utf8').match(/<h1\b[^>]*>([\s\S]*?)<\/h1>/)?.[1]
  assert.ok(englishHeading, `Missing English KB article heading: ${relative}`)
}
console.log(`Checked article headings in both locales for ${kbPages.length} KB pages.`)

// Verify sitemap.xml URLs retain canonical prefix and resolve to built pages.
const publicRoot = `${(process.env.VITEPRESS_SITE_URL || 'https://winter-maple.github.io/open-reverselab').replace(/\/$/, '')}/`
const sitemap = readFileSync(path.join(root, 'sitemap.xml'), 'utf8')
const sitemapUrls = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>|<xhtml:link\b[^>]*?\bhref="([^"]+)"/g)].map(
  (m) => m[1] || m[2]
)
assert.ok(sitemapUrls.length > 0, 'The sitemap must contain published pages')
for (const url of sitemapUrls) {
  assert.ok(url.startsWith(publicRoot), `Sitemap URL outside canonical root: ${url}`)
  let relative
  try {
    relative = decodeURIComponent(url.slice(publicRoot.length))
  } catch (err) {
    assert.fail(`Malformed percent-encoding in sitemap URL ${url}: ${err}`)
  }
  assert.ok(
    !new Set(['404', '404.html', 'en/404', 'en/404.html']).has(relative),
    `Do not submit 404 page for indexing: ${url}`
  )
  const stripped = relative.replace(/\/$/, '')
  assert.ok(
    file(path.join(root, stripped || 'index.html')) ||
      file(path.join(root, `${stripped}.html`)) ||
      file(path.join(root, stripped, 'index.html')),
    `Missing sitemap destination: ${url}`
  )
}
console.log(`Checked ${sitemapUrls.length} sitemap URLs; all resolve cleanly under ${publicRoot}.`)

import { defineConfig, type HeadConfig } from 'vitepress'
import { sidebar } from './sidebar'

const base = process.env.VITEPRESS_BASE || '/'
const baseNoSlash = base === '/' ? '' : base.replace(/\/+$/, '')
const siteUrl = (process.env.VITEPRESS_SITE_URL || 'https://winter-maple.github.io/open-reverselab').replace(/\/+$/, '')

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function derivePageDescription(
  fm: Record<string, unknown>,
  isEn: boolean,
  pageTitle?: string,
  rel?: string,
  existingDesc?: string,
): string {
  const candidates = isEn
    ? [fm.description, fm.summary_en, fm.summary, existingDesc]
    : [fm.description, fm.summary, fm.summary_en, existingDesc]
  for (const value of candidates) {
    if (typeof value === 'string') {
      const cleaned = value.replace(/\s+/g, ' ').trim()
      if (cleaned) return cleaned
    }
  }
  const title =
    (typeof fm.title === 'string' && fm.title.trim()) ||
    (typeof pageTitle === 'string' && pageTitle.trim()) ||
    ''
  if (title && rel && (rel.startsWith('kb/') || rel.startsWith('en/kb/'))) {
    return isEn ? `${title} — ReverseLab Knowledge Base.` : `${title} — ReverseLab 逆向工程知识库。`
  }
  return ''
}

function hasHeadTag(
  head: unknown,
  tagName: string,
  attrName: string,
  attrValue: string,
): boolean {
  if (!Array.isArray(head)) return false
  return head.some((entry) => {
    if (!Array.isArray(entry) || entry[0] !== tagName) return false
    const attrs = entry[1]
    return Boolean(attrs && typeof attrs === 'object' && (attrs as Record<string, unknown>)[attrName] === attrValue)
  })
}

/**
 * English sidebar derived from the auto-generated Chinese sidebar.
 * Only site-level UI text is translated; KB article titles/content stay as-is
 * (per "site pages only, main repo untouched" decision). Both multi-sidebar
 * route keys (`/kb/<board>/` -> `/en/kb/<board>/`) and nested KB links are
 * re-prefixed with `/en` so they resolve to the `site/en/kb/**` stubs.
 */
function toEnSidebar(zh: Record<string, unknown>): Record<string, unknown> {
  const translateText = (text: string): string => {
    const fixed: Record<string, string> = {
      '板块总览': 'Overview',
      '攻击网': 'Attack Network',
      '板块文章': 'Articles',
    }
    return (fixed[text] ?? text).replace(/（/g, '(').replace(/）/g, ')')
  }

  const fix = (node: unknown): unknown => {
    if (Array.isArray(node)) return node.map(fix)
    if (node && typeof node === 'object') {
      const out: Record<string, unknown> = {}
      for (const [k, v] of Object.entries(node)) {
        if (k === 'text') out[k] = translateText(String(v))
        else if (k === 'link' && typeof v === 'string' && v.startsWith('/kb/')) out[k] = '/en' + v
        else out[k] = fix(v)
      }
      return out
    }
    return node
  }

  const mapped: Record<string, unknown> = {}
  for (const [routeKey, groups] of Object.entries(zh)) {
    const enKey = routeKey.startsWith('/kb/') ? '/en' + routeKey : routeKey
    mapped[enKey] = fix(groups)
  }
  return mapped
}

const enSidebar = toEnSidebar(sidebar)

const zhThemeConfig = {
  nav: [
    { text: '知识库', link: '/kb/ctf-website/README', activeMatch: '/kb/' },
    { text: 'CTF Website', link: '/kb/ctf-website/README' },
    { text: 'APK Reverse', link: '/kb/apk-reverse/README' },
    { text: 'PE Reverse', link: '/kb/pe-reverse/README' },
    { text: 'General', link: '/kb/general/README' },
    { text: 'Windows', link: '/kb/windows/README' },
    { text: 'MCP 工具', link: '/mcp-tools', activeMatch: '/mcp-tools' },
    { text: 'FAQ', link: '/faq', activeMatch: '/faq' },
    { text: 'GitHub', link: 'https://github.com/winter-maple/open-reverselab' },
  ],
  sidebar,
  outline: { level: [2, 3], label: '本页目录' },
  search: {
    options: {
      translations: {
        button: { buttonText: '搜索', buttonAriaLabel: '搜索' },
        modal: {
          noResultsText: '未找到相关内容',
          resetButtonTitle: '清除查询',
          footer: { selectText: '选择', navigateText: '切换', closeText: '关闭' },
        },
      },
    },
  },
  docFooter: { prev: '上一篇', next: '下一篇' },
  lastUpdated: { text: '更新于', formatOptions: { dateStyle: 'short', timeStyle: 'medium' } },
  returnToTopLabel: '返回顶部',
  sidebarMenuLabel: '目录',
  darkModeSwitchLabel: '外观',
  lightModeSwitchTitle: '切换到浅色模式',
  darkModeSwitchTitle: '切换到深色模式',
  footer: {
    message: 'GPL-3.0 · 仅供授权环境下的学习与防御性研究使用',
    copyright: '© 2026 ReverseLab',
  },
}

const enThemeConfig = {
  nav: [
    { text: 'Knowledge Base', link: '/en/kb/ctf-website/README', activeMatch: '/en/kb/' },
    { text: 'CTF Website', link: '/en/kb/ctf-website/README' },
    { text: 'APK Reverse', link: '/en/kb/apk-reverse/README' },
    { text: 'PE Reverse', link: '/en/kb/pe-reverse/README' },
    { text: 'General', link: '/en/kb/general/README' },
    { text: 'Windows', link: '/en/kb/windows/README' },
    { text: 'MCP Tools', link: '/en/mcp-tools', activeMatch: '/en/mcp-tools' },
    { text: 'FAQ', link: '/en/faq', activeMatch: '/en/faq' },
    { text: 'GitHub', link: 'https://github.com/winter-maple/open-reverselab' },
  ],
  sidebar: enSidebar,
  outline: { level: [2, 3], label: 'On this page' },
  search: {
    options: {
      translations: {
        button: { buttonText: 'Search', buttonAriaLabel: 'Search' },
        modal: {
          noResultsText: 'No results for',
          resetButtonTitle: 'Clear query',
          footer: { selectText: 'Select', navigateText: 'Switch', closeText: 'Close' },
        },
      },
    },
  },
  docFooter: { prev: 'Previous', next: 'Next' },
  lastUpdated: { text: 'Updated at', formatOptions: { dateStyle: 'short', timeStyle: 'medium' } },
  returnToTopLabel: 'Back to top',
  sidebarMenuLabel: 'Menu',
  darkModeSwitchLabel: 'Appearance',
  lightModeSwitchTitle: 'Switch to light theme',
  darkModeSwitchTitle: 'Switch to dark theme',
  footer: {
    message: 'GPL-3.0 · For authorized learning and defensive research only',
    copyright: '© 2026 ReverseLab',
  },
}

/**
 * Language auto-detection script injected into every page's <head>.
 * - First visit (no stored preference): redirect to /en/ when the browser
 *   language is English; otherwise stay on the Chinese site.
 * - Once the user picks a language (recorded in localStorage on route change
 *   by theme/index.ts), the preference wins and no auto-redirect happens.
 */
const languageDetectScript = `(function () {
  try {
    var pref = localStorage.getItem('rl-lang');
    if (pref) return;
    var base = ${JSON.stringify(baseNoSlash)};
    var path = location.pathname;
    var rel = base && (path === base || path.indexOf(base + '/') === 0) ? path.slice(base.length) || '/' : path;
    if (rel === '/en' || rel.indexOf('/en/') === 0) return;
    var lang = (navigator.language || 'zh').toLowerCase();
    if (lang.indexOf('en') === 0) {
      location.replace(base + '/en' + (rel === '/' ? '/' : rel) + location.search + location.hash);
    }
  } catch (e) {}
})();`

export default defineConfig({
  base,
  cleanUrls: true,
  lang: 'zh-CN',
  title: 'ReverseLab',
  description: '开源逆向工程实验环境：211 篇可执行知识库 + 100+ MCP 自动化工具。Agent 原生，目录即约定。',

  head: [
    ['meta', { name: 'keywords', content: 'reverse engineering, 逆向工程, CTF, APK reverse, PE analysis, MCP tools, Frida, Ghidra, x64dbg, web security, knowledge base' }],
    ['meta', { name: 'author', content: 'ReverseLab' }],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:site_name', content: 'ReverseLab' }],
    ['meta', { property: 'og:image', content: `${siteUrl}/assets/social-preview.png` }],
    ['meta', { name: 'twitter:card', content: 'summary_large_image' }],
    ['meta', { name: 'twitter:image', content: `${siteUrl}/assets/social-preview.png` }],
    ['link', { rel: 'icon', type: 'image/svg+xml', href: `${baseNoSlash}/assets/favicon.svg` }],
  ],

  locales: {
    root: {
      label: '简体中文',
      lang: 'zh-CN',
      title: 'ReverseLab',
      description: '开源逆向工程实验环境：211 篇可执行知识库 + 100+ MCP 自动化工具。Agent 原生，目录即约定。',
      head: [
        ['meta', { property: 'og:locale', content: 'zh_CN' }],
      ],
      themeConfig: zhThemeConfig,
    },
    en: {
      label: 'English',
      lang: 'en-US',
      link: '/en/',
      title: 'ReverseLab',
      description: 'Open-source reverse engineering lab: 211 executable knowledge-base articles + 100+ MCP automation tools. Agent-native, conventions as contracts.',
      head: [
        ['meta', { property: 'og:locale', content: 'en_US' }],
      ],
      themeConfig: enThemeConfig,
    },
  },

  themeConfig: {
    // Shared across locales: logo, site title, and the local search provider
    // must live at the top level — VitePress' build-time local search plugin
    // reads site.themeConfig.search, not the per-locale themeConfig.
    logo: '/assets/favicon.svg',
    siteTitle: 'ReverseLab',
    search: {
      provider: 'local',
      options: {
        // Strip fenced code blocks before MiniSearch indexing so giant exploit
        // snippets do not bloat local-search chunks (~4 MB/locale -> <1 MB).
        // Headings, prose, tables, frontmatter titles/descriptions, and inline
        // code tokens remain searchable across both locales.
        _render(src, env, md) {
          const stripped = src.replace(/^([ \t]*)(`{3,}|~{3,})[^\n]*\r?\n[\s\S]*?^\1\2[ \t]*\r?$/gm, '')
          const html = md.render(stripped, env)
          if (env.frontmatter?.search === false) return ''
          const fm = env.frontmatter || {}
          const extra = [fm.title, fm.title_en, fm.description, fm.summary, fm.summary_en]
            .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
            .join(' ')
          return extra ? `<p>${escapeHtml(extra)}</p>\n${html}` : html
        },
      },
    },
  },

  markdown: {
    lineNumbers: false,
    languageAlias: {
      smali: 'java',
      yara: 'c',
      freemarker: 'html',
      smarty: 'html',
      pebble: 'html',
    },
    config(md) {
      // kb/ 文章含大量 Jinja2/Twig/Velocity 示例（{{ ... }}），与 Vue 插值冲突。
      // 在 markdown-it 渲染完成后，把整段 HTML 中的裸 {{ / }} 转义为 HTML 实体：
      // Vue 编译器不再识别为插值，浏览器渲染时实体还原为原文。
      // （fence 代码块在 v-pre 中，实体同样会被浏览器解码，显示不受影响。）
      // 仅对 kb/（及 en/kb/ stub）应用——站点自身页面（404.md 等）的
      // Vue 插值必须保留。
      const render = md.renderer.render.bind(md.renderer)
      md.renderer.render = (tokens, options, env) => {
        let html = render(tokens, options, env)
        const rel = String(env?.relativePath || env?.path || '').replace(/\\/g, '/')
        if (rel.startsWith('kb/') || rel.startsWith('en/kb/')) {
          html = html
            .replace(/\{\{/g, '&#123;&#123;')
            .replace(/\}\}/g, '&#125;&#125;')
        }
        return html
      }
    },
  },

  transformPageData(pageData) {
    const rel = String(pageData.relativePath || '').replace(/\\/g, '/')
    const isEn = rel === 'en' || rel.startsWith('en/')
    const fm = (pageData.frontmatter || {}) as Record<string, unknown>
    const derived = derivePageDescription(fm, isEn, pageData.title, rel, pageData.description)
    if (derived) {
      pageData.description = derived
    }
  },

  transformHead(ctx) {
    const rel = String(ctx.pageData?.relativePath || ctx.page || '').replace(/\\/g, '/')
    const is404 = rel === '404.md' || rel === 'en/404.md'
    const isEn = rel === 'en' || rel.startsWith('en/')
    const fm = (ctx.pageData?.frontmatter || {}) as Record<string, unknown>
    const fmHead = Array.isArray(fm.head) ? fm.head : []

    const head: HeadConfig[] = []
    if (!is404) {
      head.push(['script', {}, languageDetectScript])
    }

    const rawTitle =
      (typeof fm.title === 'string' && fm.title.trim()) ||
      (typeof ctx.pageData?.title === 'string' && ctx.pageData.title.trim()) ||
      ''
    const ogTitle = rawTitle
      ? rawTitle.includes('ReverseLab')
        ? rawTitle
        : `${rawTitle} | ReverseLab`
      : isEn
        ? 'ReverseLab — Open-Source Reverse Engineering Lab'
        : 'ReverseLab — 开源逆向工程实验环境'

    const rawDesc = derivePageDescription(fm, isEn, rawTitle, rel, ctx.pageData?.description)
    const ogDesc =
      rawDesc ||
      (isEn
        ? '211 executable knowledge-base articles + 100+ MCP automation tools across CTF, Android APK, Windows PE, crypto, and game security.'
        : '211 篇可执行知识库文章 + 100+ MCP 自动化工具，覆盖 CTF/APK/PE/加密/游戏作弊全领域。')

    if (rawDesc && !hasHeadTag(fmHead, 'meta', 'name', 'description')) {
      head.push(['meta', { name: 'description', content: rawDesc }])
    }
    if (!hasHeadTag(fmHead, 'meta', 'property', 'og:title')) {
      head.push(['meta', { property: 'og:title', content: ogTitle }])
    }
    if (!hasHeadTag(fmHead, 'meta', 'property', 'og:description')) {
      head.push(['meta', { property: 'og:description', content: ogDesc }])
    }

    if (!is404 && rel) {
      const urlPath = '/' + rel.replace(/(^|\/)index\.md$/, '$1').replace(/\.md$/, '')
      const canonical = `${siteUrl}${urlPath}`
      if (!hasHeadTag(fmHead, 'link', 'rel', 'canonical')) {
        head.push(['link', { rel: 'canonical', href: canonical }])
      }
      if (!hasHeadTag(fmHead, 'meta', 'property', 'og:url')) {
        head.push(['meta', { property: 'og:url', content: canonical }])
      }
    }

    return head
  },

  // kb/ 文章里的相对链接可能指向仓库内站点范围之外的文件
  // （scripts/、tools/、cases/、boards/ 等），GitHub 上有效，站点构建时仅忽略
  // 指向非站点仓库目录的链接；站点内部 /kb/、/en/、/faq、/mcp-tools 死链保持报错。
  ignoreDeadLinks: [
    (href) =>
      /(?:^|\/)(?:scripts|tools|cases|boards|templates|samples|exports|notes|reports|patches|projects|docs|mcps|reverselab_core|\.github)(?:\/|$)/.test(href) ||
      /(?:^|\/)(?:CLAUDE|AGENTS|AI-USAGE|PUBLICATION|CONTRIBUTING|USAGE|PRODUCT|START|CHANGELOG)\.md$/i.test(href) ||
      /^localhost(?::\d+)?\b/i.test(href),
  ],

  sitemap: {
    // Trailing slash ensures relative URLs retain any sub-path deployment prefix.
    hostname: `${siteUrl}/`,
    transformItems: (items) => {
      const excluded = new Set(['404', '404.html', 'en/404', 'en/404.html'])
      return items.filter((item) => !excluded.has(item.url))
    },
  },

  vite: {
    // site/kb is synced as a real directory by scripts/ensure-kb.mjs;
    // keep symlinks=false so Vite resolves site modules deterministically.
    resolve: {
      symlinks: false,
    },
  },
})

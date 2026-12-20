import type { Theme } from 'vitepress'
import DefaultTheme from 'vitepress/theme-without-fonts'
import './custom.css'
import '@fontsource/ibm-plex-sans/latin-400.css'
import '@fontsource/ibm-plex-sans/latin-500.css'
import '@fontsource/ibm-plex-sans/latin-600.css'
import '@fontsource/ibm-plex-sans/latin-700.css'
import '@fontsource/jetbrains-mono/latin-400.css'
import '@fontsource/jetbrains-mono/latin-500.css'
import HomePage from './HomePage.vue'
import McpToolsPage from './McpToolsPage.vue'

export default {
  extends: DefaultTheme,
  enhanceApp({ app, router }) {
    app.component('HomePage', HomePage)
    app.component('McpToolsPage', McpToolsPage)

    // Remember the user's language choice (e.g. the nav language switch).
    // First-visit auto-detection is handled by the inline script in
    // config.mts (transformHead); this persists manual switches so the
    // auto-redirect does not override them.
    const prevAfterRouteChange = router.onAfterRouteChange
    router.onAfterRouteChange = (to) => {
      try {
        const rawBase = (import.meta.env.BASE_URL || '/').replace(/\/+$/, '')
        const rel = rawBase && (to === rawBase || to.startsWith(rawBase + '/')) ? to.slice(rawBase.length) || '/' : to
        const isEn = rel === '/en' || rel.startsWith('/en/')
        localStorage.setItem('rl-lang', isEn ? 'en' : 'zh')
      } catch {
        /* storage unavailable — ignore */
      }
      return prevAfterRouteChange?.(to)
    }
  },
} satisfies Theme

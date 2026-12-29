const TOOLS = { aa: 'Analytics', target: 'Target', aam: 'Audience Manager', adcloud: 'Advertising', ecid: 'Visitor ID (ECID)' }
const ADOBE = /demdex\.net|omtrdc\.net|everesttech\.net|\/b\/ss\//
const seen = []
const el = id => document.getElementById(id)

const describe = url => {
    if (/\/b\/ss\//.test(url)) return 'Analytics page view'
    if (/dpm\.demdex\.net\/id/.test(url)) return 'Visitor ID request'
    if (/dest5\.html|ibs:|everesttech/.test(url)) return 'Ad-partner sync'
    return 'Other Adobe request'
}

const render = () => {
    const optIn = window.adobe && window.adobe.optIn
    const chosen = optIn && optIn.status === 'complete'
    el('tools').innerHTML = Object.entries(TOOLS).map(([key, name]) => {
        const state = chosen ? (optIn.permissions[key] ? 'Allowed' : 'Refused') : 'Waiting for a choice'
        return `<tr><th>${name}</th><td id="tool-${key}">${optIn ? state : 'Adobe did not load'}</td></tr>`
    }).join('')
    el('requests').textContent = seen.map(url => `${describe(url)}: ${url.split('?')[0]}`).join('\n') || 'None'
    el('cookies').textContent = document.cookie.split('; ').filter(c => /^(AMCV|s_|demdex|mbox)/.test(c)).map(c => c.split('=')[0]).join('\n') || 'None'
}

new PerformanceObserver(list => {
    seen.push(...list.getEntries().map(e => e.name).filter(url => ADOBE.test(url)))
}).observe({ type: 'resource', buffered: true })

el('hit').addEventListener('click', () => window.s && window.s.t())
el('reset').addEventListener('click', () => {
    const parts = location.hostname.split('.')
    const domains = ['', ...parts.map((_, i) => `; domain=.${parts.slice(i).join('.')}`)]
    document.cookie.split('; ').forEach(c => domains.forEach(d => {
        document.cookie = `${c.split('=')[0]}=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT${d}`
    }))
    localStorage.clear()
    sessionStorage.clear()
    location.reload()
})
setInterval(render, 500)
render()

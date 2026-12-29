const TOOLS = { aa: 'Analytics', target: 'Target', aam: 'Audience Manager', adcloud: 'Advertising', ecid: 'Visitor ID (ECID)' }
const REQUESTS = [
    [/\/b\/ss\//, 'Adobe Analytics page view'],
    [/dpm\.demdex\.net\/id/, 'Adobe visitor ID request'],
    [/dest5\.html|ibs:|everesttech/, 'Adobe ad-partner sync'],
    [/demdex\.net|omtrdc\.net/, 'Other Adobe request'],
    [/googletagmanager\.com\/gtag/, 'Google Analytics 4'],
    [/connect\.facebook\.net\/.*fbevents/, 'Meta pixel']
]
const seen = []
const el = id => document.getElementById(id)

document.body.insertAdjacentHTML('beforeend', `
<p>The Privy Consent extension running in our Adobe sandbox. Choose in the banner and watch what is allowed to run.</p>
<nav><a href="/adobe-lab/${location.search}">Page 1</a><a href="/adobe-lab/page-2/${location.search}">Page 2</a></nav>
<p><button id="hit">Send a test page view</button><button id="reset">Start again as a new visitor</button></p>
<h2>What Adobe is allowed to do</h2><table><tbody id="tools"></tbody></table>
<h2>Requests on this page</h2><pre id="requests">None</pre>
<h2>Adobe cookies</h2><pre id="cookies">None</pre>
<h2>Adobe property in use</h2><p id="property"></p>
<form id="own"><input id="embed" aria-label="Embed code" placeholder="Paste a Development embed code from Adobe"><button>Use this property</button><button type="button" id="ours">Use the default</button><p id="embed-error" role="alert"></p></form>
<p>Adobe Analytics page views go to a dummy address, so they show as failed in the Network tab and never reach a report. Seeing the request means Adobe tried to send it.</p>`)

const render = () => {
    const optIn = window.adobe && window.adobe.optIn
    const chosen = optIn && optIn.status === 'complete'
    el('tools').innerHTML = Object.entries(TOOLS).map(([key, name]) => {
        const state = chosen ? (optIn.permissions[key] ? 'Allowed' : 'Refused') : 'Waiting for a choice'
        return `<tr><th>${name}</th><td id="tool-${key}">${optIn ? state : 'Adobe did not load'}</td></tr>`
    }).join('')
    el('requests').textContent = seen.join('\n') || 'None'
    el('cookies').textContent = document.cookie.split('; ').filter(c => /^(AMCV|s_|demdex|mbox)/.test(c)).map(c => c.split('=')[0]).join('\n') || 'None'
    el('property').textContent = window._satellite?.property?.name || 'Adobe did not load'
}

new PerformanceObserver(list => list.getEntries().forEach(({ name: url }) => {
    const match = REQUESTS.find(([pattern]) => pattern.test(url))
    if (match) seen.push(`${match[1]}: ${url.split('?')[0]}`)
})).observe({ type: 'resource', buffered: true })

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
el('ours').addEventListener('click', () => { location.search = '' })
el('own').addEventListener('submit', event => {
    event.preventDefault()
    const found = el('embed').value.match(/b817a367057f\/([0-9a-f]{12}\/launch-[0-9a-f]{12})-development/)
    if (found) location.search = `?library=${found[1]}`
    else el('embed-error').textContent = 'That is not a Development embed code from our Adobe account.'
})
setInterval(render, 500)
render()

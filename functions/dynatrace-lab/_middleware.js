// Plays the server-side OneAgent: every lab page response sets dtCookie before any script runs, as tataaig.com does (PRI-4157).
const COOKIE = 'dtCookie7t1b4zro'
const APP = 'bb74b0ebd6694de7'

function sessionValue() {
    const id = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase()
    return `v_4_srv_1_sn_${id}_perc_100000_ol_0_mul_1_app-3A${APP}_1`
}

export async function onRequest({ request, next }) {
    const res = await next()
    if (!(res.headers.get('content-type') || '').includes('text/html')) return res
    const has = (request.headers.get('cookie') || '').split(/;\s*/).some((c) => c.startsWith(`${COOKIE}=`))
    if (has) return res
    const out = new Response(res.body, res)
    out.headers.append('set-cookie', `${COOKIE}=${sessionValue()}; Path=/`)
    out.headers.set('cache-control', 'no-store')
    return out
}

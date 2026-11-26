// Serves the font lab's brand font after 2.5 s, for the slow-font case (PRI-3143).
export async function onRequestGet({ request, env }) {
    await new Promise((resolve) => setTimeout(resolve, 2500))
    const font = await env.ASSETS.fetch(new URL('/font-lab/brand.woff2', request.url))
    const res = new Response(font.body, font)
    res.headers.set('content-type', 'font/woff2')
    res.headers.set('cache-control', 'no-store')
    return res
}

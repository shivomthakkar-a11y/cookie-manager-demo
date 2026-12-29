// Loads our sandbox library, or another one from the same Adobe company via ?library=<property>/<launch-id>.
;(() => {
    const own = new URLSearchParams(location.search).get('library') || ''
    const path = /^[0-9a-f]{12}\/launch-[0-9a-f]{12}$/.test(own) ? own : 'd0ba7982e2ba/launch-e778e5887228'
    // document.write keeps the library synchronous, as on a client's page.
    document.write(`<script src="https://assets.adobedtm.com/b817a367057f/${path}-development.min.js"><\/script>`)
})()

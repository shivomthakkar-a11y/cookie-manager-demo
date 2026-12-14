
        const cookieName = 'privyConsent'
        const categorizedCookies = {"NECESSARY":[{"cookie_master_name":"privyConsent","cookie_domain":"cookie-manager-demo.pages.dev","expiry":"1 year"}],"FUNCTIONAL":[{"cookie_master_name":"lab_pref","cookie_domain":"cookie-manager-demo.pages.dev","expiry":"1 year"}],"ANALYTICS":[{"cookie_master_name":"_wingify_consent","cookie_domain":".cookie-manager-demo.pages.dev","expiry":"1 year"},{"cookie_master_name":"_wingify_uuid","cookie_domain":".cookie-manager-demo.pages.dev","expiry":"1 year"}],"MARKETING":[{"cookie_master_name":"lab_ads","cookie_domain":".cookie-manager-demo.pages.dev","expiry":"1 year"}]};
        const tagsList = [{"host":"edge.wingify.net","categories":["ANALYTICS"],"type":"script"},{"host":"collect.wingify.net","categories":["ANALYTICS"],"type":"script"}];
        const RELOAD_ON_CONSENT = false;
        const BROWSER_LANGUAGE_ENABLED = false;
        // FR-15. Baked for the context line. The version is a profile code. A-5, Q-6.
        const PRIVY_BANNER_ID = "56b279f0-048c-4005-a0d3-c59c9f348bfa";
        const PRIVY_SCRIPT_VERSION = "lab";
        const DEFAULT_BANNER_LANGUAGE = "en";
        const PRIVY_PATH_LANGUAGE_ALIASES = {"english":"en","en":"en","assamese":"as","as":"as","bengali":"bn","bn":"bn","bodo":"br","dogri":"doi","doi":"doi","konkani":"gom","gom":"gom","gujarati":"gu","gu":"gu","hindi":"hi","hi":"hi","kannada":"kn","kn":"kn","maithili":"mai","mai":"mai","malayalam":"ml","ml":"ml","manipuri":"mni-Mtei","mni-mtei":"mni-Mtei","marathi":"mr","mr":"mr","nepali":"ne","ne":"ne","oriya":"or","or":"or","punjabi":"pa","pa":"pa","sanskrit":"sa","sa":"sa","sindhi":"sd","sd":"sd","santhali":"st","tamil":"ta","ta":"ta","telugu":"te","te":"te","urdu":"ur","ur":"ur","kashmiri":"ks","ks":"ks","bangla":"bn","odia":"or","panjabi":"pa","santali":"st","meitei":"mni-Mtei","brx":"br","sat":"st"};
        const PRIVY_NON_ISO_PACK_CODES = ["br","st"];
        /* eslint-disable */

// TRD-CKM-006 FR-1 to FR-8: host nonce support for a strict Content Security
// Policy. Inlined ahead of everything else, because document.currentScript is
// readable only while the bundle is still executing synchronously (FR-3).

// FR-2: the external contract, named here rather than left to implementation.
const PRIVY_NONCE_NAMESPACE = 'Privy'
const PRIVY_NONCE_KEY = 'nonce'

// Source-list grammar, used on the window channel only. The cap bounds what a
// hostile or broken host can hand us.
const PRIVY_NONCE_MAX_LENGTH = 256
const PRIVY_NONCE_PATTERN = /^[A-Za-z0-9+/\-_]{1,256}={0,2}$/

// FR-13. A string rather than a boolean: 'attribute' from a tag-manager embed
// and 'none' from a direct tag are different broken integrations.
let PRIVY_NONCE_CHANNEL = 'none'

/**
 * Bounds and shape-checks a candidate nonce.
 *
 * Window channel only: page script wrote it and no browser has ruled on it. The
 * attribute channel goes through privyElementNonce and is deliberately not
 * shape-checked. Never logged, never stored, never sent anywhere.
 *
 * @param {*} candidate - The raw value as it arrived.
 * @returns {string} The accepted nonce, or an empty string.
 */
function privyNormalizeNonce(candidate) {
    try {
        if (typeof candidate !== 'string') {
            return ''
        }
        const trimmed = candidate.trim()
        if (!trimmed || trimmed.length > PRIVY_NONCE_MAX_LENGTH) {
            return ''
        }
        return PRIVY_NONCE_PATTERN.test(trimmed) ? trimmed : ''
    } catch (e) {
        return ''
    }
}

/**
 * Reads the nonce off an element through the property, never the attribute.
 *
 * Browsers blank the nonce content attribute once the element is inserted, so
 * that a selector such as script[nonce=...] cannot read nonces back out of the
 * DOM. The value survives only on .nonce. getAttribute returns an empty string
 * here and nothing throws, so that mistake would be silent.
 *
 * @param {HTMLElement} element - The element to read.
 * @returns {string} The nonce the browser holds for this element, or ''.
 */
function privyElementNonce(element) {
    try {
        if (!element) {
            return ''
        }
        // Length-capped, deliberately not shape-checked. PRIVY_NONCE_PATTERN is
        // the policy parser's grammar; an element's nonce is never parsed by it,
        // only compared to the policy by string equality. The browser has
        // already ruled on this value, and it only ever lands on a DOM property,
        // so a regex here could disagree with the browser and protect nothing.
        // The cap is a sanity bound, not a security control.
        const value = element.nonce
        if (typeof value !== 'string') {
            return ''
        }
        const trimmed = value.trim()
        return trimmed.length > 0 && trimmed.length <= PRIVY_NONCE_MAX_LENGTH ? trimmed : ''
    } catch (e) {
        return ''
    }
}

/**
 * FR-1: the first channel, our own loader element.
 *
 * currentScript is captured here rather than reused from PRIVY_EMBED_SCRIPT,
 * which is declared in a module the IAB family concatenates last.
 *
 * @returns {string} The nonce on our loader tag, or ''.
 */
function privyNonceFromLoader() {
    try {
        if (typeof document === 'undefined') {
            return ''
        }
        return privyElementNonce(document.currentScript)
    } catch (e) {
        return ''
    }
}

/**
 * FR-2: the fallback channel, window.Privy.nonce, for tag-manager embeds where
 * document.currentScript is null.
 *
 * ADR-1 records the limit: under a nonce-only policy with no strict-dynamic an
 * injected loader is refused and never runs to read this key.
 *
 * @returns {string} The nonce the host published, or ''.
 */
function privyNonceFromWindow() {
    try {
        if (typeof window === 'undefined') {
            return ''
        }
        const namespace = window[PRIVY_NONCE_NAMESPACE]
        if (!namespace || typeof namespace !== 'object') {
            // A host that owns window.Privy as a function or a string is left
            // alone, as _privyEnsureApiNamespace does.
            return ''
        }
        return privyNormalizeNonce(namespace[PRIVY_NONCE_KEY])
    } catch (e) {
        return ''
    }
}

/**
 * FR-3: resolved once, at first execution, and held for the page view.
 *
 * A sequential probe rather than a branch on embed method, so a direct tag that
 * lost its attribute to a proxy or a cache still reaches the fallback.
 */
const PRIVY_NONCE = (function () {
    try {
        const fromLoader = privyNonceFromLoader()
        if (fromLoader) {
            PRIVY_NONCE_CHANNEL = 'attribute'
            return fromLoader
        }
        const fromWindow = privyNonceFromWindow()
        if (fromWindow) {
            PRIVY_NONCE_CHANNEL = 'window'
            return fromWindow
        }
        return ''
    } catch (e) {
        return ''
    }
})()

/**
 * Which channel resolved, for the FR-13 diagnostics line. Never the value.
 *
 * @returns {string} 'attribute', 'window' or 'none'.
 */
function privyNonceChannel() {
    return PRIVY_NONCE_CHANNEL
}

/**
 * FR-5, FR-6: stamp an element the banner created, before it is inserted.
 *
 * Before insertion, because the browser evaluates the policy when the element
 * enters the document. A no-op where no nonce resolved (FR-6), which is what
 * makes this safe to ship to every client unconditionally.
 *
 * @param {HTMLElement} element - A style or script element we created.
 * @returns {boolean} True when a nonce was applied.
 */
function privyStampNonce(element) {
    try {
        if (!element || !PRIVY_NONCE) {
            return false
        }
        element.nonce = PRIVY_NONCE
        return true
    } catch (e) {
        // Not an error path. Reporting it would put a line on every page of
        // every client who does not use CSP.
        return false
    }
}

/**
 * FR-7, FR-8: carry a nonce onto a replacement for a withheld element.
 *
 * Ordering is load-bearing. The caller must exclude 'nonce' from its attribute
 * copy and this must run after it: a blanked nonce attribute is still present
 * with an empty value, and writing an empty nonce clears the internal slot.
 * Nothing throws, so the symptom is a tag that quietly stops firing.
 *
 * A nonce the host granted is preserved, not replaced: carrying forward the
 * host's own trust decision is not Privy making one.
 *
 * @param {HTMLElement} original - The withheld element being replaced.
 * @param {HTMLElement} replacement - The fresh element, not yet inserted.
 * @returns {string} 'preserved', 'withheld' or 'none'.
 */
function privyCarryNonce(original, replacement) {
    try {
        if (!replacement) {
            return 'none'
        }
        const granted = privyElementNonce(original)
        if (granted) {
            replacement.nonce = granted
            return 'preserved'
        }
        if (!PRIVY_NONCE) {
            // FR-6. 'none' is a page with no policy, 'withheld' is a decision on
            // a page that has one, and the two must stay distinct.
            return 'none'
        }
        // Never stamped with Privy's own nonce (ADR-3): a nonce carries no
        // origin restriction, so that would make Privy an authority on what the
        // host trusts. The cost is that under a nonce-only policy this tag is
        // refused unless the host nonces it themselves.
        return 'withheld'
    } catch (e) {
        // Reported, not escalated. A reload cannot fix a nonce that will not
        // apply, and an unstamped tag is a refused tag, which is the safe
        // direction.
        try {
            console.error('[privy] could not carry a nonce onto a restored element:', e && e.message ? e.message : e)
        } catch (e2) {
            /* never throw from the error path */
        }
        return 'none'
    }
}

        /* eslint-disable */

// TRD-CKM-006 FR-9, FR-10 and FR-14: one delegated listener in place of the
// sixteen inline event handler attributes the templates used to carry. A nonce
// cannot authorise an attribute, so under a strict policy the handlers had to
// go rather than be authorised. TRD-CKM-006 section 7 and ADR-6 have the rule.

const PRIVY_ACTION_ATTRIBUTE = 'data-privy-action'
const PRIVY_ACTION_ARG_PREFIX = 'data-privy-arg'
// One more than the widest handler. toggleCookiePurposes takes two; nothing
// takes three, and a cap keeps a malformed DOM from driving an unbounded loop.
const PRIVY_ACTION_MAX_ARGS = 2

/**
 * Escapes a value for an HTML attribute.
 *
 * Today's four arguments are a category enum, a validated language code and two
 * generated ids, none of which can carry a quote. This keeps that true if the
 * sources ever widen.
 *
 * @param {*} value - The value to place in an attribute.
 * @returns {string} The escaped value.
 */
function privyAttr(value) {
    try {
        if (value === null || value === undefined) {
            return ''
        }
        return String(value)
            .replace(/&/g, '&amp;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
    } catch (e) {
        return ''
    }
}

/**
 * Builds the markup fragment that wires one control to an action.
 *
 * A helper so the convention lives in one place rather than at sixteen call
 * sites, one of which would eventually drift.
 *
 * @param {string} action - The action name, matching a dispatch table key.
 * @param {...*} args - Zero, one or two arguments for the handler.
 * @returns {string} Attributes to interpolate into an element's open tag.
 */
function privyAction(action) {
    try {
        let out = PRIVY_ACTION_ATTRIBUTE + '="' + privyAttr(action) + '"'
        for (let i = 1; i < arguments.length && i <= PRIVY_ACTION_MAX_ARGS; i++) {
            out += ' ' + PRIVY_ACTION_ARG_PREFIX + (i - 1) + '="' + privyAttr(arguments[i]) + '"'
        }
        return out
    } catch (e) {
        return ''
    }
}

/**
 * The dispatch table, built on demand.
 *
 * At click time, not at load: submitConsentHandler is a const alias a top-level
 * table could read before initialisation, and the two families define different
 * subsets, so a bare reference to the other family's handler is a ReferenceError
 * rather than undefined. Hence typeof on every entry.
 *
 * Object.create(null) because the action name arrives from a DOM the host page
 * also writes to, so '__proto__' and friends must resolve to nothing. The
 * own-property check below is the second half of that guard.
 *
 * @returns {Object} Action name to function, with no inherited keys.
 */
function privyActionTable() {
    const table = Object.create(null)
    const add = function (name, fn) {
        if (typeof fn === 'function') {
            table[name] = fn
        }
    }

    // General family.
    add('showDropdown', typeof showDropdown === 'function' ? showDropdown : null)
    add('viewCookieDetails', typeof viewCookieDetails === 'function' ? viewCookieDetails : null)
    add('submitConsent', typeof submitConsent === 'function' ? submitConsent : null)

    // IAB TCF family.
    add('submitIabConsent', typeof submitIabConsent === 'function' ? submitIabConsent : null)
    add('toggleCookiePurposes', typeof toggleCookiePurposes === 'function' ? toggleCookiePurposes : null)

    // Both families.
    add('toggleBanner', typeof toggleBanner === 'function' ? toggleBanner : null)
    add('toggleLanguageDropdown', typeof toggleLanguageDropdown === 'function' ? toggleLanguageDropdown : null)
    add('selectLanguage', typeof selectLanguage === 'function' ? selectLanguage : null)

    // Per-family alias: submitIabConsent in the IAB family, submitConsent in
    // the general one. That target has to survive the rebind.
    add('submitConsentHandler', typeof submitConsentHandler === 'function' ? submitConsentHandler : null)

    return table
}

/**
 * Reads the arguments a control declared, in order.
 *
 * Reading stops at the first gap, so a control declaring arg1 without arg0
 * passes nothing rather than silently shifting its arguments left.
 *
 * @param {HTMLElement} element - The control that was activated.
 * @returns {Array} The declared arguments.
 */
function privyActionArgs(element) {
    const args = []
    try {
        for (let i = 0; i < PRIVY_ACTION_MAX_ARGS; i++) {
            const value = element.getAttribute(PRIVY_ACTION_ARG_PREFIX + i)
            if (value === null) {
                break
            }
            args.push(value)
        }
    } catch (e) {
        return args
    }
    return args
}

/**
 * FR-9, FR-14: the single click listener behind every banner control.
 *
 * Each invocation is isolated because the inline handlers it replaces failed
 * independently by construction: one throwing onclick left every other button
 * working, and one listener without a per-action guard would not.
 *
 * @returns {void}
 */
function privyBindDelegatedActions() {
    try {
        if (typeof document === 'undefined' || document.__privyActionsBound === true) {
            return
        }
        document.__privyActionsBound = true

        // Capture, not bubble. Capture runs document -> target, so a host page
        // calling stopPropagation cannot silently kill every banner control.
        document.addEventListener('click', function (event) {
            let control = null
            try {
                const target = event && event.target
                if (!target || typeof target.closest !== 'function') {
                    return
                }
                control = target.closest('[' + PRIVY_ACTION_ATTRIBUTE + ']')
                if (!control) {
                    return
                }
            } catch (e) {
                return
            }

            let action = ''
            try {
                action = control.getAttribute(PRIVY_ACTION_ATTRIBUTE) || ''
            } catch (e) {
                return
            }
            if (!action) {
                return
            }

            const table = privyActionTable()
            // Own-property resolution, never a bare lookup: nothing reaches the
            // call below unless we put it in the table ourselves.
            if (!Object.prototype.hasOwnProperty.call(table, action)) {
                return
            }

            try {
                table[action].apply(null, privyActionArgs(control))
            } catch (e) {
                // FR-14, on the ungated error path: a control that does nothing
                // when clicked must not be hideable behind a diagnostics switch.
                try {
                    console.error('[privy] banner action "' + action + '" failed:', e && e.message ? e.message : e)
                } catch (e2) {
                    /* never throw from the error path */
                }
            }
        }, true)
    } catch (e) {
        try {
            console.error('[privy] could not bind banner controls:', e && e.message ? e.message : e)
        } catch (e2) {
            /* never throw from the error path */
        }
    }
}

// Installed the moment the bundle executes. On document rather than the banner
// container because the banner is re-rendered on a language switch and a
// container-bound listener would die with it. The bound flag makes a second
// call a no-op.
privyBindDelegatedActions()

        /* eslint-disable */

// TRD-CKM-002: pre-consent watchdog.

// Captured at first script execution.
const PRIVY_WD_START = (function () {
    try {
        return performance.now()
    } catch (e) {
        return 0
    }
})()

// FR-7. When blocking came online. The engine waits for parse-complete (D-7), so a
// tag the parser reached after this script but before then was never decided.
let PRIVY_WD_ONLINE = null

// FR-7. What the visitor had granted at that same moment, keyed by a tag's category
// list. Read once then, not at report time, so consent given or withdrawn while the
// page loads cannot change what the early requests were.
let PRIVY_WD_GRANTS = null

function privyWatchdogMarkOnline() {
    try {
        if (PRIVY_WD_ONLINE === null) PRIVY_WD_ONLINE = performance.now()
    } catch (e) {
        // the cutoff falls back to first execution
    }
    if (PRIVY_WD_GRANTS === null) PRIVY_WD_GRANTS = privyWatchdogReadGrants()
}

function privyWatchdogCutoff() {
    return PRIVY_WD_ONLINE === null ? PRIVY_WD_START : PRIVY_WD_ONLINE
}

// True when the document had already finished parsing before this script ran.
const PRIVY_WD_LOADED_LATE = (function () {
    try {
        return document.readyState !== 'loading'
    } catch (e) {
        return false
    }
})()

// Caps each detail list so a pathological page cannot build an unbounded array.
const PRIVY_WD_MAX_ITEMS = 200

// ADR D-2. One bucket per element; the total is the union of the four.
const PRIVY_WD_BUCKETS = ['blocked', 'firedWithConsent', 'firedByIgnore', 'firedOtherwise']

const PRIVY_WD_SEEN = (function () {
    const seen = {}
    for (let i = 0; i < PRIVY_WD_BUCKETS.length; i++) {
        try {
            seen[PRIVY_WD_BUCKETS[i]] = new WeakSet()
        } catch (e) {
            seen[PRIVY_WD_BUCKETS[i]] = null
        }
    }
    return seen
})()

const PRIVY_WD_COUNTS = { blocked: 0, firedWithConsent: 0, firedByIgnore: 0, firedOtherwise: 0 }

// Capped detail, only ever read under the console command.
const PRIVY_WD_ITEMS = { blocked: [], firedByIgnore: [], firedOtherwise: [] }
let PRIVY_WD_OTHERWISE_UNLISTED = 0

// FR-7. Every marked URL in full, uncapped unlike the item list, so a marked tag the
// browser fetched early is never also reported as fired pre-consent.
const PRIVY_WD_IGNORED_URLS = Object.create(null)

// FR-7. The full request URL, query included, so one marked URL cannot hide an unmarked
// request to the same path. The fragment never reaches the network, so it is dropped.
function privyWatchdogRequestKey(raw) {
    try {
        const u = new URL(raw, privyWatchdogBaseUrl())
        u.hash = ''
        return u.href
    } catch (e) {
        return String(raw || '')
    }
}

// FR-8 and D-2's mechanism.
const PRIVY_EL_ID_ATTRIBUTE = 'privy-el-id'
let PRIVY_EL_ID_NEXT = 1

// FR-13: failures at either blocking decision land here.
let PRIVY_WD_ERRORED = 0

// Q-7 reload signal. G4: install failures are counted apart from element ones.
let PRIVY_WD_INSTALL_FAILED = 0
let PRIVY_WD_SWEEP_FAILED = false

// ADR D-12. <base href> moves this off location.href; the wrong base names nothing.
function privyWatchdogBaseUrl() {
    try {
        if (typeof document !== 'undefined' && document.baseURI) {
            return document.baseURI
        }
    } catch (e) {
        // fall through to the document URL
    }
    try {
        return window.location.href
    } catch (e2) {
        return undefined
    }
}

function privySafeUrl(raw) {
    try {
        if (!raw) return ''
        const u = new URL(raw, privyWatchdogBaseUrl())
        // Never the code a javascript: URL carries.
        if (u.protocol === 'javascript:') return 'javascript:'
        // A blob: URL's path already starts with its origin, so print it once.
        if (u.protocol === 'blob:') return 'blob:' + u.pathname
        // A data: or about: URL has no origin. Name it by scheme and media type,
        // or the row reads "null" followed by the whole inline body.
        if (u.origin === 'null') {
            if (u.protocol === 'data:') return 'data:' + u.pathname.split(/[;,]/)[0]
            return u.protocol + (u.host ? '//' + u.host : '') + u.pathname
        }
        return u.origin + u.pathname
    } catch (e) {
        // Relative or malformed: strip anything from the first separator on.
        try {
            return String(raw).split('?')[0].split('#')[0]
        } catch (e2) {
            return ''
        }
    }
}

// The category the tag list holds for a URL, or blank when nothing recognises it.
function privyWatchdogCategory(url) {
    try {
        return getUrlDetails(url).categories.join(', ')
    } catch (e) {
        return ''
    }
}

// Whether an item belongs to the page's own host (ADR D-11).
function privyWatchdogIsFirstParty(url) {
    try {
        if (!url) return true
        const u = new URL(url, privyWatchdogBaseUrl())
        return u.host === window.location.host
    } catch (e) {
        return true
    }
}

// FR-9. Fired otherwise lists third-party site tags. Privy's own tag and anything
// that is not a web URL, such as an extension script or an inline image, is not one.
function privyWatchdogIsUnlisted(url) {
    try {
        // Parsed first, or the first-party check's own catch would hide a URL that fails to parse.
        const u = new URL(url, privyWatchdogBaseUrl())
        if (privyWatchdogIsFirstParty(url)) return true
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return true
        // The asset path ends in the banner id the bundle carries (FR-15).
        return typeof PRIVY_BANNER_ID !== 'undefined' && !!PRIVY_BANNER_ID && u.pathname.split('/').pop() === String(PRIVY_BANNER_ID)
    } catch (e) {
        // Listed rather than hidden, the same way a failed consent read counts the tag.
        return false
    }
}

// FR-13. The caller states the bucket: only it knows whether the element was parked.
let PRIVY_WD_STORAGE_ERROR_PRINTED = false

function privyWatchdogRecordError(where, err, element, bucket, url) {
    try {
        PRIVY_WD_SWEEP_FAILED = true
        // G4. Only per-element failures count here, or the summary miscounts.
        if (element) {
            PRIVY_WD_ERRORED += 1
            // Named, or a storage-blocked page prints a blocked list of blank rows.
            privyWatchdogRecord(element, bucket || 'firedOtherwise', url || '')
        } else {
            PRIVY_WD_INSTALL_FAILED += 1
        }
        // Blocked storage fails every decision the same way: print it once; the report has the count.
        const storageError = privyWatchdogStorageBlocked() && /insecure|storage|denied/i.test(String(err && err.message))
        if (storageError && PRIVY_WD_STORAGE_ERROR_PRINTED) return
        if (storageError) PRIVY_WD_STORAGE_ERROR_PRINTED = true
        PRIVY_CONSOLE.error('[privy] blocking decision failed at ' + where + ':', err && err.message ? err.message : err)
    } catch (e) {
        // never throw from the error path
    }
}

// A-7. Read-only and never throws, so diagnostics cannot change blocking. PRD 14.
function privyWatchdogStorageBlocked() {
    try {
        localStorage.getItem(cookieName)
        return false
    } catch (e) {
        return true
    }
}

// FR-5. At first script execution, not at init, or it would fire on every page.
function privyWatchdogGoogleStartedFirst() {
    try {
        if (typeof window.google_tag_manager !== 'undefined') return true
        if (typeof window.gtag === 'function') return true
        const dl = window.dataLayer
        if (Array.isArray(dl)) {
            for (let i = 0; i < dl.length; i++) {
                const entry = dl[i]
                if (entry && entry.event === 'gtm.js') return true
            }
        }
        return false
    } catch (e) {
        return false
    }
}

// Evaluated now, at first script execution, and read later by the summary.
const PRIVY_WD_GOOGLE_FIRST = privyWatchdogGoogleStartedFirst()

// D-15. Diagnostics only, cached and lazy: a read per decision is what A-7 breaks.
let PRIVY_WD_STAMPING = null
function privyWatchdogStampingEnabled() {
    if (PRIVY_WD_STAMPING === null) {
        try {
            PRIVY_WD_STAMPING = privyDiagnosticsEnabled()
        } catch (e) {
            PRIVY_WD_STAMPING = false
        }
    }
    return PRIVY_WD_STAMPING
}

// FR-6 and FR-8: read the finished page and count what the browser did.
function privyWatchdogRecord(element, bucket, url) {
    try {
        const seen = PRIVY_WD_SEEN[bucket]
        if (!seen || !element || typeof element !== 'object') return

        // Already counted? Two ways to have been, and both matter.
        if (privyWatchdogAttribute(element, PRIVY_EL_ID_ATTRIBUTE)) return
        for (let i = 0; i < PRIVY_WD_BUCKETS.length; i++) {
            const other = PRIVY_WD_SEEN[PRIVY_WD_BUCKETS[i]]
            if (other && other.has(element)) return
        }
        seen.add(element)
        PRIVY_WD_COUNTS[bucket] += 1

        try {
            if (privyWatchdogStampingEnabled() && typeof element.setAttribute === 'function') {
                element.setAttribute(PRIVY_EL_ID_ATTRIBUTE, String(PRIVY_EL_ID_NEXT++))
            }
        } catch (stampError) {
            // Still counted, falling back to object identity alone.
        }

        const name = privySafeUrl(url)
        if (bucket === 'firedByIgnore' && url) PRIVY_WD_IGNORED_URLS[privyWatchdogRequestKey(url)] = true
        if (bucket === 'firedOtherwise') {
            // ADR D-11. Counted but never listed, or the output is unreadable.
            if (privyWatchdogIsUnlisted(url)) {
                PRIVY_WD_OTHERWISE_UNLISTED += 1
                return
            }
        }
        const items = PRIVY_WD_ITEMS[bucket]
        if (items && items.length < PRIVY_WD_MAX_ITEMS) {
            items.push({ name: name, category: privyWatchdogCategory(url) })
        }
    } catch (e) {
        // counting must never affect the page
    }
}

// FR-6: the four buckets and the total they reconcile against.
function privyWatchdogSnapshot() {
    const result = {
        total: 0,
        blocked: PRIVY_WD_COUNTS.blocked,
        firedWithConsent: PRIVY_WD_COUNTS.firedWithConsent,
        firedByIgnore: PRIVY_WD_COUNTS.firedByIgnore,
        firedOtherwise: PRIVY_WD_COUNTS.firedOtherwise,
        markerTooLate: 0,
        blockedItems: PRIVY_WD_ITEMS.blocked,
        ignoreItems: PRIVY_WD_ITEMS.firedByIgnore,
        otherwiseItems: PRIVY_WD_ITEMS.firedOtherwise,
        otherwiseUnlisted: PRIVY_WD_OTHERWISE_UNLISTED
    }
    result.total = result.blocked + result.firedWithConsent + result.firedByIgnore + result.firedOtherwise

    // FR-8. Read from the document: a late marker is not knowable at decision time.
    try {
        const late = document.querySelectorAll('[privy-data-src][' + PRIVY_MARKER_ATTRIBUTE + '="' + PRIVY_MARKER_IGNORE + '"]')
        result.markerTooLate = late.length
        for (let i = 0; i < result.blockedItems.length; i++) {
            result.blockedItems[i].tooLate = false
        }
        for (let i = 0; i < late.length; i++) {
            const parked = privyWatchdogAttribute(late[i], 'privy-data-src')
            for (let j = 0; j < result.blockedItems.length; j++) {
                if (result.blockedItems[j].name === privySafeUrl(parked)) {
                    result.blockedItems[j].tooLate = true
                    break
                }
            }
        }
    } catch (e) {
        // a diagnostics failure must never change blocking behaviour
    }
    return result
}

// Read an attribute without trusting the element to have the method.
function privyWatchdogAttribute(el, name) {
    try {
        if (!el || typeof el.getAttribute !== 'function') return ''
        return el.getAttribute(name) || ''
    } catch (e) {
        return ''
    }
}

// A consent read that throws counts as not granted, so it can never hide a leak.
function privyWatchdogGrantedNow(categories) {
    try {
        if (!categories || !categories.length) return false
        return hasUserConsent(categories) === true
    } catch (e) {
        return false
    }
}

// One consent read per category, not per tag, so a long list stays cheap. Per
// category because a URL can match rules of different categories and needs them all.
function privyWatchdogReadGrants() {
    const grants = Object.create(null)
    try {
        for (let i = 0; i < tagsList.length; i++) {
            const categories = tagsList[i].categories || []
            for (let j = 0; j < categories.length; j++) {
                if (!(categories[j] in grants)) grants[categories[j]] = privyWatchdogGrantedNow([categories[j]])
            }
        }
    } catch (e) {
        // no tag list: nothing is recorded as granted, so nothing is hidden
    }
    return grants
}

// Before blocking came online nothing has been read, so nothing counts as granted.
function privyWatchdogGranted(categories) {
    // A tag with no category is never withheld, so its early request was allowed.
    if (!categories || !categories.length) return true
    if (PRIVY_WD_GRANTS === null) return false
    return categories.every((category) => PRIVY_WD_GRANTS[category] === true)
}

// FR-7: what the browser requested before blocking came online, for a tag the
// visitor had not granted. A granted tag that started early was allowed, not leaked.
function privyWatchdogFiredBeforeStart() {
    // names: every listed URL, uncapped, so FR-7's overlap can be named per row.
    const out = { count: 0, items: [], names: Object.create(null) }
    try {
        if (typeof performance === 'undefined' || !performance.getEntriesByType) return out
        const cutoff = privyWatchdogCutoff()
        const entries = performance.getEntriesByType('resource')
        for (let i = 0; i < entries.length; i++) {
            const entry = entries[i]
            // Cheap numeric test first; only then the tag-list scan.
            if (entry.startTime >= cutoff) continue
            const categories = getUrlDetails(entry.name).categories
            if (!categories.length) continue
            if (privyWatchdogGranted(categories)) continue
            // Allowed on purpose, and reported under fired by ignore.
            if (PRIVY_WD_IGNORED_URLS[privyWatchdogRequestKey(entry.name)] === true) continue
            const name = privySafeUrl(entry.name)
            out.count += 1
            out.names[name] = true
            if (out.items.length < PRIVY_WD_MAX_ITEMS) {
                out.items.push({
                    name: name,
                    category: categories.join(', '),
                    msBeforeBlocking: Math.round(cutoff - entry.startTime)
                })
            }
        }
    } catch (e) {
        // resource timing is unavailable or the buffer is gone
    }
    return out
}

// FR-15: the visitor's consent state, for the context line.
function privyWatchdogConsentState() {
    try {
        const parsed = parsedConsentData(getCookieDetails(cookieName))
        if (!parsed) return 'none'
        const granted = []
        Object.keys(parsed).forEach(function (key) {
            if (key !== 'update' && parsed[key] === true) granted.push(key)
        })
        if (parsed.update === true) return granted.length ? granted.join('+') : 'none'
        // Not confirmed on this banner, yet blocking still reads these categories, so a
        // choice made on another banner lets tags run while this one asks again.
        const optional = granted.filter(function (key) {
            return key !== 'NECESSARY'
        })
        return optional.length ? granted.join('+') + ' (from an earlier choice, not confirmed on this banner)' : 'none'
    } catch (e) {
        return privyWatchdogStorageBlocked() ? 'unknown (storage blocked)' : 'unknown (consent could not be read)'
    }
}

// Read a generation-time constant without assuming it was baked.
function privyWatchdogBaked(value) {
    try {
        return value === undefined || value === null || value === '' ? 'unknown' : String(value)
    } catch (e) {
        return 'unknown'
    }
}

// FR-15: a short local timestamp, so a screenshot carries its own time.
function privyWatchdogTimestamp() {
    try {
        const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
        const pad = function (n) {
            return n < 10 ? '0' + n : String(n)
        }
        const d = new Date()
        return pad(d.getDate()) + ' ' + months[d.getMonth()] + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes())
    } catch (e) {
        return ''
    }
}

// One summary per page view, not one per call site that asks for it.
let PRIVY_WD_REPORTED = false

// Schedule the summary for once the page has settled.
function privyWatchdogScheduleReport() {
    try {
        const run = function () {
            if (PRIVY_WD_REPORTED) return
            PRIVY_WD_REPORTED = true
            privyWatchdogReport()
        }
        if (document.readyState === 'complete') {
            // Already settled: give in-flight insertions a turn, then report.
            setTimeout(run, 0)
            return
        }
        window.addEventListener('load', function () {
            setTimeout(run, 0)
        })
        // Belt and braces: a page that never fires load still gets a summary.
        setTimeout(run, 5000)
    } catch (e) {
        // diagnostics must never throw
    }
}

// Print one detail group (PRD §2.1(d)). The list is capped, so say what is missing.
function privyWatchdogPrintGroup(heading, items, total) {
    PRIVY_CONSOLE.log(heading)
    for (let i = 0; i < items.length; i++) {
        const it = items[i]
        let row = '  ' + it.name
        if (it.category) row += '  [' + it.category + ']'
        if (it.msBeforeBlocking !== undefined) row += '  ' + it.msBeforeBlocking + 'ms before blocking started'
        if (it.tooLate) row += '  (marker appeared too late)'
        if (it.requestedEarly) row += '  (requested before blocking started)'
        PRIVY_CONSOLE.log(row)
    }
    try {
        const hidden = (typeof total === 'number' ? total : items.length) - items.length
        if (hidden > 0) {
            PRIVY_CONSOLE.log('[privy]   ... and ' + hidden + ' more, not listed')
        }
    } catch (e) {
        // the note is never worth failing the report for
    }
}

// The context line, summary and per-item detail for this page view.
function privyWatchdogReport() {
    try {
        if (PRIVY_WD_ERRORED > 0) {
            PRIVY_CONSOLE.error('[privy] ' + PRIVY_WD_ERRORED + ' element(s) failed their blocking decision')
            // Names the one cause behind N near-identical failures.
            if (privyWatchdogStorageBlocked()) {
                PRIVY_CONSOLE.error('[privy] storage is unavailable here, so every consent read failed')
            }
        }
        // G4. A sweep or install throw is not an element failure.
        if (PRIVY_WD_INSTALL_FAILED > 0) {
            PRIVY_CONSOLE.error('[privy] ' + PRIVY_WD_INSTALL_FAILED + ' engine failure(s) not tied to a single element')
        }

        // ADR D-8. One gate, the console command.
        if (!privyDiagnosticsEnabled()) return

        // D-2. The stamp gate answered at the first decision, this one reads live, so
        // enabling diagnostics after the sweep means no stamp and a restored element
        // counted twice. Say so rather than print best-effort numbers silently.
        if (!privyWatchdogStampingEnabled()) {
            PRIVY_CONSOLE.log('[privy] diagnostics were enabled after the sweep; counts are best effort')
        }

        const snap = privyWatchdogSnapshot()
        const leaked = privyWatchdogFiredBeforeStart()

        // FR-15: context first, so a screenshot stands alone as evidence.
        PRIVY_CONSOLE.log(
            '[privy] consent: ' +
                privyWatchdogConsentState() +
                ' · ' +
                privyWatchdogBaked(typeof window !== 'undefined' && window.location ? window.location.pathname : '') +
                ' · banner ' +
                privyWatchdogBaked(typeof PRIVY_BANNER_ID === 'undefined' ? '' : PRIVY_BANNER_ID) +
                ' · script ' +
                privyWatchdogBaked(typeof PRIVY_SCRIPT_VERSION === 'undefined' ? '' : PRIVY_SCRIPT_VERSION) +
                ' · ' +
                privyWatchdogTimestamp()
        )

        // FR-6: the four element buckets reconcile against the total.
        PRIVY_CONSOLE.log(
            '[privy] ' +
                snap.total +
                ' elements checked | Blocked: ' +
                snap.blocked +
                ' | Fired with consent: ' +
                snap.firedWithConsent +
                ' | Fired by ignore: ' +
                snap.firedByIgnore +
                ' | Fired otherwise: ' +
                snap.firedOtherwise +
                ' | Fired pre-consent: ' +
                leaked.count
        )

        if (snap.markerTooLate > 0) {
            PRIVY_CONSOLE.log('[privy] ' + snap.markerTooLate + ' element(s) carried the marker too late to be exempted')
        }
        if (PRIVY_WD_GOOGLE_FIRST) {
            PRIVY_CONSOLE.log('[privy] Google tags started before Privy on this page view')
        }
        if (PRIVY_WD_LOADED_LATE) {
            PRIVY_CONSOLE.log('[privy] the Privy script loaded after the page had parsed')
        }
        if (leaked.count > 0 && snap.blocked > 0) {
            PRIVY_CONSOLE.log('[privy] note: blocked and fired pre-consent can describe the same element')
        }

        // FR-7, D-12. Name that overlap per row. Approximate: both sides are reduced to
        // origin and path, so an early track.js?cb=1 also notes a withheld track.js?cb=2.
        for (let i = 0; i < snap.blockedItems.length; i++) {
            snap.blockedItems[i].requestedEarly = leaked.names[snap.blockedItems[i].name] === true
        }

        privyWatchdogPrintGroup('[privy] blocked (' + snap.blocked + '):', snap.blockedItems, snap.blocked)
        privyWatchdogPrintGroup('[privy] fired pre-consent (' + leaked.count + '):', leaked.items, leaked.count)
        privyWatchdogPrintGroup('[privy] fired by ignore (' + snap.firedByIgnore + '):', snap.ignoreItems, snap.firedByIgnore)
        privyWatchdogPrintGroup(
            '[privy] fired otherwise (' +
                snap.firedOtherwise +
                '), ' +
                snap.otherwiseUnlisted +
                ' not listed (first-party, Privy, browser extensions):',
            snap.otherwiseItems,
            // D-11 omits these by design, not by cap.
            snap.firedOtherwise - snap.otherwiseUnlisted
        )
    } catch (e) {
        // never let reporting affect the page
    }
}

        
            // A reload while the page is being left would cancel the navigation.
            let privyPageLeaving = false;
            window.addEventListener('pagehide', function () { privyPageLeaving = true; });
            window.addEventListener('pageshow', function () { privyPageLeaving = false; });
            function submitConsent(agreedCategories) {
                const cookieConsent = parsedConsentData(getCookieDetails(cookieName));
                processUserConsentBasedOnPreference(cookieConsent, agreedCategories, cookieName, COOKIE_LIFETIME_DAYS)
                setConsentedBannerId(`56b279f0-048c-4005-a0d3-c59c9f348bfa`)
                const requestData = {
                    user_preference: cookieConsent,
                    sid: getSessionId(),
                    data_principal_id: getPrivyDataPrincipalId(),
                    submission_type: agreedCategories
                };
                // Which language the notice was actually shown in, so the
                // consent record can evidence it. Omitted rather than guessed
                // when the banner never resolved a language.
                //
                // Gated on the flag: with language auto-selection off,
                // resolveInitialLanguage still returns the default, so
                // getCurrentBannerLanguage would be truthy and every banner
                // would attach the field and pay for the pack lookup the
                // server does to validate it. FR-6 says a banner with the flag
                // off behaves exactly as before, and that has to include the
                // wire payload, not only the opening language.
                const languageAutoSelectionOn =
                    typeof BROWSER_LANGUAGE_ENABLED !== 'undefined' && BROWSER_LANGUAGE_ENABLED;
                const languageShown = languageAutoSelectionOn && typeof getCurrentBannerLanguage === 'function'
                    ? getCurrentBannerLanguage()
                    : '';
                if (languageShown) {
                    requestData.language_shown = languageShown;
                }

                fetch(`https://privy.idfystaging.com/cookie-manager/cookie-banner/api/v1/consent/72c53aa1642b/56b279f0-048c-4005-a0d3-c59c9f348bfa`, {
                    method: "POST",
                    // Survives the page being left, so navigating away cannot cancel the save.
                    keepalive: true,
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify(requestData)
                })
                .then(response => {
                    privyDiagLog("submit response", response);
                    if (!response.ok) {
                        throw new Error('Failed to submit consent');
                    }
                    return response.json();
                })
                .then(() => {
                    privyDiagLog('Consent submitted successfully');
        if (typeof RELOAD_ON_CONSENT !== 'undefined' && RELOAD_ON_CONSENT) {
                        location.reload()
                        return // Stop execution if reloading
                    }
                    try {
                        processExistingElements()
                    } catch (e) {
                        console.error('Error in hot unblocking, reloading page:', e)
                        location.reload()
                    }
                })
                .catch(error => {
                    console.error('Error submitting consent:', error);
                    if (!privyPageLeaving) {
                        location.reload();
                    }
                });
            }
        
        
        const template = {"bannerType":"box","positionDesktop":"bottom-right","positionMobile":"bottom","buttonColor":"#214698","hoverButtonColor":"#214699","buttonTextColor":"#ffffff","hoverTextColor":"#ffffff","preferenceManagerHorizontalPosition":"left","fontName":"Plus Jakarta Sans","fontMode":"device","headingColor":"#000000","buttonBorderRadius":"8px","buttonFontWeight":"Normal","linkColor":"#214698","cookiePolicyUrl":"","consentButtonPattern":"balanced-outline","dropDownHeadingColor":"#000000","dropDownHeadingFontWeight":"Normal","dropDownContentFontSize":"12px","noticeWidthDesktop":53,"preferenceWidthSide":40,"preferenceWidthCentre":56,"preferenceHeightSide":100,"preferenceHeightCentre":65,"preferenceHeightMobile":100,"mobileDensity":"comfortable","scrollGating":true,"settingsButtonPosition":"bottom-left","settingsButtonEdge":false,"settingsButtonShape":"circle","settingsButtonSize":50,"settingsButtonOffsetXDesktop":0,"settingsButtonOffsetYDesktop":0,"settingsButtonOffsetXMobile":0,"settingsButtonOffsetYMobile":0,"settingsButtonSlideOut":false,"text":{"en":{"buttonsText":{"acceptAll":"Accept All","moreSettings":"More Settings","savePreferences":"Save My Preferences","allowNecessary":"Reject All"},"contentDesktop":{"cookieBannerNotice":"Our site enables cookies that are able to read, store, and write information on your browser and in your device. The information processed by these cookies includes data relating to you which may include personal identifiers (e.g. IP address and session details) and browsing activity. We use this information for various purposes - e.g. to deliver content, maintain security, enable user choice, improve our sites, and for marketing purposes. You can reject all non-essential cookies. To personalize your choice go to preference manager for more settings.","preferenceManagerNotice":"This website may request cookies to be set on your device. We use cookies to identify when you visit our sites, to understand your interactions, and to enhance and personalize your experience. Cookies also support social media features and tailor your engagement with our site, including delivering more relevant advertisements. You can review the different category headings to learn more and adjust your cookie preferences anytime. Please keep in mind that your choices may affect your experience on our site and the quality of services we can provide. Blocking certain types of cookies might affect the functionality and service offerings made available to you."},"initialNoticeHeader":"Cookie Notice","preferenceNoticeHeader":"Privacy Preference Center","cookieCategoryDescriptions":{"necessary":"Necessary cookies are crucial for the delivery of services, applications, or resources you request. They enable the website to function properly by managing actions such as loading necessary elements, accessing resources, or user sign-ins and sign-outs. Essential cookies also ensure the service's security and efficiency by enabling features like authentication and load balancing.","functional":"Set by us or third-party providers, functional cookies add extra features and enhance our website's functionality not directly necessary for the service you've requested. They enable convenience features such as pre-filled text fields, live chat support, and optional forms, improving your browsing experience with services like single sign-on (SSO).","marketing":"Our advertising partners deploy these cookies to tailor advertising to your interests, based on your browsing behavior and preferences. They track your online activity to build a profile for customized advertising, ensuring the ads you encounter on other sites are aligned with your interests.","analytics":"Analytics cookies are used to gather information on website usage, helping us understand visitor behavior. They track user interactions, providing insights that enable us to enhance the website's user experience and functionality. These cookies do not identify you personally but offer aggregated data to improve site performance."},"static":{"Scroll to the end to continue":"Scroll to the end to continue","Notice preferences":"Notice preferences","Consent options are now available":"Consent options are now available","NECESSARY":"Necessary","ANALYTICS":"Analytics","MARKETING":"Marketing","FUNCTIONAL":"Functional","Cookies":"Cookies","Name":"Name","Description":"Descriptions","Host":"Host","View Cookies":"View Cookies","Session":"Session","Expiry":"Expiry","Cookie Type":"Cookie Type","First-party":"First-party","Third-party":"Third-party","Unknown":"Unknown","year":"year(s)","month":"month(s)","day":"day(s)","nativeNumerals":"0123456789"}}},"buttonsText":{"acceptAll":"Accept All","moreSettings":"More Settings","savePreferences":"Save My Preferences","allowNecessary":"Reject All"},"contentDesktop":{"cookieBannerNotice":"Our site enables cookies that are able to read, store, and write information on your browser and in your device. The information processed by these cookies includes data relating to you which may include personal identifiers (e.g. IP address and session details) and browsing activity. We use this information for various purposes - e.g. to deliver content, maintain security, enable user choice, improve our sites, and for marketing purposes. You can reject all non-essential cookies. To personalize your choice go to preference manager for more settings.","preferenceManagerNotice":"This website may request cookies to be set on your device. We use cookies to identify when you visit our sites, to understand your interactions, and to enhance and personalize your experience. Cookies also support social media features and tailor your engagement with our site, including delivering more relevant advertisements. You can review the different category headings to learn more and adjust your cookie preferences anytime. Please keep in mind that your choices may affect your experience on our site and the quality of services we can provide. Blocking certain types of cookies might affect the functionality and service offerings made available to you."},"initialNoticeHeader":"Cookie Notice","preferenceNoticeHeader":"Privacy Preference Center","cookieCategoryDescriptions":{"necessary":"Necessary cookies are crucial for the delivery of services, applications, or resources you request. They enable the website to function properly by managing actions such as loading necessary elements, accessing resources, or user sign-ins and sign-outs. Essential cookies also ensure the service's security and efficiency by enabling features like authentication and load balancing.","functional":"Set by us or third-party providers, functional cookies add extra features and enhance our website's functionality not directly necessary for the service you've requested. They enable convenience features such as pre-filled text fields, live chat support, and optional forms, improving your browsing experience with services like single sign-on (SSO).","marketing":"Our advertising partners deploy these cookies to tailor advertising to your interests, based on your browsing behavior and preferences. They track your online activity to build a profile for customized advertising, ensuring the ads you encounter on other sites are aligned with your interests.","analytics":"Analytics cookies are used to gather information on website usage, helping us understand visitor behavior. They track user interactions, providing insights that enable us to enhance the website's user experience and functionality. These cookies do not identify you personally but offer aggregated data to improve site performance."}};
        const DEFAULT_COOKIE_CONSENT = {
            NECESSARY: true,
            FUNCTIONAL: false,
            ANALYTICS: false,
            MARKETING: false
            // OTHER: false
        }
        const bannerSessionId = getSessionId()
        function sendEventDetails(dataFiduciaryId, bannerId, type, details) {
                    fetch(`https://privy.idfystaging.com/cookie-manager/cookie-banner/api/v1/user-interaction/events/72c53aa1642b/56b279f0-048c-4005-a0d3-c59c9f348bfa`, {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json'
                        },
                        body: JSON.stringify(Object.assign({
                            sid: getSessionId(),
                            user_event: type,
                            data_principal_id: getPrivyDataPrincipalId()
                        }, details && typeof details === 'object' ? details : {}))
                    }
                )
                .then((response) => {
                    privyDiagLog('submit response', response)
                    if (response.status === 204) {
                        privyDiagLog('Event submitted successfully')
                        return null
                    }
                })
                .catch((error) => {
                    console.error('Error submitting event:', error)
                })
            }
                 //Common
        
        const SETTINGS_BUTTON_RULES = {"defaults":{"settingsButtonPosition":"bottom-left","settingsButtonEdge":false,"settingsButtonShape":"circle","settingsButtonSize":50,"settingsButtonOffsetXDesktop":0,"settingsButtonOffsetYDesktop":0,"settingsButtonOffsetXMobile":0,"settingsButtonOffsetYMobile":0,"settingsButtonSlideOut":false},"positions":["bottom-left","bottom-right"],"shapes":{"corner":["circle","rounded-square","pill"],"edge":["half-circle","rounded-square","vertical-tab"]},"slideOutShapes":["half-circle","rounded-square"],"labelShapes":["pill","vertical-tab"],"minSize":40,"maxSize":64};
        function resolveSettingsButton(template) {
    const rules = SETTINGS_BUTTON_RULES
    const { defaults } = rules
    const position = rules.positions.includes(template.settingsButtonPosition)
        ? template.settingsButtonPosition
        : defaults.settingsButtonPosition
    const edge = template.settingsButtonEdge === true
    const shapes = rules.shapes[edge ? 'edge' : 'corner']
    const shape = shapes.includes(template.settingsButtonShape) ? template.settingsButtonShape : shapes[0]
    function bounded(value, min, max, fallback) {
        const asNumber = value === null || value === '' ? NaN : Number(value)
        return Number.isFinite(asNumber) ? Math.min(max, Math.max(min, asNumber)) : fallback
    }
    function share(key) {
        return Math.round(bounded(template[key], 0, 100, 0)) / 100
    }
    const size = Math.round(bounded(template.settingsButtonSize, rules.minSize, rules.maxSize, defaults.settingsButtonSize))
    const desktop = { x: share('settingsButtonOffsetXDesktop'), y: share('settingsButtonOffsetYDesktop') }
    const mobile = { x: share('settingsButtonOffsetXMobile'), y: share('settingsButtonOffsetYMobile') }
    const slideOut = edge && rules.slideOutShapes.includes(shape) && template.settingsButtonSlideOut === true
    const hasLabel = slideOut || rules.labelShapes.includes(shape)
    return {
        position,
        side: position === 'bottom-right' ? 'right' : 'left',
        edge,
        shape,
        size,
        desktop,
        mobile,
        slideOut,
        hasLabel,
        // Shapes that show only the icon name it in a tooltip instead.
        tooltip: !hasLabel,
        isDefault: position === defaults.settingsButtonPosition
            && !edge
            && shape === defaults.settingsButtonShape
            && size === defaults.settingsButtonSize
            && desktop.x === 0 && desktop.y === 0 && mobile.x === 0 && mobile.y === 0
    }
}
        function settingsButtonStyles(button) {
    if (button.isDefault) {
        return ''
    }
    const sel = '.reconsent-button-privy-cmp-AE1VSVI8T5'
    const { size } = button
    function px(value) {
        return `${Math.round(value)}px`
    }
    const { edge, side, slideOut } = button
    const right = side === 'right'
    const radius = 'var(--privy-cmp-button-border-radius)'
    const icon = size * 0.56
    // What shows of a slide-out while tucked: the shape without its label.
    const tucked = button.shape === 'half-circle' ? size * 0.7 : size
    const collapsed = right ? `calc(100% - ${px(tucked)})` : `calc(-100% + ${px(tucked)})`
    // Against an edge only the side facing the page is rounded.
    function freeSide(r) {
        return right ? `${r} 0 0 ${r}` : `0 ${r} ${r} 0`
    }

    function pullY(offset, half) {
        return `min(calc(100% * ${offset.y}), calc((${half} - 20px) * ${offset.y}))`
    }

    function placement(offset) {
        // The pull is capped at the anchor's own travel, so a button wider than half the screen stays 20px inside it.
        const vertical = `bottom: calc(20px + env(safe-area-inset-bottom, 0px) + (50% - 20px) * ${offset.y}); --privy-sb-y: ${pullY(offset, '50vh')};`
        if (edge) {
            // Collapsed, the slide-out shows only the icon, at the end facing the page.
            return `${side}: 0; ${vertical} --privy-sb-x: ${slideOut ? collapsed : '0px'};`
        }
        const pull = right
            ? `min(calc(100% * ${offset.x}), calc((50vw - 20px) * ${offset.x}))`
            : `max(calc(-100% * ${offset.x}), calc((20px - 50vw) * ${offset.x}))`
        return `${side}: calc(20px + (50% - 20px) * ${offset.x}); ${vertical} --privy-sb-x: ${pull};`
    }
    const translate = 'translate(var(--privy-sb-x), var(--privy-sb-y))'

    const rules = [
        `${sel} { left: auto; right: auto; ${placement(button.desktop)} transform: ${translate}; }`,
        `${sel}:hover { transform: ${translate}${edge ? '' : ' scale(1.1)'}; }`,
        `@media (max-width: 660px) { ${sel} { ${placement(button.mobile)} } }`,
        // 50vh ignores a showing address bar, while the anchor's 50% follows it.
        `@supports (height: 1dvh) { ${sel} { --privy-sb-y: ${pullY(button.desktop, '50dvh')}; } @media (max-width: 660px) { ${sel} { --privy-sb-y: ${pullY(button.mobile, '50dvh')}; } } }`
    ]
    if (slideOut) {
        // Hover is desktop-only. On a phone or touch screen it stays tucked and
        // a tap opens the preference centre straight away.
        rules.push(
            // Separate rules: a browser without :focus-visible drops a whole selector list, hover included.
            `${sel}:hover { --privy-sb-x: 0px; }`,
            `${sel}:focus-visible { --privy-sb-x: 0px; }`,
            `@media (max-width: 660px), (hover: none) { ${sel}:hover { --privy-sb-x: ${collapsed}; } }`,
            `@media (max-width: 660px), (hover: none) { ${sel}:focus-visible { --privy-sb-x: ${collapsed}; } }`
        )
    }

    if (button.shape === 'circle') {
        // Today's icon draws its own circle, so only its size changes.
        rules.push(`${sel} svg { width: ${px(size)}; height: ${px(size)}; }`)
        return rules.join('\n')
    }

    // Corners follow the banner's own buttons, and the cookie is drawn at the
    // share of the size today's circle draws it at, so every shape matches.
    function shapeBox() {
        if (slideOut) {
            // The label slides out from under the edge, so the padding sits on that side.
            const pad = px(size * 0.36)
            return `width: auto; height: ${px(size)}; padding: ${right ? `0 ${pad} 0 0` : `0 0 0 ${pad}`} !important;`
        }
        return {
            'rounded-square': `width: ${px(size)}; height: ${px(size)};`,
            pill: `width: auto; height: ${px(size)}; padding: 0 ${px(size * 0.36)} 0 ${px(size * 0.22)} !important;`,
            'vertical-tab': `width: ${px(size * 0.72)}; height: auto; padding: ${px(size * 0.3)} 0 !important;`,
            'half-circle': `width: ${px(size * 0.7)}; height: ${px(size)};`
        }[button.shape]
    }
    function flexDirection() {
        // A slide-out puts the icon at the end facing the page, the one that shows.
        if (slideOut) {
            return `flex-direction: ${right ? 'row' : 'row-reverse'};`
        }
        return button.shape === 'vertical-tab' ? 'flex-direction: column;' : ''
    }
    const corners = {
        'rounded-square': edge ? freeSide(radius) : radius,
        pill: '9999px',
        'vertical-tab': freeSide(radius),
        'half-circle': freeSide('9999px')
    }[button.shape]
    const box = shapeBox()
    const direction = flexDirection()

    rules.push(
        `${sel} { ${box} border-radius: ${corners} !important; background: var(--privy-cmp-primary-color) !important; box-sizing: border-box; overflow: hidden; }`,
        `${sel}:hover { background: var(--privy-cmp-primary-color) !important; }`,
        `${sel} * { pointer-events: none; }`,
        `.reconsent-body-privy-cmp-AE1VSVI8T5 { display: flex; align-items: center; justify-content: center; gap: 8px; height: 100%; ${direction} }`,
        `${sel} svg { width: ${px(icon)}; height: ${px(icon)}; flex: none; }`,
        `${sel} svg rect { fill: transparent; }`
    )
    if (slideOut) {
        // A box as wide as the tucked shape, so the icon is centred in what shows.
        rules.push(`${sel} svg { margin: 0 ${px((tucked - icon) / 2)}; }`)
    }
    if (button.hasLabel) {
        // Edge tabs read away from the corner: bottom to top on the left, top to bottom on the right.
        const verticalText = button.shape !== 'vertical-tab' ? '' : ` writing-mode: vertical-rl;${right ? '' : ' transform: rotate(180deg);'}`
        rules.push(`.reconsent-label-privy-cmp-AE1VSVI8T5 { color: var(--privy-cmp-button-text-color); font-family: var(--privy-cmp-font-name); font-size: 14px; font-weight: 600; line-height: 1; white-space: nowrap;${verticalText} }`)
    }
    return rules.join('\n')
}
        function settingsButtonMarkup(button, label, icon) {
    if (button.shape === 'circle') {
        return icon
    }
    const entities = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', '\'': '&#39;' }
    const escaped = String(label).replace(/[&<>"']/g, (char) => entities[char])
    const cookie = icon.replace('viewBox="0 0 50 50"', 'viewBox="11 11 28 28"')
    const text = button.hasLabel ? `<span class="reconsent-label-privy-cmp-AE1VSVI8T5">${escaped}</span>` : ''
    return `<span class="reconsent-body-privy-cmp-AE1VSVI8T5">${cookie}${text}</span>`
}
        function settingsTooltipPlacement(button, anchor, tip, viewport) {
    const beside = button.edge
    const besideLeft = button.side === 'right' ? anchor.left - tip.width : anchor.right
    const left = beside ? besideLeft : anchor.left + (anchor.width - tip.width) / 2
    const top = beside ? anchor.top + (anchor.height - tip.height) / 2 : anchor.top - tip.height
    return {
        left: Math.round(Math.min(Math.max(0, left), viewport.width - tip.width)),
        top: Math.round(Math.min(Math.max(0, top), viewport.height - tip.height))
    }
}
        function wireSettingsTooltip(button, element, tooltip, win) {
    function show() {
        tooltip.style.display = 'block'
        const tip = tooltip.getBoundingClientRect()
        const spot = settingsTooltipPlacement(button, element.getBoundingClientRect(),
            { width: tip.width, height: tip.height }, { width: win.innerWidth, height: win.innerHeight })
        tooltip.style.left = `${spot.left}px`
        tooltip.style.top = `${spot.top}px`
    }
    function keyboardFocus() {
        try {
            return element.matches(':focus-visible')
        } catch (error) {
            // Older browsers throw on the unknown selector; any focus counts there.
            if (error.name === 'SyntaxError') {
                return true
            }
            throw error
        }
    }
    function hide() {
        tooltip.style.display = 'none'
    }
    function leave(event) {
        const to = event.relatedTarget
        // relatedTarget is null when the pointer leaves the page.
        if (to !== element && !(to && tooltip.contains(to))) {
            hide()
        }
    }
    element.addEventListener('pointerenter', (event) => {
        // A touch has no hover to end it, and the tap opens the preference centre anyway.
        if (event.pointerType === 'mouse') {
            show()
        }
    })
    element.addEventListener('pointerleave', leave)
    tooltip.addEventListener('pointerleave', leave)
    element.addEventListener('focus', () => {
        if (keyboardFocus()) {
            show()
        }
    })
    element.addEventListener('blur', hide)
    element.addEventListener('click', hide)
    win.document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape') {
            hide()
        }
    })
}
     //Common
         //Common
        /* global DEFAULT_COOKIE_CONSENT  cookieName languagesMap createBanner, categorizedCookies, template,*/
/* global BROWSER_LANGUAGE_ENABLED DEFAULT_BANNER_LANGUAGE sendEventDetails PRIVY_PATH_LANGUAGE_ALIASES */
/* global PRIVY_NON_ISO_PACK_CODES */
// Defined in nonce.services.js and delegation.services.js, inlined ahead of
// this file in both banner families.
/* global privyStampNonce privyAction */
//TODO: Refactor the function toggleBanner

// FR-10, FR-11, ADR D-8. Here not in the watchdog: both families gate lines, only one blocks.

// ADR D-12. Session storage, not a URL parameter a link could carry.
const PRIVY_DEBUG_STORAGE_KEY = 'privy:debug'

// ADR D-13. Captured at load, so a page redefining console cannot silence us.
const PRIVY_CONSOLE = (function () {
    function noop() {}
    function capture(name) {
        try {
            if (typeof console !== 'undefined' && typeof console[name] === 'function') {
                return console[name].bind(console)
            }
        } catch (e) {
            return noop
        }
        return noop
    }
    return { log: capture('log'), error: capture('error') }
})()

// False when storage is locked down, so unavailable where it would help most. A-7.
function privyDiagnosticsEnabled() {
    try {
        return sessionStorage.getItem(PRIVY_DEBUG_STORAGE_KEY) === 'true'
    } catch (e) {
        return false
    }
}

// Every non-error console call routes through here.
function privyDiagLog(...args) {
    try {
        if (!privyDiagnosticsEnabled()) {
            return
        }
        PRIVY_CONSOLE.log(...args)
    } catch (e) {
        /* diagnostics must never throw */
    }
}

// -----------------------------------------------------------------------------
// Preference-center scroll guard
// -----------------------------------------------------------------------------
// Host pages that use smooth-scroll libraries (Lenis, Locomotive, custom RAF
// loops) attach a `wheel` listener on `window` and call preventDefault(),
// driving scroll via CSS transforms on their own wrapper instead of native
// scroll. When our preference-center modal opens on top of such a page, wheel
// events are consumed by the host before they ever reach the modal's scroll
// container — so the page scrolls instead of the modal.
//
// We defend by registering our own wheel + touch listeners on `window` in
// CAPTURE phase. In the browser event flow, capture runs window → … → target
// before any descendant or window-bubble listener, so we get the event first.
// When the event targets our modal's scroll region we cancel propagation and
// drive scrollTop manually; otherwise we let the host's listeners run normally.
//
// The guard is attached only while the preference screen is open and detached
// on every close path (Save / Reject / ✕ / programmatic). See toggleBanner().
//
// See: docs/TRD_PREFERENCE_CENTER_SCROLL_FIX.md
// -----------------------------------------------------------------------------

let _privyPreferenceWheelHandler = null
let _privyPreferenceTouchHandler = null

/**
 * Walk up from an event target to find the nearest banner scroll region that
 * has scrollable room. Returns null when:
 *   - target is null or not an Element (e.g. document, window)
 *   - the event originated outside the modal's scroll surfaces
 *   - no candidate ancestor actually has scrollable content
 *
 * Falls through from the inner .show-cookies-privy-cmp to the outer
 * .content-privy-cmp when the inner list is shorter than its max-height
 * (170px) and therefore not actually scrollable. Without this, preventDefault
 * would fire on an event the user intended to scroll the outer modal with,
 * stalling the wheel/touch.
 *
 * @param {EventTarget|null} target
 * @returns {Element|null} scrollable banner element, or null
 */
function _findPreferenceScroller(target) {
    if (!target || typeof target.closest !== 'function') {
        return null
    }
    const inner = target.closest('.show-cookies-privy-cmp-AE1VSVI8T5')
    if (inner && inner.scrollHeight > inner.clientHeight) {
        return inner
    }
    const langDropdown = target.closest('.language-dropdown-menu-privy-cmp-AE1VSVI8T5')
    if (langDropdown) {
        return langDropdown
    }
    const outer = target.closest('.content-privy-cmp-AE1VSVI8T5')
    if (outer && outer.scrollHeight > outer.clientHeight) {
        return outer
    }
    return null
}

/**
 * Convert a WheelEvent's deltaY into pixels regardless of `deltaMode`.
 * Firefox + USB-mouse defaults to deltaMode===1 (lines, ~3 per tick); without
 * conversion our manual scrollTop increment would be ~16× too slow. Page-mode
 * (deltaMode===2) is rare but follows the same idea — one tick = one viewport.
 *
 * @param {WheelEvent} e
 * @param {Element} scroller
 * @returns {number} delta in CSS pixels
 */
function _wheelDeltaPx(e, scroller) {
    if (e.deltaMode === 1) {
        return e.deltaY * 16 // lines → ~16px each
    }
    if (e.deltaMode === 2) {
        return e.deltaY * scroller.clientHeight // pages
    }
    return e.deltaY // 0 → already pixels
}

/**
 * When the inner cookie list is at its scroll boundary, promote the active
 * scroller to the outer .content region so the modal continues scrolling.
 * Uses `scrollHeight - scrollTop - clientHeight < 1` for the bottom check to
 * handle sub-pixel rounding on high-DPI screens (plain `>=` comparison fails
 * because the remainder is fractional rather than exactly 0).
 */
function _resolveScroller(target, scroller, delta) {
    const inner = target.closest('.show-cookies-privy-cmp-AE1VSVI8T5')
    if (!inner || inner !== scroller) { return scroller }
    const atBottom = delta > 0 && inner.scrollHeight - inner.scrollTop - inner.clientHeight < 1
    const atTop = delta < 0 && inner.scrollTop <= 0
    if (!atBottom && !atTop) { return scroller }
    const outer = target.closest('.content-privy-cmp-AE1VSVI8T5')
    return outer && outer.scrollHeight > outer.clientHeight ? outer : scroller
}

/**
 * Install the wheel + touch scroll guard on `window`. Idempotent — calling
 * twice while already attached is a no-op.
 *
 * Wheel + touchmove listeners are `passive: false` (so we can preventDefault).
 * touchstart / touchend / touchcancel are `passive: true` — they only read
 * state and never call preventDefault, so keeping them passive avoids the
 * Lighthouse "non-passive event listener" penalty on Android. All listeners
 * use `capture: true` to fire before any descendant or window-bubble listener
 * (including a host smooth-scroll library on window in bubble phase).
 */
function attachPreferenceScrollGuard() {
    if (_privyPreferenceWheelHandler) {
        return
    }

    _privyPreferenceWheelHandler = function (e) {
        const initial = _findPreferenceScroller(e.target)
        if (!initial) { return }
        const delta = _wheelDeltaPx(e, initial)
        const scroller = _resolveScroller(e.target, initial, delta)
        e.preventDefault()
        e.stopPropagation()
        e.stopImmediatePropagation()
        scroller.scrollTop += delta
    }

    // Touch handling is stateful — movement is derived from successive touchmove
    // deltas because touchmove carries no deltaY. lastTouchY is cleared when the
    // gesture leaves the modal so re-entry starts with a fresh baseline.
    let lastTouchY = null
    _privyPreferenceTouchHandler = function (e) {
        const scroller = _findPreferenceScroller(e.target)
        if (!scroller) {
            lastTouchY = null
            return
        }
        if (e.type === 'touchstart') {
            lastTouchY = e.touches[0].clientY
            return
        }
        if (e.type === 'touchend' || e.type === 'touchcancel') {
            lastTouchY = null
            return
        }
        if (e.type !== 'touchmove' || lastTouchY === null) { return }
        const y = e.touches[0].clientY
        const delta = lastTouchY - y
        const activeScroller = _resolveScroller(e.target, scroller, delta)
        e.preventDefault()
        e.stopPropagation()
        e.stopImmediatePropagation()
        // finger moves up → positive delta → scroll down (matches native direction)
        activeScroller.scrollTop += delta
        lastTouchY = y
    }

    window.addEventListener('wheel', _privyPreferenceWheelHandler, { passive: false, capture: true })
    window.addEventListener('touchmove', _privyPreferenceTouchHandler, { passive: false, capture: true })
    // Read-only events: passive:true so Android browsers can keep the input on the compositor thread.
    window.addEventListener('touchstart', _privyPreferenceTouchHandler, { passive: true, capture: true })
    window.addEventListener('touchend', _privyPreferenceTouchHandler, { passive: true, capture: true })
    window.addEventListener('touchcancel', _privyPreferenceTouchHandler, { passive: true, capture: true })
}

/**
 * Tear down the guard. Idempotent — calling while already detached is a no-op.
 * Must mirror `attachPreferenceScrollGuard` exactly on the `capture` flag,
 * otherwise removeEventListener treats the listener as a different one and
 * silently leaves it attached (a leaked capture-phase wheel listener on window
 * is the worst kind of bug — it would suppress host smooth-scroll forever).
 */
function detachPreferenceScrollGuard() {
    if (_privyPreferenceWheelHandler) {
        window.removeEventListener('wheel', _privyPreferenceWheelHandler, { capture: true })
        _privyPreferenceWheelHandler = null
    }
    if (_privyPreferenceTouchHandler) {
        window.removeEventListener('touchstart', _privyPreferenceTouchHandler, { capture: true })
        window.removeEventListener('touchmove', _privyPreferenceTouchHandler, { capture: true })
        window.removeEventListener('touchend', _privyPreferenceTouchHandler, { capture: true })
        window.removeEventListener('touchcancel', _privyPreferenceTouchHandler, { capture: true })
        _privyPreferenceTouchHandler = null
    }
}


/* ---------------------------------------------------------------------------
 * Consent gate
 *
 * Save My Preferences and Reject All start inert and activate together once the
 * panel has been read to the end. If there is nothing to scroll they are live
 * immediately.
 *
 * Only ONE scroll listener is needed, on the outer .content region. The scroll
 * guard above drives `scroller.scrollTop` manually on every input path, and
 * assigning scrollTop fires a native scroll event, so wheel, touch, keyboard and
 * scrollbar drag all land here. Do not add a second wheel guard.
 *
 * "The end" deliberately means the outer region only. Each category has its own
 * .show-cookies scroller behind a disclosure, collapsed by default; requiring
 * those would mean expanding all four categories and scrolling each - friction
 * on the consent path, and well beyond what the requirement asks. Expanding one
 * still grows .content's scrollHeight, which the observer picks up.
 * ------------------------------------------------------------------------- */

let _privyConsentGateUnlocked = false
let _privyConsentGateScrollHandler = null
let _privyConsentGateObserver = null
// Last action passed to toggleBanner, so a rebuild can put the visitor back where they were.
let _privyBannerView = null

const CONSENT_GATE_CUE_ID = 'scroll-cue-privy-cmp-AE1VSVI8T5'
const CONSENT_GATE_RELEASED_CLASS = 'scroll-cue-released-privy-cmp-AE1VSVI8T5'
const CONSENT_GATE_RELEASED_TEXT_ATTR = 'data-released-text'
const CONSENT_GATE_CUE_TEXT_ATTR = 'data-cue-text'

/**
 * The two consent actions. Absent on the IAB-TCF panel, which ships its own
 * buttons - the gate is a no-op there rather than half-applied.
 */
function _consentGateButtons() {
    return [
        document.querySelector('.button1-privy-cmp-AE1VSVI8T5'),
        document.querySelector('.button2-privy-cmp-AE1VSVI8T5')
    ].filter(Boolean)
}

function _setConsentGateState(unlocked) {
    const cue = document.getElementById(CONSENT_GATE_CUE_ID)
    _consentGateButtons().forEach(function (button) {
        // A real `disabled` as well as aria-disabled: a visually-disabled but
        // still clickable button would record consent the visitor has not read.
        button.disabled = !unlocked
        button.setAttribute('aria-disabled', String(!unlocked))
        if (unlocked) {
            button.removeAttribute('aria-describedby')
        } else {
            button.setAttribute('aria-describedby', CONSENT_GATE_CUE_ID)
        }
    })
    if (cue) {
        // The cue is the live region. Hiding it with display:none announces
        // nothing - a screen-reader user would get no signal that the consent
        // actions had become operable. So it stays in the tree and its content
        // is replaced: visible instruction while gated, visually-hidden
        // confirmation once released.
        if (!cue.getAttribute(CONSENT_GATE_CUE_TEXT_ATTR)) {
            cue.setAttribute(CONSENT_GATE_CUE_TEXT_ATTR, cue.textContent)
        }
        cue.classList.toggle(CONSENT_GATE_RELEASED_CLASS, unlocked)
        const next = unlocked
            ? cue.getAttribute(CONSENT_GATE_RELEASED_TEXT_ATTR)
            : cue.getAttribute(CONSENT_GATE_CUE_TEXT_ATTR)
        if (next && cue.textContent !== next) {
            cue.textContent = next
        }
    }
}

/**
 * Unlocks when the panel is scrolled to the end, or when there is nothing to
 * scroll. Latched: once unlocked it stays unlocked for the panel's open
 * lifetime, so content growing mid-session cannot take the buttons away again.
 *
 * The bottom test uses `< 1` rather than `>=` because the remainder is
 * fractional on high-DPI screens.
 */
function evaluateConsentGate() {
    if (_privyConsentGateUnlocked) {
        return
    }
    const content = document.querySelector('.content-privy-cmp-AE1VSVI8T5')
    if (!content) {
        return
    }
    const isScrollable = content.scrollHeight - content.clientHeight > 1
    const isAtBottom = content.scrollHeight - content.scrollTop - content.clientHeight < 1

    if (isScrollable && isAtBottom) {
        // Reaching the end is the only thing that latches.
        _privyConsentGateUnlocked = true
        _setConsentGateState(true)
        return
    }

    // Nothing to scroll: live, but deliberately NOT latched. On a cold load a
    // custom webfont can settle after this runs, and content that measured
    // short becomes scrollable - latching here would leave the gate open for
    // a panel the visitor never read, which fails open on the consent path.
    _setConsentGateState(!isScrollable)
}

/**
 * Arm the gate. Idempotent, and a no-op on any panel without the two consent
 * buttons. Mirrors attachPreferenceScrollGuard's lifecycle exactly.
 */
function attachConsentGate() {
    const content = document.querySelector('.content-privy-cmp-AE1VSVI8T5')
    if (!content || _consentGateButtons().length === 0) {
        return
    }
    if (_privyConsentGateScrollHandler) {
        return
    }

    // Scroll gating is a customer setting, on by default. Turned off, the
    // consent actions are live from the moment the panel opens and the cue
    // never shows - no listener, no observer, nothing to tear down.
    if (template.scrollGating === false) {
        _setConsentGateState(true)
        return
    }

    _privyConsentGateUnlocked = false
    _setConsentGateState(false)

    // Closing the panel only sets display:none, so scrollTop survives. Without
    // this reset a visitor who read the panel once would find it re-opening at
    // the bottom, which unlocks the gate before they have seen anything - and
    // shows them the end of the category list rather than the start.
    content.scrollTop = 0

    _privyConsentGateScrollHandler = function () {
        evaluateConsentGate()
    }
    content.addEventListener('scroll', _privyConsentGateScrollHandler, { passive: true })

    if (typeof ResizeObserver !== 'undefined') {
        _privyConsentGateObserver = new ResizeObserver(function () {
            evaluateConsentGate()
        })
        // .content itself never changes size - it is the fixed-height scroller.
        // Its children do, when a category expands, so observe those.
        Array.prototype.forEach.call(content.children, function (child) {
            _privyConsentGateObserver.observe(child)
        })
    }

    evaluateConsentGate()
}

/**
 * Disarm and reset. Called on every close path, so reopening re-locks.
 */
function detachConsentGate() {
    if (_privyConsentGateScrollHandler) {
        const content = document.querySelector('.content-privy-cmp-AE1VSVI8T5')
        if (content) {
            content.removeEventListener('scroll', _privyConsentGateScrollHandler)
        }
        _privyConsentGateScrollHandler = null
    }
    if (_privyConsentGateObserver) {
        _privyConsentGateObserver.disconnect()
        _privyConsentGateObserver = null
    }
    _privyConsentGateUnlocked = false
}

// eslint-disable-next-line no-unused-vars
function toggleBanner(action) {
    const bannerHome = document.getElementById('banner-home-privy-cmp-AE1VSVI8T5')
    const customizeScreen = document.getElementById('customize-screen-privy-cmp-AE1VSVI8T5')
    const reconsentButton = document.getElementById('preference-privy-cmp-AE1VSVI8T5')
    if (action === 'show') {
        _privyBannerView = action
        if (bannerHome) {
            bannerHome.style.display = ''
        }
        if (customizeScreen) {
            customizeScreen.style.display = 'none'
        }
        if (reconsentButton) {
            reconsentButton.style.display = 'none'
        }
        detachPreferenceScrollGuard()
        detachConsentGate()
    } else if (action === 'hide') {
        _privyBannerView = action
        if (bannerHome) {
            bannerHome.style.display = 'none'
        }
        if (customizeScreen) {
            customizeScreen.style.display = 'none'
        }
        if (reconsentButton) {
            reconsentButton.style.display = 'block'
        }
        detachPreferenceScrollGuard()
        detachConsentGate()
    } else if (action === 'preference') {
        _privyBannerView = action
        if (bannerHome) {
            bannerHome.style.display = 'none'
        }
        if (customizeScreen) {
            customizeScreen.style.display = 'block'
        }
        if (reconsentButton) {
            reconsentButton.style.display = 'none'
        }
        // Refresh checkbox states to reflect current consent
        // Note: refreshCheckboxStates is defined in banner_functions.services.js
        // Both files are concatenated into the same generated banner script (see cookie_banner_creation.services.js)
        // so this function is available in the same scope
        /* global refreshCheckboxStates */
        if (typeof refreshCheckboxStates === 'function') {
            refreshCheckboxStates()
        }
        attachPreferenceScrollGuard()
        attachConsentGate()
    }
}

/**
 * Sent with every consent submission and event, so it must never throw: a throw
 * here stops submitConsent before its POST, and the banner releases held tags
 * only once that POST succeeds. Falls back to an id kept in memory for the page
 * when localStorage is blocked, held on the function as getSessionId does.
 */
// eslint-disable-next-line no-unused-vars
function getPrivyDataPrincipalId() {
    try {
        let privyDataPrincipalId = localStorage.getItem('privyDataPrincipalId')
        if (!privyDataPrincipalId) {
            privyDataPrincipalId = privyNewId()
            localStorage.setItem('privyDataPrincipalId', privyDataPrincipalId)
        }
        return privyDataPrincipalId
    } catch (e) {
        if (!getPrivyDataPrincipalId.fallback) {
            getPrivyDataPrincipalId.fallback = privyNewId()
        }
        return getPrivyDataPrincipalId.fallback
    }
}

/**
 * The banner reads this as its bundle executes, before the blocking guards are
 * installed, so it must never throw: with site data blocked sessionStorage
 * throws SecurityError, and that would stop the bundle before anything is
 * blocked. Falls back to an id kept in memory for this page, held on the
 * function itself: the bundle calls this before a top-level let in this file
 * would be initialised.
 */
// eslint-disable-next-line no-unused-vars
function getSessionId() {
    try {
        let sessionId = sessionStorage.getItem('privySessionId')
        if (!sessionId) {
            sessionId = privyNewId()
            sessionStorage.setItem('privySessionId', sessionId)
        }
        return sessionId
    } catch (e) {
        if (!getSessionId.fallback) {
            getSessionId.fallback = privyNewId()
        }
        return getSessionId.fallback
    }
}

// crypto.randomUUID exists only in a secure context, and a banner can be served on
// http. getRandomValues works in both, so the fallback id is still unpredictable.
function privyNewId() {
    if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
        return crypto.randomUUID()
    }
    const bytes = crypto.getRandomValues(new Uint8Array(16))
    bytes[6] = (bytes[6] & 0x0f) | 0x40 // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80 // RFC 4122 variant
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

// A parsed copy: submitConsent POSTs the object it saved, so listeners must not reach it.
function privyDispatchConsentEvent(consentValue) {
    try {
        window.dispatchEvent(new CustomEvent('privy_consent_update', { detail: JSON.parse(consentValue) }))
    } catch (e) {
        privyDiagLog('privy_consent_update dispatch failed', e)
    }
}

// eslint-disable-next-line no-unused-vars
function setCookieOnBrowser(cookieConsent, cookieName, COOKIE_LIFETIME_DAYS) {
    privyDiagLog('setCookieOnBrowser', cookieConsent)
    const consentValue = typeof cookieConsent === 'string' ? cookieConsent : JSON.stringify(cookieConsent)
    const expires = new Date(Date.now() + COOKIE_LIFETIME_DAYS * 24 * 60 * 60 * 1000).toUTCString()
    document.cookie = `${cookieName}=${consentValue}; path=/; expires=${expires}`
    localStorage.setItem(cookieName, consentValue)

    // GTM Trigger
    window.dataLayer = window.dataLayer || []
    window.dataLayer.push({
        event: 'privy_consent_update',
        privy_consent: cookieConsent
    })

    if (typeof cookieConsent === 'object' && cookieConsent !== null) {
        privyDispatchConsentEvent(consentValue)
    }

    // TODO: Remove this shopify integration
    // shopifyConsent(cookieConsent)
}

// eslint-disable-next-line no-unused-vars
function getConsentedBannerId() {
    const bannerId = localStorage.getItem('privyConsentedBannerId')
    return bannerId
}

function getReconsentLogo(width = 50, height = 50) {
    return `<svg width="${width}" height="${height}" viewBox="0 0 50 50" fill="none" xmlns="http://www.w3.org/2000/svg">
    <rect width="50" height="50" rx="25" fill="var(--privy-cmp-primary-color)"/>
    <path d="M25 39C23.0633 39 21.2433 38.633 19.54 37.8989C17.8367 37.1648 16.355 36.1685 15.095 34.9101C13.835 33.6517 12.8375 32.1719 12.1025 30.4707C11.3675 28.7695 11 26.9517 11 25.0175C11 23.2697 11.3383 21.5568 12.015 19.8789C12.6917 18.201 13.6367 16.7037 14.85 15.387C16.0633 14.0703 17.5217 13.01 19.225 12.206C20.9283 11.402 22.795 11 24.825 11C25.315 11 25.8167 11.0233 26.33 11.0699C26.8433 11.1165 27.3683 11.1981 27.905 11.3146C27.695 12.3633 27.765 13.3537 28.115 14.2859C28.465 15.2181 28.99 15.9929 29.69 16.6105C30.39 17.228 31.2242 17.6534 32.1925 17.8864C33.1608 18.1194 34.1583 18.0612 35.185 17.7116C34.5783 19.0866 34.6658 20.4032 35.4475 21.6617C36.2292 22.9201 37.39 23.5726 38.93 23.6192C38.9533 23.8756 38.9708 24.1144 38.9825 24.3358C38.9942 24.5572 39 24.7961 39 25.0524C39 26.9634 38.6325 28.7636 37.8975 30.4532C37.1625 32.1427 36.165 33.6226 34.905 34.8926C33.645 36.1627 32.1633 37.1648 30.46 37.8989C28.7567 38.633 26.9367 39 25 39ZM22.9 22.221C23.4833 22.221 23.9792 22.0171 24.3875 21.6092C24.7958 21.2014 25 20.7062 25 20.1236C25 19.541 24.7958 19.0458 24.3875 18.638C23.9792 18.2301 23.4833 18.0262 22.9 18.0262C22.3167 18.0262 21.8208 18.2301 21.4125 18.638C21.0042 19.0458 20.8 19.541 20.8 20.1236C20.8 20.7062 21.0042 21.2014 21.4125 21.6092C21.8208 22.0171 22.3167 22.221 22.9 22.221ZM20.1 29.2122C20.6833 29.2122 21.1792 29.0083 21.5875 28.6005C21.9958 28.1927 22.2 27.6975 22.2 27.1149C22.2 26.5323 21.9958 26.037 21.5875 25.6292C21.1792 25.2214 20.6833 25.0175 20.1 25.0175C19.5167 25.0175 19.0208 25.2214 18.6125 25.6292C18.2042 26.037 18 26.5323 18 27.1149C18 27.6975 18.2042 28.1927 18.6125 28.6005C19.0208 29.0083 19.5167 29.2122 20.1 29.2122ZM29.2 30.6105C29.5967 30.6105 29.9292 30.4765 30.1975 30.2085C30.4658 29.9405 30.6 29.6084 30.6 29.2122C30.6 28.8161 30.4658 28.484 30.1975 28.216C29.9292 27.948 29.5967 27.814 29.2 27.814C28.8033 27.814 28.4708 27.948 28.2025 28.216C27.9342 28.484 27.8 28.8161 27.8 29.2122C27.8 29.6084 27.9342 29.9405 28.2025 30.2085C28.4708 30.4765 28.8033 30.6105 29.2 30.6105ZM25 36.2035C27.8467 36.2035 30.3725 35.2247 32.5775 33.2672C34.7825 31.3096 35.99 28.8161 36.2 25.7865C35.0333 25.2738 34.1175 24.5747 33.4525 23.6891C32.7875 22.8036 32.3383 21.8132 32.105 20.7179C30.3083 20.4615 28.7683 19.6925 27.485 18.4107C26.2017 17.129 25.4083 15.5909 25.105 13.7965C23.2383 13.7499 21.5992 14.0878 20.1875 14.8102C18.7758 15.5327 17.5975 16.459 16.6525 17.5893C15.7075 18.7195 14.9958 19.9488 14.5175 21.2772C14.0392 22.6055 13.8 23.8523 13.8 25.0175C13.8 28.1169 14.8908 30.7561 17.0725 32.9351C19.2542 35.114 21.8967 36.2035 25 36.2035Z" fill="var(--privy-cmp-button-text-color)"/>
    </svg>`
}

// The settings button's shape and markup come from settings_button.services.js,
// which is emitted into this bundle ahead of this file.
/* global resolveSettingsButton, settingsButtonMarkup, wireSettingsTooltip */

// eslint-disable-next-line no-unused-vars
function addReconsentButton(languageEnum) {
    // A script loaded twice (GTM plus a hard-coded tag) keeps the first button.
    if (document.getElementById('preference-privy-cmp-AE1VSVI8T5')) {
        return
    }
    const preferenceButton = document.createElement('button')
    preferenceButton.id = 'preference-privy-cmp-AE1VSVI8T5'
    preferenceButton.className = 'reconsent-button-privy-cmp-AE1VSVI8T5'
    document.body.appendChild(preferenceButton)
    const button = resolveSettingsButton(template)
    if (button.tooltip) {
        const tooltip = document.createElement('div')
        tooltip.id = 'preference-tooltip-privy-cmp-AE1VSVI8T5'
        tooltip.className = 'reconsent-tooltip-privy-cmp-AE1VSVI8T5'
        tooltip.setAttribute('aria-hidden', 'true')
        tooltip.innerHTML = '<span class="reconsent-tooltip-privy-cmp-AE1VSVI8T5-text"></span>'
        document.body.appendChild(tooltip)
        wireSettingsTooltip(button, preferenceButton, tooltip, window)
    }
    renderReconsentButton(languageEnum)
}

// Called again on a language switch: the button sits outside the banner
// container that changeLanguage rebuilds.
function renderReconsentButton(languageEnum) {
    const preferenceButton = document.getElementById('preference-privy-cmp-AE1VSVI8T5')
    if (!preferenceButton) {
        return
    }
    const label = template.text?.[languageEnum]?.static?.['Notice preferences'] || 'Notice preferences'
    preferenceButton.innerHTML = settingsButtonMarkup(resolveSettingsButton(template), label, getReconsentLogo())
    preferenceButton.setAttribute('aria-label', label)
    const tooltipText = document.querySelector('#preference-tooltip-privy-cmp-AE1VSVI8T5 span')
    if (tooltipText) {
        tooltipText.textContent = label
    }
}

// eslint-disable-next-line no-unused-vars
function setConsentedBannerId(bannerId) {
    localStorage.setItem('privyConsentedBannerId', bannerId)
}
// eslint-disable-next-line no-unused-vars
function parsedConsentData(source) {
    try {
        if (typeof source === 'string') {
            return JSON.parse(source)
        }
        if (typeof source === 'object') {
            return source
        }
        return null
    } catch (error) {
        console.error('Error parsing consent data:', error)
        return null
    }
}
// eslint-disable-next-line no-unused-vars
function getCookieDetails(cookieName, defaultConsent = DEFAULT_COOKIE_CONSENT) {
    const cookieValue = document.cookie.split('; ').find((row) => row.startsWith(`${cookieName}=`))
    if (cookieValue) {
        const cookie = cookieValue.split('=')
        return cookie[1]
    }
    const localStorageValue = localStorage.getItem(cookieName)
    if (localStorageValue) {
        return localStorageValue
    }
    privyDiagLog('No cookie found on browser defaultConsent set')
    return defaultConsent
}
// An unparseable stored value still means the visitor answered once.
function privyConsentGiven() {
    const cookieString = getCookieDetails(cookieName)
    const parsed = parsedConsentData(cookieString)
    return parsed
        ? parsed.update === true
        : (typeof cookieString === 'string' && cookieString.length > 0)
}

// eslint-disable-next-line no-unused-vars
function toggleConsentUIState() {
    const closeButton = document.querySelector('.close-button-privy-cmp-AE1VSVI8T5')
    const customizeButton = document.getElementById('customize-btn-privy-cmp-AE1VSVI8T5')

    closeButton.addEventListener('click', function () {
        toggleBanner(privyConsentGiven() ? 'hide' : 'show')
    })

    customizeButton.addEventListener('click', function () {
        toggleBanner('preference')
    })
}

// -----------------------------------------------------------------------------
// Banner language resolution
// -----------------------------------------------------------------------------
// The banner used to open in a hardcoded "en" for every visitor. When the
// banner's browser_language_enabled flag is on, the opening language is resolved
// from six ordered inputs instead (PRD-CKM-001 §2.1, ordered per TRD §1.1):
//
//   1. ?privy_lang=xx        support/QA override. Deliberately outranks the rest
//                            so a tester can force a language without clearing
//                            their own stored pick or changing browser settings.
//   2. data-privy-lang="xx"  marker on the embed tag, set deliberately by the
//                            client for a page the other rules get wrong.
//   3. URL path segment      /hindi/ on aavas.in, /hindi on axisbank.com. The
//                            page the visitor is on right now.
//   4. Privy.setBannerLanguage()  a host-page call, for SPAs that switch
//                            language without navigating. Persists like a
//                            manual pick, so it is read just above storage.
//   5. stored manual pick    what this visitor last chose from the dropdown.
//   6. navigator.language    matched against the packs this banner ships.
//
// The <html lang> attribute is deliberately not a signal. PRD-CKM-001 §27
// rejects it: nearly every site emits a template-level lang="en" whatever the
// page actually says, so the rule matched on un-localised pages and suppressed a
// correct browser match. TRD FR-12 is withdrawn rather than renumbered.
//
// Rules 1, 2 and 4 are the surfaces where a human names a language by hand, and
// each accepts either the pack code or the English name ('hi' or 'hindi'), so
// nobody has to remember which form a given surface wants. Rule 3 is stricter on
// purpose: a path segment must be an exact spelling the table carries.
//
// The ordering principle: page signals beat remembered preferences, and
// remembered preferences beat device settings. Rules 2 and 3 outrank the stored
// pick so a visitor who once used the dropdown can still be served the language
// of a language-specific URL — without that, /hindi/ would never take effect
// again for them.
//
// Each rule falls through to the next, and an exhausted chain lands on the
// banner's default language — showing the notice always beats personalising it.
// Every candidate is matched against languagesMap and the *matched key* is what
// gets returned, so a value read out of a URL, page markup or storage is never
// handed to the renderer as-is.
// -----------------------------------------------------------------------------

const PRIVY_LANGUAGE_STORAGE_KEY = 'privyLanguagePick'
// Public API surface. Held as constants rather than literals so the stub and the
// live implementation cannot drift apart.
const PRIVY_API_NAMESPACE = 'Privy'
const PRIVY_API_QUEUE_KEY = 'q'
// A host page that calls the runtime method on every route change while the
// feature is off would otherwise grow the queue for the life of the page.
// Only the newest valid entry is ever read, so keeping a handful is plenty.
const PRIVY_API_QUEUE_MAX = 10
// document.currentScript is only readable while the bundle is still executing
// synchronously, so the embed tag is captured now and read back at render time.
const PRIVY_EMBED_SCRIPT = typeof document !== 'undefined' ? document.currentScript : null
let _privyCurrentLanguage = ''
let _privyMatchedUrlSegment = ''
// The resolution event is held here until we know whether the notice is
// actually being shown. Before this feature the banner sent nothing to a
// visitor who had already consented, and gating the event on the same
// condition as BannerView keeps that true.
let _privyPendingLanguageEvent = null

// Bounds and shape-checks a candidate before it is compared against the pack
// list. The inputs here come from a query string, page markup and localStorage,
// so the length cap is deliberate as well as the character allow-list.
function _privyNormalizeLanguageInput(rawCode) {
    if (typeof rawCode !== 'string') {
        return ''
    }
    const trimmed = rawCode.trim().slice(0, 35)
    return /^[A-Za-z]{2,8}(-[A-Za-z0-9]{2,8})*$/.test(trimmed) ? trimmed : ''
}

// Finds the pack for a code we have already decided to trust. Exact match
// first, then primary subtag — so 'hi-IN' finds 'hi', and 'mni' finds the
// 'mni-Mtei' pack, the one compound code we ship.
//
// This half has no opinion about where the code came from. It is what an alias
// hit uses, because the alias table has already established what was meant.
function _privyPackForCode(code) {
    if (!code || typeof languagesMap !== 'object' || languagesMap === null) {
        return ''
    }
    const packCodes = Object.keys(languagesMap)
    const lowerCode = String(code).toLowerCase()
    const exact = packCodes.find((packCode) => packCode.toLowerCase() === lowerCode)
    if (exact) {
        return exact
    }
    const primarySubtag = lowerCode.split('-')[0]
    return packCodes.find((packCode) => packCode.toLowerCase().split('-')[0] === primarySubtag) || ''
}

// Interprets a code the banner itself produced: a languagesMap key, the
// configured default, or a value this banner previously wrote to its own
// namespaced storage key. Here 'br' means the Bodo pack, because that is the
// key this banner is keyed by — the ISO refusal below is about input arriving
// from elsewhere, and applying it to our own value would refuse Bodo and
// Santhali on the way back in. Same bounds and shape checks either way.
function _privyOwnPackCode(rawCode) {
    return _privyPackForCode(_privyNormalizeLanguageInput(rawCode))
}

// Interprets a language code supplied by the outside world: a URL, page markup,
// browser storage, a host-page call, or the visitor's own browser settings.
//
// Two codes are refused outright. ISO assigns 'br' to Breton and 'st' to
// Sesotho, while this product's packs use them for Bodo and Santhali, so those
// codes mean one thing in our database and a different language everywhere
// else. Reading them as ours served Bodo to a Breton speaker whose browser
// correctly sent 'br'. Bodo and Santhali are reached by their ISO codes 'brx'
// and 'sat', or by name, both of which resolve through the alias table — and
// 'brx'/'sat' are also what a Bodo or Santali speaker's own browser sends.
//
// The refusal lives here rather than in each rule so it cannot drift, and it
// deliberately sits on the caller's input rather than on the resolved pack: an
// alias hit maps 'brx' onto the 'br' pack and must not be caught on the way
// through.
function matchLanguagePack(rawCode) {
    const code = _privyNormalizeLanguageInput(rawCode)
    if (!code) {
        return ''
    }
    const refused = typeof PRIVY_NON_ISO_PACK_CODES === 'undefined' ? [] : PRIVY_NON_ISO_PACK_CODES
    if (refused.indexOf(code.toLowerCase().split('-')[0]) !== -1) {
        return ''
    }
    return _privyPackForCode(code)
}

// Longest spelling the alias table carries is a full English language name, so
// 24 characters is generous. The cap is applied before the lookup, and an
// over-long value is rejected rather than truncated, because every input that
// reaches here is attacker-supplied by construction.
const PRIVY_LANGUAGE_INPUT_MAX = 24

// Exact, case-insensitive lookup in the baked-in spelling table. Returns the
// pack code that spelling names, or '' — never the caller's own input.
function _privyAliasLanguage(rawValue) {
    if (typeof rawValue !== 'string') {
        return ''
    }
    if (typeof PRIVY_PATH_LANGUAGE_ALIASES !== 'object' || PRIVY_PATH_LANGUAGE_ALIASES === null) {
        return ''
    }
    const key = rawValue.trim().toLowerCase()
    if (!key || key.length > PRIVY_LANGUAGE_INPUT_MAX) {
        return ''
    }
    return Object.prototype.hasOwnProperty.call(PRIVY_PATH_LANGUAGE_ALIASES, key)
        ? PRIVY_PATH_LANGUAGE_ALIASES[key]
        : ''
}

// Every surface that lets a language be named by hand accepts either the pack
// code or the English name (TRD §12), so a client wiring up the marker, the QA
// override or the runtime method never has to remember which form that
// particular surface wants. Names resolve through the table; codes and full
// locales such as hi-IN go through the pack matcher. Either way the value
// returned is one of this banner's own pack keys, or nothing.
function _privyResolveNamedLanguage(rawValue) {
    const aliased = _privyAliasLanguage(rawValue)
    // Straight to the lookup on an alias hit: the table has already said what
    // this spelling means, and 'brx' resolves to a pack code the interpreting
    // half is required to refuse.
    return aliased ? _privyPackForCode(aliased) : matchLanguagePack(rawValue)
}

function _privyReadQueryLanguage() {
    try {
        return _privyResolveNamedLanguage(new URLSearchParams(window.location.search).get('privy_lang'))
    } catch (error) {
        return ''
    }
}

function _privyReadStoredLanguage() {
    try {
        // Our own namespaced key, holding a value this banner wrote, so a
        // stored Bodo or Santhali pick has to be honoured on the next page
        // view. A Breton visitor's browser locale still is not.
        return _privyOwnPackCode(window.localStorage.getItem(PRIVY_LANGUAGE_STORAGE_KEY))
    } catch (error) {
        // Storage throws in private mode and when the host page blocks it.
        return ''
    }
}

// A marked script that is actually a Privy embed, or null. Used only when
// document.currentScript is unavailable.
function _privyFindMarkedPrivyEmbed() {
    const marked = document.querySelectorAll('script[data-privy-lang][src]')
    return Array.prototype.find.call(
        marked,
        (candidate) => String(candidate.getAttribute('src') || '').indexOf('/cookie-banner/') !== -1
    ) || null
}

function _privyReadMarkerLanguage() {
    try {
        // document.currentScript is null whenever the bundle was injected rather
        // than parsed in place, which is the normal case behind a tag manager.
        // The fallback is kept for that, but scoped to a script that is
        // actually a Privy embed: without the src check, any script tag
        // anywhere on the host page carrying this attribute would decide the
        // banner's language, and this is the one rule whose premise is "a
        // human named this deliberately, for this page".
        const embedScript = PRIVY_EMBED_SCRIPT || _privyFindMarkedPrivyEmbed()
        return embedScript ? _privyResolveNamedLanguage(embedScript.getAttribute('data-privy-lang')) : ''
    } catch (error) {
        return ''
    }
}

// First non-empty path segment, resolved through the baked-in alias table
// (TRD FR-11). The path is attacker-supplied by construction — anyone can send
// a visitor to any path on the client's domain — so the segment is length-capped
// before lookup, only the first segment is considered, and the lookup is an
// exact match on a lowercased key rather than a prefix or substring test. The
// table's values are always real pack codes, and matchLanguagePack narrows them
// to the packs this banner actually ships, so a crafted path can at worst open
// the banner in a real language.
function _privyReadPathLanguage() {
    try {
        const segments = String(window.location.pathname || '').split('/')
        const segment = segments.find(Boolean) || ''
        // Table lookup only, never the pack matcher: a path segment has to be an
        // exact spelling the table carries, so /hi-IN/ and /hindi-home/ do not
        // match where the marker and the override would accept the former.
        // Straight to the lookup, as _privyResolveNamedLanguage does: the table
        // has already said what this segment means, and it maps brx onto the br
        // pack, which the interpreting half is required to refuse.
        const alias = _privyAliasLanguage(segment)
        const matched = alias ? _privyPackForCode(alias) : ''
        // The matched (lowercased) segment feeds the analytics question "which
        // URL patterns are we matching". Only a segment that resolved to a
        // shipped pack is ever reported, so the value is drawn from the alias
        // table's own keys, never free text off the URL.
        _privyMatchedUrlSegment = matched ? segment.toLowerCase() : ''
        return matched
    } catch (error) {
        _privyMatchedUrlSegment = ''
        return ''
    }
}

// Newest queued Privy.setBannerLanguage() value that resolves to a pack we
// ship. Read from the end so the last call wins, matching the last-write-wins
// behaviour the PRD specifies for the API.
function _privyReadQueuedApiLanguage() {
    try {
        const namespace = window[PRIVY_API_NAMESPACE]
        const queue = namespace && Array.isArray(namespace[PRIVY_API_QUEUE_KEY])
            ? namespace[PRIVY_API_QUEUE_KEY]
            : []
        return queue.slice().reverse()
            .map((candidate) => _privyResolveNamedLanguage(candidate))
            .find(Boolean) || ''
    } catch (error) {
        return ''
    }
}

function _privyReadBrowserLanguage() {
    try {
        const candidates = []
        if (Array.isArray(navigator.languages)) {
            candidates.push(...navigator.languages)
        }
        if (navigator.language) {
            candidates.push(navigator.language)
        }
        // Most-preferred locale that we actually ship a pack for.
        return candidates.map((candidate) => _privyResolveNamedLanguage(candidate)).find(Boolean) || ''
    } catch (error) {
        // Fall through to the caller's next rule.
        return ''
    }
}

function _privyRawBrowserLocale() {
    try {
        return _privyNormalizeLanguageInput(navigator.language)
    } catch (error) {
        return ''
    }
}

function _privyDefaultLanguage() {
    const configured = typeof DEFAULT_BANNER_LANGUAGE === 'string' ? DEFAULT_BANNER_LANGUAGE : 'en'
    // If the configured default isn't among this banner's packs we still return
    // it: that is the literal the banner has always opened with.
    return _privyOwnPackCode(configured) || configured
}

// Records what would be reported, without sending it.
function _privyHoldLanguageEvent(userEvent, details) {
    _privyPendingLanguageEvent = { userEvent, details }
}

// Sends the held event, once, at the point the notice is shown. Called from the
// same branch that sends BannerView on both banner types; a visitor who is not
// shown a notice is never reported on, exactly as before this feature.
// eslint-disable-next-line no-unused-vars
function _privyFlushLanguageEvent() {
    const pending = _privyPendingLanguageEvent
    _privyPendingLanguageEvent = null
    if (!pending) {
        return
    }
    _privyReportLanguageEvent(pending.userEvent, pending.details)
}

function _privyReportLanguageEvent(userEvent, details) {
    try {
        if (typeof sendEventDetails !== 'function') {
            return
        }
        // The generated implementation bakes the OU and banner id into the
        // endpoint URL, so the first two arguments are placeholders.
        sendEventDetails('', '', userEvent, details)
    } catch (error) {
        // Analytics must never keep the notice from rendering.
    }
}

// Precedence per TRD 1.1: page signals beat remembered preferences, and
// remembered preferences beat device settings. The QA override sits above all of
// it so a tester with a stored pick can still force a language from the URL.
function resolveLanguageWithSource() {
    const override = _privyReadQueryLanguage()
    if (override) {
        return { language: override, source: 'override' }
    }
    const marker = _privyReadMarkerLanguage()
    if (marker) {
        return { language: marker, source: 'marker' }
    }
    // The page the visitor is on right now outranks a pick made on some other
    // page — otherwise a visitor who once used the dropdown could never be
    // served the language of a language-specific URL again.
    const path = _privyReadPathLanguage()
    if (path) {
        return { language: path, source: 'url_path' }
    }
    // A host-page API call occupies the stored-pick slot and persists like one,
    // so it is checked immediately before storage and reported separately.
    const api = _privyReadQueuedApiLanguage()
    if (api) {
        return { language: api, source: 'js_api' }
    }
    const stored = _privyReadStoredLanguage()
    if (stored) {
        return { language: stored, source: 'stored' }
    }
    const browser = _privyReadBrowserLanguage()
    if (browser) {
        return { language: browser, source: 'browser' }
    }
    return { language: '', source: 'default' }
}

// eslint-disable-next-line no-unused-vars
function resolveInitialLanguage() {
    try {
        // Computed inside the guard: this is the last line of defence, so even
        // the fallback computation itself must not be able to take the banner
        // down. The catch below returns the literal the banner always had.
        const defaultLanguage = _privyDefaultLanguage()
        _privyEnsureApiNamespace()
        if (typeof BROWSER_LANGUAGE_ENABLED === 'undefined' || !BROWSER_LANGUAGE_ENABLED) {
            return defaultLanguage
        }
        const resolved = resolveLanguageWithSource()
        // An API call is treated as equivalent to a manual dropdown pick, per
        // PRD 7.11, so it survives the next navigation like one.
        if (resolved.source === 'js_api') {
            storeLanguagePick(resolved.language)
        }
        // One event per resolution, always, carrying the deciding rule (TRD
        // §4.5). A resolution that ran out of rules is not a different event —
        // it is this one with source 'default', which is what lets the adoption
        // metric count a denominator instead of summing two event types.
        const language = resolved.language || defaultLanguage
        const unmatchedLocale = resolved.language ? '' : _privyRawBrowserLocale()
        _privyHoldLanguageEvent('LanguageAutoSelected', {
            locale: language,
            source: resolved.source,
            // Only when nothing matched: the locale the visitor asked for is
            // exactly the signal that tells us which pack to build next.
            ...(unmatchedLocale ? { browser_locale: unmatchedLocale } : {}),
            // Which URL spelling matched — only when the URL rule decided.
            ...(resolved.source === 'url_path' && _privyMatchedUrlSegment
                ? { url_segment: _privyMatchedUrlSegment }
                : {})
        })
        return language
    } catch (error) {
        return 'en'
    }
}

// Published while the bundle is still executing, before anything renders, so a
// host-page language switcher that fires early is queued instead of lost
// (TRD FR-13). Reuses an existing window.Privy if the host page defined one.
function _privyEnsureApiNamespace() {
    try {
        if (typeof window === 'undefined') {
            return null
        }
        const existing = window[PRIVY_API_NAMESPACE]
        if (existing !== undefined && existing !== null && typeof existing !== 'object') {
            // The host page owns a non-object window.Privy (a function, a
            // string). Clobbering it could break the host, so the runtime
            // method is simply unavailable here — the banner itself is
            // unaffected either way.
            return null
        }
        if (!existing) {
            window[PRIVY_API_NAMESPACE] = {}
        }
        const namespace = window[PRIVY_API_NAMESPACE]
        if (!Array.isArray(namespace[PRIVY_API_QUEUE_KEY])) {
            namespace[PRIVY_API_QUEUE_KEY] = []
        }
        if (typeof namespace.setBannerLanguage !== 'function') {
            namespace.setBannerLanguage = function (languageCode) {
                const queue = namespace[PRIVY_API_QUEUE_KEY]
                // Bounded: only the newest entries matter, and the stub can be
                // the permanent implementation when the feature is off.
                if (queue.length >= PRIVY_API_QUEUE_MAX) {
                    queue.splice(0, queue.length - PRIVY_API_QUEUE_MAX + 1)
                }
                queue.push(languageCode)
                return false
            }
        }
        return namespace
    } catch (error) {
        // A host page that seals window is not a reason to withhold the notice.
        return null
    }
}

// Install the queueing stub the moment the bundle executes. A host page's
// language switcher can fire between this script running and DOMContentLoaded,
// and a call made in that window has to be queued rather than lost.
_privyEnsureApiNamespace()

// Swaps the queueing stub for the live implementation once the banner exists.
// eslint-disable-next-line no-unused-vars
function _privyPublishLanguageApi() {
    const namespace = _privyEnsureApiNamespace()
    if (!namespace) {
        return
    }
    // browser_language_enabled is the kill switch, so turning it off has to
    // silence the API this feature introduced, not just the opening-language
    // rules. The queueing stub is left in place so a client that already wired
    // up the call gets a no-op rather than a TypeError. The in-banner dropdown
    // is untouched either way — it predates this feature.
    if (typeof BROWSER_LANGUAGE_ENABLED === 'undefined' || !BROWSER_LANGUAGE_ENABLED) {
        return
    }
    namespace.setBannerLanguage = function (languageCode) {
        // Either the pack code or the English name, per the §4.6 contract.
        const matched = _privyResolveNamedLanguage(languageCode)
        if (!matched) {
            // Fail open to whatever is on screen: an unknown code from the host
            // page must never blank or break the notice.
            return false
        }
        if (matched === _privyCurrentLanguage) {
            return true
        }
        changeLanguage(matched)
        // Report it. A client whose switcher does not reload the page is the
        // case this method exists for, and without this their switching is
        // invisible: the page-load event says whatever the chain decided and
        // nothing follows it. Sent rather than held, because a call can only
        // reach here once the notice is already on screen.
        //
        // Consequence for whoever reads the numbers: a page view can now
        // produce more than one language event, so adoption counts distinct
        // sessions rather than events.
        _privyReportLanguageEvent('LanguageAutoSelected', {
            locale: matched,
            source: 'js_api'
        })
        return true
    }
    namespace[PRIVY_API_QUEUE_KEY] = []
}

function storeLanguagePick(languageCode) {
    // Gated on the flag, as _privyPublishLanguageApi is. Persisting the pick is
    // part of this feature, not of the dropdown that predates it, so a banner
    // that never enabled anything must not start writing a new storage key.
    // It also matters at enablement: without this, turning the flag on would
    // start against picks collected while it was off, rather than the clean
    // slate the pilot assumes.
    if (typeof BROWSER_LANGUAGE_ENABLED === 'undefined' || !BROWSER_LANGUAGE_ENABLED) {
        return
    }
    const matched = _privyOwnPackCode(languageCode)
    if (!matched) {
        return
    }
    try {
        window.localStorage.setItem(PRIVY_LANGUAGE_STORAGE_KEY, matched)
    } catch (error) {
        // Non-fatal: the pick just won't survive this page view.
    }
}

// eslint-disable-next-line no-unused-vars
function setCurrentBannerLanguage(languageCode) {
    _privyCurrentLanguage = _privyOwnPackCode(languageCode)
}

// Language the visitor is actually looking at, recorded against their consent.
// eslint-disable-next-line no-unused-vars
function getCurrentBannerLanguage() {
    return _privyCurrentLanguage
}

function createLanguageDropdown(languageEnum) {
    const container = document.createElement('div')
    const showLanguageButton = Object.keys(languagesMap).length > 1
    container.className = 'language-dropdown-container-privy-cmp-AE1VSVI8T5'
    container.innerHTML = `
                    ${showLanguageButton ? `
                    <button data-privy-action="toggleLanguageDropdown" class="language-dropdown-button-privy-cmp-AE1VSVI8T5">
                        <svg width="20" height="20" viewBox="0 0 20 20" fill="none" xmlns="http://www.w3.org/2000/svg">
                            <path d="M10.792 13.3996C10.9217 13.0661 10.8383 12.6863 10.5789 12.4269L8.64287 10.5186L8.67066 10.4908C10.2825 8.6937 11.4312 6.62793 12.1074 4.44174H13.9046C14.4048 4.44174 14.8216 4.02488 14.8216 3.52465V3.50612C14.8216 3.00589 14.4048 2.58903 13.9046 2.58903H8.33717V1.66268C8.33717 1.15319 7.92031 0.736328 7.41082 0.736328C6.90133 0.736328 6.48447 1.15319 6.48447 1.66268V2.58903H0.917089C0.416859 2.58903 0 3.00589 0 3.50612C0 4.01562 0.416859 4.42321 0.917089 4.42321H10.3474C9.7267 6.22034 8.74477 7.91556 7.41082 9.39772C6.66047 8.57327 6.03055 7.67471 5.50253 6.72983C5.35432 6.46119 5.08567 6.29444 4.77998 6.29444C4.1408 6.29444 3.7332 6.98921 4.04816 7.54502C4.63176 8.5918 5.34505 9.59226 6.17877 10.5186L2.13061 14.5112C1.76007 14.8725 1.76007 15.4653 2.13061 15.8266C2.49189 16.1879 3.07549 16.1879 3.44603 15.8266L7.41082 11.8526L9.28205 13.7238C9.75449 14.1962 10.5604 14.0202 10.792 13.3996ZM15.2848 8.14715C14.729 8.14715 14.2288 8.4899 14.0342 9.01792L10.6345 18.0962C10.4122 18.6612 10.8383 19.2634 11.4405 19.2634C11.8017 19.2634 12.126 19.0411 12.2556 18.6983L13.0801 16.4843H17.4803L18.314 18.6983C18.4437 19.0318 18.7679 19.2634 19.1292 19.2634C19.7313 19.2634 20.1574 18.6612 19.9444 18.0962L16.5447 9.01792C16.3409 8.4899 15.8406 8.14715 15.2848 8.14715ZM13.7841 14.6316L15.2848 10.6205L16.7855 14.6316H13.7841Z" fill="#131A25"/>
                        </svg>
                        <span class="language-text-privy-cmp-AE1VSVI8T5">${languageEnum.toUpperCase()}</span>
                        <svg class="" width="8" height="5" viewBox="0 0 8 5" fill="none" xmlns="http://www.w3.org/2000/svg">
                            <path fill-rule="evenodd" clip-rule="evenodd" d="M0.599982 0.724799C0.861954 0.462827 1.28669 0.462827 1.54867 0.724799L4.05575 3.23188L6.56283 0.724799C6.8248 0.462827 7.24954 0.462827 7.51151 0.724799C7.77349 0.986771 7.77349 1.41151 7.51151 1.67348L4.53009 4.65491C4.26812 4.91688 3.84338 4.91688 3.58141 4.65491L0.599982 1.67348C0.33801 1.41151 0.33801 0.986771 0.599982 0.724799Z" fill="#131A25"/>
                        </svg>
                    </button>
                    ` : ''}
            <div id="language-dropdown-menu-privy-cmp-AE1VSVI8T5" class="language-dropdown-menu-privy-cmp-AE1VSVI8T5">
                ${Object.entries(languagesMap).map(([code, name]) => `
            <div ${privyAction('selectLanguage', code)} data-language="${code}" class="language-option-privy-cmp-AE1VSVI8T5 ${code === languageEnum ? 'selected-privy-cmp-AE1VSVI8T5' : ''}">
                ${name}
            </div>`).join('')}
            </div>
        `
    return container
}

function toggleLanguageDropdown() {
    const dropdown = document.getElementById('language-dropdown-menu-privy-cmp-AE1VSVI8T5')
    const arrow = document.querySelector('.language-dropdown-button-privy-cmp-AE1VSVI8T5 svg:last-child')
    if (dropdown) {
        dropdown.classList.toggle('show-privy-cmp-AE1VSVI8T5')
        if (arrow) {
            arrow.style.transform = dropdown.classList.contains('show-privy-cmp-AE1VSVI8T5')
                ? 'rotate(180deg)'
                : 'rotate(0deg)'
        }
    }
}

// eslint-disable-next-line no-unused-vars
function selectLanguage(languageCode) {
    const button = document.querySelector('.language-dropdown-button-privy-cmp-AE1VSVI8T5')
    const languageText = button.querySelector('.language-text-privy-cmp-AE1VSVI8T5')

    if (languageText) {
        languageText.textContent = languageCode.toUpperCase()
    }

    document.querySelectorAll('.language-option-privy-cmp-AE1VSVI8T5').forEach((option) => {
        option.classList.remove('selected-privy-cmp-AE1VSVI8T5')
    })

    const selectedOption = document.querySelector(`[data-language="${languageCode}"]`)
    if (selectedOption) {
        selectedOption.classList.add('selected-privy-cmp-AE1VSVI8T5')
    }
    // Close first: changeLanguage replaces the dropdown, and toggling after would open the new one.
    toggleLanguageDropdown()
    changeLanguage(languageCode)
}

// A language switch rebuilds the preferences screen, which resets every toggle to saved consent.
function snapshotPreferenceToggles(bannerContainer) {
    const toggles = {}
    bannerContainer.querySelectorAll('input[type="checkbox"].toggle-switch-privy-cmp-AE1VSVI8T5').forEach((toggle) => {
        if (toggle.id && !toggle.disabled) {
            toggles[toggle.id] = toggle.checked
        }
    })
    return toggles
}

function restorePreferenceToggles(toggles) {
    Object.keys(toggles).forEach((id) => {
        const toggle = document.getElementById(id)
        if (toggle && !toggle.disabled) {
            toggle.checked = toggles[id]
        }
    })
}

function changeLanguage(languageEnum) {
    // An explicit pick is the strongest signal we have about this visitor, so it
    // now survives navigation and revisits instead of lasting one page view.
    storeLanguagePick(languageEnum)
    setCurrentBannerLanguage(languageEnum)
    const bannerContainer = document.querySelector('.banner-container-privy-cmp-AE1VSVI8T5')
    if (bannerContainer) {
        const preferencesOpen = _privyBannerView === 'preference'
        const unsavedToggles = snapshotPreferenceToggles(bannerContainer)
        // Only reclaim focus the banner had; a host-page call must not steal it.
        const focusWasInBanner = bannerContainer.contains(document.activeElement)
        // Detach BEFORE we wipe the modal DOM. The downstream toggleBanner call will
        // also detach, but we don't want to rely on that ordering — innerHTML reassignment
        // destroys the element the guard's selector pointed at, and any wheel/touch event
        // that races the rebuild would leak through.
        detachPreferenceScrollGuard()
        detachConsentGate()
        const newBannerHTML = createBanner(categorizedCookies, template, languageEnum)
        bannerContainer.innerHTML = newBannerHTML
        toggleConsentUIState()
        if (preferencesOpen) {
            toggleBanner('preference')
            restorePreferenceToggles(unsavedToggles)
        } else if (privyConsentGiven()) {
            toggleBanner('hide')
        } else {
            toggleBanner('show')
        }

        renderReconsentButton(languageEnum)

        // Re-initialize the language dropdown functionality
        const wrapper = document.getElementById('language-dropdown-wrapper-id-privy-cmp-AE1VSVI8T5')
        if (wrapper) {
            wrapper.innerHTML = '' // Clear previous dropdown if any
            wrapper.appendChild(createLanguageDropdown(languageEnum))
        }

        if (preferencesOpen && focusWasInBanner) {
            const languageButton = document.querySelector('.language-dropdown-button-privy-cmp-AE1VSVI8T5')
            if (languageButton) {
                languageButton.focus({ preventScroll: true })
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Notice width - the Small step
// -----------------------------------------------------------------------------
// XS renders as `width: min-content`, so the browser floors it at one row of
// the buttons with nothing stored (PRD §5.1). Small has to sit exactly between
// that floor and the Default width, and CSS cannot read `min-content` into a
// calc() - so the floor is measured here and published as a custom property.
//
// Only the Small step needs this. Every other step is a percentage or the
// floor itself, and `min-width: min-content` holds the row regardless of
// whether this ever runs.
// -----------------------------------------------------------------------------

const PRIVY_NOTICE_BOX = '.idfy-box-privy-cmp-AE1VSVI8T5'
const PRIVY_NOTICE_ROW = '.box-button-container-privy-cmp-AE1VSVI8T5'
const PRIVY_NOTICE_CONTENT = '.banner-content-privy-cmp-AE1VSVI8T5'
const PRIVY_NOTICE_STYLE_ID = 'privy-notice-width-privy-cmp-AE1VSVI8T5'

/**
 * Measures one row of the consent buttons, including the padding and border
 * around it.
 *
 * Measured on a clone so the live banner is never mutated to find out about
 * itself, and rounded up: a floor half a pixel short is a floor the row wraps
 * out of.
 *
 * @returns {number} Floor in CSS pixels, or 0 when the banner is not up yet.
 */
function measurePrivyNoticeFloor() {
    const box = document.querySelector(PRIVY_NOTICE_BOX)
    const row = box && box.querySelector(PRIVY_NOTICE_ROW)
    const content = box && box.querySelector(PRIVY_NOTICE_CONTENT)
    if (!box || !row || !content) {
        return 0
    }

    const clone = row.cloneNode(true)
    clone.style.cssText = 'position:absolute;visibility:hidden;width:max-content;flex-wrap:nowrap'
    Array.prototype.forEach.call(clone.querySelectorAll('*'), function (child) {
        child.style.whiteSpace = 'nowrap'
    })
    content.appendChild(clone)
    const rowWidth = clone.getBoundingClientRect().width
    clone.remove()

    const contentStyle = window.getComputedStyle(content)
    const boxStyle = window.getComputedStyle(box)
    const surround =
        parseFloat(contentStyle.paddingLeft) + parseFloat(contentStyle.paddingRight) +
        parseFloat(boxStyle.borderLeftWidth) + parseFloat(boxStyle.borderRightWidth)

    return Math.ceil(rowWidth + surround)
}

/**
 * Publishes the Small width as the midpoint of the floor and the default.
 *
 * min() is the clamp: once the floor passes the default the midpoint would too,
 * and Small must never render wider than the step above it. The steps merge
 * rather than invert.
 */
function applyPrivyNoticeSmallWidth() {
    const floor = measurePrivyNoticeFloor()
    if (!floor) {
        return
    }

    // Written as a stylesheet rule rather than onto the box's style attribute.
    // A custom property is not a style key, and the banner's own markup is not
    // the place to keep a measurement - the rest of the banner's CSS arrives as
    // a style tag in head, so this joins it. One element, replaced in place, so
    // re-measuring never accumulates rules.
    let styleTag = document.getElementById(PRIVY_NOTICE_STYLE_ID)
    if (!styleTag) {
        styleTag = document.createElement('style')
        styleTag.id = PRIVY_NOTICE_STYLE_ID
        // FR-5. Unstamped, a strict-CSP page refuses this and the Small width
        // step falls back to the default percentage with no error anywhere.
        privyStampNonce(styleTag)
        document.head.appendChild(styleTag)
    }

    const defaultPercent = template.noticeWidthPercentDefault
    styleTag.textContent =
        `${PRIVY_NOTICE_BOX} { --privy-notice-small: ` +
        `min(${defaultPercent}%, calc((${defaultPercent}% + ${floor}px) / 2)); }`
}

/**
 * Keeps the Small width current: on first paint, once the real font is in, and
 * whenever the button row changes size - which is what a language switch or a
 * label edit looks like from here.
 *
 * A no-op for every other step, so nothing is measured that is not needed.
 */
// eslint-disable-next-line no-unused-vars
function setupPrivyNoticeWidth() {
    // Small only, and only where a button row exists to measure: the stacked
    // patterns lay the actions out in a column, so there is no row width to
    // take a midpoint against and the floor does not apply to them (PRD §5.1).
    // Left unset, the stylesheet's var() falls back to Small's percentage.
    if (typeof template === 'undefined' || template.noticeWidthRole !== 'small' || !template.noticeFloorApplies) {
        return
    }

    let attempts = 0
    function start() {
        const row = document.querySelector(`${PRIVY_NOTICE_BOX} ${PRIVY_NOTICE_ROW}`)
        if (!row) {
            // The banner is built after showBanner runs on some paths.
            if (attempts++ < 20) {
                window.requestAnimationFrame(start)
            }
            return
        }

        applyPrivyNoticeSmallWidth()

        // Devanagari falls back to a different face while the web font loads,
        // and its metrics move the floor.
        if (document.fonts && document.fonts.ready) {
            document.fonts.ready.then(applyPrivyNoticeSmallWidth)
        }

        if (typeof window.ResizeObserver !== 'undefined') {
            new window.ResizeObserver(applyPrivyNoticeSmallWidth).observe(row)
        }
    }
    start()
}
 //Common 
        
    const COOKIE_LIFETIME_DAYS = 366
    const submitConsentHandler = submitConsent;
    const cookieDetailsCache = new Map();
    const languagesMap = {"en":"English (English)"}
    function createBanner(categorizedCookies, template, languageEnum) {
        let banner = `
        
    <div class="idfy-${template.bannerType}-privy-cmp-AE1VSVI8T5" id="banner-home-privy-cmp-AE1VSVI8T5">
        <div class="banner-content-privy-cmp-AE1VSVI8T5">
            <div class="banner-header-container-privy-cmp-AE1VSVI8T5">
                <h2 class="banner-heading-privy-cmp-AE1VSVI8T5">${template.text[languageEnum].initialNoticeHeader}</h2>
                
            </div>
            <div class="${template.bannerType}-inner-privy-cmp-AE1VSVI8T5">
                <p class="description-privy-cmp-AE1VSVI8T5 ${template.bannerType}-desc-privy-cmp-AE1VSVI8T5" >${template.text[languageEnum].contentDesktop.cookieBannerNotice}</p>
                ${template.cookiePolicyUrl ? `<a class="cookie-policy-link-privy-cmp-AE1VSVI8T5" href="${template.cookiePolicyUrl}" target="_blank" rel="noopener noreferrer">Cookie Policy</a>` : ''}
                <div class="${template.bannerType}-button-container-privy-cmp-AE1VSVI8T5">
                    <button data-privy-action="submitConsentHandler" data-privy-arg0="all" id="allow-btn-privy-cmp-AE1VSVI8T5" class="${template.bannerType}-button-privy-cmp-AE1VSVI8T5 consent-accept-privy-cmp-AE1VSVI8T5">${template.text[languageEnum].buttonsText.acceptAll}</button>
                    <button data-privy-action="submitConsentHandler" data-privy-arg0="necessary" id="reject-btn-privy-cmp-AE1VSVI8T5" class="${template.bannerType}-button-privy-cmp-AE1VSVI8T5 consent-reject-privy-cmp-AE1VSVI8T5">${template.text[languageEnum].buttonsText.allowNecessary}</button>
                    <button id="customize-btn-privy-cmp-AE1VSVI8T5" class="${template.bannerType}-button-privy-cmp-AE1VSVI8T5 consent-customize-privy-cmp-AE1VSVI8T5">${template.text[languageEnum].buttonsText.moreSettings}</button>
                </div>
            </div>
        </div>
        <div class="powered-privy-cmp-AE1VSVI8T5 privy-panel-foot-radius-privy-cmp-AE1VSVI8T5">
            <div class="powered-privy-cmp-AE1VSVI8T5-text">Powered by </div>
            <span><a href="https://www.privybyidfy.com/" target="_blank"><svg width="28" height="20" viewBox="0 0 39 17" fill="none" xmlns="http://www.w3.org/2000/svg">
<path fill-rule="evenodd" clip-rule="evenodd" d="M13.3834 13.2842V7.28409C13.4661 7.09328 13.5777 6.92882 13.712 6.7907C13.882 6.62174 14.0973 6.49221 14.3523 6.4021C14.6073 6.30636 14.9019 6.26131 15.2419 6.26131C15.3779 6.26131 15.5195 6.26694 15.6669 6.2782C15.8198 6.28946 15.9615 6.30636 16.0805 6.32889L16.1145 4.30143L16.1088 4.2958C16.0238 4.26201 15.9105 4.23948 15.7689 4.22259C15.7231 4.21531 15.7116 4.20921 15.7024 4.20428C15.683 4.19396 15.6733 4.1888 15.3779 4.1888C14.9416 4.1888 14.5563 4.29017 14.2163 4.49291C13.8877 4.69003 13.6101 4.97162 13.3891 5.33206C13.3703 5.36308 13.352 5.39451 13.3341 5.42635L13.2644 4.35775H11.1906V13.2842H13.3834ZM20.0978 4.35775V13.2842H17.8993V4.35775H20.0978ZM24.88 13.2842H25.5316H26.2852H26.9255L30.0022 4.35775H27.7131L25.9128 10.6229L24.0924 4.35775H21.792L24.88 13.2842ZM30.6878 4.35212L33.858 13.2881L33.5775 14.022C33.4869 14.281 33.3735 14.4894 33.2432 14.6471C33.1185 14.8104 32.9486 14.9287 32.7389 15.0019C32.5293 15.0807 32.263 15.1202 31.94 15.1202C31.9141 15.1202 31.8869 15.119 31.8575 15.1177C31.8227 15.1162 31.7846 15.1145 31.7417 15.1145C31.7024 15.1145 31.6664 15.1129 31.6327 15.1114C31.6032 15.1101 31.5755 15.1089 31.549 15.1089V16.7421C31.719 16.7872 31.8833 16.821 32.0363 16.8491C32.0726 16.8556 32.0958 16.8611 32.1157 16.8659C32.1825 16.8818 32.2106 16.8885 32.5689 16.8885C33.0336 16.8885 33.4189 16.8097 33.7418 16.6633C34.0705 16.5112 34.3424 16.3197 34.5578 16.0832C34.7731 15.8523 34.9487 15.6101 35.0734 15.3511C35.2037 15.0976 35.3113 14.8555 35.3963 14.6358L39 4.35775H36.6486L34.8701 10.2183L33.0562 4.35775L33.0506 4.35212H30.6878Z" fill="#10276D"/>
<path d="M2.28345 8.90263H4.64623C5.58681 8.90263 6.3914 8.75057 7.05434 8.44645C7.72861 8.14233 8.23289 7.71432 8.58419 7.15113C8.94116 6.58795 9.11681 5.88961 9.11681 5.14621C9.11681 4.40281 8.93549 3.73825 8.58419 3.15254C8.23289 2.5612 7.72294 2.10502 7.05434 1.77275C6.3914 1.44047 5.58681 1.27151 4.64623 1.27151H0V13.2842H2.28345V8.90263ZM2.28345 7.12297V3.06243H4.64623C5.15618 3.06243 5.56414 3.16381 5.88145 3.36092C6.20442 3.55803 6.44239 3.8171 6.58971 4.13811C6.7427 4.45912 6.81636 4.7914 6.81636 5.16873C6.81636 5.54606 6.73703 5.88397 6.58971 6.18246C6.43673 6.47532 6.20442 6.70622 5.88145 6.87517C5.56981 7.0385 5.15618 7.12297 4.64623 7.12297H2.28345Z" fill="#10276D"/>
<path fill-rule="evenodd" clip-rule="evenodd" d="M17.7463 2.02055C17.7463 1.6939 17.8597 1.4292 18.0806 1.20956C18.3073 0.995554 18.6133 0.88855 18.9929 0.88855C19.3725 0.88855 19.6785 0.995554 19.8995 1.20956C20.1261 1.42357 20.2394 1.6939 20.2394 2.02055C20.2394 2.34719 20.1261 2.60626 19.8995 2.82026C19.6785 3.03427 19.3782 3.14128 18.9929 3.14128C18.6076 3.14128 18.3073 3.03427 18.0806 2.82026C17.8597 2.60626 17.7463 2.34156 17.7463 2.02055Z" fill="#10276D"/>
</svg>
</a></span>
        </div>
    </div>
    
        <div id="customize-screen-privy-cmp-AE1VSVI8T5">
            <div class="customize-settings-screen-privy-cmp-AE1VSVI8T5 ${template.preferenceManagerHorizontalPosition}-privy-cmp-AE1VSVI8T5">
                <div>
                    <div class="close-btn-privy-cmp-AE1VSVI8T5">
                        <h2 class="box-heading-privy-cmp-AE1VSVI8T5">${template.text[languageEnum].preferenceNoticeHeader}</h2>
                        <div class="language-dropdown-wrapper-privy-cmp-AE1VSVI8T5" id="language-dropdown-wrapper-id-privy-cmp-AE1VSVI8T5" >
                        </div>
                        <div class="close-button-privy-cmp-AE1VSVI8T5">×</div>
                    </div>
                    
    <div class="content-privy-cmp-AE1VSVI8T5">
        <p class="box-description-privy-cmp-AE1VSVI8T5">${template.text[languageEnum].contentDesktop.preferenceManagerNotice}</p>
        <div class="categories-privy-cmp-AE1VSVI8T5">
        ${Object.keys(categorizedCookies).map(category => {
            const consentCookie = parsedConsentData(getCookieDetails(cookieName));
            const isAgreedCategory = consentCookie[category];
            const cookieData = categorizedCookies[category];
            const isNecessary = category === 'NECESSARY';
            const isDisabled = isNecessary ? 'disabled' : '';
            const disabledClass = isDisabled ? 'disabled-privy-cmp-AE1VSVI8T5' : '';
            return `
            <div class="category-privy-cmp-AE1VSVI8T5">
                <div class="dropdown-content-privy-cmp-AE1VSVI8T5">
                    <div class="category-header-privy-cmp-AE1VSVI8T5">
                        <div ${privyAction('showDropdown', category)} class="privy-cursor-pointer-privy-cmp-AE1VSVI8T5">
                            <div class="dropdown-arrow-privy-cmp-AE1VSVI8T5 rotated-privy-cmp-AE1VSVI8T5 dropdown-arrow-${category}-privy-cmp-AE1VSVI8T5">^</div>
                            <label for="${category}">${template.text[languageEnum]['static'][category]+' '+ template.text[languageEnum]['static']['Cookies']} </label>
                        </div>
                        <input type="checkbox" id="${category}-toggle-privy-cmp-AE1VSVI8T5" class="toggle-switch-privy-cmp-AE1VSVI8T5" ${isAgreedCategory ? 'checked ' : ''} ${isDisabled}>
                        <label for="${category}-toggle-privy-cmp-AE1VSVI8T5" class="toggle-label-privy-cmp-AE1VSVI8T5 ${disabledClass}"></label>
                    </div>
                    <div id="dropdown-${category}-privy-cmp-AE1VSVI8T5" class="dropdown-content-inside-privy-cmp-AE1VSVI8T5">
                        <div class="category-description-privy-cmp-AE1VSVI8T5">
                            ${template.text[languageEnum]
                                .cookieCategoryDescriptions[
                                category.toLowerCase()
                            ]}
                        </div>
                        <div ${privyAction('viewCookieDetails', category)} id="view-cookies-${category}" class="view-cookies-privy-cmp-AE1VSVI8T5">${template.text[languageEnum]['static']['View Cookies']}</div>
                    </div>
                    <div class="show-cookies-privy-cmp-AE1VSVI8T5 show-cookies-privy-cmp-AE1VSVI8T5-${category}">
                        <div id="all-cookies-privy-cmp-AE1VSVI8T5-${category}" class="all-cookies-privy-cmp-AE1VSVI8T5">
                            ${cookieData.map(cookie => `
                            <div class="cookie-privy-cmp-AE1VSVI8T5">
                                <p class="cookie-name-privy-cmp-AE1VSVI8T5"><span> ${template.text[languageEnum]['static']['Name']} </span>: ${cookie.cookie_master_name}</p>
                                <p class="platform-privy-cmp-AE1VSVI8T5"><span>${template.text[languageEnum]['static']['Host']} </span>: ${cookie.cookie_domain}</p>
                                <p class="platform-privy-cmp-AE1VSVI8T5"><span>${template.text[languageEnum]['static']['Expiry'] || 'Expiry'} </span>: ${getTranslatedExpiry(cookie.expiry, template.text[languageEnum]['static']) || 'N/A'}</p>
                                <p class="platform-privy-cmp-AE1VSVI8T5"><span>${template.text[languageEnum]['static']['Cookie Type'] || 'Cookie Type'} </span>: ${getCookieParty(cookie.cookie_domain, template.text[languageEnum]['static'])}</p>
                            </div>
                            `).join('')}
                        </div>
                    </div>
                </div>
            </div>
            `;
        }).join('')}
        </div>
    </div>

                </div>
    
                <div class="bottom-panel-privy-cmp-AE1VSVI8T5">
                    
    <p id="scroll-cue-privy-cmp-AE1VSVI8T5" class="scroll-cue-privy-cmp-AE1VSVI8T5" role="status" aria-live="polite" data-released-text="${template.text[languageEnum]['static']['Consent options are now available'] || 'Consent options are now available'}">${template.text[languageEnum]['static']['Scroll to the end to continue'] || 'Scroll to the end to continue'}</p>
    <div class="preference-button-privy-cmp-AE1VSVI8T5">
        <button data-privy-action="submitConsent" data-privy-arg0="preference" class="button1-privy-cmp-AE1VSVI8T5">${template.text[languageEnum].buttonsText.savePreferences}</button>
        <button data-privy-action="submitConsent" data-privy-arg0="necessary" class="button2-privy-cmp-AE1VSVI8T5">${template.text[languageEnum].buttonsText.allowNecessary}</button>
    </div>
    <div class="powered-privy-cmp-AE1VSVI8T5">
            <div class="powered-privy-cmp-AE1VSVI8T5-text">Powered by </div>
            <span><a href="https://www.privybyidfy.com/" target="_blank"><svg width="28" height="20" viewBox="0 0 39 17" fill="none" xmlns="http://www.w3.org/2000/svg">
<path fill-rule="evenodd" clip-rule="evenodd" d="M13.3834 13.2842V7.28409C13.4661 7.09328 13.5777 6.92882 13.712 6.7907C13.882 6.62174 14.0973 6.49221 14.3523 6.4021C14.6073 6.30636 14.9019 6.26131 15.2419 6.26131C15.3779 6.26131 15.5195 6.26694 15.6669 6.2782C15.8198 6.28946 15.9615 6.30636 16.0805 6.32889L16.1145 4.30143L16.1088 4.2958C16.0238 4.26201 15.9105 4.23948 15.7689 4.22259C15.7231 4.21531 15.7116 4.20921 15.7024 4.20428C15.683 4.19396 15.6733 4.1888 15.3779 4.1888C14.9416 4.1888 14.5563 4.29017 14.2163 4.49291C13.8877 4.69003 13.6101 4.97162 13.3891 5.33206C13.3703 5.36308 13.352 5.39451 13.3341 5.42635L13.2644 4.35775H11.1906V13.2842H13.3834ZM20.0978 4.35775V13.2842H17.8993V4.35775H20.0978ZM24.88 13.2842H25.5316H26.2852H26.9255L30.0022 4.35775H27.7131L25.9128 10.6229L24.0924 4.35775H21.792L24.88 13.2842ZM30.6878 4.35212L33.858 13.2881L33.5775 14.022C33.4869 14.281 33.3735 14.4894 33.2432 14.6471C33.1185 14.8104 32.9486 14.9287 32.7389 15.0019C32.5293 15.0807 32.263 15.1202 31.94 15.1202C31.9141 15.1202 31.8869 15.119 31.8575 15.1177C31.8227 15.1162 31.7846 15.1145 31.7417 15.1145C31.7024 15.1145 31.6664 15.1129 31.6327 15.1114C31.6032 15.1101 31.5755 15.1089 31.549 15.1089V16.7421C31.719 16.7872 31.8833 16.821 32.0363 16.8491C32.0726 16.8556 32.0958 16.8611 32.1157 16.8659C32.1825 16.8818 32.2106 16.8885 32.5689 16.8885C33.0336 16.8885 33.4189 16.8097 33.7418 16.6633C34.0705 16.5112 34.3424 16.3197 34.5578 16.0832C34.7731 15.8523 34.9487 15.6101 35.0734 15.3511C35.2037 15.0976 35.3113 14.8555 35.3963 14.6358L39 4.35775H36.6486L34.8701 10.2183L33.0562 4.35775L33.0506 4.35212H30.6878Z" fill="#10276D"/>
<path d="M2.28345 8.90263H4.64623C5.58681 8.90263 6.3914 8.75057 7.05434 8.44645C7.72861 8.14233 8.23289 7.71432 8.58419 7.15113C8.94116 6.58795 9.11681 5.88961 9.11681 5.14621C9.11681 4.40281 8.93549 3.73825 8.58419 3.15254C8.23289 2.5612 7.72294 2.10502 7.05434 1.77275C6.3914 1.44047 5.58681 1.27151 4.64623 1.27151H0V13.2842H2.28345V8.90263ZM2.28345 7.12297V3.06243H4.64623C5.15618 3.06243 5.56414 3.16381 5.88145 3.36092C6.20442 3.55803 6.44239 3.8171 6.58971 4.13811C6.7427 4.45912 6.81636 4.7914 6.81636 5.16873C6.81636 5.54606 6.73703 5.88397 6.58971 6.18246C6.43673 6.47532 6.20442 6.70622 5.88145 6.87517C5.56981 7.0385 5.15618 7.12297 4.64623 7.12297H2.28345Z" fill="#10276D"/>
<path fill-rule="evenodd" clip-rule="evenodd" d="M17.7463 2.02055C17.7463 1.6939 17.8597 1.4292 18.0806 1.20956C18.3073 0.995554 18.6133 0.88855 18.9929 0.88855C19.3725 0.88855 19.6785 0.995554 19.8995 1.20956C20.1261 1.42357 20.2394 1.6939 20.2394 2.02055C20.2394 2.34719 20.1261 2.60626 19.8995 2.82026C19.6785 3.03427 19.3782 3.14128 18.9929 3.14128C18.6076 3.14128 18.3073 3.03427 18.0806 2.82026C17.8597 2.60626 17.7463 2.34156 17.7463 2.02055Z" fill="#10276D"/>
</svg>
</a></span>
        </div>

                </div>
            </div>
        </div>
        `;
        return banner;
    }
     //Common 
        
    function showBanner(languageEnum){
        setCurrentBannerLanguage(languageEnum)
        let consentCookie = parsedConsentData(getCookieDetails(cookieName))
        const consentedBannerId = getConsentedBannerId()
        addReconsentButton(languageEnum)
    if (typeof consentCookie?.update !== 'boolean' || consentedBannerId !== `56b279f0-048c-4005-a0d3-c59c9f348bfa`) {
        consentCookie.update = false;
        setConsentedBannerId(`56b279f0-048c-4005-a0d3-c59c9f348bfa`)
        setCookieOnBrowser(consentCookie, cookieName, COOKIE_LIFETIME_DAYS)
        if ((typeof version !== 'undefined' && ['PAGE_RELOAD_AFTER_CONSENT'].includes(version)) || (typeof RELOAD_ON_CONSENT !== 'undefined' && RELOAD_ON_CONSENT)) {
            location.reload()
        }
    }
    consentCookie = parsedConsentData(getCookieDetails(cookieName));
    const consentButtonDiv = document.createElement('div')
    consentButtonDiv.className = 'consent-button-privy-cmp-AE1VSVI8T5'
    document.body.appendChild(consentButtonDiv)
    const banner = createBanner(categorizedCookies, template, languageEnum)
    const bannerContainer = document.createElement('div')
    bannerContainer.className = 'banner-container-privy-cmp-AE1VSVI8T5'
    bannerContainer.innerHTML = banner
    document.body.appendChild(bannerContainer)

    let horizontal = 'flex-end'
    let leftRight = 'right'
    let vertical = 'bottom'

    if (template.positionDesktop.includes('left')) {
        horizontal = 'flex-start'
        leftRight = 'left'
    }
    if (template.positionDesktop.includes('top')) {
        vertical = 'top'
    }

    const styleTag = document.createElement('style')
    // The settings button's own rules follow the base rule they override.
    styleTag.innerHTML = `
        :root {
        --privy-cmp-primary-color:${template.buttonColor};
        --privy-cmp-button-text-color:${template.buttonTextColor};
        --privy-cmp-button-hover-color:${template.hoverButtonColor};
        --privy-cmp-text-hover-color:${template.hoverTextColor};
        --privy-cmp-font-name:sans-serif;
        --privy-cmp-heading-color:${template.headingColor};
        --privy-cmp-button-border-radius:${template.buttonBorderRadius};
        --privy-cmp-button-font-weight:${template.buttonFontWeight};
        --privy-cmp-dropdown-heading-color:${template.dropDownHeadingColor};
        --privy-cmp-dropdown-heading-font-weight:${template.dropDownHeadingFontWeight};
        --privy-cmp-link-color:${template.linkColor};
        --privy-cmp-dropdown-content-font-size:${template.dropDownContentFontSize};
        }

        .banner-container-privy-cmp-AE1VSVI8T5{
            margin: 5px;
        }
        
        @keyframes glideBanner {
            0% {
            transform: translateY(100%);
            }
            100% {
            transform: translateY(0%);
            }
        }
        .banner-home-privy-cmp-AE1VSVI8T5 {
            display:none;
        }
        .idfy-box-privy-cmp-AE1VSVI8T5 {
            display: flex;
            flex-direction:column;
            background-color: white;
            justify-content: ${horizontal};
            position: fixed;
            ${vertical}: 20px;
            ${leftRight}: 10px;
            width: ${template.noticeWidthPercent}%;
            max-width: 70em;
            /* Viewport guard. Without it a notice taller than the screen is
               anchored to the bottom and its opening runs off the top with no
               way to scroll to it - the visitor can accept or reject a notice
               they cannot read. Only binds where the banner would otherwise
               overflow, so a banner that fits is unaffected. PRD Open Q1. */
            max-height: 80%;
            overflow: auto;
            border-radius: 10px;
            font-family: var(--privy-cmp-font-name) !important;
            -webkit-font-smoothing: antialiased;
            z-index: 2147483647 !important; 
            box-shadow: 0px 0px 10px rgba(0, 0, 0, 0.3);
            animation: glideBanner 1.5s ease-in-out forwards;
        }

        .idfy-banner-privy-cmp-AE1VSVI8T5 {
            display: flex;
            flex-direction:column;
            background-color: white;
            justify-content: flex-end;
            position: fixed;
            ${vertical}: 0px;
            right: 0px;
            left: 0px;
            width: 100%;
            border-radius: 10px;
            font-family: var(--privy-cmp-font-name) !important;
            -webkit-font-smoothing: antialiased;
            z-index: 2147483647 !important; 
            box-shadow: 0px 0px 10px rgba(0, 0, 0, 0.3);
            animation: glideBanner 1.5s ease-in-out forwards;
            max-height: 65%;
            overflow-y:auto;
        }

        .banner-content-privy-cmp-AE1VSVI8T5 {
            overflow-y:auto;
            padding: 20px !important;
            transition: 2s;
        }

        .banner-heading-privy-cmp-AE1VSVI8T5 {
            font-size: 18px !important;
            margin: 0px !important;
            font-weight:bold !important;
            line-height:1 !important;
            padding:0px !important;
            color:var(--privy-cmp-heading-color) !important;
            font-family: var(--privy-cmp-font-name) !important;
        }

        .banner-inner-privy-cmp-AE1VSVI8T5 {
            align-items: center !important;
        }

        .description-privy-cmp-AE1VSVI8T5 {
            font-size: 14px !important;
            color: #484E56;
            line-height: 1.3 !important;
            margin:14px 0px 14px 0px !important;
            padding:0px!important;
            color:#484E56 !important;
            font-family: var(--privy-cmp-font-name) !important;
        }
        .screen0-scroll-privy-cmp-AE1VSVI8T5{
            max-height: 11rem !important;
            overflow-y: auto !important;
        }

        .banner-desc-privy-cmp-AE1VSVI8T5{
            flex:7 !important;
            margin:10px 10px 10px 0px !important;
            font-weight:normal !important;
        }

        .banner-button-container-privy-cmp-AE1VSVI8T5,.box-button-container-privy-cmp-AE1VSVI8T5 {
            margin-top: 10px!important;
            display: flex !important;
            justify-content: flex-end !important;
            align-items: center !important;
            flex-wrap: wrap !important;
            column-gap: 16px !important;
            row-gap: 6px !important;
        }

        .banner-header-container-privy-cmp-AE1VSVI8T5 {
            display: flex !important;
            justify-content: space-between !important;
            align-items: center !important;
            margin-bottom: 10px !important;
        }

        .box-button-privy-cmp-AE1VSVI8T5,.banner-button-privy-cmp-AE1VSVI8T5{
            margin-right: 2.5px !important;
            color: var(--privy-cmp-primary-color) !important;
            padding: 9px 20px !important;
            border: 1px solid var(--privy-cmp-primary-color) !important;
            border-radius: var(--privy-cmp-button-border-radius) !important;
            background: white !important;
            display:inline-block !important;
            line-height: 1!important;
            font-weight: var(--privy-cmp-button-font-weight) !important;
            font-size: 12px !important;
            font-family: var(--privy-cmp-font-name) !important;
            -webkit-font-smoothing: antialiased;
            cursor: pointer !important;
        }

        .consent-accept-privy-cmp-AE1VSVI8T5,
        .consent-reject-privy-cmp-AE1VSVI8T5 {
            min-width: 120px !important;
            text-align: center !important;
        }

        .cookie-policy-link-privy-cmp-AE1VSVI8T5 {
            display: inline-block !important;
            margin: 0 0 10px 0 !important;
            color: var(--privy-cmp-link-color) !important;
            text-decoration: underline !important;
            font-size: 12px !important;
            font-family: var(--privy-cmp-font-name) !important;
            -webkit-font-smoothing: antialiased;
        }

        /* custmise banner screen css */
        #customize-screen-privy-cmp-AE1VSVI8T5 {
            display: none;
        }

        /* Preference-center modal — three-row flex column: header / content / footer.
           Effective height cap comes from the position class (.centre-privy-cmp
           max-height:65%, .left/.right-privy-cmp height:100%, or full-screen on
           <660px viewports). max-height:100vh here is a defensive ceiling for
           the rare case the position class is missing or overridden by host CSS. */
        .customize-settings-screen-privy-cmp-AE1VSVI8T5 {
            /* Shared base for all three positions. .centre overrides it above
               660px; below that the mobile override sets only min-width, so a
               non-default centre panel tracks this side value in roughly the
               581-660px band. Deliberate: worst case is about +40px at a 660px
               viewport and the 290px floor absorbs most of the band. */
            width: ${template.preferenceWidthSide}%;
            min-width: 290px;
            max-height: 100vh;
            background-color: white;
            box-shadow: 0px 0px 10px rgba(0, 0, 0, 0.3);
            position: fixed;
            z-index: 2147483647 !important;
            top: 0;
            font-family: var(--privy-cmp-font-name);
            -webkit-font-smoothing: antialiased;
            display: flex;
            flex-direction: column;
            border-radius: 10px;
            overflow: hidden;
        }

        /* The modal markup wraps .close-btn + .content in an UNNAMED <div>
           (common_banner_elements.services.js:147). Without flex sizing on it, that
           wrapper holds its natural height and starves .content of growable space.
           min-height:0 is critical — flex children default to min-height:auto, which
           refuses to shrink below content and would break the inner scroll on long
           category lists. The :first-child selector is load-bearing — if the markup
           ever reorders this wrapper, this rule needs the corresponding update. */
        .customize-settings-screen-privy-cmp-AE1VSVI8T5 > div:first-child {
            display: flex;
            flex-direction: column;
            flex: 1 1 auto;
            min-height: 0;
            overflow: hidden;
        }

        .left-privy-cmp-AE1VSVI8T5{
            left: 0;
            height: ${template.preferenceHeightSide}%;${template.preferenceHeightSide === 100 ? '' : `
            top: auto;
            bottom: 0;`}
        }

        .right-privy-cmp-AE1VSVI8T5{
            right: 0;
            height: ${template.preferenceHeightSide}%;${template.preferenceHeightSide === 100 ? '' : `
            top: auto;
            bottom: 0;`}
        }

        /* Scoped above the mobile breakpoint; the max-width: 660px block below
           re-specifies the panel and the two queries never overlap. */
        @media (min-width: 660.02px) {
            .centre-privy-cmp-AE1VSVI8T5{
                max-height: ${template.preferenceHeightCentre}%;
                width: ${template.preferenceWidthCentre}%;
                left: 50%;
                top: 50%;
                transform: translate(-50%, -50%);
            }
        }

        .vendor-redirect-privy-cmp-AE1VSVI8T5{
            cursor: pointer !important;
            color: #646cff !important;
            font-weight: 500 !important;
            text-decoration: underline !important;
        }

        /* Modal scroll region. overscroll-behavior:contain stops native scroll chaining
           into the host page when the user wheels past the top/bottom edge. (It does NOT
           defend against smooth-scroll libraries that hijack wheel events on window — that
           is handled by the JS scroll guard in common_banner_functions.services.js.) */
        .content-privy-cmp-AE1VSVI8T5 {
            flex: 1 1 auto;
            min-height: 0;
            overflow-y: auto;
            overscroll-behavior: contain;
            padding: 0px 15px 20px;
        }

        /* Sticky positioning removed — header is now a fixed-size flex sibling above the
           scroll region, so it stays put naturally. */
        .close-btn-privy-cmp-AE1VSVI8T5 {
            flex: 0 0 auto;
            display: flex;
            justify-content: space-between;
            border-bottom: 0.5px solid #B2B5B8;
            padding: 10px 20px;
            background-color: #fff;
            z-index:2147483647 !important;
            align-items:center;
        }

        .close-button-privy-cmp-AE1VSVI8T5 {
            color: #7D8187 !important;
            font-size: 20px !important;
            background-color: transparent !important;
            border: none !important;
            cursor: pointer;
            display:inline-block !important;
            padding: 0 !important;
        }

        .box-heading-privy-cmp-AE1VSVI8T5 {
            font-size: 18px !important;
            margin: 0px !important;
            color: var(--privy-cmp-heading-color) !important;
            font-weight:bold !important;
            line-height:1 !important;
            padding:0px !important;
            font-family: var(--privy-cmp-font-name) !important;
        }

        .box-description-privy-cmp-AE1VSVI8T5 {
            font-size: 14px !important;
            margin: 14px 0px!important;
            color: #484E56 !important;
            line-height: 1.35 !important;
            padding: 0px !important;
            font-family: var(--privy-cmp-font-name) !important;
        }

        .categories-privy-cmp-AE1VSVI8T5 {
            margin-top: 25px;
            display: flex;
            flex-direction: column;
        }

        .category-privy-cmp-AE1VSVI8T5 {
            margin-bottom: 10px;
        }

        .category-header-privy-cmp-AE1VSVI8T5 {
            display: flex;
            align-items: center;
            justify-content: space-between;
            border: 1px solid #B2B5B8;
            border-radius: 10px;
            padding: 10px;
            background-color: #FAFAFB;
        }

        .category-privy-cmp-AE1VSVI8T5 label {
            font-size: 14px !important;
            line-height:1 !important;
            margin: 0px !important;
            padding: 0px !important;
            color: var(--privy-cmp-dropdown-heading-color) !important;
            display: inline !important;
            font-weight: var(--privy-cmp-dropdown-heading-font-weight) !important;
            font-family: var(--privy-cmp-font-name) !important;
        }

        .toggle-switch-privy-cmp-AE1VSVI8T5 {
            display: none !important;
        }

        .toggle-label-privy-cmp-AE1VSVI8T5 {
            display: inline-block !important;
            width: 40px !important;
            height: 20px !important;
            background-color: #ccc;
            border-radius: 10px;
            position: relative !important;
            cursor: pointer;
        }

        .toggle-label-privy-cmp-AE1VSVI8T5::after {
            content: '';
            width: 18px;
            height: 18px;
            background-color: white;
            border-radius: 50%;
            position: absolute !important;
            top: 1px;
            left: 1px;
            transition: 0.3s;
        }

        .toggle-switch-privy-cmp-AE1VSVI8T5:checked+.toggle-label-privy-cmp-AE1VSVI8T5 {
            background-color: var(--privy-cmp-primary-color);
        }

        .toggle-switch-privy-cmp-AE1VSVI8T5:checked+.toggle-label-privy-cmp-AE1VSVI8T5::after {
            transform: translateX(20px);
        }

        .toggle-label-privy-cmp-AE1VSVI8T5.disabled-privy-cmp-AE1VSVI8T5 {
            background-color: #ccc; 
            opacity: 0.7; 
            cursor: not-allowed; 
        }

        .toggle-label-privy-cmp-AE1VSVI8T5.disabled-privy-cmp-AE1VSVI8T5::after {
            background-color: #fff; 
        }

        .dropdown-arrow-privy-cmp-AE1VSVI8T5 {
            margin-right: 10px !important;
            transform: scale(2.5, 2) translate(0, 2px);
            background-color: transparent !important;
            border: none !important;
            align-items: baseline;
            font-family: 'Courier New', Courier, monospace !important;
            transition: transform 0.3s ease !important;
            display:inline-block !important;
            line-height: 1!important;
            font-weight: 100!important;
            padding: 1px 6px !important;
            font-size:13.3px !important;
            color: #000000 !important;
        }

        .rotated-privy-cmp-AE1VSVI8T5 {
            transform: scale(2.5, 2) translate(0, -3px) rotate(180deg);
            transition: transform 0.3s ease;
        }

        .dropdown-content-privy-cmp-AE1VSVI8T5 {
            background-color: #F3F3F4;
            border-radius: 10px;
        }
            
        .dropdown-content-inside-privy-cmp-AE1VSVI8T5 {
            display: none;
            padding: 20px;
        }

        .category-description-privy-cmp-AE1VSVI8T5 {
            font-size: var(--privy-cmp-dropdown-content-font-size) !important;
            color: #131A25 !important;
            line-height: 15px !important;
            margin:0px !important;
            padding: 0px !important;
            font-family: var(--privy-cmp-font-name) !important;
            line-height: 1.2 !important;
        }

        .view-cookies-privy-cmp-AE1VSVI8T5 {
            font-size: 12px !important;
            font-family: var(--privy-cmp-font-name) !important;
            color: var(--privy-cmp-link-color) !important;
            margin-top: 10px !important;
            cursor: pointer;
            font-weight: bold !important;
        }

        /* Nested cookie-list scroll. No overscroll-behavior:contain here — we want native
           chaining to the outer .content scroll region when the inner list hits an edge.
           On Lenis pages the JS guard handles inner→outer routing explicitly. */
        .show-cookies-privy-cmp-AE1VSVI8T5 {
            max-height: 170px !important;
            overflow: auto !important;
        }

        .all-cookies-privy-cmp-AE1VSVI8T5 {
            display: none;
            background-color: #F3F3F4;
            box-shadow: 0px 8px 16px 0px rgba(0, 0, 0, 0.2);
            border-radius: 0 0 10px 10px;
            padding: 2px 10px 9px 10px;
            color: #131A25;
            font-size: 11px;
        }

        .cookie-privy-cmp-AE1VSVI8T5 {
            font-size: 11px !important;
            background-color: #E2E2E2;
            padding: 8px 18px !important;
            margin-top: 6px !important;
            border-radius: 12px;
            overflow: auto;
        }

        .cookie-name-privy-cmp-AE1VSVI8T5,
        .platform-privy-cmp-AE1VSVI8T5 {
            margin: 2px 0px !important;
            font-size: 11px !important;
            line-height: 1 !important;
            color: #131A25 !important;
            padding: 0px !important;
            font-family: var(--privy-cmp-font-name) !important;
        }

        .cookie-name-privy-cmp-AE1VSVI8T5,
        .platform-privy-cmp-AE1VSVI8T5 span {
            font-family: var(--privy-cmp-font-name) !important;
        }

        /* Sticky positioning removed — footer is a fixed-size flex sibling below the
           scroll region, mirroring .close-btn above. background-color prevents visual
           bleed if content scrolls behind during browser-paint races. */
        .bottom-panel-privy-cmp-AE1VSVI8T5 {
            flex: 0 0 auto;
            width: 100%;
            background-color: #fff;
        }

        .preference-button-privy-cmp-AE1VSVI8T5 {
            border-top: 0.5px solid #B2B5B8;
            padding: 10px;
            text-align: center;
            background-color: #fff;
            display:flex;
            justify-content: space-around;
            flex-direction:row;
        }

        .preference-button-privy-cmp-AE1VSVI8T5 button {
            padding: 10px 18px !important;
            // width:45% !important;
            font-size: 12px !important;
            border-radius: var(--privy-cmp-button-border-radius) !important;
            margin: 3px !important;
            // display:inline-block !important;
            line-height: 1!important;
            font-weight: var(--privy-cmp-button-font-weight) !important;
            font-family: var(--privy-cmp-font-name) !important;
            -webkit-font-smoothing: antialiased;
        }

        .button1-privy-cmp-AE1VSVI8T5 {
            color: var(--privy-cmp-button-text-color) !important;
            border: 1px solid var(--privy-cmp-primary-color) !important;
            background-color: var(--privy-cmp-primary-color);
            transition: 0.3s;
            flex:1;
        }

        .button2-privy-cmp-AE1VSVI8T5 {
            color: var(--privy-cmp-primary-color) !important;
            border: 1px solid var(--privy-cmp-primary-color) !important;
            background-color: #fff;
            transition: 0.3s;
            flex:1;
        }

        .button1-privy-cmp-AE1VSVI8T5:disabled,
        .button2-privy-cmp-AE1VSVI8T5:disabled {
            /* A neutral pair rather than opacity. Halving the label against a
               customer-chosen colour gives no contrast guarantee, and since
               gating is opt-out this is the state most visitors see. #4B5563
               on #F3F4F6 is 6.9:1, well clear of WCAG AA's 4.5:1. */
            background-color: #F3F4F6 !important;
            color: #4B5563 !important;
            border-color: #D1D5DB !important;
            opacity: 1 !important;
            cursor: not-allowed !important;
        }

        .scroll-cue-privy-cmp-AE1VSVI8T5 {
            margin: 0 !important;
            padding: 6px 10px 0 10px !important;
            text-align: center !important;
            font-size: 12px !important;
            line-height: 1.4 !important;
            color: #484E56 !important;
            background-color: white !important;
            font-family: var(--privy-cmp-font-name) !important;
        }

        /* Released: kept in the accessibility tree so the live region can
           announce, taken out of the visual flow so nothing shifts. */
        .scroll-cue-released-privy-cmp-AE1VSVI8T5 {
            position: absolute !important;
            width: 1px !important;
            height: 1px !important;
            padding: 0 !important;
            margin: -1px !important;
            overflow: hidden !important;
            clip: rect(0, 0, 0, 0) !important;
            white-space: nowrap !important;
            border: 0 !important;
        }

        .button2-privy-cmp-AE1VSVI8T5:hover,
        .button1-privy-cmp-AE1VSVI8T5:hover,
        .classic-button-privy-cmp-AE1VSVI8T5:hover,.banner-button-privy-cmp-AE1VSVI8T5:hover,.box-button-privy-cmp-AE1VSVI8T5:hover,#allow-btn-privy-cmp-AE1VSVI8T5:hover {
            background-color: var(--privy-cmp-button-hover-color) !important;
            color: var(--privy-cmp-text-hover-color) !important;
            transition: 0.3s;
            border: 1px solid var(--privy-cmp-button-hover-color) !important;
        }

        .language-logo-privy-cmp-AE1VSVI8T5 {
            padding: 5px !important;
            border-radius: 8px !important;
            border: 1px solid #131A254D !important;
            background-color: #fff !important;
            cursor: pointer !important;
            display: inline-flex !important;
            align-items: center !important;
            justify-content: center !important;
            min-width: 30px !important;
            min-height: 30px !important;
            transition: 0.3s ease !important;
        }

        .language-logo-privy-cmp-AE1VSVI8T5:hover {
            background-color: #f5f5f5 !important;
            border-color: #131A25 !important;
        }

        .language-logo-privy-cmp-AE1VSVI8T5 svg {
            pointer-events: none !important;
        }

        .powered-privy-cmp-AE1VSVI8T5 {
            text-align: right;
            background-color: #F3F3F4;
            font-size: 12px !important;
            padding: 0px 10px !important;
            margin:0px !important;
            color: #7D8187 !important;
            font-weight:normal !important;
            line-height:1 !important;
            display: flex;
            align-items: center;
            justify-content: end;
            gap: 5px;
            }
        .powered-privy-cmp-AE1VSVI8T5-text{
            margin-bottom: 4px;
        }

        .powered-privy-cmp-AE1VSVI8T5 a {
            color: #1C43B9 !important;
            font-weight: bold !important;
            text-decoration:none !important;
            font-size: 10px!important;
            line-height:1 !important;
        } 

        /* Button-row floor - see the note above the export. Emitted only where a
           row exists to floor: the stacked patterns set flex-direction: column,
           so min-content there is one button, not the row (PRD §5.1). */${!template.noticeFloorApplies ? '' : `
        @media (min-width: 901px) {
            .box-button-privy-cmp-AE1VSVI8T5 {
                white-space: nowrap;
            }
            .box-button-container-privy-cmp-AE1VSVI8T5 {
                flex-wrap: nowrap !important;
            }
            .idfy-box-privy-cmp-AE1VSVI8T5 {
                min-width: min-content;${template.noticeWidthRole === 'xs' ? `
                width: min-content;` : ''}${template.noticeWidthRole === 'small' ? `
                width: var(--privy-notice-small, ${template.noticeWidthPercent}%);` : ''}
            }
        }`}

@media (max-width: 900px) {${(template.noticeWidthPercent >= template.noticeWidthPercentDefault) ? '' : `
            /* Below this breakpoint the buttons are full-width blocks and stack
               whatever the width is, so narrowing can only make the banner
               taller - the exact harm the floor prevents above it. The narrow
               steps therefore stop here and the notice is never narrower than
               the production default. Wider steps are left alone. */
            .idfy-box-privy-cmp-AE1VSVI8T5 {
                width: ${template.noticeWidthPercentDefault}%;
            }`}
            .box-button-container-privy-cmp-AE1VSVI8T5{
                text-align: center!important;
            }
            .box-button-privy-cmp-AE1VSVI8T5 {
                width: 100%;
                height: 100%;
                font-size: 15px !important;
                padding: 13px 22px !important;
                display:block !important;
            }

            .banner-inner-privy-cmp-AE1VSVI8T5 {
                display: block !important;
                align-items: right !important;
            }
        }


        @media (max-width: 480px) {
            .idfy-banner-privy-cmp-AE1VSVI8T5,
            .idfy-box-privy-cmp-AE1VSVI8T5{
                left: 0;
                right: 0;
                ${template.positionMobile}: 0;
                ${template.positionMobile === 'top' ? 'bottom: auto;' : 'top: auto;'}
                width: 100%;
                max-height:80%;
                overflow:auto;
            }

            .banner-button-privy-cmp-AE1VSVI8T5{
                width: 100%;
                height: 100%;
                font-size: 15px !important;
                padding: 13px 22px !important;
                display:block !important;
            }

            .customize-settings-screen-privy-cmp-AE1VSVI8T5 {
                width:90vw;
                max-width:480px;
                padding:0;
                margin:0;
            }

            .preference-button-privy-cmp-AE1VSVI8T5 button{
                padding: 13px 22px !important;
                font-size: 15px !important;
            }${template.mobileDensity === 'compact' ? `

            .banner-content-privy-cmp-AE1VSVI8T5 {
                padding-top: 12px !important;
                padding-bottom: 12px !important;
            }
            .description-privy-cmp-AE1VSVI8T5 {
                margin-top: 8px !important;
                margin-bottom: 8px !important;
            }
            .banner-header-container-privy-cmp-AE1VSVI8T5 {
                margin-bottom: 8px !important;
            }
            .box-button-container-privy-cmp-AE1VSVI8T5,
            .banner-button-container-privy-cmp-AE1VSVI8T5 {
                row-gap: 4px !important;
            }` : ''}

        }

        @media (max-width: 850px){
            .preference-button-privy-cmp-AE1VSVI8T5{
            flex-direction:column;
            }
        }

        @media (max-width: 660px) {
            .centre-privy-cmp-AE1VSVI8T5{
                min-width: 290px;
                max-height: 100%;
                height: 100%;
                /* Full-screen here, so it takes its own width rather than
                   falling through to the base rule - which interpolates
                   preferenceWidthSide, a value a centre-positioned customer
                   never sets. */
                width: 100%;
                left: 0;
                top: 0;
            }
        }${(template.preferenceHeightSide === 100 && template.preferenceHeightMobile === 100) ? '' : `

        /* 660, not 480: the panel takes its full-screen mobile layout from
           660px down, so the mobile height has to govern the same band. Scoped
           to 480 it did nothing between 481 and 660 - a customer who chose
           Short got a full-height panel. Placed after the 660px block so it
           wins for a centred panel. */
        @media (max-width: 660px) {
            .customize-settings-screen-privy-cmp-AE1VSVI8T5 {
                height: ${template.preferenceHeightMobile}%;
                max-height: ${template.preferenceHeightMobile}%;
                top: auto;
                bottom: 0;
            }
        }`}

        .reconsent-button-privy-cmp-AE1VSVI8T5 {
            position: fixed;
            bottom: calc(20px + env(safe-area-inset-bottom, 0px));
            left: 20px;
            background: none !important;
            padding: 0 !important;
            margin: 0 !important;
            border-radius: 50% !important;
            cursor: pointer;
            display: none;
            z-index: 2147483648;
            border: none !important;
            outline: none !important;
            transition: background-color 0.3s ease, transform 0.3s ease !important;
        }

        .reconsent-button-privy-cmp-AE1VSVI8T5:hover {
            background: none !important;
            transform: scale(1.1);
            cursor: pointer !important;
        }
            .reconsent-button-privy-cmp-AE1VSVI8T5 svg,
        .reconsent-button-privy-cmp-AE1VSVI8T5 svg path {
            pointer-events: none;
        }

        .reconsent-button-privy-cmp-AE1VSVI8T5 svg {
            /* Inline, the icon sits on the text baseline and leaves a gap under it. */
            display: block;
        }

        .reconsent-button-privy-cmp-AE1VSVI8T5:focus-visible {
            outline: 2px solid var(--privy-cmp-primary-color) !important;
            outline-offset: 2px;
        }

        .reconsent-tooltip-privy-cmp-AE1VSVI8T5 {
            display: none;
            position: fixed;
            z-index: 2147483648;
            padding: 8px;
        }

        .reconsent-tooltip-privy-cmp-AE1VSVI8T5-text {
            display: block;
            background: #1f2937;
            color: #ffffff;
            font-family: var(--privy-cmp-font-name);
            font-size: 13px;
            font-weight: 500;
            line-height: 1.4;
            padding: 6px 10px;
            border-radius: 6px;
            white-space: nowrap;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.2);
        }

        @media print {
            .reconsent-button-privy-cmp-AE1VSVI8T5 {
                display: none !important;
            }
            .reconsent-tooltip-privy-cmp-AE1VSVI8T5 {
                display: none !important;
            }
        }

        @media (prefers-reduced-motion: reduce) {
            .reconsent-button-privy-cmp-AE1VSVI8T5 {
                transition: none !important;
            }
        }

        /* Language Dropdown Styles */
        .language-dropdown-wrapper-privy-cmp-AE1VSVI8T5 {
            display: flex;
            align-items: center;
            margin-right: 10px;
        }

        .language-dropdown-container-privy-cmp-AE1VSVI8T5 {
            position: relative;
            display: inline-block;
        }

        .language-dropdown-button-privy-cmp-AE1VSVI8T5 {
            display: flex;
            align-items: center;
            gap: 8px;
            background: white;
            border: 1px solid #e0e0e0;
            border-radius: 6px;
            padding: 8px;
            cursor: pointer;
            font-size: 12px;
            color: #131A25;
            transition: all 0.2s ease;
            min-width: 80px;
        }

        .language-dropdown-button-privy-cmp-AE1VSVI8T5:hover {
            border-color: #214698;
            box-shadow: 0 2px 4px rgba(0, 0, 0, 0.1);
        }

        .language-text-privy-cmp-AE1VSVI8T5 {
            font-weight: 500;
            white-space: nowrap;
        }

        .dropdown-arrow-privy-cmp-AE1VSVI8T5 {
            transition: transform 0.2s ease;
        }

        .language-dropdown-menu-privy-cmp-AE1VSVI8T5 {
            position: absolute;
            top: 100%;
            right: 0;
            background: white;
            border: 1px solid #e0e0e0;
            border-radius: 6px;
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.15);
            max-height: 250px;
            width: 200px;
            overflow-y: auto;
            z-index: 1000;
            display: none;
            margin-top: 4px;
        }

        .language-dropdown-menu-privy-cmp-AE1VSVI8T5.show-privy-cmp-AE1VSVI8T5 {
            display: block;
        }

        .language-option-privy-cmp-AE1VSVI8T5 {
            padding: 10px 12px;
            cursor: pointer;
            font-size: 12px;
            color: #131A25;
            border-bottom: 1px solid #f0f0f0;
            transition: background-color 0.2s ease;
        }

        .language-option-privy-cmp-AE1VSVI8T5:last-child {
            border-bottom: none;
        }

        .language-option-privy-cmp-AE1VSVI8T5:hover {
            background-color: #f8f9fa;
        }

        .language-option-privy-cmp-AE1VSVI8T5.selected-privy-cmp-AE1VSVI8T5 {
            background-color: #e3f2fd;
            color: #1976d2;
            font-weight: 500;
        }

        /* Update close button container to accommodate language dropdown */
        .close-btn-privy-cmp-AE1VSVI8T5 {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 15px 20px;
            border-bottom: 1px solid #e0e0e0;
        }

        .close-btn-privy-cmp-AE1VSVI8T5 .box-heading-privy-cmp-AE1VSVI8T5 {
            margin: 0;
            flex: 1;
        }

        .close-btn-privy-cmp-AE1VSVI8T5 .close-button-privy-cmp-AE1VSVI8T5 {
            margin-left: 10px;
        }

        /* Banner header container styles */
        .banner-header-container-privy-cmp-AE1VSVI8T5 {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 15px;
        }

        .banner-header-container-privy-cmp-AE1VSVI8T5 .banner-heading-privy-cmp-AE1VSVI8T5 {
            margin: 0;
            flex: 1;
        }

        .language-logo-privy-cmp-AE1VSVI8T5 {
            background: none;
            border: none;
            cursor: pointer;
            padding: 8px;
            border-radius: 6px;
            transition: background-color 0.2s ease;
            display: flex;
            align-items: center;
            justify-content: center;
        }

        .language-logo-privy-cmp-AE1VSVI8T5:hover {
            background-color: rgba(0, 0, 0, 0.05);
        }

        .privy-cursor-pointer-privy-cmp-AE1VSVI8T5 {
            cursor: pointer;
        }

        .privy-panel-foot-radius-privy-cmp-AE1VSVI8T5 {
            border-radius: 0px 0px 10px 10px;
        }

        .privy-hidden-privy-cmp-AE1VSVI8T5 {
            display: none;
        }
        ` + settingsButtonStyles(resolveSettingsButton(template))
    
    const consentButtonPattern = template.consentButtonPattern || 'legacy-highlighted-accept'
    switch (consentButtonPattern) {
    case 'balanced-outline':
        styleTag.innerHTML += `
        #allow-btn-privy-cmp-AE1VSVI8T5,
        #reject-btn-privy-cmp-AE1VSVI8T5,
        .button1-privy-cmp-AE1VSVI8T5,
        .button2-privy-cmp-AE1VSVI8T5 {
            background-color: white !important;
            color: var(--privy-cmp-primary-color) !important;
            border: 1px solid var(--privy-cmp-primary-color) !important;
        }
        `
        break
    case 'balanced-solid':
        styleTag.innerHTML += `
        #allow-btn-privy-cmp-AE1VSVI8T5,
        #reject-btn-privy-cmp-AE1VSVI8T5,
        .button1-privy-cmp-AE1VSVI8T5,
        .button2-privy-cmp-AE1VSVI8T5 {
            background-color: var(--privy-cmp-primary-color) !important;
            color: var(--privy-cmp-button-text-color) !important;
            border: 1px solid var(--privy-cmp-primary-color) !important;
        }
        `
        break
    case 'balanced-stacked-outline':
        styleTag.innerHTML += `
        .banner-button-container-privy-cmp-AE1VSVI8T5,.box-button-container-privy-cmp-AE1VSVI8T5,.preference-button-privy-cmp-AE1VSVI8T5 {
            flex-direction: column !important;
            align-items: stretch !important;
        }
        #allow-btn-privy-cmp-AE1VSVI8T5,
        #reject-btn-privy-cmp-AE1VSVI8T5,
        #customize-btn-privy-cmp-AE1VSVI8T5,
        .button1-privy-cmp-AE1VSVI8T5,
        .button2-privy-cmp-AE1VSVI8T5 {
            width: 100% !important;
            margin-right: 0 !important;
            margin-left: 0 !important;
        }
        #allow-btn-privy-cmp-AE1VSVI8T5,
        #reject-btn-privy-cmp-AE1VSVI8T5,
        .button1-privy-cmp-AE1VSVI8T5,
        .button2-privy-cmp-AE1VSVI8T5 {
            background-color: white !important;
            color: var(--privy-cmp-primary-color) !important;
            border: 1px solid var(--privy-cmp-primary-color) !important;
        }
        `
        break
    case 'balanced-stacked-solid':
        styleTag.innerHTML += `
        .banner-button-container-privy-cmp-AE1VSVI8T5,.box-button-container-privy-cmp-AE1VSVI8T5,.preference-button-privy-cmp-AE1VSVI8T5 {
            flex-direction: column !important;
            align-items: stretch !important;
        }
        #allow-btn-privy-cmp-AE1VSVI8T5,
        #reject-btn-privy-cmp-AE1VSVI8T5,
        #customize-btn-privy-cmp-AE1VSVI8T5,
        .button1-privy-cmp-AE1VSVI8T5,
        .button2-privy-cmp-AE1VSVI8T5 {
            width: 100% !important;
            margin-right: 0 !important;
            margin-left: 0 !important;
        }
        #allow-btn-privy-cmp-AE1VSVI8T5,
        #reject-btn-privy-cmp-AE1VSVI8T5,
        .button1-privy-cmp-AE1VSVI8T5,
        .button2-privy-cmp-AE1VSVI8T5 {
            background-color: var(--privy-cmp-primary-color) !important;
            color: var(--privy-cmp-button-text-color) !important;
            border: 1px solid var(--privy-cmp-primary-color) !important;
        }
        `
        break
    case 'balanced-stacked-highlighted-accept':
        styleTag.innerHTML += `
        .banner-button-container-privy-cmp-AE1VSVI8T5,.box-button-container-privy-cmp-AE1VSVI8T5,.preference-button-privy-cmp-AE1VSVI8T5 {
            flex-direction: column !important;
            align-items: stretch !important;
        }
        #allow-btn-privy-cmp-AE1VSVI8T5,
        #reject-btn-privy-cmp-AE1VSVI8T5,
        #customize-btn-privy-cmp-AE1VSVI8T5,
        .button1-privy-cmp-AE1VSVI8T5,
        .button2-privy-cmp-AE1VSVI8T5 {
            width: 100% !important;
            margin-right: 0 !important;
            margin-left: 0 !important;
        }
        #allow-btn-privy-cmp-AE1VSVI8T5,
        .button1-privy-cmp-AE1VSVI8T5 {
            background-color: var(--privy-cmp-primary-color) !important;
            color: var(--privy-cmp-button-text-color) !important;
            border: 1px solid var(--privy-cmp-primary-color) !important;
        }
        #reject-btn-privy-cmp-AE1VSVI8T5,
        .button2-privy-cmp-AE1VSVI8T5 {
            background-color: white !important;
            color: var(--privy-cmp-primary-color) !important;
            border: 1px solid var(--privy-cmp-primary-color) !important;
        }
        `
        break
    default:
        styleTag.innerHTML += `
        #allow-btn-privy-cmp-AE1VSVI8T5,
        .button1-privy-cmp-AE1VSVI8T5 {
            background-color: var(--privy-cmp-primary-color) !important;
            color: var(--privy-cmp-button-text-color) !important;
            border: 1px solid var(--privy-cmp-primary-color) !important;
        }
        `
        break
    }
    
    // FR-5: before insertion. The browser evaluates the policy when the
    // element enters the document, so after appendChild is too late.
    privyStampNonce(styleTag)
    document.head.appendChild(styleTag)
    

    // FR-4: this used to inject a script element whose body was nothing but
    // calls to functions already in this bundle. Called directly instead.
    try {
        toggleConsentUIState();
    } catch (privyErr) {
        try {
            console.error('[privy] toggleConsentUIState failed:', privyErr && privyErr.message ? privyErr.message : privyErr);
        } catch (privyErr2) {
            /* never throw from the error path */
        }
    }
    const wrapper = document.getElementById("language-dropdown-wrapper-id-privy-cmp-AE1VSVI8T5");
    wrapper.appendChild(createLanguageDropdown(languageEnum)); 
    _privyPublishLanguageApi();
setupBannerBasedOnConsentGeneral(consentCookie, `72c53aa1642b`, `56b279f0-048c-4005-a0d3-c59c9f348bfa`)
        setupPrivyNoticeWidth()
        }
        document.addEventListener('click', function(event) {
            const dropdown = document.getElementById('language-dropdown-menu-privy-cmp-AE1VSVI8T5')
            const button = document.querySelector('.language-dropdown-button-privy-cmp-AE1VSVI8T5')
            
            if (dropdown && button && !button.contains(event.target) && !dropdown.contains(event.target)) {
                dropdown.classList.remove('show-privy-cmp-AE1VSVI8T5')
            }
        })
        
        document.addEventListener("click", function (event) {
            if (event.target.id === "customize-btn-privy-cmp-AE1VSVI8T5") {
                sendEventDetails(`72c53aa1642b`, `56b279f0-048c-4005-a0d3-c59c9f348bfa`, 'CustomizeCookiesView');
            }

            // closest, so a click that lands on the label or icon still counts.
            const settingsButton = event.target.closest && event.target.closest("#preference-privy-cmp-AE1VSVI8T5")
            if (settingsButton) {
                toggleBanner('preference')
                sendEventDetails(`72c53aa1642b`, `56b279f0-048c-4005-a0d3-c59c9f348bfa`, 'PreferenceCenter');
            }
}) //Common 
         //Common
        /* global toggleBanner  setCookieOnBrowser  sendEventDetails  autoBlocking _privyFlushLanguageEvent */

// eslint-disable-next-line no-unused-vars
function processUserConsentBasedOnPreference(cookieConsent, agreedCategories, cookieName, COOKIE_LIFETIME_DAYS) {
    const agreedCookies = []
    if (agreedCategories === 'all') {
        Object.keys(cookieConsent).forEach((key) => (cookieConsent[key] = true))
    } else if (agreedCategories === 'necessary') {
        Object.keys(cookieConsent).forEach((key) => (cookieConsent[key] = key === 'NECESSARY'))
    } else if (agreedCategories === 'preference') {
        const checkedBoxes = document.querySelectorAll(
            'input[type="checkbox"].toggle-switch-privy-cmp-AE1VSVI8T5:checked'
        )
        checkedBoxes.forEach((box) => {
            const categoryName = box.id.replace('-toggle-privy-cmp-AE1VSVI8T5', '')
            agreedCookies.push(categoryName)
            cookieConsent[categoryName] = true
        })
        Object.keys(cookieConsent).forEach((key) => (cookieConsent[key] = agreedCookies.includes(key)))
    }
    cookieConsent.update = true
    cookieConsent['NECESSARY'] = true
    toggleBanner('hide')
    setCookieOnBrowser(cookieConsent, cookieName, COOKIE_LIFETIME_DAYS)
    return cookieConsent
}

/**
 * Normalizes a cookie domain before party classification.
 *
 * Leading dots are removed because cookie domains are commonly stored as
 * `.example.com`, while the active host is typically read as `example.com`.
 *
 * @param {string} cookieDomain - Raw cookie domain value from the scan output.
 * @returns {string} Lowercased domain without surrounding whitespace or a leading dot.
 */
function normalizeCookieDomain(cookieDomain) {
    if (!cookieDomain) {
        return ''
    }
    return String(cookieDomain).trim().replace(/^\./, '').toLowerCase()
}

/**
 * Classifies a cookie as first-party or third-party relative to the current page host.
 *
 * A cookie is considered first-party when the normalized cookie domain matches
 * the current host exactly, is a parent domain of the current host, or is a
 * subdomain of the current host.
 *
 * @param {string} cookieDomain - Cookie domain value shown in the preference center.
 * @returns {string} Human-readable party label for banner display.
 */
// eslint-disable-next-line no-unused-vars
function getCookieParty(cookieDomain, staticText) {
    const normalizedCookieDomain = normalizeCookieDomain(cookieDomain)
    const currentHost = normalizeCookieDomain(window.location.hostname)

    let party
    if (!normalizedCookieDomain || !currentHost) {
        party = 'Unknown'
    } else if (
        currentHost === normalizedCookieDomain ||
        currentHost.endsWith(`.${normalizedCookieDomain}`) ||
        normalizedCookieDomain.endsWith(`.${currentHost}`)
    ) {
        party = 'First-party'
    } else {
        party = 'Third-party'
    }
    return (staticText && staticText[party]) || party
}

/**
 * Converts ASCII digit characters in a numeric string to their language-native equivalents.
 *
 * @param {string|number} numStr - The number to convert (e.g. '55').
 * @param {string} nativeNumerals - A 10-character string where index i holds the native glyph for digit i.
 *   Pass '0123456789' or a falsy value to skip conversion.
 * @returns {string} The number string with each ASCII digit replaced by the corresponding native glyph.
 */
// eslint-disable-next-line no-unused-vars
function convertToNativeNumerals(numStr, nativeNumerals) {
    if (!nativeNumerals || nativeNumerals === '0123456789') { return String(numStr) }
    return String(numStr).replace(/\d/g, (digit) => nativeNumerals[parseInt(digit, 10)])
}

/**
 * Returns a fully-translated, locale-aware expiry string for display in the cookie banner.
 *
 * Handles three cases:
 * - Null / empty                               → returns 'N/A'
 * - 'session' or all-zero duration            → returns translated Session label
 * - 'X year(s), Y month(s), Z day(s)' format → translates unit words and converts numerals
 *
 * @param {string} expiry - Raw expiry value stored on the cookie object.
 * @param {Object} staticText - The static translation map for the active language
 *   (e.g. template.text[languageEnum]['static']).
 * @returns {string} Translated expiry string ready for banner display, or Session label as appropriate.
 */
// eslint-disable-next-line no-unused-vars
function getTranslatedExpiry(expiry, staticText) {
    if (!expiry) { return 'N/A' }
    if (expiry === 'session' || expiry === '0 year(s), 0 month(s), 0 day(s)') {
        return staticText['Session'] || 'Session'
    }
    const match = expiry.match(/^(\d+) year\(s\), (\d+) month\(s\), (\d+) day\(s\)$/)
    if (match) {
        const nativeNumerals = staticText['nativeNumerals'] || '0123456789'
        const y = convertToNativeNumerals(match[1], nativeNumerals)
        const m = convertToNativeNumerals(match[2], nativeNumerals)
        const d = convertToNativeNumerals(match[3], nativeNumerals)
        return `${y} ${staticText['year'] || 'year(s)'}, ${m} ${staticText['month'] || 'month(s)'}, ${d} ${staticText['day'] || 'day(s)'}`
    }
    return expiry
}

// eslint-disable-next-line no-unused-vars
function showDropdown(category) {
    const dropdown = document.getElementById(`dropdown-${category}-privy-cmp-AE1VSVI8T5`)
    const allCookies = document.getElementById(`all-cookies-privy-cmp-AE1VSVI8T5-${category}`)
    const dropIcon = document.querySelector(`.dropdown-arrow-${category}-privy-cmp-AE1VSVI8T5`)
    if (dropdown.style.display === 'block' || allCookies.style.display === 'block') {
        dropdown.style.display = 'none'
        allCookies.style.display = 'none'
        dropIcon.classList.add('rotated-privy-cmp-AE1VSVI8T5')
    } else {
        dropdown.style.display = 'block'
        dropIcon.classList.remove('rotated-privy-cmp-AE1VSVI8T5')
    }
}
// eslint-disable-next-line no-unused-vars
function viewCookieDetails(category) {
    const allCookies = document.getElementById(`all-cookies-privy-cmp-AE1VSVI8T5-${category}`)
    allCookies.style.display = 'block'

    const dropdown = document.getElementById(`dropdown-${category}-privy-cmp-AE1VSVI8T5`)
    dropdown.style.display = 'none'
}

// eslint-disable-next-line no-unused-vars
function setupBannerBasedOnConsentGeneral(consentCookie, dataFiduciaryId, bannerId) {
    if (consentCookie.update === true) {
        toggleBanner('hide')
    } else {
        toggleBanner('show')
        sendEventDetails(dataFiduciaryId, bannerId, 'BannerView')
        _privyFlushLanguageEvent()
    }
    autoBlocking()
}

// eslint-disable-next-line no-unused-vars
function refreshCheckboxStates() {
    /* global parsedConsentData getCookieDetails cookieName */
    const consentCookie = parsedConsentData(getCookieDetails(cookieName))
    if (!consentCookie) {
        return
    }

    // Update all category checkboxes to match saved consent
    Object.keys(consentCookie).forEach((category) => {
        if (category !== 'update') {
            const checkbox = document.getElementById(`${category}-toggle-privy-cmp-AE1VSVI8T5`)
            if (checkbox && !checkbox.disabled) {
                checkbox.checked = consentCookie[category] === true
            }
        }
    })
}
 //Common 
        /* eslint-disable */

const nonScriptElements = ['embed', 'iframe', 'img', 'object', 'script']
const monitoredElements = [...nonScriptElements, 'script']

// D-18. Derived from the monitored list, so a type added there is covered here too. A
// script parsed from HTML only ever runs from a fragment, so only fragments include it.
const PRIVY_LOADING_ELEMENTS = monitoredElements.filter((t, i) => t !== 'script' && monitoredElements.indexOf(t) === i)
const PRIVY_SELECTOR_ALL = monitoredElements.filter((t, i) => monitoredElements.indexOf(t) === i).join(', ')
const PRIVY_SELECTOR_LOADING = PRIVY_LOADING_ELEMENTS.join(', ')

// <object> loads its URL from 'data'; every other monitored element from 'src'.
function sourceAttributeFor(element) {
    return String(element.tagName || '').toLowerCase() === 'object' ? 'data' : 'src'
}

// ::before doesn't render on iframes. No inline style, for strict CSP.
const PRIVY_PLACEHOLDER_ATTRIBUTE = 'privy-placeholder'
const PRIVY_PLACEHOLDER_SRCDOC = '<!doctype html><p align="center"><font face="sans-serif" color="#666">Content blocked pending consent</font></p>'

// Never replaces the site's own srcdoc.
function privyShowPlaceholder(element) {
    try {
        if (String(element.tagName || '').toLowerCase() !== 'iframe') return
        if (element.getAttribute('srcdoc') !== null) return
        // Unwrapped setter: no guard re-entry.
        const set = originalSetAttribute || element.setAttribute
        set.call(element, 'srcdoc', PRIVY_PLACEHOLDER_SRCDOC)
        set.call(element, PRIVY_PLACEHOLDER_ATTRIBUTE, '')
    } catch (e) {
        // Cosmetic only.
    }
}

// Parking overwrites a script's type; release puts this back (e.g. module).
function privyRememberType(element) {
    try {
        if (String(element.tagName || '').toLowerCase() !== 'script') return
        const type = element.getAttribute('type')
        if (!type || type === 'text/plain' || element.getAttribute('privy-data-type') !== null) return
        const set = originalSetAttribute || element.setAttribute
        set.call(element, 'privy-data-type', type)
    } catch (e) {
        // Release falls back to text/javascript.
    }
}

// Held while the document parsed, so release has to recreate parse-time conditions.
function privyMarkParsed(element) {
    try {
        if (document.readyState !== 'loading' || String(element.tagName || '').toLowerCase() !== 'script') return
        const set = originalSetAttribute || element.setAttribute
        set.call(element, 'privy-parsed', '')
    } catch (e) {
        // Released as before, without replay.
    }
}

const PRIVY_REPLAYED = typeof WeakSet !== 'undefined' ? new WeakSet() : null
const PRIVY_REPLAY_TIMEOUT_MS = 30000
let PRIVY_REPLAY_PENDING = 0
let PRIVY_REPLAY_UNDO = null
let PRIVY_REPLAY_TIMER = null

function privyTrackReplay(script) {
    if (PRIVY_REPLAYED) PRIVY_REPLAYED.add(script)
    if (PRIVY_REPLAY_PENDING++ === 0) {
        privyReplayShims(true)
        PRIVY_REPLAY_TIMER = setTimeout(privyFinishReplay, PRIVY_REPLAY_TIMEOUT_MS)
    }
    const done = function () {
        if (PRIVY_REPLAY_PENDING > 0 && --PRIVY_REPLAY_PENDING === 0) privyFinishReplay()
    }
    script.addEventListener('load', done)
    script.addEventListener('error', done)
}

function privyFinishReplay() {
    PRIVY_REPLAY_PENDING = 0
    clearTimeout(PRIVY_REPLAY_TIMER)
    PRIVY_REPLAY_TIMER = null
    if (!PRIVY_REPLAY_UNDO) return
    privyReplayShims(false)
}

// Own-property swap that restores exactly what was there, including another wrapper.
function privySwap(target, name, wrap) {
    const had = Object.prototype.hasOwnProperty.call(target, name)
    const previous = target[name]
    target[name] = wrap(previous)
    return function () {
        if (had) target[name] = previous
        else delete target[name]
    }
}

// Defines an own property and returns its undo, restoring any own property that was there.
function privyDefineOwn(target, name, descriptor) {
    const own = Object.getOwnPropertyDescriptor(target, name)
    Object.defineProperty(target, name, descriptor)
    return function () {
        if (own) Object.defineProperty(target, name, own)
        else delete target[name]
    }
}

// Reads document.readyState from its descriptor, so an own-property shim never answers.
function privyReadyStateReader() {
    let proto = document
    let descriptor = null
    while (proto && !descriptor) {
        descriptor = Object.getOwnPropertyDescriptor(proto, 'readyState')
        proto = Object.getPrototypeOf(proto)
    }
    if (!descriptor) return () => 'complete'
    return descriptor.get ? () => descriptor.get.call(document) : () => descriptor.value
}

function privyCallListener(listener, target, type) {
    const event = typeof Event === 'function' ? new Event(type) : { type: type }
    if (typeof listener === 'function') listener.call(target, event)
    else if (listener && typeof listener.handleEvent === 'function') listener.handleEvent(event)
}

// While released scripts load: page-load events that already happened fire late, and
// their document.write lands where the original tag was instead of being ignored.
function privyReplayShims(on) {
    if (!on) {
        if (PRIVY_REPLAY_UNDO) PRIVY_REPLAY_UNDO.reverse().forEach((undo) => undo())
        PRIVY_REPLAY_UNDO = null
        return
    }
    if (PRIVY_REPLAY_UNDO) return
    const fromReplay = () => !!(PRIVY_REPLAYED && document.currentScript && PRIVY_REPLAYED.has(document.currentScript))
    // The real state, read past the readyState shim below.
    const readyState = privyReadyStateReader()
    const lateLifecycle = (target) => (previous) => function (type, listener, options) {
        const state = readyState()
        const passed = (type === 'DOMContentLoaded' && state !== 'loading') || (type === 'load' && state === 'complete')
        // Only a released script's own registration; other page code keeps native behaviour.
        if (!passed || !fromReplay()) return previous.call(this, type, listener, options)
        setTimeout(function () {
            privyCallListener(listener, target, type)
        }, 0)
    }
    const cursors = typeof WeakMap !== 'undefined' ? new WeakMap() : null
    const writeAtScript = (suffix) => (previous) => function () {
        const at = document.currentScript
        if (!cursors || !at || !PRIVY_REPLAYED || !PRIVY_REPLAYED.has(at) || !at.parentNode) return previous.apply(this, arguments)
        const range = document.createRange()
        range.setStartAfter(at)
        const fragment = range.createContextualFragment(Array.prototype.join.call(arguments, '') + suffix)
        const last = fragment.lastChild
        const anchor = cursors.get(at) || at
        at.parentNode.insertBefore(fragment, anchor.nextSibling)
        if (last) cursors.set(at, last)
    }
    PRIVY_REPLAY_UNDO = []
    try {
        PRIVY_REPLAY_UNDO.push(privySwap(document, 'addEventListener', lateLifecycle(document)))
        if (typeof window !== 'undefined' && window !== document) PRIVY_REPLAY_UNDO.push(privySwap(window, 'addEventListener', lateLifecycle(window)))
        PRIVY_REPLAY_UNDO.push(privySwap(document, 'write', writeAtScript('')))
        PRIVY_REPLAY_UNDO.push(privySwap(document, 'writeln', writeAtScript('\n')))
        // A released script must not also start itself from a readyState check; its listeners fire instead.
        PRIVY_REPLAY_UNDO.push(privyDefineOwn(document, 'readyState', { configurable: true, get: () => (fromReplay() ? 'loading' : readyState()) }))
    } catch (e) {
        privyWatchdogRecordError('installing the replay shims', e)
    }
}

// srcdoc wins over src, so clear it first.
function privyClearPlaceholder(element) {
    try {
        if (element.getAttribute(PRIVY_PLACEHOLDER_ATTRIBUTE) === null) return
        element.removeAttribute('srcdoc')
        element.removeAttribute(PRIVY_PLACEHOLDER_ATTRIBUTE)
    } catch (e) {
        // Nothing further we can do for this element.
    }
}

// TRD-CKM-002 FR-1. Public contract, declared again in cookie-scraper marker_utils.js.
const PRIVY_MARKER_ATTRIBUTE = 'data-privy-consent'
const PRIVY_MARKER_IGNORE = 'ignore'

// ADR D-1. At both blocking decisions, never on restore, so a late marker cannot kill an element.
function isMarkerExempt(element) {
    try {
        if (!element || typeof element.getAttribute !== 'function') return false
        return element.getAttribute(PRIVY_MARKER_ATTRIBUTE) === PRIVY_MARKER_IGNORE
    } catch (e) {
        return false
    }
}

/**
 * Split an assigned src into the two things a rule can match on.
 *
 * Query and fragment are discarded deliberately: a scan observes one visitor's
 * cache-busted URL, so anything past the '?' identifies that visit and never
 * the vendor. A relative src resolves against document.baseURI, because a
 * first-party-proxied SDK is assigned as '/vendor/sdk.js' and has no host of
 * its own to compare.
 *
 * Returns null for anything unparseable - a data: URI, an empty assignment, a
 * runtime with no URL constructor - so the caller falls back to the legacy
 * substring branch rather than throwing inside a page's own script.
 */
function parseTarget(url) {
    try {
        const base = typeof document !== 'undefined' && document.baseURI ? document.baseURI : undefined
        const parsed = new URL(url, base)
        if (!/^https?:$/.test(parsed.protocol)) return null
        // D-19. A trailing dot names the same host, so it must not dodge a host rule.
        const host = parsed.hostname.toLowerCase().replace(/\.$/, '')
        return { host, path: parsed.pathname }
    } catch (e) {
        return null
    }
}

/**
 * Exact host, or a subdomain of it. Suffixing on a label boundary is what stops
 * the substring trap: 'moengage.com' catches cdn.moengage.com and
 * sdk-03.moengage.com, and never notmoengage.com or moengage.com.evil.test.
 *
 * No label is special, www. included. A rule is exactly as wide as the host
 * that was actually observed, plus that host's own subdomains - treating www.
 * as insignificant would quietly promote a www.clarity.ms rule into clarity.ms
 * and from there into every *.clarity.ms, which is the invent-breadth-you-never
 * -crawled mistake that turns a shared host into a site-wide outage. The cost
 * is that a rule for www.x.test will not catch bare x.test, and that is the
 * right direction to fail: the generator emits what the scan saw, and
 * under-blocking is recoverable where over-blocking is an incident.
 */
function hostMatches(ruleHost, targetHost) {
    if (!ruleHost || !targetHost) return false
    const rule = String(ruleHost).toLowerCase().replace(/\.$/, '')
    if (!rule) return false
    return targetHost === rule || targetHost.slice(-(rule.length + 1)) === `.${rule}`
}

// A path rule covers its own segment and what sits beneath it, never a sibling
// that merely shares the prefix: '/pagead/' takes '/pagead' and '/pagead/x', not
// '/pageadx'; '/gen_204' takes '/gen_204', not '/gen_2040'.
function pathUnder(prefix, path) {
    if (!prefix || !path) return false
    const base = prefix.charAt(prefix.length - 1) === '/' ? prefix.slice(0, -1) : prefix
    return path === base || path.indexOf(base + '/') === 0
}

/**
 * Host rules first, then the legacy whole-URL tag.
 * The fallback is what lets a banner generated before this change keep behaving
 * exactly as it does today, so the runtime can ship ahead of the generator.
 */
function ruleMatches(rule, target, url, normalised, pattern) {
    if (!rule) return false
    if (rule.host) {
        if (!target || !hostMatches(rule.host, target.host)) return false
        // A host rule with paths is scoped to them: www.google.com/pagead/ must not
        // hold www.google.com/recaptcha/.
        return !rule.paths || !rule.paths.length || rule.paths.some((prefix) => pathUnder(prefix, target.path))
    }
    // A rule carrying neither matches nothing, rather than everything.
    const tag = rule.tag
    if (!tag) return false
    if (url.includes(tag) || normalised.includes(tag)) return true
    return pattern !== tag && (url.includes(pattern) || normalised.includes(pattern))
}

function findMatchingTags(url) {
    // Decision two passes the raw value; real pages assign URL or TrustedScriptURL.
    const candidate = typeof url === 'string' ? url : String(url === null || url === undefined ? '' : url)
    if (!candidate) {
        return []
    }
    // D-19. Also matched as the browser will request it, so another spelling of a listed
    // host cannot slip past.
    const target = parseTarget(candidate)
    const normalised = privyNormaliseUrl(candidate)
    const patterns = privyTagPatterns()
    return tagsList.filter((rule, i) => ruleMatches(rule, target, candidate, normalised, patterns[i]))
}

function findMatchingTag(url) {
    const matches = findMatchingTags(url)
    return matches.length ? matches[0] : null
}

// D-19. Backslashes, percent-encoding and case in the host resolve the way the browser
// resolves them, and a trailing dot on the host is dropped. The raw value if it cannot parse.
function privyNormaliseUrl(value) {
    try {
        const u = new URL(value, privyWatchdogBaseUrl())
        if (u.hostname && u.hostname.charAt(u.hostname.length - 1) === '.') u.hostname = u.hostname.slice(0, -1)
        return u.href
    } catch (e) {
        return value
    }
}

// D-19. Each listed pattern with its scheme and host lower-cased, built once per tag list.
// Only a pattern that names its host is touched: a bare path is case-sensitive.
let PRIVY_TAG_PATTERNS = []
let PRIVY_TAG_PATTERNS_OF = null

function privyTagPatterns() {
    if (PRIVY_TAG_PATTERNS_OF !== tagsList) {
        PRIVY_TAG_PATTERNS_OF = tagsList
        PRIVY_TAG_PATTERNS = tagsList.map((item) => {
            const tag = item.tag
            const authority = typeof tag === 'string' ? /^([a-z][a-z0-9+.-]*:)?\/\/[^/?#]*/i.exec(tag) : null
            return authority ? authority[0].toLowerCase() + tag.slice(authority[0].length) : tag
        })
    }
    return PRIVY_TAG_PATTERNS
}
// Every matching rule counts, read as strictly as one rule carrying two
// categories: a NECESSARY linkedin.com must not let px.ads.linkedin.com load.
function getUrlDetails(url) {
    const matches = findMatchingTags(url)
    const categories = []
    matches.forEach((rule) => (rule.categories || []).forEach((category) => {
        if (categories.indexOf(category) === -1) categories.push(category)
    }))
    return {
        categories,
        type: (matches.length && matches[0].type) || ''
    }
}
function checkConsent(categories, consentObject) {
    if (!consentObject) return false
    return categories.every((category) => consentObject[category] === true)
}

function hasUserConsent(categories, defaultConsent = DEFAULT_COOKIE_CONSENT) {
    if (!categories || categories.length === 0) {
        return true
    }
    const cookieDetails = getCookieDetails(cookieName, defaultConsent)
    const consent = parsedConsentData(cookieDetails)
    return checkConsent(categories, consent)
}

function addPrivacyClasses(element, categories) {
    if (categories.length) {
        categories.forEach((category) => {
            const className = `privy-cmp-category-${category}`
            if (!element.classList.contains(className)) {
                element.classList.add(className)
            }
        })
    }
}

// Elements already released, so a second CMP that re-blocks one cannot live-lock
// with our observer freeing it again. Reset on every sweep, i.e. every consent change.
let privyReleased = new WeakSet()

/**
 * Main function to handle blocking/unblocking of elements.
 * Handles edge cases:
 * 1. Inline Scripts: These don't have a 'src' but need to be blocked/unblocked by changing 'type'.
 * 2. External Scripts/Success: Standard 'src' replacement.
 * 3. Already Blocked/Unblocked: Checks to prevent double-processing.
 * @param {HTMLElement} element - The DOM element to process.
 */
function handleTags(element) {
    // D-18. Never a decision: the browser will not run it, and restoring it would.
    if (privyIsInertScript(element)) return
    // FR-13. Reports rather than swallows, so a bad pattern is a count not a silence.
    try {
        handleTagsUnsafe(element)
    } catch (e) {
        // B2. Fails closed like a source assignment, so one fault gives one answer.
        const url = privySweepUrlSafe(element)
        if (privyShouldParkOnFailure(element, url)) {
            privyParkInPlace(element, url)
            privyWatchdogRecordError('the page sweep', e, element, 'blocked', url)
            return
        }
        // Left alone, so the bucket has to say so. FR-13.
        privyWatchdogRecordError('the page sweep', e, element, isMarkerExempt(element) ? 'firedByIgnore' : 'firedOtherwise', url)
    }
}

// B2, D-14. Fail closed, listed tags only: the sweep covers the site's own scripts.
function privyShouldParkOnFailure(element, url) {
    try {
        if (!url) return false
        // Only what the sweep can find again: restore queries monitoredElements, so
        // parking anything else strands it for the life of the page.
        if (!monitoredElements.includes(element.tagName.toLowerCase())) return false
        // FR-1 outlives every failure: never park the element marked never-block.
        if (isMarkerExempt(element)) return false
        // NECESSARY is always granted.
        return getUrlDetails(url).categories.some((category) => category !== 'NECESSARY')
    } catch (e) {
        // No answer from the tag list means no blocking candidate, so leave it alone.
        return false
    }
}

// Mirrors the blocking branch off the tag name, since getUrlDetails may have thrown.
function privyParkInPlace(element, url) {
    try {
        if (element.getAttribute('privy-data-src')) return
        if (element.tagName.toLowerCase() === 'script') {
            privyRememberType(element)
            privyMarkParsed(element)
            // Before privy-data-src: once held, the type guard keeps a written type for release.
            element.type = 'text/plain'
        }
        element.setAttribute('privy-data-src', url)
        element.removeAttribute(sourceAttributeFor(element))
        privyShowPlaceholder(element)
    } catch (e) {
        // Nothing further we can do for this element.
    }
}

// Failure path only. The decision above reads directly and is meant to throw.
function privySweepUrlSafe(element) {
    try {
        const attribute = sourceAttributeFor(element)
        return element.getAttribute('privy-data-src') || element[attribute] || element.getAttribute(attribute) || ''
    } catch (e) {
        return ''
    }
}

function handleTagsUnsafe(element) {
    // Parked source wins: decision two leaves the old src, which the sweep then restored.
    const sourceAttribute = sourceAttributeFor(element)
    const url = element.getAttribute('privy-data-src') || element[sourceAttribute] || element.getAttribute(sourceAttribute) || ''

    // Edge Case: Allow inline scripts to pass through if they have privy-data-type attribute or similar marker
    // Logic: If no URL is present AND it's not a script, we can't do anything (e.g. empty img tag).
    if (!url && element.tagName.toLowerCase() !== 'script') return

    const tagDetails = getUrlDetails(url)
    const categories = tagDetails.categories
    const type = tagDetails.type

    // Add privacy classes for CSS styling/hiding
    addPrivacyClasses(element, categories)

    // FR-1. Gates blocking only; restore is gated on consent, so a late marker cannot un-block.
    const marked = isMarkerExempt(element)
    const consented = hasUserConsent(categories)

    if (!marked && !consented) {
        const originalSrc = url
        // Negative Scenario: Only block if not already blocked to avoid infinite loops or data loss
        if (element.getAttribute('privy-data-src')) return
        privyRememberType(element)
        privyMarkParsed(element)

        // An <object> takes the media branch whatever the rule's type, so its MIME type survives.
        if (type === 'script' && element.tagName.toLowerCase() !== 'object') {
            element.type = 'text/plain'
            element.setAttribute('privy-data-src', originalSrc)
            element.removeAttribute(sourceAttribute)
        } else if (type === 'script' && !url) {
            // Edge Case: Inline script blocking
            // We can't set src, but we ensure type is changed to 'text/plain' to stop execution
            element.type = 'text/plain'
        } else if (nonScriptElements.includes(element.tagName.toLowerCase())) {
            // Handle Media elements (img, iframe, etc.)
            // <object> carries a real MIME type on 'type'; the URL lives on 'data'.
            if (element.tagName.toLowerCase() !== 'object') {
                element.type = 'text/plain'
            }
            element.setAttribute('privy-data-src', originalSrc)
            element.removeAttribute(sourceAttribute)
            privyDiagLog(`Media element blocked: ${url}`, type, categories)
        }
        if (element.getAttribute('privy-data-src')) privyShowPlaceholder(element)
        privyWatchdogRecord(element, 'blocked', originalSrc)
    } else {
        // ADR D-2. Recorded at the decision, so the four buckets always sum.
        if (marked) {
            privyWatchdogRecord(element, 'firedByIgnore', url)
        } else if (categories.length) {
            privyWatchdogRecord(element, 'firedWithConsent', url)
        } else {
            privyWatchdogRecord(element, 'firedOtherwise', url)
        }

        // FR-3, D-1, PRD 2.2. Restore is gated on consent alone, or a late marker un-blocks.
        if (!consented) return
        if (privyReleased.has(element)) return

        const blockedSrc = element.getAttribute('privy-data-src')

        // Edge Case: Inline scripts don't have 'privy-data-src'.
        // We identify them by tag name, missing blockedSrc, and type='text/plain'.
        if (element.tagName.toLowerCase() === 'script' && !blockedSrc && element.type === 'text/plain') {
            // Re-create the script element to force the browser to execute it.
            // Simply changing the type back to 'text/javascript' doesn't always trigger execution.
            const newScript = document.createElement('script')
            Array.from(element.attributes).forEach((attr) => {
                // 'nonce' excluded (FR-7): the browser blanks the attribute
                // once the element is inserted, so this loop sees an empty
                // value, and writing an empty nonce clears the internal slot.
                if (attr.name !== 'type' && attr.name !== 'nonce') {
                    newScript.setAttribute(attr.name, attr.value)
                }
            })
            newScript.innerHTML = element.innerHTML
            newScript.type = 'text/javascript'
            // FR-7, FR-8: after the copy loop, before insertion. Both halves
            // are required, and neither failure throws.
            privyCarryNonce(element, newScript)
            privyReleased.add(element)
            privyReleased.add(newScript)
            element.parentNode.replaceChild(newScript, element)
            return;
        }

        if (blockedSrc) {
            // Standard External Script/Media Unblocking
            if (element.tagName.toLowerCase() !== 'script') {
                // For images/iframes/objects, simply restoring the URL is enough
                privyReleased.add(element)
                privyUnpark(element, function () {
                    element.setAttribute(sourceAttribute, blockedSrc)
                })
            } else if (privyReleasesInPlace(element)) {
                privyReleased.add(element)
                const value = privyHeldValue(element, blockedSrc)
                privyUnpark(element, function () {
                    originalSetAttribute.call(element, 'src', value)
                })
            } else {
                // Re-create script to ensure execution
                const newScript = document.createElement('script')
                Array.from(element.attributes).forEach((attr) => {
                    // 'nonce' excluded, as on the inline branch above (FR-7).
                    if (attr.name !== 'privy-data-src' && attr.name !== 'privy-data-type' && attr.name !== 'privy-parsed' && attr.name !== 'type' && attr.name !== 'nonce') {
                        newScript.setAttribute(attr.name, attr.value)
                    }
                })
                newScript.src = blockedSrc
                newScript.type = element.getAttribute('privy-data-type') || 'text/javascript'
                // FR-7, FR-8. The path that matters most: a consented tag
                // refused by the browser is a consent record that says one
                // thing while the page did another.
                privyCarryNonce(element, newScript)
                if (element.getAttribute('privy-parsed') !== null) {
                    // Insertion order, as the parser would have run it.
                    newScript.async = false
                    privyTrackReplay(newScript)
                }
                privyForwardLoad(newScript, element)
                privyReleased.add(element)
                privyReleased.add(newScript)
                element.parentNode.replaceChild(newScript, element)
            }
        }
    }
}
// PRI-2662. Held at src assignment, so never fetched: setting src on it starts it with the loader's handlers.
const PRIVY_HELD_AT_ASSIGNMENT = typeof WeakSet !== 'undefined' ? new WeakSet() : null
// The value the page assigned, so a TrustedScriptURL is released as one.
const PRIVY_HELD_VALUES = typeof WeakMap !== 'undefined' ? new WeakMap() : null

function privyNoteHeldAtAssignment(element, value) {
    try {
        if (element.tagName.toLowerCase() !== 'script') return
        if (PRIVY_HELD_VALUES) PRIVY_HELD_VALUES.set(element, value)
        if (!PRIVY_HELD_AT_ASSIGNMENT) return
        // A source, code or the parser means it may have started; release re-creates those.
        if (element.getAttribute('src') !== null || element.getAttribute('privy-parsed') !== null || element.textContent) return
        PRIVY_HELD_AT_ASSIGNMENT.add(element)
    } catch (e) {
        // Released by re-creation, as before.
    }
}

function privyReleasesInPlace(element) {
    if (!PRIVY_HELD_AT_ASSIGNMENT || !PRIVY_HELD_AT_ASSIGNMENT.has(element)) return false
    // Re-checked at release: the page may have added code or a type since the hold.
    return element.getAttribute('src') === null && !element.textContent && element.getAttribute('type') === 'text/plain'
}

function privyHeldValue(element, url) {
    try {
        const value = PRIVY_HELD_VALUES ? PRIVY_HELD_VALUES.get(element) : undefined
        // Only while it still matches what is parked.
        return value !== undefined && String(value) === url ? value : url
    } catch (e) {
        return url
    }
}

// The element being unparked, so its own source write is not unparked again.
let privyUnparking = null

// Atomic: on a failed write the element stays parked, so the next consent change retries it.
function privyUnpark(element, assign) {
    const tag = element.tagName.toLowerCase()
    const set = originalSetAttribute || element.setAttribute
    const type = element.getAttribute('privy-data-type')
    // Type before src: src is what starts a script.
    if (tag === 'script' && type) set.call(element, 'type', type)
    else if (tag !== 'object') privyRemoveAttribute(element, 'type')
    privyClearPlaceholder(element)
    const previous = privyUnparking
    privyUnparking = element
    try {
        assign()
    } catch (e) {
        if (tag === 'script') set.call(element, 'type', 'text/plain')
        privyShowPlaceholder(element)
        throw e
    } finally {
        privyUnparking = previous
    }
    element.removeAttribute('privy-data-src')
    element.removeAttribute('privy-data-type')
    if (PRIVY_HELD_AT_ASSIGNMENT) PRIVY_HELD_AT_ASSIGNMENT.delete(element)
    if (PRIVY_HELD_VALUES) PRIVY_HELD_VALUES.delete(element)
}

function privySameHandler(a, b) {
    if (a === b) return true
    return typeof a === 'function' && typeof b === 'function' && Function.prototype.toString.call(a) === Function.prototype.toString.call(b)
}

// PRI-2662. The page holds the original, so its handlers only fire if the copy's events reach it.
function privyForwardLoad(copy, original) {
    try {
        if (typeof original.dispatchEvent !== 'function' || typeof Event !== 'function') return
        const attributeRuns = {}
        ;['onload', 'onerror'].forEach((slot) => {
            if (copy.getAttribute(slot) === null) return
            // The page replaced or cleared the handler, so the copied attribute is stale.
            if (privySameHandler(original[slot], copy[slot])) attributeRuns[slot] = true
            else copy.removeAttribute(slot)
        })
        const forward = function (event) {
            copy.removeEventListener('load', forward)
            copy.removeEventListener('error', forward)
            const slot = 'on' + event.type
            // A copied on* attribute already ran on the copy.
            const ran = attributeRuns[slot] ? original[slot] : null
            if (ran) original[slot] = null
            try {
                original.dispatchEvent(new Event(event.type))
            } finally {
                if (ran) original[slot] = ran
            }
        }
        copy.addEventListener('load', forward)
        copy.addEventListener('error', forward)
    } catch (e) {
        // Released without forwarding, as before.
    }
}

// This function handles consent updates when called manually.
// It includes error handling to ensure a reload fallback if hot unblocking fails.
function reconsentPreference(agreedCategories) {
    const cookieDetails = getCookieDetails(cookieName)
    processUserConsentBasedOnPreference(cookieDetails, agreedCategories, cookieName, COOKIE_LIFETIME_DAYS)
    if ((typeof version !== 'undefined' && ['PAGE_RELOAD_AFTER_CONSENT'].includes(version)) || (typeof RELOAD_ON_CONSENT !== 'undefined' && RELOAD_ON_CONSENT)) {
        location.reload()
    } else {
        // FR-13 stops the throw this relied on, so the flag carries the reload. Q-7.
        PRIVY_WD_SWEEP_FAILED = false
        try {
            processExistingElements()
            if (PRIVY_WD_SWEEP_FAILED) {
                console.error('Error in hot unblocking, reloading page')
                location.reload()
            }
        } catch (e) {
            console.error('Error in hot unblocking, reloading page:', e)
            location.reload()
        }
    }
}

let privyObserverInstalled = false

function setupPrivacyObserver() {
    // Also called from initialize().
    if (privyObserverInstalled) return
    const observer = new MutationObserver((mutations) => {
        mutations.forEach((mutation) => {
            // Handle added nodes
            mutation.addedNodes.forEach((node) => {
                if (node.nodeType !== 1) return
                if (monitoredElements.includes(node.tagName.toLowerCase())) {
                    handleTags(node)
                }
                // D-18. A container added in one go carries elements inside it. Scripts are
                // left out: one parsed from HTML never runs, and restoring it would run it.
                if (node.firstElementChild) privyDecideSubtree(node, PRIVY_SELECTOR_LOADING)
            })

            // Handle attribute changes
            if (
                mutation.type === 'attributes' &&
                ['src', 'data', 'type'].includes(mutation.attributeName)
            ) {
                handleTags(mutation.target)
            }
        })
    })

    observer.observe(document.documentElement, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['src', 'data', 'type']
    })
    privyObserverInstalled = true
}
// FR-2, D-17. The sweep misses an element never appended; an image still fires. Capped.
const PRIVY_DETACHED_LIMIT = 100
let PRIVY_DETACHED_PARKED = []

function privyRememberDetached(element) {
    try {
        // A script cannot run while detached, so there is nothing to restore.
        if (element.tagName.toLowerCase() === 'script') return
        if (privySweepReaches(element)) return
        if (PRIVY_DETACHED_PARKED.length >= PRIVY_DETACHED_LIMIT) return
        if (PRIVY_DETACHED_PARKED.indexOf(element) !== -1) return
        PRIVY_DETACHED_PARKED.push(element)
    } catch (e) {
        // Bookkeeping must never change a blocking decision.
    }
}

// Runs with the sweep, so consent reaches these on the same pass.
function privyRestoreDetached() {
    try {
        const pending = PRIVY_DETACHED_PARKED
        PRIVY_DETACHED_PARKED = []
        for (let i = 0; i < pending.length; i++) {
            const element = pending[i]
            // Appended since: the document sweep owns it now.
            if (privySweepReaches(element)) continue
            handleTags(element)
            // Still parked means consent has not reached it, so keep holding it.
            if (element.getAttribute('privy-data-src')) {
                PRIVY_DETACHED_PARKED.push(element)
            }
        }
        const shadow = PRIVY_SHADOW_PARKED
        PRIVY_SHADOW_PARKED = []
        for (let i = 0; i < shadow.length; i++) {
            const element = shadow[i]
            if (privySweepReaches(element)) continue
            handleTags(element)
            if (element.getAttribute('privy-data-src')) PRIVY_SHADOW_PARKED.push(element)
        }
    } catch (e) {
        privyWatchdogRecordError('restoring detached elements', e)
    }
}

// Recorded for support without marking a sweep failed, which would reload the page.
function privyWatchdogNote(where, e) {
    const sweepFailed = PRIVY_WD_SWEEP_FAILED
    privyWatchdogRecordError(where, e)
    PRIVY_WD_SWEEP_FAILED = sweepFailed
}

function processExistingElements() {
    // Every consent change ends in a sweep, withdrawal included, so each one
    // re-opens the release decision for every element.
    privyReleased = new WeakSet()

    monitoredElements.forEach((tag) => {
        document.querySelectorAll(tag).forEach((element) => {
            handleTags(element)
        })
    })
    privyRestoreDetached()
}

// D-18. Elements parsed from HTML never pass through setAttribute or the src setter,
// so they are found inside whatever was added and decided like any other.
function privyDecideSubtree(root, selector) {
    try {
        if (!root || typeof root.querySelectorAll !== 'function') return
        const found = root.querySelectorAll(selector)
        for (let i = 0; i < found.length; i++) {
            privyDecideParsed(found[i])
        }
    } catch (e) {
        privyWatchdogRecordError('checking added content', e)
    }
}

function privyDecideParsed(element) {
    // Only an element with a source can be a listed tag. The sweep would run an
    // inline text/plain block, such as a template, as a script.
    if (!element.getAttribute(sourceAttributeFor(element)) && !element.getAttribute('privy-data-src')) return
    handleTags(element)
    // Parked while detached, so consent has to be able to find it later.
    if (element.getAttribute('privy-data-src')) privyRememberDetached(element)
}

// The sweep walks the document only; anything else parked is on the detached or shadow list.
function privySweepReaches(element) {
    return element.isConnected === true && !privyInShadowTree(element)
}

// D-18. The sweep and restore walk the document only, so shadow content is not decided
// here; what the string hold parked there goes on the detached list instead.
function privyInShadowTree(node) {
    try {
        if (!node || node.isConnected !== true || typeof node.getRootNode !== 'function') return false
        return node.getRootNode() !== document
    } catch (e) {
        return false
    }
}

// D-18. Scripts the HTML parser made from a string. The browser never runs them, so they
// are never decided: parked, consent would restore one as a new script that does run.
const PRIVY_INERT_SCRIPTS = typeof WeakSet !== 'undefined' ? new WeakSet() : null

function privyNoteInertScripts(node) {
    try {
        if (!PRIVY_INERT_SCRIPTS || !node || node.nodeType !== 1) return
        if (node.tagName.toLowerCase() === 'script') PRIVY_INERT_SCRIPTS.add(node)
        if (!node.firstElementChild || typeof node.querySelectorAll !== 'function') return
        const found = node.querySelectorAll('script')
        for (let i = 0; i < found.length; i++) PRIVY_INERT_SCRIPTS.add(found[i])
    } catch (e) {
        // Bookkeeping only. It never decides anything itself.
    }
}

function privyIsInertScript(element) {
    try {
        return !!PRIVY_INERT_SCRIPTS && PRIVY_INERT_SCRIPTS.has(element)
    } catch (e) {
        return false
    }
}

// D-18. The siblings an HTML-string call inserted, between two that were already there.
function privyDecideParsedRange(parent, after, before) {
    try {
        if (!parent) return
        const inShadow = privyInShadowTree(parent)
        let node = after ? after.nextSibling : parent.firstChild
        while (node && node !== before) {
            if (node.nodeType === 1 && inShadow) {
                privyRememberShadowParked(node)
            } else if (node.nodeType === 1) {
                privyNoteInertScripts(node)
                if (PRIVY_LOADING_ELEMENTS.includes(node.tagName.toLowerCase())) privyDecideParsed(node)
                if (node.firstElementChild) privyDecideSubtree(node, PRIVY_SELECTOR_LOADING)
            }
            node = node.nextSibling
        }
    } catch (e) {
        privyWatchdogRecordError('checking content set as HTML', e)
    }
}

// What the hold parked in shadow roots, which the document sweep cannot reach. Its own cap,
// so it never crowds out detached images.
const PRIVY_SHADOW_LIMIT = 500
let PRIVY_SHADOW_PARKED = []
let privyShadowDropRecorded = false

function privyRememberShadowElement(element) {
    try {
        if (PRIVY_SHADOW_PARKED.indexOf(element) !== -1) return
        // A re-render removed these, so they can no longer load.
        if (PRIVY_SHADOW_PARKED.length >= PRIVY_SHADOW_LIMIT) PRIVY_SHADOW_PARKED = PRIVY_SHADOW_PARKED.filter((parked) => parked.isConnected === true)
        if (PRIVY_SHADOW_PARKED.length >= PRIVY_SHADOW_LIMIT) {
            if (!privyShadowDropRecorded) privyWatchdogNote('remembering held shadow content', new Error('more than ' + PRIVY_SHADOW_LIMIT + ' held; later ones stay held after consent'))
            privyShadowDropRecorded = true
            return
        }
        PRIVY_SHADOW_PARKED.push(element)
    } catch (e) {
        // Bookkeeping must never change a blocking decision.
    }
}

// So consent can release what the string hold parked inside a shadow root.
function privyRememberShadowParked(node) {
    if (node.getAttribute('privy-data-src')) privyRememberShadowElement(node)
    if (!node.firstElementChild || typeof node.querySelectorAll !== 'function') return
    const parked = node.querySelectorAll('[privy-data-src]')
    for (let i = 0; i < parked.length; i++) privyRememberShadowElement(parked[i])
}

// setHTMLUnsafe builds open shadow roots from <template shadowrootmode>, which querySelectorAll does not enter.
function privyRememberDeclarativeShadow(host) {
    try {
        if (typeof host.querySelectorAll !== 'function') return
        const scopes = [host]
        while (scopes.length) {
            const all = scopes.pop().querySelectorAll('*')
            for (let i = 0; i < all.length; i++) {
                const root = all[i].shadowRoot
                if (!root || typeof root.querySelectorAll !== 'function') continue
                const parked = root.querySelectorAll('[privy-data-src]')
                for (let j = 0; j < parked.length; j++) privyRememberShadowElement(parked[j])
                scopes.push(root)
            }
        }
    } catch (e) {
        privyWatchdogRecordError('checking content set as HTML', e)
    }
}
// The page's setAttribute, captured before the guards wrap it, so parking never
// re-enters a guard.
let originalSetAttribute = null
let originalRemoveAttribute = null
let privySourceGuardsInstalled = false
let privyFragmentGuardInstalled = false

// Decision two, TRD §1. Allowed or not; the only side effect is parking.
function privyDecideSourceAllowed(element, value) {
    if (!monitoredElements.includes(element.tagName.toLowerCase())) return true
    const tagDetails = getUrlDetails(value)
    // ADR D-2. Applied here too, or a consented element lands in no bucket.
    addPrivacyClasses(element, tagDetails.categories)
    // FR-1. Before the consent read, which throws on blocked storage.
    if (isMarkerExempt(element)) {
        privyWatchdogRecord(element, 'firedByIgnore', value)
        return true
    }
    if (!hasUserConsent(tagDetails.categories)) {
        privyNoteHeldAtAssignment(element, value)
        // ADR D-6. Park first, report second, or a logger failure strands the element.
        originalSetAttribute.call(element, 'privy-data-src', value)
        if (element.tagName.toLowerCase() === 'script') {
            privyRememberType(element)
            originalSetAttribute.call(element, 'type', 'text/plain')
        }
        privyRememberDetached(element)
        privyShowPlaceholder(element)
        privyWatchdogRecord(element, 'blocked', value)
        privyDiagLog(`Blocking src setting for ${element.tagName}:`, value)
        return false
    }
    // Same split as the sweep, so decision-two-only elements count.
    if (tagDetails.categories.length) {
        privyWatchdogRecord(element, 'firedWithConsent', value)
    } else {
        privyWatchdogRecord(element, 'firedOtherwise', value)
    }
    return true
}

function decideOnSourceAssignment(element, value, assign) {
    let allowed
    try {
        allowed = privyDecideSourceAllowed(element, value)
    } catch (e) {
        // B2. Same rule as the sweep, so one fault gives one answer.
        if (privyShouldParkOnFailure(element, value)) {
            // FR-13. Park before reporting, or consent has nothing to restore from.
            privyNoteHeldAtAssignment(element, value)
            try {
                originalSetAttribute.call(element, 'privy-data-src', value)
                if (element.tagName.toLowerCase() === 'script') {
                    privyRememberType(element)
                    originalSetAttribute.call(element, 'type', 'text/plain')
                }
            } catch (parkError) {
                // Nothing further we can do for this element.
            }
            privyRememberDetached(element)
            privyShowPlaceholder(element)
            // Parked above, so report blocked, not fired.
            privyWatchdogRecordError('a source assignment', e, element, 'blocked', value)
            return
        }
        // Not something we could have blocked, so it keeps its source.
        privyWatchdogRecordError('a source assignment', e, element, isMarkerExempt(element) ? 'firedByIgnore' : 'firedOtherwise', value)
        allowed = true
    }
    if (!allowed) return
    // Outside the guard: a throw here is the browser's and belongs to the page.
    if (element === privyUnparking || !privyIsParked(element)) return assign()
    if (privyMayUnpark(element, value)) privyUnpark(element, assign)
    // A held image or frame would load the new source at once, so it stays held, now for that source.
    // A detached script has not started, so it is the same: release loads the page's last source.
    else if (element.tagName.toLowerCase() !== 'script' || element.isConnected === false) {
        originalSetAttribute.call(element, 'privy-data-src', value)
        // Release writes this value, not the parked string, so a TrustedScriptURL stays trusted.
        if (PRIVY_HELD_VALUES && element.tagName.toLowerCase() === 'script') PRIVY_HELD_VALUES.set(element, value)
    } else assign()
}

// A new source the page is allowed to load replaces whatever was parked.
function privyIsParked(element) {
    try {
        return monitoredElements.includes(element.tagName.toLowerCase()) && element.getAttribute('privy-data-src') !== null
    } catch (e) {
        return false
    }
}

// When unsure, false: the element stays parked, as on develop.
function privyMayUnpark(element, value) {
    try {
        // FR-1 B3: a marker added after the hold never releases it.
        if (isMarkerExempt(element) && !privyAllowedWithoutMarker(value)) return false
        // Without the banner a script in the page has already started, and a later src is ignored.
        if (element.tagName.toLowerCase() === 'script' && element.isConnected !== false) return false
        return true
    } catch (e) {
        return false
    }
}

// A held script keeps text/plain; a type the page writes is kept for release.
function privyHoldsScript(element) {
    try {
        return element !== privyUnparking && String(element.tagName || '').toLowerCase() === 'script' && element.getAttribute('privy-data-src') !== null
    } catch (e) {
        return false
    }
}

function privyNamesType(name, foldCase) {
    return typeof name === 'string' && name.length === 4 && (foldCase ? name.toLowerCase() : name) === 'type'
}

// Passed as the value for a removal; null is a value the page can write ("null").
const PRIVY_TYPE_REMOVED = {}

// True when the write is taken over: the page's type goes to privy-data-type, and a removal clears it.
function privyHoldType(element, name, foldCase, value) {
    if (!element || !privyNamesType(name, foldCase) || !privyHoldsScript(element)) return false
    if (value === PRIVY_TYPE_REMOVED) privyRemoveAttribute(element, 'privy-data-type')
    else originalSetAttribute.call(element, 'privy-data-type', String(value))
    return true
}

function privyRemoveAttribute(element, name) {
    ;(originalRemoveAttribute || element.removeAttribute).call(element, name)
}

function privyAllowedWithoutMarker(value) {
    try {
        const categories = getUrlDetails(value).categories
        return !categories.length || hasUserConsent(categories)
    } catch (e) {
        return false
    }
}

// setAttribute folds case on HTML elements; the NS and Attr forms don't.
function privyNamesSource(element, name, foldCase) {
    // Cheap check first: runs on every setAttribute.
    if (typeof name !== 'string' || (name.length !== 3 && name.length !== 4)) return false
    return (foldCase ? name.toLowerCase() : name) === sourceAttributeFor(element)
}

// Returns null when the source is withheld.
function privyGuardWrite(element, name, value, write) {
    if (!element || !privyNamesSource(element, name, false)) return write()
    let result = null
    decideOnSourceAssignment(element, value, function () {
        result = write()
    })
    return result
}

function privyGuardAttrWrite(attr, value, write) {
    // No owner: decided on attach.
    const owner = attr.namespaceURI ? null : attr.ownerElement
    if (privyHoldType(owner, attr.name, false, value)) return
    privyGuardWrite(owner, attr.name, value, write)
}

// guard(target, args, call) decides whether the original call runs; call(newArgs) swaps the arguments.
function privyWrapMethod(proto, method, guard) {
    const original = proto[method]
    if (typeof original !== 'function') return
    proto[method] = function () {
        const target = this
        const args = arguments
        return guard(target, args, function (override) {
            return original.apply(target, override || args)
        })
    }
}

const PRIVY_HTML_SPACE = '\t\n\f\r '

// The tokenizer's tag states from just after the tag name: '/' separates like whitespace,
// an attribute may follow a closing quote directly, and '>' outside a quoted value ends
// the tag. Names are lower-cased; value is null when absent; end is -1 when unterminated.
function privyScanTag(html, from) {
    const found = []
    const n = html.length
    let i = from
    while (i < n) {
        const c = html[i]
        if (c === '>') return { list: found, end: i }
        if (c === '/' || PRIVY_HTML_SPACE.indexOf(c) !== -1) {
            i++
            continue
        }
        const start = i
        // A leading '=' is part of the name.
        i++
        while (i < n && '\t\n\f\r />='.indexOf(html[i]) === -1) i++
        const name = html.slice(start, i).toLowerCase()
        let value = null
        let j = i
        while (j < n && PRIVY_HTML_SPACE.indexOf(html[j]) !== -1) j++
        if (html[j] === '=') {
            j++
            while (j < n && PRIVY_HTML_SPACE.indexOf(html[j]) !== -1) j++
            const quote = html[j]
            if (quote === '"' || quote === "'") {
                const close = html.indexOf(quote, j + 1)
                if (close === -1) return { list: found, end: -1 }
                value = html.slice(j + 1, close)
                i = close + 1
            } else {
                i = j
                while (i < n && '\t\n\f\r >'.indexOf(html[i]) === -1) i++
                value = html.slice(j, i)
            }
        }
        found.push({ name: name, value: value, start: start, end: i })
    }
    return { list: found, end: -1 }
}

// The browser keeps the first of a repeated name.
function privyFirstAttr(list, name) {
    for (let i = 0; i < list.length; i++) if (list[i].name === name) return list[i]
    return null
}

function privyQuoted(value) {
    return '"' + String(value).replace(/"/g, '&quot;') + '"'
}

// Their text runs to the matching end tag, so a tag-like string inside is text, not a tag.
const PRIVY_RAW_TEXT_NAMES = ['script', 'style', 'textarea', 'title', 'xmp', 'iframe', 'noembed', 'noframes', 'noscript']
// The parser turns <image> into <img>.
const PRIVY_WRITTEN_NAMES = { script: 'script', img: 'img', image: 'img', iframe: 'iframe', embed: 'embed', object: 'object' }

// Where markup the tokenizer skips (a comment, raw text, CDATA) ends, or -1 when it runs to the end.
function privySkipText(html, from, open, foreign) {
    if (open === '!--') {
        // <!--> and <!---> are complete comments.
        if (html[from] === '>') return from + 1
        if (html.slice(from, from + 2) === '->') return from + 2
        const close = html.indexOf('-->', from)
        return close === -1 ? -1 : close + 3
    }
    if (foreign && html.slice(from, from + 7) === '[CDATA[') {
        const close = html.indexOf(']]>', from)
        return close === -1 ? -1 : close + 3
    }
    const close = html.indexOf('>', from)
    return close === -1 ? -1 : close + 1
}

// A tag written during parse runs before the observer sees it, so it is parked in the HTML itself.
// Walks the markup with the tokenizer's states, so comments, raw text and attribute values
// are never edited. Best effort: misses a tag split across write() calls.
function privyHoldWritten(html, scriptsInert) {
    if (html.indexOf('<') === -1) return html
    const markup = /<(!--|[!?]|\/?[a-zA-Z][^\t\n\f\r />]*)/g
    let out = ''
    let at = 0
    // Inside svg or math, style and script are ordinary elements.
    let foreign = 0
    let match
    while ((match = markup.exec(html))) {
        const token = match[1]
        let next
        if (token[0] === '!' || token === '?') {
            next = privySkipText(html, markup.lastIndex, token, foreign > 0)
        } else {
            const scan = privyScanTag(html, markup.lastIndex)
            if (scan.end === -1) break
            next = scan.end + 1
            const closing = token[0] === '/'
            const name = (closing ? token.slice(1) : token).toLowerCase()
            const selfClosing = html[scan.end - 1] === '/'
            if (name === 'svg' || name === 'math') {
                if (closing) foreign = Math.max(0, foreign - 1)
                else if (!selfClosing) foreign++
            }
            if (!closing && Object.prototype.hasOwnProperty.call(PRIVY_WRITTEN_NAMES, name)) {
                out += html.slice(at, match.index) + privyHoldTag(html, token, PRIVY_WRITTEN_NAMES[name], markup.lastIndex, scan, scriptsInert)
                at = next
            }
            if (!closing && !foreign && name === 'plaintext') break
            if (!closing && !foreign && PRIVY_RAW_TEXT_NAMES.indexOf(name) !== -1) {
                // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp -- fixed element names
                const end = new RegExp('</' + name + '[\\t\\n\\f\\r />]', 'ig')
                end.lastIndex = next
                const found = end.exec(html)
                next = found ? found.index : -1
            }
        }
        if (next === -1) break
        markup.lastIndex = next
    }
    return at ? out + html.slice(at) : html
}

// Character references decoded only to match the URL; the markup keeps them.
function privyDecodeReferences(value) {
    const named = { amp: '&', colon: ':', sol: '/', period: '.', quest: '?', equals: '=', num: '#', percnt: '%', lowbar: '_', hyphen: '-', dash: '-' }
    return value.replace(/&(?:#(\d+)|#[xX]([0-9a-fA-F]+)|([a-zA-Z]+));?/g, function (ref, dec, hex, name) {
        try {
            if (dec) return String.fromCodePoint(parseInt(dec, 10))
            if (hex) return String.fromCodePoint(parseInt(hex, 16))
        } catch (e) {
            return ref
        }
        const lower = name ? name.toLowerCase() : ''
        return Object.prototype.hasOwnProperty.call(named, lower) ? named[lower] : ref
    })
}

// The tag from '<' to '>', parked when it loads a listed source without consent.
function privyHoldTag(html, name, tagName, attrsStart, scan, scriptsInert) {
    const tag = html.slice(attrsStart - name.length - 1, scan.end + 1)
    // A parked script is released as one that runs, which innerHTML's never does.
    if (scriptsInert && tagName === 'script') return tag
    try {
        const list = scan.list
        // <object> loads from data; everything else from src.
        const sourceName = tagName === 'object' ? 'data' : 'src'
        const src = privyFirstAttr(list, sourceName)
        if (!src || !src.value) return tag
        const marker = privyFirstAttr(list, PRIVY_MARKER_ATTRIBUTE)
        if (marker && marker.value === PRIVY_MARKER_IGNORE) return tag
        const raw = src.value
        const categories = getUrlDetails(privyDecodeReferences(raw)).categories
        if (!categories.length) return tag
        let held
        try {
            held = !hasUserConsent(categories)
        } catch (e) {
            // Same as the guards: unreadable consent holds all but NECESSARY.
            held = categories.some((category) => category !== 'NECESSARY')
        }
        if (!held) return tag
        const type = tagName === 'script' ? privyFirstAttr(list, 'type') : null
        const swaps = function (attr) {
            if (attr === src) {
                let parked = ' privy-data-src=' + privyQuoted(raw)
                if (tagName === 'script') parked = ' type="text/plain" privy-parsed' + parked
                if (tagName === 'iframe' && !privyFirstAttr(list, 'srcdoc')) {
                    parked += ' srcdoc=' + privyQuoted(PRIVY_PLACEHOLDER_SRCDOC) + ' ' + PRIVY_PLACEHOLDER_ATTRIBUTE
                }
                return parked
            }
            if (attr === type) return type.value && type.value !== 'text/plain' ? ' privy-data-type=' + privyQuoted(type.value) : ''
            // A repeat the browser ignored would otherwise become the live one.
            if (attr.name === sourceName || (type && attr.name === 'type')) return ''
            return null
        }
        let out = '<' + name
        let at = attrsStart
        list.forEach(function (attr) {
            const swap = swaps(attr)
            if (swap === null) return
            // Takes the one separator the old pattern did, so the output keeps its spacing.
            const from = attr.start > at && PRIVY_HTML_SPACE.indexOf(html[attr.start - 1]) !== -1 ? attr.start - 1 : attr.start
            out += html.slice(at, from) + swap
            at = attr.end
        })
        return out + html.slice(at, scan.end + 1)
    } catch (e) {
        return tag
    }
}

// TrustedHTML goes through as is: a string in its place throws where Trusted Types are enforced.
const privyIsTrustedHTML = (function () {
    let isHTML = null
    try {
        if (typeof window !== 'undefined' && window.trustedTypes && typeof window.trustedTypes.isHTML === 'function') isHTML = window.trustedTypes.isHTML.bind(window.trustedTypes)
    } catch (e) {
        isHTML = null
    }
    return function (value) {
        try {
            return !!isHTML && isHTML(value)
        } catch (e) {
            return false
        }
    }
})()

// What the native call receives: held text, or the page's own value.
function privyHoldMarkup(value, scriptsInert) {
    if (typeof value === 'string') return privyHoldWritten(value, scriptsInert)
    if (value === null || value === undefined) return value
    if (privyIsTrustedHTML(value)) return value
    try {
        // ToString, as the browser does: a Symbol throws here and is left for the browser to reject.
        return privyHoldWritten(`${value}`, scriptsInert)
    } catch (e) {
        return value
    }
}

// These take a string as text, not markup.
const PRIVY_RAW_TEXT = /^(script|style|textarea|title|xmp|iframe|noembed|noframes|noscript|plaintext)$/i

// Chrome fetches an object, embed or iframe as the parser inserts it, before the setter returns.
function privyHoldParsed(html, context) {
    if (!context || PRIVY_RAW_TEXT.test(context.tagName || '')) return html
    return privyHoldMarkup(html, true)
}

// setAttributeNS, Attr nodes, NamedNodeMap and Attr.value also set src. HTML src is
// in the null namespace.
function installAttributeNodeGuards() {
    try {
        const proto = Element.prototype
        const viaNode = (element, attr, call) => {
            if (!attr || attr.namespaceURI) return call()
            // Already on this element: the DOM returns it and changes nothing.
            if (element && attr.ownerElement === element) return attr
            if (privyHoldType(element, attr.name, false, attr.value)) return null
            return privyGuardWrite(element, attr.name, attr.value, call)
        }
        privyWrapMethod(proto, 'setAttributeNS', (element, [namespace, name, value], call) => {
            if (namespace) return call()
            if (privyHoldType(element, name, false, value)) return undefined
            return privyGuardWrite(element, name, value, call)
        })
        privyWrapMethod(proto, 'setAttributeNode', (element, [attr], call) => viaNode(element, attr, call))
        privyWrapMethod(proto, 'setAttributeNodeNS', (element, [attr], call) => viaNode(element, attr, call))
        // Removing a held script's type would make its inline text runnable. Hot on host pages, so no privyWrapMethod.
        proto.removeAttribute = function removeAttribute(name) {
            if (privyHoldType(this, name, true, PRIVY_TYPE_REMOVED)) return
            return originalRemoveAttribute.apply(this, arguments)
        }
        privyWrapMethod(proto, 'removeAttributeNS', (element, [namespace, name], call) => (!namespace && privyHoldType(element, name, false, PRIVY_TYPE_REMOVED) ? undefined : call()))
        privyWrapMethod(proto, 'toggleAttribute', (element, [name, force], call) => {
            if (!privyNamesType(name, true) || !privyHoldsScript(element)) return call()
            // To the page the type is present when one is remembered; the attribute itself stays text/plain.
            const present = element.getAttribute('privy-data-type') !== null
            const on = force === undefined ? !present : Boolean(force)
            if (on && !present) originalSetAttribute.call(element, 'privy-data-type', '')
            if (!on) privyRemoveAttribute(element, 'privy-data-type')
            return on
        })
        // The page gets a detached type Attr carrying its own type, so re-attaching it records that type again.
        const removedType = (element, attached) => {
            const remembered = element.getAttribute('privy-data-type')
            if (!privyHoldType(element, 'type', false, PRIVY_TYPE_REMOVED)) return undefined
            try {
                const copy = (element.ownerDocument || document).createAttribute('type')
                copy.value = remembered === null ? '' : remembered
                return copy
            } catch (e) {
                return attached
            }
        }
        privyWrapMethod(proto, 'removeAttributeNode', (element, [attr], call) => {
            const held = attr && !attr.namespaceURI && attr.ownerElement === element && privyNamesType(attr.name, false) && privyHoldsScript(element)
            return held ? removedType(element, attr) : call()
        })

        // NamedNodeMap has no owner reference; record it on access.
        const attributes = Object.getOwnPropertyDescriptor(proto, 'attributes')
        if (typeof NamedNodeMap !== 'undefined' && typeof WeakMap !== 'undefined' && attributes && attributes.get && attributes.configurable) {
            const owners = new WeakMap()
            Object.defineProperty(proto, 'attributes', {
                configurable: true,
                enumerable: attributes.enumerable,
                get: function () {
                    const map = attributes.get.call(this)
                    if (map) owners.set(map, this)
                    return map
                }
            })
            privyWrapMethod(NamedNodeMap.prototype, 'setNamedItem', (map, [attr], call) => viaNode(owners.get(map), attr, call))
            privyWrapMethod(NamedNodeMap.prototype, 'setNamedItemNS', (map, [attr], call) => viaNode(owners.get(map), attr, call))
            const removeNamed = (owner, name, foldCase, call) =>
                owner && privyNamesType(name, foldCase) && privyHoldsScript(owner) ? removedType(owner, owner.getAttributeNode('type')) : call()
            privyWrapMethod(NamedNodeMap.prototype, 'removeNamedItem', (map, [name], call) => removeNamed(owners.get(map), name, true, call))
            privyWrapMethod(NamedNodeMap.prototype, 'removeNamedItemNS', (map, [namespace, name], call) =>
                namespace ? call() : removeNamed(owners.get(map), name, false, call)
            )
        }

        const value = typeof Attr !== 'undefined' ? Object.getOwnPropertyDescriptor(Attr.prototype, 'value') : null
        if (value && value.get && value.set && value.configurable) {
            Object.defineProperty(Attr.prototype, 'value', {
                configurable: true,
                enumerable: value.enumerable,
                get: function () {
                    return value.get.call(this)
                },
                set: function (v) {
                    const attr = this
                    privyGuardAttrWrite(attr, v, function () {
                        value.set.call(attr, v)
                    })
                }
            })
        }

        // Attr.nodeValue and textContent write the value too; they live on Node, so other nodes pass straight through.
        const node = typeof Node !== 'undefined' && Node.prototype ? Node.prototype : null
        ;['nodeValue', 'textContent'].forEach(function (property) {
            const descriptor = node ? Object.getOwnPropertyDescriptor(node, property) : null
            if (!descriptor || !descriptor.get || !descriptor.set || !descriptor.configurable) return
            Object.defineProperty(node, property, {
                configurable: true,
                enumerable: descriptor.enumerable,
                // Read on every textContent access, so the native getter as is.
                get: descriptor.get,
                set: function (v) {
                    const target = this
                    if (target.nodeType !== 2) return descriptor.set.call(target, v)
                    // The DOM maps undefined as it does null.
                    privyGuardAttrWrite(target, v == null ? '' : v, function () {
                        descriptor.set.call(target, v)
                    })
                }
            })
        })
    } catch (e) {
        privyWatchdogRecordError('installing the attribute interception', e)
    }
}

/**
 * Gate every way a page can give an element a source: setAttribute('src'), the
 * reflected property, a contextual fragment, and HTML set as a string.
 *
 * Runs as the bundle executes, not from autoBlocking() at DOMContentLoaded: a
 * loader that assigns .src while the document is still parsing has already
 * fetched by then. Idempotent, so the call from autoBlocking() stays safe.
 */
// D-18. A script in a fragment is fetched the moment the fragment is inserted, before
// the observer runs, so its elements are decided here while it is still detached.
// Tracked on its own, so a Range that appears after the bundle ran is still wrapped
// by the later call from autoBlocking().
function installFragmentGuard() {
    if (privyFragmentGuardInstalled) return
    try {
        if (typeof Range !== 'undefined' && Range.prototype && typeof Range.prototype.createContextualFragment === 'function') {
            const originalCreateContextualFragment = Range.prototype.createContextualFragment
            Range.prototype.createContextualFragment = function () {
                const args = Array.prototype.slice.call(arguments)
                // WebKit starts an image while the fragment is built, before the decision below.
                if (args.length) args[0] = privyHoldParsed(args[0], privyRangeContext(this))
                const fragment = originalCreateContextualFragment.apply(this, args)
                privyDecideSubtree(fragment, PRIVY_SELECTOR_ALL)
                return fragment
            }
            privyFragmentGuardInstalled = true
        }
    } catch (e) {
        privyWatchdogRecordError('installing the fragment interception', e)
    }
}

// The element the fragment parses in; a new Range starts at the document, which parses as body.
function privyRangeContext(range) {
    try {
        const start = range.startContainer
        if (start && start.nodeType === 1) return start
        return (start && start.parentElement) || document.body || document.documentElement
    } catch (e) {
        return null
    }
}

let privyWriteGuardInstalled = false

function installWriteGuard() {
    if (privyWriteGuardInstalled || typeof document === 'undefined') return
    privyWriteGuardInstalled = true
    try {
        // write(a, b) is write(a + b), and a tag can span the arguments.
        const holdWrite = (doc, args, call) => {
            if (!args.length) return call()
            for (let i = 0; i < args.length; i++) if (privyIsTrustedHTML(args[i])) return call()
            let text
            try {
                text = Array.prototype.map.call(args, (part) => `${part}`).join('')
            } catch (e) {
                return call()
            }
            return call([privyHoldWritten(text)])
        }
        privyWrapMethod(document, 'write', holdWrite)
        privyWrapMethod(document, 'writeln', holdWrite)
    } catch (e) {
        privyWatchdogRecordError('installing the document.write interception', e)
    }
}

let privyHeldLoadGuardInstalled = false

// A held iframe loads our placeholder or a blank document. Its load would tell a loader
// (Adobe's ID-sync iframe) the vendor is ready, so only the vendor's own load gets through.
function installHeldLoadGuard() {
    if (privyHeldLoadGuardInstalled || typeof document === 'undefined' || typeof document.addEventListener !== 'function') return
    privyHeldLoadGuardInstalled = true
    try {
        const stopHeld = function (event) {
            const target = event.target
            if (!target || target.nodeType !== 1 || target.getAttribute('privy-data-src') === null) return
            // The site's own srcdoc is real content.
            if (target.getAttribute('srcdoc') !== null && target.getAttribute(PRIVY_PLACEHOLDER_ATTRIBUTE) === null) return
            event.stopImmediatePropagation()
        }
        // An element's load never reaches window, so capture on document runs first.
        document.addEventListener('load', stopHeld, true)
        document.addEventListener('error', stopHeld, true)
    } catch (e) {
        privyWatchdogRecordError('installing the held-load interception', e)
    }
}

function installSourceGuards() {
    installFragmentGuard()
    installWriteGuard()
    installHeldLoadGuard()
    if (privySourceGuardsInstalled || typeof Element === 'undefined') return
    privySourceGuardsInstalled = true
    originalSetAttribute = Element.prototype.setAttribute
    originalRemoveAttribute = Element.prototype.removeAttribute

    // Override setAttribute to catch dynamic changes
    Element.prototype.setAttribute = function (name, value) {
        // 'SRC' sets src too.
        if (privyNamesSource(this, name, true)) {
            const element = this
            return decideOnSourceAssignment(element, value, function () {
                originalSetAttribute.call(element, name, value)
            })
        }
        if (privyHoldType(this, name, true, value)) return
        originalSetAttribute.call(this, name, value)
    }

    installAttributeNodeGuards()

    // FR-2. `el.src = u` never routes through setAttribute, and is the commoner idiom.
    const reflectedSourceHosts = [
        [typeof HTMLScriptElement !== 'undefined' ? HTMLScriptElement : null, 'src'],
        [typeof HTMLImageElement !== 'undefined' ? HTMLImageElement : null, 'src'],
        [typeof HTMLIFrameElement !== 'undefined' ? HTMLIFrameElement : null, 'src'],
        [typeof HTMLEmbedElement !== 'undefined' ? HTMLEmbedElement : null, 'src'],
        [typeof HTMLObjectElement !== 'undefined' ? HTMLObjectElement : null, 'data']
    ]
    // A JS type written on a held script would run its inline text before consent.
    try {
        const scriptProto = typeof HTMLScriptElement !== 'undefined' ? HTMLScriptElement.prototype : null
        const typeDescriptor = scriptProto ? Object.getOwnPropertyDescriptor(scriptProto, 'type') : null
        if (typeDescriptor && typeDescriptor.set && typeDescriptor.get && typeDescriptor.configurable) {
            Object.defineProperty(scriptProto, 'type', {
                configurable: true,
                enumerable: typeDescriptor.enumerable,
                get: function () {
                    return typeDescriptor.get.call(this)
                },
                set: function (value) {
                    if (privyHoldsScript(this)) originalSetAttribute.call(this, 'privy-data-type', String(value))
                    else typeDescriptor.set.call(this, value)
                }
            })
        }
    } catch (e) {
        privyWatchdogRecordError('installing the type interception', e)
    }

    reflectedSourceHosts.forEach(function ([host, property]) {
        try {
            if (!host || !host.prototype) return
            const descriptor = Object.getOwnPropertyDescriptor(host.prototype, property)
            // Only wrap a real accessor pair.
            if (!descriptor || !descriptor.set || !descriptor.get || !descriptor.configurable) return
            Object.defineProperty(host.prototype, property, {
                configurable: true,
                enumerable: descriptor.enumerable,
                get: function () {
                    return descriptor.get.call(this)
                },
                set: function (value) {
                    const element = this
                    decideOnSourceAssignment(element, value, function () {
                        descriptor.set.call(element, value)
                    })
                }
            })
        } catch (e) {
            // A browser that refuses the wrap keeps native behaviour.
            privyWatchdogRecordError('installing the source interception', e)
        }
    })

    // D-18. HTML set as a string becomes elements that pass neither decision, and an image
    // starts loading before any observer runs, so they are decided as the call returns.
    function wrapHtmlSetter(proto, name, around) {
        try {
            const descriptor = Object.getOwnPropertyDescriptor(proto, name)
            // Only wrap a real accessor pair, the same rule as the source wrap.
            if (!descriptor || !descriptor.set || !descriptor.get || !descriptor.configurable) return
            Object.defineProperty(proto, name, {
                configurable: true,
                enumerable: descriptor.enumerable,
                get: function () {
                    return descriptor.get.call(this)
                },
                set: function (value) {
                    const element = this
                    const context = name === 'outerHTML' ? element.parentNode : element
                    around(element, function () {
                        descriptor.set.call(element, privyHoldParsed(value, context))
                    })
                }
            })
        } catch (e) {
            privyWatchdogRecordError('installing the HTML interception', e)
        }
    }

    // Element in current browsers, HTMLElement in older ones. Each wrap checks its own descriptor.
    const htmlHosts = [typeof Element !== 'undefined' ? Element.prototype : null, typeof HTMLElement !== 'undefined' ? HTMLElement.prototype : null]
    htmlHosts.forEach(function (proto) {
        if (!proto) return
        wrapHtmlSetter(proto, 'innerHTML', function (element, assign) {
            assign()
            // Every child is new, so the whole child list is the inserted range.
            privyDecideParsedRange(element, null, null)
        })
        wrapHtmlSetter(proto, 'outerHTML', function (element, assign) {
            const parent = element.parentNode
            const after = element.previousSibling
            const before = element.nextSibling
            assign()
            privyDecideParsedRange(parent, after, before)
        })
    })

    try {
        const originalInsertAdjacentHTML = typeof Element !== 'undefined' ? Element.prototype.insertAdjacentHTML : null
        if (typeof originalInsertAdjacentHTML === 'function') {
            Element.prototype.insertAdjacentHTML = function (position) {
                // The new siblings sit between two nodes that are already there.
                const where = String(position).toLowerCase()
                const inside = where === 'afterbegin' || where === 'beforeend'
                const parent = inside ? this : this.parentNode
                const after = where === 'beforeend' ? this.lastChild : where === 'afterend' ? this : where === 'beforebegin' ? this.previousSibling : null
                const before = where === 'afterbegin' ? this.firstChild : where === 'beforebegin' ? this : where === 'afterend' ? this.nextSibling : null
                const args = Array.prototype.slice.call(arguments)
                // A missing argument stays missing, so the native TypeError survives.
                if (args.length > 1) args[1] = privyHoldParsed(args[1], parent)
                const result = originalInsertAdjacentHTML.apply(this, args)
                privyDecideParsedRange(parent, after, before)
                return result
            }
        }
    } catch (e) {
        privyWatchdogRecordError('installing the HTML interception', e)
    }

    // setHTMLUnsafe and a shadow root's innerHTML replace every child, like innerHTML.
    try {
        const setHtml = (host, args, call) => {
            const held = Array.prototype.slice.call(args)
            if (held.length) held[0] = privyHoldParsed(held[0], host)
            const result = call(held)
            privyDecideParsedRange(host, null, null)
            privyRememberDeclarativeShadow(host)
            return result
        }
        if (typeof Element !== 'undefined') privyWrapMethod(Element.prototype, 'setHTMLUnsafe', setHtml)
        if (typeof ShadowRoot !== 'undefined') {
            privyWrapMethod(ShadowRoot.prototype, 'setHTMLUnsafe', setHtml)
            wrapHtmlSetter(ShadowRoot.prototype, 'innerHTML', function (root, assign) {
                assign()
                privyDecideParsedRange(root, null, null)
            })
        }
    } catch (e) {
        privyWatchdogRecordError('installing the HTML interception', e)
    }
}

// Called by both the init statement and the banner.
let privyAutoBlockingStarted = false

function autoBlocking() {
    if (privyAutoBlockingStarted) return
    privyAutoBlockingStarted = true
    installSourceGuards()

    // Add default styling for blocked elements
    const style = document.createElement('style')
    style.textContent = `
        iframe[privy-data-src]:not([src]), 
        img[privy-data-src]:not([src]), 
        embed[privy-data-src]:not([src]),
        object[privy-data-src]:not([data]) {
            display: block !important;
            background: #f0f0f0 !important;
            border: 1px solid #ccc !important;
            padding: 20px !important;
            text-align: center !important;
            min-height: 100px !important;
            position: relative !important;
        }
        
        iframe[privy-data-src]:not([src])::before, 
        img[privy-data-src]:not([src])::before,
        embed[privy-data-src]:not([src])::before,
        object[privy-data-src]:not([data])::before {
            content: "Content blocked pending consent" !important;
            display: block !important;
            color: #666 !important;
            font-family: sans-serif !important;
        }
    `
    // FR-5. Unstamped, a strict-CSP page shows a withheld iframe as a blank
    // gap with no "blocked pending consent" treatment.
    privyStampNonce(style)
    document.head.appendChild(style)
    // Initialize when DOM is ready
    function initialize() {
        // FR-7. The pre-consent cutoff. A page global, so guarded: it cannot cost the sweep.
        try {
            privyWatchdogMarkOnline()
        } catch (e) {
            // Reported: the cutoff falls back to first execution, which hides real leaks.
            privyWatchdogRecordError('marking blocking online', e)
        }
        // FR-13. Guarded separately, or one throw in the sweep also costs the observer.
        try {
            processExistingElements()
        } catch (e) {
            privyWatchdogRecordError('the page sweep', e)
        }
        try {
            setupPrivacyObserver()
        } catch (e) {
            privyWatchdogRecordError('installing the element observer', e)
        }
        privyDiagLog('Privacy controls initialized')
        // ADR D-5. Deferred to load, so tags inserted after the sweep are counted.
        privyWatchdogScheduleReport()
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initialize)
    } else {
        initialize()
    }

    // Export consent update function to global scope
    window.updatePrivacyConsent = function (consentObject) {
        localStorage.setItem(cookieName, JSON.stringify(consentObject))
        if ((typeof version !== 'undefined' && ['PAGE_RELOAD_AFTER_CONSENT'].includes(version)) || (typeof RELOAD_ON_CONSENT !== 'undefined' && RELOAD_ON_CONSENT)) {
            location.reload()
        } else {
            // Same reload preservation as reconsentPreference; see the note there.
            PRIVY_WD_SWEEP_FAILED = false
            try {
                processExistingElements()
                if (PRIVY_WD_SWEEP_FAILED) {
                    console.error('Error in hot unblocking, reloading page')
                    location.reload()
                }
            } catch (e) {
                console.error('Error in hot unblocking, reloading page:', e)
                location.reload()
            }
        }
    }
}

// Before anything else in the page can assign a source; see installSourceGuards.
installSourceGuards()
// Catches parser-inserted elements before DOMContentLoaded; initialize() retries on
// failure. The preload scanner still fetches static <script src>/<img>, but they don't run.
try {
    if (typeof MutationObserver !== 'undefined' && typeof document !== 'undefined' && document.documentElement) setupPrivacyObserver()
} catch (e) {
    privyWatchdogRecordError('installing the element observer', e)
}


        // Deliberately last: see generalBannerInitStatement for the
        // ReferenceError this ordering prevents.
        if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", () => { try { showBanner(resolveInitialLanguage()) } finally { autoBlocking() } }); } else { try { showBanner(resolveInitialLanguage()) } finally { autoBlocking() } }
    
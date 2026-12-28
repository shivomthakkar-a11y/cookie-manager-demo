npm run dev to start in local

## Tag managers on the home page

The home page loads real tags for GTM, VWO and Dynatrace. All three gate themselves on the Privy Analytics choice.

| Tag | ID | Waits for consent through | Cookies |
|---|---|---|---|
| GTM + GA4 | GTM-WQSDWT9B (`?gtm=basic`, default), GTM-KS3M7CSF (`?gtm=advanced`) | Privy CMP template in the container | `_ga`, `_ga_KWC0VKDZKW` |
| VWO | account 1317174 | consent mode and the connector saved in the VWO account | `_wingify_consent` |
| Dynatrace | trial app bb74b0ebd6694de7 | opt-in mode and `public/dynatrace-connector.js` | `rxVisitor*`, `rxvt*`, `dtPC*`, `dtSa*`; `dtCM_*` is set before consent |

Remove `dynatrace-connector.js` once the live banner ships its own Dynatrace connector (PRI-4157).
`/vwo-lab/` stays for the VWO QA cases that name its URLs.

## Banner font lab (PRI-3143)

`/font-lab/` switches the page's own fonts so testers can check that a "Match my website" banner follows them.
Pick a site font case and a banner language, then read the log under the controls.

- Uses this host's banner (18df50bc). Set font mode, banner type and settings button in the dashboard and republish.
- Banner language (`privy_lang`) needs browser-language selection on in the banner settings.
- The slow-font case is served by `functions/font-lab/slow.js` (Pages Function); `npm run dev` has a twin in `vite.config.js`.
- Test matrix: `outputs/pri-3143/DEMO-MATRIX.md` in the privacy-governance workspace.

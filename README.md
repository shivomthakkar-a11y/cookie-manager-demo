npm run dev to start in local

## Banner font lab (PRI-3143)

`/font-lab/` switches the page's own fonts so testers can check that a "Match my website" banner follows them.
Pick a site font case and a banner language, then read the log under the controls.

- Uses this host's banner (18df50bc). Set font mode, banner type and settings button in the dashboard and republish.
- Banner language (`privy_lang`) needs browser-language selection on in the banner settings.
- The slow-font case is served by `functions/font-lab/slow.js` (Pages Function); `npm run dev` has a twin in `vite.config.js`.
- Test matrix: `outputs/pri-3143/DEMO-MATRIX.md` in the privacy-governance workspace.

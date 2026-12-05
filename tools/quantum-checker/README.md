# Bitcoin Quantum Risk Checker

Free web tool by the RJ Chain team: checks whether the public key of a Bitcoin address – or of every address in a wallet (xpub / ypub / zpub) – is already visible on-chain and therefore exposed to a future quantum computer.

Live: https://rjchain.pw/quantum-checker · Report: https://rjchain.pw/quantum-report

## Privacy
- Addresses are derived from the extended **public** key in the browser; the xpub never leaves the device.
- Only single addresses are looked up on the public mempool.space API (the page's CSP allows no other connection).
- Private keys (xprv/yprv/zprv) are rejected with a warning.

## Build
```
npm ci
npx esbuild entry.js --bundle --minify --format=iife --global-name=RJBtc --target=es2020 --outfile=../../web/vendor/rj-btc-derive.js
cp ../../web/vendor/rj-btc-derive.js . && node t.cjs   # BIP44 / BIP49 / BIP84 / BIP86 test vectors
python3 make_rjchain_pages.py ../..                     # writes web/quantum-checker.html and web/quantum-report.html
```
The node embeds the pages and serves them at `/quantum-checker`, `/quantum-report` and `/btc-derive.js` (`src/rpc/server.rs`).
Page content: `checker_body.html` (checker UI + logic), `report_body.html`, `faq.json`.

License: MIT (see repository root).

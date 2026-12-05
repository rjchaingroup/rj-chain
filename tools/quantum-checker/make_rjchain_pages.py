"""Builds the RJ Chain pages /quantum-checker and /quantum-report in the explorer design.
Usage: python3 make_rjchain_pages.py <repo root>   -> writes web/quantum-checker.html, web/quantum-report.html
The node embeds them (src/rpc/server.rs) together with web/vendor/rj-btc-derive.js (served as /btc-derive.js)."""
import json, os, re, sys
here = os.path.dirname(os.path.abspath(__file__))
root = sys.argv[1]
rd = lambda n: open(os.path.join(here, n), encoding="utf-8").read()
faq = json.load(open(os.path.join(here, "faq.json"), encoding="utf-8"))
esc = lambda s: s.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")

CSS = """
:root{--bg:#03050a;--panel:rgba(8,14,26,.66);--line:rgba(255,255,255,.08);--edge:rgba(0,240,255,.18);
--cyan:#00f0ff;--emerald:#00ffa3;--violet:#a855f7;--amber:#ffb703;--crimson:#ff2a5f;--text:#e6f1ff;--dim:#9fb0c4;--muted:#7a8fa6;--link:#67e8f9;
--mono:"JetBrains Mono",ui-monospace,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;--sans:"Space Grotesk","Inter",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font:16px/1.6 var(--sans);min-height:100vh;
background-image:radial-gradient(1200px 700px at 50% -10%,#0a1428 0%,rgba(3,5,10,0) 70%),radial-gradient(900px 500px at 100% 40%,rgba(168,85,247,.07),transparent 70%);background-attachment:fixed}
a{color:var(--link);text-decoration:none}a:hover{text-decoration:underline;text-underline-offset:3px}
:focus-visible{outline:2px solid var(--cyan);outline-offset:2px;border-radius:6px}
.top{position:sticky;top:0;z-index:20;padding:14px 22px;display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap;background:rgba(3,5,10,.82);border-bottom:1px solid var(--edge)}
.brand{display:flex;align-items:center;gap:12px;color:var(--text)}.brand:hover{text-decoration:none}
.logo{width:40px;height:40px;flex:none}
.brand-t{font-size:13px;letter-spacing:.24em;color:var(--cyan);font-weight:700;white-space:nowrap}
.brand-s{color:var(--muted);font-size:12px;letter-spacing:.04em}
.nav{display:flex;gap:6px;flex-wrap:wrap;padding:6px;border-radius:14px;background:rgba(255,255,255,.03);border:1px solid var(--line)}
.nav a{color:var(--dim);font:600 13px var(--sans);letter-spacing:.08em;text-transform:uppercase;padding:9px 14px;border-radius:10px}
.nav a:hover{color:var(--text);background:rgba(255,255,255,.05);text-decoration:none}
.nav a.on{color:#03050a;background:var(--cyan);box-shadow:0 0 20px rgba(0,240,255,.4)}
.wrap{max-width:900px;margin:0 auto;padding:28px 16px 56px}
.kicker{font:700 12px var(--mono);letter-spacing:.2em;text-transform:uppercase;color:var(--emerald)}
h1{font-size:clamp(1.8rem,5vw,2.6rem);line-height:1.15;margin:.3em 0 .35em;letter-spacing:-.01em}
.lead{font-size:1.08rem;color:var(--dim);max-width:65ch}
.updated{color:var(--muted);font-size:.85rem;margin-top:6px}
.doc,.signup,.warn,.card{background:var(--panel);border:1px solid var(--edge);border-radius:16px;box-shadow:0 12px 40px rgba(0,0,0,.45),inset 0 1px 0 rgba(255,255,255,.06)}
.doc{padding:24px clamp(16px,4vw,32px)}
.doc h2{font-size:13px;font-weight:700;letter-spacing:.16em;text-transform:uppercase;color:var(--cyan);margin:26px 0 10px}.doc h2:first-child,.doc .modes+div h2{margin-top:0}
.doc p,.doc li{color:var(--dim);margin:8px 0}.doc ul,.doc ol{padding-left:1.3em}
.doc b{color:var(--text)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-top:26px}
.card{padding:18px}.card p{color:var(--dim);font-size:.9rem;margin-top:4px}
.big{font:700 1.7rem var(--mono);color:var(--cyan);display:block}
table{width:100%;border-collapse:collapse;margin-top:10px;font-size:.9rem}
th,td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{color:var(--text);font-weight:600}td{color:var(--dim)}
.tablewrap{overflow-x:auto}
code{font:.88em var(--mono);background:rgba(0,0,0,.4);border:1px solid var(--line);padding:1px 6px;border-radius:6px;color:var(--text)}
input,select{width:100%;min-width:0;background:rgba(0,0,0,.35);border:1px solid var(--line);color:var(--text);border-radius:12px;padding:13px 14px;font:16px var(--mono)}
select{font-family:var(--sans)}
input:focus,select:focus{outline:none;border-color:var(--cyan);box-shadow:0 0 0 3px rgba(0,240,255,.15)}
button,.btn{background:linear-gradient(135deg,var(--cyan),#00c4d6);color:#021016;border:0;border-radius:12px;padding:12px 20px;font:700 13px var(--sans);letter-spacing:.08em;text-transform:uppercase;cursor:pointer;white-space:nowrap;box-shadow:0 4px 18px rgba(0,240,255,.25)}
button:disabled{opacity:.55;cursor:wait}.btn:hover{text-decoration:none}
.row{display:flex;gap:10px;flex-wrap:wrap}.row input{flex:1 1 260px}.row select{flex:1 1 260px}.row button{flex:0 0 auto}
.modes{display:flex;gap:6px;margin-bottom:18px;flex-wrap:wrap}
.mode{background:rgba(255,255,255,.04);color:var(--dim);border:1px solid var(--line);box-shadow:none}.mode.active{background:var(--cyan);color:#03050a;box-shadow:0 0 20px rgba(0,240,255,.35)}
.verdict{margin-top:18px;border-radius:14px;padding:18px 20px;border:1px solid var(--line);display:none}
.verdict h3{margin:0 0 6px;font-size:1.1rem}.verdict p{color:var(--text)}
.v-high{border-color:rgba(255,42,95,.5);background:rgba(255,42,95,.08)}.v-high h3{color:#ff7a9a}
.v-mid{border-color:rgba(255,183,3,.45);background:rgba(255,183,3,.07)}.v-mid h3{color:var(--amber)}
.v-low{border-color:rgba(0,255,163,.4);background:rgba(0,255,163,.06)}.v-low h3{color:var(--emerald)}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin-top:12px}
.facts div{background:rgba(0,0,0,.35);border:1px solid var(--line);border-radius:10px;padding:10px}
.facts span{display:block;font-size:.72rem;color:var(--muted);text-transform:uppercase;letter-spacing:.08em}.facts b{font-family:var(--mono);word-break:break-all}
details{margin:10px 0;background:rgba(0,0,0,.25);border:1px solid var(--line);border-radius:12px;padding:12px 16px}
summary{cursor:pointer;color:var(--text);font-weight:600}
.signup{margin-top:26px;text-align:center;padding:26px}.signup p{color:var(--dim);margin:8px 0 18px}.signup h2{font-size:1.2rem;color:var(--text)}
.warn{margin-top:22px;padding:16px 20px;border-color:rgba(255,183,3,.35);color:#ffd166;font-size:.9rem}
footer{border-top:1px solid var(--edge);padding:26px 16px;color:var(--muted);font-size:.85rem;text-align:center}
footer a{color:var(--dim);margin:0 9px}
@media(max-width:620px){.top{padding:12px 14px}.nav a{padding:8px 10px;font-size:12px}.brand-s{display:none}}
"""
LOGO = ('<svg class="logo" viewBox="0 0 40 40" aria-hidden="true"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#00f0ff"/><stop offset="1" stop-color="#a855f7"/></linearGradient></defs>'
        '<path d="M20 3 35 11.5v17L20 37 5 28.5v-17z" fill="rgba(0,240,255,.08)" stroke="url(#lg)" stroke-width="2"/><path d="M20 10 28 14.5v9L20 28l-8-4.5v-9z" fill="none" stroke="#00f0ff" stroke-opacity=".45"/>'
        '<text x="20" y="24" font-size="10" font-family="monospace" font-weight="700" text-anchor="middle" fill="#e6f1ff">RJ</text></svg>')
FAVICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%2303050a'/%3E%3Cpath d='M16 4 27 10v12L16 28 5 22V10z' fill='none' stroke='%2300f0ff' stroke-width='2'/%3E"
           "%3Ctext x='16' y='20.5' font-size='10' font-family='monospace' font-weight='700' text-anchor='middle' fill='%23e6f1ff'%3ERJ%3C/text%3E%3C/svg%3E")

def page(slug, on, title, desc, kicker, h1, lead, body, faqs, schema_extra, cta):
    url = f"https://rjchain.pw/{slug}"
    graph = [{"@type": "WebPage", "@id": url + "#webpage", "url": url, "name": title, "description": desc, "inLanguage": "en", "dateModified": "2026-12-05",
              "publisher": {"@type": "Organization", "name": "RJ Chain", "url": "https://rjchain.pw/"}},
             {"@type": "FAQPage", "mainEntity": [{"@type": "Question", "name": q, "acceptedAnswer": {"@type": "Answer", "text": re.sub(r"<[^>]+>", "", a)}} for q, a in faqs]}] + schema_extra
    nav = "".join(f'<a href="{h}"{" class=\"on\"" if k == on else ""}>{t}</a>' for k, h, t in
                  [("x", "/#/", "Explorer"), ("w", "/#/wallet", "Wallet"), ("a", "/#/about", "About"), ("wp", "/whitepaper", "White Paper"),
                   ("qc", "/quantum-checker", "Quantum Checker"), ("qr", "/quantum-report", "PQ Report")])
    faq_html = "".join(f"<details><summary>{q}</summary><p>{a}</p></details>" for q, a in faqs)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<meta name="description" content="{esc(desc)}">
<meta name="robots" content="index, follow">
<link rel="canonical" href="{url}">
<meta property="og:type" content="article"><meta property="og:url" content="{url}"><meta property="og:title" content="{esc(title)}"><meta property="og:description" content="{esc(desc)}"><meta property="og:site_name" content="RJ Chain">
<meta name="twitter:card" content="summary">
<meta name="theme-color" content="#03050a">
<link rel="icon" href="{FAVICON}">
<script type="application/ld+json">{json.dumps({"@context": "https://schema.org", "@graph": graph}, ensure_ascii=False)}</script>
<style>{CSS}</style>
</head>
<body>
<header class="top">
  <a class="brand" href="/#/" aria-label="RJ Chain – home">{LOGO}
    <div><div class="brand-t">◈ RJ CHAIN</div><div class="brand-s">Own Layer 1 · post-quantum signatures (ML-DSA)</div></div></a>
  <nav class="nav">{nav}</nav>
</header>
<main class="wrap">
  <span class="kicker">{kicker}</span>
  <h1>{h1}</h1>
  <p class="lead">{lead}</p>
  <p class="updated">Updated: 5 December 2026</p>
{body}
<div class="doc" style="margin-top:26px"><h2>Frequently asked questions</h2>{faq_html}</div>
{cta}
</main>
<footer>RJ Chain · open source (MIT) · test network – RJC test coins have no value · <a href="/#/">Explorer</a><a href="/whitepaper">White Paper</a><a href="/quantum-checker">Quantum Checker</a><a href="/quantum-report">PQ Report</a></footer>
</body>
</html>
"""

checker = rd("checker_body.html").replace('<script src="/js/rj-btc-derive.js?v=1" defer></script>', '<script src="/btc-derive.js" defer></script>')
assert '/btc-derive.js' in checker
report = rd("report_body.html").replace('href="/bitcoin-quantum-checker"', 'href="/quantum-checker"')
assert "rj-group" not in checker + report and "RJ Trading" not in checker + report

web = os.path.join(root, "web")
open(os.path.join(web, "quantum-checker.html"), "w", encoding="utf-8").write(page(
    "quantum-checker", "qc", "Bitcoin Quantum Risk Checker – Is Your Wallet Exposed?",
    "Free Bitcoin quantum risk checker for one address or a whole wallet (xpub, scanned in your browser): see which coins have an exposed public key and what to do.",
    "Free tool · by RJ Chain", "Bitcoin Quantum Risk Checker",
    "Would a future quantum computer be able to take your Bitcoin? Check one address or your whole wallet (xpub) in seconds – no login, no private keys, your xpub never leaves the browser.",
    checker, faq["checker_faq"],
    [{"@type": "WebApplication", "name": "Bitcoin Quantum Risk Checker", "url": "https://rjchain.pw/quantum-checker", "applicationCategory": "SecurityApplication",
      "operatingSystem": "Any", "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"}}],
    """<div class="signup"><h2>Built quantum-safe from block 0: RJ Chain</h2>
<p>RJ Chain signs every block, transaction and wallet with ML-DSA (NIST FIPS 204) – no migration needed.</p>
<a class="btn" href="/quantum-report">Read our measurements</a></div>"""))
open(os.path.join(web, "quantum-report.html"), "w", encoding="utf-8").write(page(
    "quantum-report", "qr", "Running a Post-Quantum Blockchain: Real Numbers (ML-DSA)",
    "Real numbers from RJ Chain, signed with ML-DSA (NIST FIPS 204) since block 0: signature size, verification speed, block size – and what it means for Bitcoin.",
    "Research · RJ Chain", "Running a Post-Quantum Blockchain: What We Measured",
    "RJ Chain has signed every block and transaction with NIST's post-quantum standard ML-DSA since its first block. Here are the sizes, speeds and lessons – useful for the Bitcoin quantum debate.",
    report, faq["report_faq"],
    [{"@type": "Article", "headline": "Running a Post-Quantum Blockchain: What We Measured", "datePublished": "2026-12-05", "dateModified": "2026-12-05",
      "author": {"@type": "Organization", "name": "RJ Chain"}, "mainEntityOfPage": "https://rjchain.pw/quantum-report"}],
    """<div class="signup"><h2>Is your Bitcoin wallet exposed?</h2>
<p>Check one address or a whole wallet (xpub) – the scan runs in your browser.</p>
<a class="btn" href="/quantum-checker">Open the Quantum Checker</a></div>"""))
print("ok")

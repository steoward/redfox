# Redfox

**Redfox is [Ladybird](https://github.com/ladybirdbrowser/ladybird) rewritten from scratch in [Blood](https://github.com/anomalyco/blood).**

No C++, no Rust, no inherited SerenityOS code — a browser engine and shell written in the Blood language, built with the Blood 0.0.25 toolchain. The compatibility bar is the web platform (WHATWG / W3C / IETF / ECMA / Unicode), not Ladybird's internals.

This repository is the **spine** produced by Wave 1: a Blood workspace with every seam as its own package, shared contracts in `core`, and a runnable headless browser skeleton (`redfox`) that fetches, parses, styles, lays out, scripts, paints and rasterizes pages end to end.

## Quick start

Requires Blood 0.0.25 on `PATH` (Windows 11 verified).

```powershell
# from the repository root
blood check                                  # typecheck + ownership
blood test                                   # 106 tests across 30 packages
blood build redfox.main -o out/redfox.exe    # build the CLI / single-process host

.\out\redfox.exe version
.\out\redfox.exe doctor
.\out\redfox.exe eval tests\scripts\hello.js
.\out\redfox.exe render tests\pages\hello.html -o out\hello.bmp
.\out\redfox.exe render "https://example.com/" -o out\example.bmp --width 640 --height 480
.\out\redfox.exe fetch "https://example.com/"
.\out\redfox.exe dump tests\pages\hello.html
```

`render` accepts a local HTML file or a URL (`data:`, `about:`, `file:`, `http:`, `https:`). The output is a 24-bit BMP; `out/` is git-ignored.

## What actually works today

Verified on Windows 11 with Blood 0.0.25:

| Command | Result |
|---|---|
| `redfox render tests/pages/hello.html -o out/hello.bmp` | Parses HTML (44 DOM nodes), applies `<style>` CSS (6 rules), builds 48 layout boxes, records 45 paint ops, rasterizes an 800×600 BMP |
| `redfox render https://example.com/ -o out/example.bmp` | Live HTTPS through RequestServer → curl transport shim, title `Example Domain`, 28 boxes, 25 paint ops, 640×480 BMP |
| `redfox eval tests/scripts/hello.js` | Tree-walk JS engine runs recursive `fib`, loops, functions, string concat, `console.log` |
| `redfox fetch https://example.com/` | Real HTTPS 200 with headers and body |
| `redfox fetch about:version` / `data:text/html,...` | Internal pages and data URLs |
| `blood test` | 106 tests, 0 failures across 30 packages |

The pipeline is real end to end: **URL → RequestServer → HTTP message → charset decode → HTML tokenizer/tree builder → DOM arena → CSS parse/cascade → layout boxes → display list → compositor → RGBA bitmap → BMP**.

## What is still skeletal

This is a working spine, not a finished browser. Each seam has a real contract and a minimal implementation, ready for a Wave-2 owner to deepen:

- **HTML** — elements, attributes, text, comments, entities, void and raw-text elements, implicit `html/head/body`; no full HTML5 adoption-agency error recovery, no fragment parsing, no `document.write`.
- **CSS** — `<style>` collection, tag/class/id/compound/descendant selectors, specificity, `!important`, inheritance, margin/padding/border/colors/display/text-align; no at-rules, flex/grid, transforms, media queries, inline `style=""` yet.
- **Layout** — block flow + inline word wrapping with a 5×7 bitmap font (lowercase folds to uppercase); no flex/grid/table/positioned/floats, no real font shaping.
- **Paint / gfx** — solid fills, rectangular borders, 5×7 text, BMP encode/decode; no paths, gradients, anti-aliasing, PNG/JPEG/GIF/WebP codecs yet.
- **JS** — lexer, Pratt parser, tree-walk evaluator: `let/const/var`, functions + recursion, `if/else`, `while`, `return`, `console.log`, arithmetic/comparison/logical ops, string concat, `.length`; no objects/arrays/prototypes/closures/promises/GC/DOM bindings yet.
- **RequestServer** — `data:`, `about:`, `file:`, and live `http(s)` via `curl` as a transport shim (proxy CONNECT handled); native `net.http` + `tls` sockets are the Wave-2 replacement. Cookies are parsed and matched in the jar.
- **crypto / tls** — real SHA-256 + HMAC-SHA256 (NIST/RFC vectors pass), TLS record detection, wildcard hostname matching and ClientHello prefix; full TLS 1.3 handshake is Wave-2.
- **compress** — real CRC-32 and Adler-32; `inflate` returns `Unsupported` until the inflater lands.
- **image / imagedecoder** — magic sniffing, PNG IHDR dimensions, real uncompressed 24/32-bit BMP decode; other codecs report `Unsupported`.
- **storage / security / ipc / sandbox** — cookie jar, origin-partitioned web storage, HTTP cache, same-origin/CORS/CSP/mixed-content/permissions, in-process message bus, per-role sandbox policy metadata. No disk persistence, no OS enforcement yet.
- **shell** — headless tab/history/session state machine and compositor frame access (`shell.Browser`); the native window + URL bar on Blood `pkg/ui` is the M0/M5 chrome task.

## Workspace layout

```
workspace.blood          members: ["libs/**", "apps/*"]
apps/redfox/             CLI + single-process host (redfox.main)
libs/
  core/                  shared contracts: Role, Error, Point/Size/Rect/Color, Scheduler
  ipc/                   envelopes, kinds, wire codec, in-process bus
  sandbox/               per-role confinement policies + launch plans
  unicode/               UTF-8 helpers, case mapping, whitespace, char classes
  textcodec/             UTF-8 / ASCII / Latin-1 / Windows-1252 decode + charset sniff
  url/                   WHATWG-style parse, serialize, resolve, origin, percent-decode
  crypto/                SHA-256, HMAC-SHA256, hex, constant-time compare
  tls/                   TLS record detection, hostname matching, ClientHello prefix
  compress/              CRC-32, Adler-32 (inflate pending)
  regex/                 literal + ^/$ anchors (full engine pending)
  wasm/                  header validation + section scan
  xml/                   minimal XML parser + DOM
  gfx/                   Bitmap, fills, stroke, alpha blending, BMP encode, 5x7 font
  image/                 format sniff, PNG dimensions, BMP decode
  dom/                   arena DOM: Document/Element/Text/Comment, attributes, queries
  html/                  tokenizer + tree builder → dom.Document
  css/                   stylesheet parser, selectors, cascade, computed style
  layout/                block flow + inline text wrapping, hit testing
  paint/                 display list recording, rasterization, describe
  compositor/            layers, z-order, scroll, software frame composition
  js/                    lexer, parser, tree-walk evaluator, console.log
  web/                   Page: load_html → styles → layout → paint → script → relayout
  storage/               cookie jar, WebStorage, HttpCache, HubStore
  security/              same-origin, CORS, CSP, mixed content, permissions
  net/http/              HTTP message types, serialize/parse request/response
  net/ws/                WebSocket frame codec + handshake key check
  requestserver/         request execution: data/about/file/http(s), cookies
  requests/              fetch client with redirect following
  imagedecoder/          ImageDecoder service request/response contract
  webcontent/            Session: navigate → render through compositor
  shell/                 Browser: tabs, history, active page, frame access
tests/
  pages/hello.html       styled fixture used by `redfox render`
  scripts/hello.js       JS fixture used by `redfox eval`
docs/architecture.md     architecture spec (seams, processes, contracts, milestones)
```

Dependencies flow downward only: `core` ← everything; `dom` ← `html`/`css`/`layout`; `layout` ← `paint` ← `compositor`; `web` ties `html`/`dom`/`css`/`layout`/`paint`/`js`/`gfx`; services compose `web` + `requests` + `requestserver` + `imagedecoder` + `compositor`; `shell` drives `webcontent`; `apps/redfox` is a thin CLI over `shell`, `web`, `js`, `requestserver`.

## Architecture in one paragraph

Redfox mirrors Ladybird's current process model (UI → Hub → Compositor / WebContent / RequestServer / ImageDecoder / media helpers) with one Blood package per seam and shared contracts in `core`. The skeleton runs every role in-process through the same request/response types the multi-process split will carry over IPC: `requestserver.RequestServer.handle` serves requests, `webcontent.Session.navigate` fetches and builds a `web.Page`, `compositor.Compositor` composites display lists, `imagedecoder.ImageDecoderService` decodes images, and `shell.Browser` owns tabs and history. Read [docs/architecture.md](docs/architecture.md) for the seam table, contracts, process roles, security boundaries and milestone ladder.

## Status and roadmap

- **Spine (done):** workspace, 30 packages, shared contracts, runnable `redfox` CLI, 106 passing tests, architecture spec.
- **Wave 2 (next):** one owner per seam, deepening each package against its standards: full HTML5 tree builder, CSS cascade + flex/grid, block/inline/flex layout with real text metrics, path rasterizer + PNG/JPEG codecs, ECMAScript engine (parser → bytecode → interpreter → built-ins → GC → DOM bindings), native HTTP/1.1 + TLS 1.3, DEFLATE/gzip, full URL/Unicode tables.
- **Wave 3:** native window shell on Blood `pkg/ui`, multi-process split (`redfox-hub`, `redfox-render`, `redfox-net`, `redfox-image`) over `ipc` with `sandbox` enforcement, disk profile storage, media/a11y/devtools/extensions.

## License

BSD-2-Clause (same as Ladybird). See `LICENSE` once added.

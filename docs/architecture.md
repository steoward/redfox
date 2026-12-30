# Redfox architecture

> **Target:** [Ladybird](https://github.com/ladybirdbrowser/ladybird) (branch `master`, snapshot `fd94042b`, 2026-12-30) rewritten from scratch in the [Blood](https://github.com/anomalyco/blood) language (toolchain 0.0.25, Windows 11 device).
> **Companion documents:** `redfox-swarm/specs/ladybird-architecture-map.md` (authoritative Ladybird → Redfox seam map, measured inventory, standards per seam, milestone ladder M0–M6) and `redfox-swarm/specs/blood-capabilities.md` (verified Blood 0.0.25 capabilities, gaps and traps). This file is the spine's architecture: the decisions, the process model, the package layout, the shared contracts, and the exact state of the runnable skeleton.
> **Status:** Wave-1 spine complete — 31 library packages + `apps/redfox`, 106 passing tests, live HTTPS fetch/render verified.

## 1. What Redfox is

Redfox is the same **product** as Ladybird — a browser that renders and runs the web platform — rewritten in Blood. The compatibility bar is the web platform (WHATWG, W3C, IETF, ECMA-262, Unicode), not Ladybird's internals, Rust/C++ idioms, Qt UI or IPC wire formats. Ladybird today is Rust-first (82% Rust under `Libraries/`, with UI/Qt in C++); Redfox replaces all of it with Blood packages that mirror Ladybird's *boundaries*, so the swarm can divide the work cleanly and tests can be written against the standards.

## 2. Spine decisions

These resolve the open questions in `ladybird-architecture-map.md` §7:

1. **Pure Blood first; wrap verified Blood packages only behind a seam's own contract.**
   The skeleton has zero external dependencies (`blood pkg add` is not used). Seams that can reuse verified Blood 0.0.25 functionality (`std.url`, `std.unicode`/`std.utf16`, `std.compress`, `std.crypto`, `pkg/tls`, `pkg/http`, `pkg/image`, `pkg/color`, `pkg/ui`) may do so in Wave 2 *inside their package*, keeping the seam's public contract and standards-based tests independent of the backend. Blood's crypto/TLS are marked pre-alpha/unaudited: never claim compliance without RFC/NIST vectors. Workspace member names shadow Blood's own package names, so the browser-chrome seam is called `shell` (not `ui`) and Blood's `pkg/ui` stays usable under its own name.
2. **Single-process first, process roles preserved in the contracts.**
   M0–M4 run everything in one process (`apps/redfox`). The services (`requestserver.RequestServer`, `imagedecoder.ImageDecoderService`, `compositor.Compositor`, `webcontent.Session`, `shell.Browser`) are written with the same request/response and state types that the M5+ multi-process split (`redfox-hub`, `redfox-render`, `redfox-net`, `redfox-image`) will carry over `ipc` envelopes. Multi-process work must not block the engine.
3. **DOM arena + JS-owned heap.**
   `dom.Document` owns nodes in a `Vec<Node>` arena with stable `u64` ids (no pointers, no cycles in Blood ownership). `js` owns JS values, scopes and (later) the tracing GC; DOM ↔ JS host wrappers hold node ids, the GC treats reachable wrappers as roots, and DOM nodes keep no strong references back to JS values, so JS-only cycles collect. `dom` never depends on GC internals; the host-object contract lives in `js`/`web` when bindings land (M3).
4. **Windows-first, headless-testable.**
   Verified on Windows 11 (DESKTOP-JLU9V3F) with Blood 0.0.25. Every seam's tests run headless with `blood test`. The native window + URL bar is `shell`'s M0/M5 task on Blood `pkg/ui` (recon verified a real window on this device); the spine's `shell.Browser` is the headless state machine behind that window and behind `redfox render`.
5. **One seam = one package = one owner.**
   Shared contracts live in `core`. A seam worker edits only its package (plus its tests) and never another seam's package. Public contracts are extended, not broken; changes are recorded in the worker's report so the spine can reconcile this spec.

## 3. Process model (Ladybird → Redfox)

Ladybird's `Documentation/ProcessArchitecture.md` defines UI → Hub → helpers. Redfox keeps those boundaries and executable names:

| Role (`core.Role`) | Executable | Ladybird counterpart | Responsibility | Sandbox policy (`sandbox.policy_for`) |
|---|---|---|---|---|
| `Ui` | `redfox` | UI (`ladybird`) | The application: windows, tabs, toolbar, menus, presents compositor frames, turns input into navigation; never hosts a DOM or runs page JS | unsandboxed (window system, home) |
| `Hub` | `redfox-hub` | Hub (`ladybird-hub`) | Launches/connects helpers, owns state shared across renderers: cookies, web storage, HTTP cache, IndexedDB, permissions, fonts; decides which process hosts each document (site isolation) | unsandboxed (window system, fs broker) |
| `Compositor` | `redfox-gpu` | Compositor (`ladybird-gpu`) | Turns display lists into pixels: layer planning, rasterization/presentation, scrolling, animated images; GPU work | limited, JIT, no network, services: gpu/fonts/shared-surfaces |
| `WebContent` | `redfox-render` | WebContent (`ladybird-render`) | One per site/agent: hosts the HTML/CSS/DOM/layout/paint engine (`web`) and runs JS (`js`); reaches network only through RequestServer and files only through Hub | **lockdown**, no network, JIT, services: fonts/shared-surfaces/jit |
| `RequestServer` | `redfox-net` | RequestServer (`ladybird-net`) | Executes requests: DNS, TCP, TLS, HTTP, redirects, cookies via Hub, per-site cache; rejects requests a renderer is not bound to make | limited, **network**, no JIT, paths: cache |
| `ImageDecoder` | `redfox-image` | ImageDecoder (`ladybird-image`) | Decodes encoded images into bitmaps in a strongly confined helper | **lockdown**, no network, no JIT |
| `MediaServer` | `redfox-media` | MediaServer (`ladybird-media`) | Media playback/encode pipeline (Tier C, M6) | limited, audio/video/shared-surfaces |
| `AudioServer` | `redfox-audio` | AudioServer (`ladybird-audio`) | Audio device access (Tier C, M6) | limited, audio |
| `WebDriver` | `redfox-webdriver` | WebDriver (`Services/WebDriver`) | Automation endpoint (Tier C, M6) | limited, network |

Future roles named by Ladybird (CameraServer, ScreenCaptureServer, VideoDecoderServer, WebRTCClient, ProcessReaper) are Tier C; `core.Role` can grow without breaking existing roles. Site isolation, process spawning over pipes/socketpairs and OS sandbox enforcement are M5+; `sandbox.Policy` + `sandbox.prepare_launch` define the policies today and `ipc` defines the envelope/bus contract.

### Request flow in the skeleton

```mermaid
flowchart LR
  CLI["apps/redfox<br/>redfox render URL"] --> Shell["shell.Browser<br/>tabs + history"]
  Shell --> WC["webcontent.Session<br/>navigate(url, w, h)"]
  WC --> Req["requests.fetch<br/>redirects ≤ 5"]
  Req --> RS["requestserver.RequestServer.handle<br/>data: about: file: http(s)"]
  RS --> Net["curl transport shim<br/>(Wave 2: net.http + tls)"]
  RS --> Resp["net.http.Response"]
  Resp --> TC["textcodec.decode<br/>charset sniff"]
  TC --> Web["web.load_html"]
  Web --> HTML["html.parse → dom.Document"]
  Web --> CSS["css.collect_styles + parse/compute"]
  Web --> JS["js.Engine.run<br/>(inline scripts)"]
  Web --> Layout["layout.build<br/>boxes"]
  Layout --> Paint["paint.record<br/>display list"]
  Paint --> Comp["compositor.Compositor<br/>layers + scroll → frame"]
  Comp --> Gfx["gfx.Bitmap<br/>encode_bmp"]
  Gfx --> BMP["out.bmp"]
```

## 4. Seam list and package layout

`workspace.blood`: `members: ["libs/**", "apps/*"]`. Dotted package names (`net.http`, `net.ws`) live in nested folders (`libs/net/http`). Every package has `package.blood` (name, version, workspace `deps`), `lib.blood`, and `lib_tests.blood`.

### 4.1 Scaffolded by the spine (31 library packages + 1 app)

Legend: **Live** = real working implementation exercised end to end; **Partial** = real subset with tests, Wave-2 expansion listed; **Contract** = types/contracts + small real helpers, core algorithm is Wave-2.

| # | Package | Ladybird counterpart | Deps | Public contract (spine) | Skeleton status |
|---|---|---|---|---|---|
| 1 | `core` | AK + LibCore + LibWebCommon contract slice | — | `version()`, `Role` (+`name`, `executable`, `from_name`, `all_roles`), `Error`, `Point`, `Size`, `Rect` (+`new/right/bottom/is_empty/contains/intersect/offset`), `Color` (+`rgb/rgba/white/black/transparent`), `Timer`, `Scheduler` (`new/schedule/advance/due`) | **Live** |
| 2 | `ipc` | LibIPC | core | `Kind` (Hello, Navigate, LoadUrl, Commit, Finish, Fetch, FetchDone, DecodeImage, ImageReady, DisplayList, Present, Shutdown) + wire codec, `Envelope.encode/decode`, `Bus` (`new/send/poll`) | **Partial**: in-process bus + wire format; pipe/socketpair transports and shared-memory handles are M5+ |
| 3 | `sandbox` | LibSandbox + Services/RendererSandbox* | core | `Policy` (`role/lockdown/network/jit/paths/system_services`, `is_sandboxed`, `describe`), `policy_for(role)`, `LaunchPlan`, `prepare_launch` | **Contract**: policy metadata for all roles; OS enforcement is M5+ |
| 4 | `unicode` | LibUnicode | core | `encode_codepoint`, `char_count`, `utf16_len`, `is_ascii`, `is_whitespace`, `is_digit`, `is_ascii_alpha`, `is_alphabetic`, `is_alphanumeric`, `to_lower_ascii`, `to_upper_ascii`, `case_fold`, `normalize_space`, `slice_chars` | **Partial**: ASCII + Latin-1/Greek/Cyrillic/Arabic ranges; full Unicode tables, normalization, segmentation, bidi, Intl in Wave 2 |
| 5 | `textcodec` | LibTextCodec | core, unicode | `Encoding` (Utf8, Ascii, Latin1, Windows1252) + `name/from_name`, `decode(bytes, enc)`, `sniff(content_type, bytes)` | **Live** for these four encodings; UTF-16, multi-byte legacy encodings, BOM/`<meta>` prescan in Wave 2 |
| 6 | `url` | LibURL | core, unicode | `Url` (`scheme/username/password/host/port/path/query/fragment`), `parse`, `serialize`, `resolve`, `origin`, `host_port`, `default_port`, `is_special`, `has_scheme`, `percent_decode`, `Error` | **Partial**: absolute URLs, userinfo, IPv6 hosts, default-port normalization, relative resolution, percent decode; full WHATWG edge cases, IDNA/PSL, blob URLs in Wave 2 |
| 7 | `crypto` | LibCrypto (OpenSSL-backed in Ladybird) | core | `sha256(data)`, `hmac_sha256(key, data)`, `hex(bytes)`, `constant_time_eq`, `Error` | **Partial (real)**: pure-Blood SHA-256 + HMAC-SHA256 passing NIST/RFC vectors; SHA-3, HKDF, AES-GCM, ChaCha20-Poly1305, RSA/ECDSA/Ed25519/X25519, X.509/DER in Wave 2 |
| 8 | `tls` | RequestServer/Rust `tls.rs`+`openssl.rs` (no LibTLS in Ladybird) | core, crypto, unicode | `Version`, `ClientConfig`, `default_config(server_name)`, `Error`, `is_tls_record(bytes)`, `certificate_matches_host(pattern, host)`, `client_hello_prefix(random)` | **Contract**: record detection, wildcard hostname matching, ClientHello prefix; full TLS 1.3 handshake/record protection/key schedule in Wave 2 (may wrap `pkg/tls`) |
| 9 | `compress` | LibCompress | core | `crc32(data)`, `adler32(data)`, `inflate(data)`, `Error` | **Partial**: real CRC-32/Adler-32; `inflate` fails `Unsupported` until the DEFLATE inflater lands; gzip/zstd/brotli in Wave 2 |
| 10 | `regex` | LibRegex | core, unicode | `Regex` (`pattern/anchored_start/anchored_end/literal`), `compile(pattern)`, `is_match(r, text)`, `Error` | **Contract**: literal patterns with `^`/`$`; metacharacters report `Unsupported`; backtracking engine, character classes, Unicode property escapes in Wave 2 |
| 11 | `wasm` | LibWasm | core | `SectionKind`, `Module`, `Error`, `parse_header(bytes)`, `decode(bytes)` | **Contract**: magic/version validation + LEB128 section scan; full decode/validate/interpreter in M6 |
| 12 | `xml` | LibXML | core | `Attr`, `NodeKind`, `Node`, `Document` (`new/element_name/attr/text_content`), `parse(input)`, `Error` | **Partial**: elements, attributes, text, comments, declaration, self-closing tags; namespaces, CDATA, entities beyond predefined five in Wave 2 |
| 13 | `gfx` | LibGfx | core, unicode | `Bitmap` (`new/clear/pixel/set_pixel/fill_rect/stroke_rect/blit`), `encode_bmp`, `text_scale`, `char_advance`, `text_width`, `glyph`, `draw_text` | **Partial (live)**: RGBA8 bitmap, fills, borders, alpha blending, BMP encode, 5×7 bitmap font (lowercase folds to uppercase); paths, AA rasterizer, gradients, real font DB/shaping, PNG encode in Wave 2 |
| 14 | `image` | LibImageDecoders | core, gfx, compress | `Format` (Png, Jpeg, Gif, Bmp, Ico, Pbm, Webp, Unknown) + `name`, `Decoded`, `Error`, `sniff`, `png_dimensions`, `decode_bmp`, `decode` | **Partial (live)**: magic sniffing, PNG IHDR dimensions, real uncompressed 24/32-bit BMP decode; PNG/JPEG/GIF/WebP/ICO codecs in Wave 2 (may wrap `pkg/image`) |
| 15 | `dom` | LibWeb DOM + Bindings | core | `Attr`, `NodeKind` (Document, Element{tag}, Text{data}, Comment{data}), `Node` (`kind/attrs/parent/children`), `Document` (`new/create_element/create_text/create_comment/append_child/set_attribute/attribute/tag_name/id/classes/has_class/children_of/parent_of/is_element/text_content/find_by_tag/find_by_id/node_count`), `EventKind`, `Event` | **Partial (live)**: arena tree + queries; events, MutationObserver, selectors API, Shadow DOM, innerHTML/outerHTML, host bindings in Wave 2/3 |
| 16 | `html` | LibWeb HTML parser | core, dom, unicode | `parse(input) -> dom.Document`, `is_void(tag)`, `document_title(doc)` | **Partial (live)**: elements, attributes (quoted/unquoted), text, entities (`lt/gt/quot/apos/#39/nbsp/amp`), comments, doctype, void elements, raw-text `script/style/title/textarea`, implicit `html/head/body`; full HTML5 adoption-agency error recovery, fragment parsing, `<meta>` prescan, `document.write` in Wave 2 |
| 17 | `css` | LibWeb CSS parser + cascade + computed style | core, dom, unicode | `Display`, `TextAlign`, `Declaration`, `Rule`, `StyleSheet`, `ComputedStyle` (display, color, background, font_size, font_weight, text_align, width/height, margins, paddings, border_width/color, visible), `default_style()`, `default_display(tag)`, `parse(input)`, `parse_color(value)`, `rule_count(sheet)`, `compute(sheet, doc, node)` | **Partial (live)**: comments, selector lists, tag/class/id/compound/descendant selectors, specificity + `!important` + source order, inheritance (color, font-size, font-weight, text-align), colors (named/#rgb/#rrggbb/rgb()), px lengths, margin/padding/border shorthands, display, visibility; at-rules, media queries, inline styles, CSSOM, flex/grid properties, transforms, animations in Wave 2 |
| 18 | `layout` | LibWeb layout | core, dom, css, gfx, unicode | `BoxKind` (Block, Inline, Text), `LayoutBox` (`node/rect/style/kind/text/children`), `build(doc, sheet, vw, vh)`, `content_rect`, `count_boxes`, `count_text_boxes`, `hit_test` | **Partial (live)**: block flow, margins/padding/border, inline text word wrapping via `gfx.text_width`, inline elements, inline-block as block, hit test; flex/grid/table/floats/positioned, real line breaking/bidi, real font shaping in Wave 2 |
| 19 | `paint` | LibWeb painting + display list | core, layout, gfx | `PaintOp` (FillRect, Border, Text), `DisplayList`, `record(root, vw, vh)`, `op_count`, `rasterize(list, mut bitmap)`, `apply_ops(mut bitmap, list, scroll_y)`, `describe(list)`, `color_hex` | **Partial (live)**: canvas background propagation from html/body, fills, borders, text; no stacking contexts/z-index, transforms, clipping, images, shadows in Wave 2 |
| 20 | `compositor` | LibCompositing + Services/Compositor | core, gfx, paint | `Layer` (`id/z/list`), `Compositor` (`new/submit/remove/scroll/layer_count/render`), `width/height/scroll_y/layers` | **Partial (live)**: z-ordered software layer composition, scroll offset, white frame; GPU process, damage, animations, tiles in M5+/Wave 2 |
| 21 | `net.http` | LibHTTP + protocol half of RequestServer | core, url, unicode | `Header`, `Request` (`new/with_header/header/serialize`), `Response` (`header/text/location/is_redirect`), `status_text`, `parse_response`, `parse_request`, `Error` | **Partial (live)**: HTTP/1.1 message syntax, Host injection, Content-Length, case-insensitive headers, redirect detection; chunked decoding, HTTP/2, connection pooling, cache directives, HSTS, Alt-Svc in Wave 2 |
| 22 | `net.ws` | LibWebSocket | core, crypto | `Opcode`, `Frame`, `Error`, `encode_frame`, `decode_frame`, `validate_handshake_key` | **Partial**: frame codec (≤65535-byte payloads, masking) + key shape; handshake accept-key (SHA-1), permessage-deflate, 64-bit lengths in Wave 2 |
| 23 | `requestserver` | Services/RequestServer + LibRequests | core, net.http, url, storage, textcodec, unicode | `RequestServer` (`cookies/cache/requests_served/network_enabled`), `new`, `handle(req)`, `response`, `error_response`, `base64_decode`, `content_type_for` | **Live** for `data:` (percent + base64), `about:blank`, `about:version`, `file:`, and live `http(s)` via a `curl` transport shim (handles proxy CONNECT header blocks, forwards jar cookies, absorbs `Set-Cookie`); native DNS/TCP/TLS via `tls` + `net.http` in Wave 2 |
| 24 | `requests` | LibFetch + LibWeb Fetch/XHR | core, net.http, url, requestserver | `FetchError` (InvalidUrl, Network, TooManyRedirects), `FetchResult` (`response/final_url/redirects`), `fetch(rs, url)` | **Partial (live)**: URL validation, GET, up to 5 redirects with relative resolution; CORS, referrer policy, mixed content, SRI, cache mode, credentials, streams, FormData in Wave 2 |
| 25 | `security` | LibWebCommon/LibFetch CSP, mixed content, permissions | core, url, unicode | `same_origin`, `cors_allows`, `CspDirective`, `CspPolicy`, `parse_csp`, `csp_allows`, `is_mixed_content`, `PermissionState`, `PermissionEntry`, `Permissions` (`new/set/state`) | **Partial (live)**: opaque origin handling, CORS decision, CSP parse + default-src fallback, mixed content, in-memory permissions; Referrer-Policy, Permissions-Policy, Trusted Types, secure contexts, cert-error policy in Wave 2 |
| 26 | `storage` | LibDatabase + LibWebView stores + Hub shared state | core, unicode | `Cookie` (`name/value/domain/path/secure/http_only/same_site`), `CookieJar` (`new/set/count/cookie_header`), `parse_set_cookie`, `Entry`, `WebStorage` (`new/get/set/remove/clear_origin/count`), `CachedResponse`, `HttpCache` (`new/put/get/count`), `HubStore` (`new`, fields `cookies/local/session/cache`) | **Live** in memory: cookies, origin-partitioned storage, cache; disk profile, IndexedDB, Cache API, history/bookmarks/session restore in Wave 2/3 |
| 27 | `js` | LibJS + LibGC | core, unicode | `Error` (Syntax, Runtime, Unsupported), `TokenKind`, `Token`, `Value` (Undefined, Null, Bool, Number, Str) + `display/is_truthy`, `tokenize`, `ExprKind`, `StmtKind`, `Program`, `Flow`, `Engine` (`new/run/output_text`), `run_source(src)` | **Partial (live)**: lexer (numbers, strings with escapes, comments, identifiers, keywords, operators), Pratt parser, tree-walk evaluator with scopes, `let/const/var`, functions + recursion, `if/else`, `while`, `return`, `console.log`, arithmetic/comparison/logical/assignment, string concat, `.length`; objects, arrays, prototypes, closures, exceptions, promises, regex, GC, bytecode VM, DOM host objects in Wave 2/3 |
| 28 | `web` | LibWeb page lifecycle + LibWebView | core, dom, html, css, layout, paint, js, gfx | `Page` (`url/title/document/sheet/root/display_list/js/width/height/scripts_run`), `collect_styles`, `load_html(url, source, w, h)`, `Page.relayout`, `Page.run_script`, `render_page(page)` | **Live**: full load pipeline (parse → styles → inline scripts → layout → paint), relayout after DOM mutation, rasterization; subresources, external scripts, DOM bindings, navigation state machine, timers/microtasks, scrolling in Wave 2 |
| 29 | `imagedecoder` | Services/ImageDecoder + LibImageDecoderClient | core, image, gfx | `DecodeRequest` (`id/bytes`), `DecodeResponse` (`id/image/error`), `ImageDecoderService` (`decoded/failed`, `new/decode`) | **Live** in-process contract; out-of-process decode + shared memory in M5+; full codecs via `image` Wave 2 |
| 30 | `webcontent` | Services/WebContent | core, web, requests, requestserver, storage, imagedecoder, compositor, gfx, textcodec, dom, net.http | `Error` (Fetch, Http), `Session` (`hub/rs/decoder/compositor/pages_loaded/width/height`), `Session.new`, `Session.navigate(url, w, h) -> web.Page`, `Session.render(page)`, `Session.decode_image(id, bytes)` | **Live**: fetch → charset decode → `web.load_html` → compositor submit → frame; PageHost/PageClient protocol, multi-page per process, site isolation in M5+ |
| 31 | `shell` | UI/Qt + LibWebView UI-facing parts + Hub | core, webcontent, web, gfx, compositor, dom, storage | `Tab` (`id/url/title/history/history_index`), `Browser` (`new/open_tab/navigate/back/forward/select_tab/close_tab/tab_count/active_tab/active_title/active_url/render_active`), fields `tabs/active/next_tab/width/height/session/active_page` | **Live headless model**: tabs, per-tab history with truncation on new navigation, back/forward, close, compositor frames; native window + URL bar on Blood `pkg/ui`, omnibox, dialogs, find-in-page, bookmarks/downloads, session restore in Wave 2/3 |

### 4.2 Applications

| App | Package | Role | Status |
|---|---|---|---|
| `apps/redfox` | `redfox` (`entry: redfox.main`) | UI + single-process dev host | **Live**: `version`, `doctor`, `render <file\|url> [-o out.bmp] [--width N] [--height N]`, `fetch <url>`, `eval <file\|code>`, `dump <file.html>`, `help` |

Future thin entrypoints (M5+): `apps/redfox-hub`, `apps/redfox-render`, `apps/redfox-net`, `apps/redfox-image`, `apps/redfox-media`, `apps/redfox-audio`, `apps/redfox-webdriver`.

### 4.3 Tier B/C seams to add (from the architecture map)

| Package | Tier | Owns | Milestone | Status |
|---|---|---|---|---|
| `shell` | B | Browser chrome + app lifecycle on `pkg/ui` | M0/M5 | **Scaffolded** as the headless `shell.Browser`; native window/omnibox/chrome still to add |
| `media` | C | Demuxers/decoders, audio output, video surfaces, WebAudio, capture, WebRTC | M6 | Not scaffolded |
| `a11y` | C | Accessibility tree from DOM/layout + Windows UIA / macOS NSAccessibility / Linux AT-SPI2 | M6 | Not scaffolded |
| `devtools` | C | DevTools protocol + WebDriver Classic/BiDi | M4 (WebDriver subset) / M6 | Not scaffolded |
| `extensions` | C | WebExtensions subset | M6 | Not scaffolded |

## 5. Shared contracts (`libs/core`)

`core` is the only package every seam may depend on, and it must never depend on another Redfox package. Current shared contracts:

- `core.version() -> str` — `"0.1.0"`.
- `core.Role` — `Ui, Hub, Compositor, WebContent, RequestServer, ImageDecoder, MediaServer, AudioServer, WebDriver` with `.name()`, `.executable()`, `Role.from_name`, `core.all_roles()`.
- `core.Error` — `Message { text }`, `Unsupported { feature }`, `Invalid { what }`; seams define their own richer error enums and may use `core.Error` for generic failures.
- Geometry — `Point { x, y }`, `Size { width, height }`, `Rect { x, y, width, height }` (CSS pixels, i64) with `Rect.new`, `.right()`, `.bottom()`, `.is_empty()`, `.contains(x, y)`, `.intersect(other)`, `.offset(dx, dy)`.
- Color — `Color { r, g, b, a }` (8-bit sRGB, straight alpha) with `Color.rgb`, `Color.rgba`, `Color.white`, `Color.black`, `Color.transparent`.
- Event loop primitives — `Timer { id, deadline_ms, label }`, `Scheduler { now_ms, next_id, timers }` with `Scheduler.new`, `.schedule(delay_ms, label)`, `.advance(delta_ms)`, `.due()`.

Rules for contract changes: add fields/functions, never rename or remove what other packages call; if a breaking change is unavoidable, update all callers and flag it in the seam report. Cross-seam data types that are not in `core` today live in the upstream seam (`dom.Document`, `css.ComputedStyle`, `layout.LayoutBox`, `paint.DisplayList`, `net.http.Request/Response`, `image.Decoded`, `web.Page`, `webcontent.Session`).

## 6. Verified skeleton behaviour

Exact commands run from `C:\Users\MOBPC\redfox` on Windows 11 with Blood 0.0.25:

```
> blood check
ok: check

> blood test
ok listed=0 picked=106 executed=25 passed=106 failed=0 skipped=0 refused=0 cached=81

> blood build redfox.main -o out/redfox.exe
ok: built redfox.main -> out\redfox.exe

> .\out\redfox.exe version
redfox 0.1.0

> .\out\redfox.exe render tests\pages\hello.html -o out\hello.bmp
title: Redfox — Ladybird in Blood
url: file://tests\pages\hello.html
nodes: 44  boxes: 48  paint-ops: 45
wrote out\hello.bmp (800x600 BMP)

> .\out\redfox.exe render "https://example.com/" -o out\example.bmp --width 640 --height 480
title: Example Domain
url: https://example.com/
nodes: 1  boxes: 28  paint-ops: 25
wrote out\example.bmp (640x480 BMP)

> .\out\redfox.exe eval tests\scripts\hello.js
fib(0..7) sum = 33
6 true
=> 33

> .\out\redfox.exe fetch "https://example.com/"
HTTP 200 OK
Content-Type: text/html; charset=utf-8
...
```

Rendered frames were inspected visually: the styled fixture produces the two bordered cards, red heading, green code line, wrapped paragraphs and footer on the `#f4f1ea` page background; `example.com` produces its paragraph text over the canvas.

Test coverage per package (106 tests): `core` 4, `ipc` 3, `sandbox` 4, `unicode` 3, `textcodec` 3, `url` 6, `crypto` 3, `tls` 3, `compress` 3, `regex` 2, `wasm` 3, `xml` 3, `gfx` 5, `image` 4, `dom` 3, `html` 4, `css` 5, `layout` 4, `paint` 2, `compositor` 3, `net.http` 5, `net.ws` 3, `requestserver` 3, `requests` 2, `security` 4, `storage` 4, `js` 6, `web` 2, `imagedecoder` 1, `webcontent` 3, `shell` 2.

## 7. Security and process boundaries (target)

- **Site isolation:** different sites' documents live in different WebContent processes; documents that can script each other synchronously share one agent/process; opaque-origin documents go with their creator; local-file and WebUI documents get their own processes. `shell`/Hub decides hosting (`CanonicalNavigable::process_to_host` in Ladybird).
- **Hub-owned shared state:** cookies, localStorage/sessionStorage, IndexedDB, blob URLs, permissions, fonts. Renderers ask Hub over IPC; RequestServer asks Hub for cookies per request and reports `Set-Cookie` back.
- **RequestServer:** one per browsing session and top-level site (plus one without a site); confines cache to that site's directory; rejects requests a renderer is not bound to make.
- **ImageDecoder:** lockdown helper that only receives encoded bytes and returns shared-memory bitmaps; shared per site/session, private browsing kept apart.
- **Sandbox:** every helper except UI and Hub is sandboxed — Linux seccomp+Landlock, macOS Seatbelt, Windows restricted tokens + job objects + mitigations. `sandbox.Policy` captures each helper's allowed paths, network and system services; `prepare_launch` gives the platform plan.
- **Web security (`security`):** same-origin checks use URL origins (opaque `null` never same-origin); CORS allows same-origin, `*`, or exact origin echo; CSP parses directives and falls back to `default-src`; mixed content flags `https` pages loading `http`; permissions default to `Prompt`.

## 8. Testing and verification contract

- From the repo root: `blood check`, `blood test`, `blood build redfox.main -o out/redfox.exe`, `blood lint`. All must pass; `blood lint` currently emits only advisory suggestions.
- Tests are inline in `libs/<seam>/lib_tests.blood` (`namespace <pkg>`), run with `blood test [-k SUB]`. No test touches the network. `requestserver`/`requests`/`webcontent`/`shell` tests wrap the body in `provide { std.sys.Host } { ... }` and only use `data:`, `about:` or `bmp` encode/decode paths.
- Standard vectors live in tests: SHA-256 NIST vectors (`abc`, empty, 56-byte message), HMAC-SHA256 RFC 4231 case 2, CRC-32/Adler-32 check values, URL parse/resolve cases, cookie parsing, CSP/CORS cases, JS evaluation cases.
- CLI smoke checks are recorded in `redfox-swarm/handoffs/redfox-spine/commands.md`.
- Wave-2 seams add tests for every new behaviour and keep all existing tests passing; the finish gate is the four commands above plus a successful `redfox render tests\pages\hello.html -o out\hello.bmp`.

## 9. Milestone ladder (summary from the architecture map)

- **M0 — Window + URL bar:** native `redfox` window on `pkg/ui` via `shell`, toolbar back/forward/reload/URL bar, one tab, blank/error page; URL validated by `url.parse`.
- **M1 — HTTP + HTML + text:** real DNS/TCP/TLS 1.3 + HTTP/1.1 with chunked/gzip/redirects; charset sniff → `textcodec` → `html` → `dom`; `web` renders title + wrapped body text. *Skeleton already covers this end to end except native TLS/HTTP (curl shim) and full HTML5 tree construction.*
- **M2 — CSS + layout + paint:** UA stylesheet, `<style>`/`<link>`/inline styles, selectors/cascade, block/inline/flex/grid/table/positioned, line boxes + shaping, stacking contexts/display list, rasterized window surface, PNG/JPEG/GIF/BMP image decode. *Skeleton covers basic block/inline CSS + layout + paint + BMP.*
- **M3 — JS:** full ECMAScript engine (parser → bytecode → interpreter → built-ins → GC), DOM host objects (`window`, `document`, `getElementById`, `querySelector`, `createElement`, `appendChild`, `textContent`, events, timers, `console.log`), inline + external scripts, script errors non-fatal. *Skeleton has a tree-walk subset and inline scripts.*
- **M4 — Real pages:** full Fetch (CORS, referrer, mixed content, SRI, cache), security policies, cookies/localStorage, forms/links, layout flex/grid/table/positioned, real font fallback/WOFF, WebP/ICO, WebDriver subset for scripted checks.
- **M5 — Chrome + storage:** multi-tab shell, omnibox, history/bookmarks/downloads/settings/about pages, session restore, find-in-page, zoom, disk profile storage, persistent cache/cookies, multi-process split over `ipc` with `sandbox`.
- **M6 — Media + a11y + extensions (+ DevTools/WebDriver/Wasm):** audio/video pipeline, accessibility tree + platform bridge, WebExtensions subset, WebDriver BiDi, wasm.

## 10. Known gaps, risks and Wave-2 priorities

**Engine gaps (largest first):** JS engine (objects/arrays/prototypes/closures/exceptions/promises/GC/bytecode VM + DOM bindings) → HTML5 tree construction + CSS (at-rules, inline styles, flex/grid, real cascade) → layout (flex/grid/table/positioned, real line breaking) → gfx (paths, AA, real fonts/shaping, PNG/JPEG) → native HTTP/1.1 + TLS 1.3 + DEFLATE/gzip.

**Skeleton shortcuts to replace:**

- `requestserver.serve_network` shells out to `curl` for `http(s)` and relies on `std.sys.Process`; Wave 2 replaces it with `net.http` over TCP via `std.sys.Net`/`std.sys.Dns` and `tls` (or wraps `pkg/http` + `pkg/tls`). Binary response bodies may be lossy through `Output.stdout` text capture — the native transport fixes this.
- `gfx`'s 5×7 font folds lowercase to uppercase and has no shaping; `layout` uses its metrics.
- `css` ignores `@media`/`@import`, inline `style=""`, percentages/em/rem units, `max-width`, `margin: auto`.
- `js` is a tree-walk interpreter with no objects/arrays/closures/exceptions; `web` runs inline scripts only and has no DOM bindings yet.
- `crypto.tls`, `regex`, `wasm`, `compress.inflate`, `image` codecs beyond BMP are contract stubs with honest `Unsupported` failures.
- `shell` is a headless model; the native window is the next `shell` milestone (Blood `pkg/ui` is verified on this device).

**Concurrency note:** Wave 2 runs one thread per seam; disjoint packages mean no merge conflicts. Only `core` is shared, and its contracts are frozen for additions only. `web`/`webcontent`/`shell` integration threads come after engine seams land their M1/M2/M3 milestones.

## 11. Wave-2 seam ownership checklist

1. Read `libs/<seam>/lib.blood`, `lib_tests.blood`, this spec's row, the architecture map's seam card (§4) and standards list (§5), and `blood-capabilities.md` §11–12.
2. Implement the next slice inside your package only; keep public API compatible; add doc comments (`///`) on new public items.
3. Add tests with standard vectors; run `blood check`, `blood test`, `blood build redfox.main -o out/redfox.exe`, `blood lint`.
4. Smoke the CLI (`render`, `fetch`, `eval`, `dump`) if your seam is on that path.
5. Write `redfox-swarm/reports/<thread-code>.md` (Outcome, Files, Verified commands, Needs, Lesson) and leave any handoff under `redfox-swarm/handoffs/<name>/`. Do not push unless your brief says so.

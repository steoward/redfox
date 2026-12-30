# AGENTS.md — working in the Redfox repo

Redfox is Ladybird rewritten from scratch in the Blood language (Blood 0.0.25 on this device). This file is for every agent/thread that edits a seam package.

## Ground rules

- **One seam = one package.** Edit only the package(s) your brief names. Never edit another seam's package. Shared contracts live in `libs/core`; cross-seam types belong there or in the upstream seam, never duplicated.
- **Keep the workspace green.** After every edit run, from the repo root:
  ```
  blood check
  blood test
  blood build redfox.main -o out/redfox.exe
  blood lint
  ```
  All four must pass before you report. Report the exact commands and their last lines.
- **Tests live in `libs/<seam>/lib_tests.blood`** (namespace = package namespace). No test may require network access. Use `provide { std.sys.Host } { ... }` for tests that touch `std.sys.Fs`/`std.sys.Process` through `requestserver`/`webcontent`/`shell`; use `provide { std.sys.MemFs }` or `std.r#test.TempDir` when a test writes files.
- **Do not break public contracts** other seams call. Add new functions/types; keep existing names and signatures compatible. If a contract genuinely must change, update every caller in the same workspace (your package only if the caller is yours) and record the change in your report and handoff so the spine can reconcile the spec.
- **Scratch files** go under `C:\Users\MOBPC\.capy\work\<thread>\`, never in the repo. Build outputs go to `out/` (git-ignored).
- **Push policy:** push only if your brief explicitly says so. Local bare mirror: `C:\Users\MOBPC\redfox.git`. Public repo: `steoward/redfox`.

## Repo map

- `workspace.blood` — `members: ["libs/**", "apps/*"]`.
- `libs/<seam>/package.blood` — package name is the namespace (`net.http` lives in `libs/net/http`, namespace `net.http`). Workspace deps are `Dep { name: "<pkg>" }`.
- `libs/core` — shared contracts: `core.version()`, `core.Role`, `core.Error`, `core.Point`, `core.Size`, `core.Rect`, `core.Color`, `core.Timer`, `core.Scheduler`.
- `apps/redfox/main.blood` — `redfox` CLI (`version`, `doctor`, `render`, `fetch`, `eval`, `dump`). It is the single-process dev host; keep it thin.
- `docs/architecture.md` — seam table, contracts, process roles, milestones, skeleton gaps. Read it before starting a seam.
- `tests/pages/hello.html`, `tests/scripts/hello.js` — end-to-end fixtures.

## Dependency direction

`core` is at the bottom. Never make `core` depend on anything. Keep these directions (they are enforced by `package.blood` deps):

- `url` → core, unicode
- `textcodec` → core, unicode
- `crypto`, `compress`, `regex`, `wasm`, `xml`, `ipc`, `sandbox`, `storage`, `security` → core (+ unicode/url where declared)
- `tls` → core, crypto, unicode
- `net.http` → core, url, unicode
- `net.ws` → core, crypto
- `gfx` → core, unicode
- `image` → core, gfx, compress
- `imagedecoder` → core, image, gfx
- `dom` → core
- `html` → core, dom, unicode
- `css` → core, dom, unicode
- `layout` → core, dom, css, gfx, unicode
- `paint` → core, layout, gfx
- `compositor` → core, gfx, paint
- `js` → core, unicode (add `regex` when RegExp lands)
- `web` → core, dom, html, css, layout, paint, js, gfx
- `requestserver` → core, net.http, url, storage, textcodec, unicode
- `requests` → core, net.http, url, requestserver
- `webcontent` → core, web, requests, requestserver, storage, imagedecoder, compositor, gfx, textcodec, dom, net.http
- `shell` → core, webcontent, web, gfx, compositor, dom, storage
- `apps/redfox` → core, shell, dom, gfx, js, layout, net.http, paint, requestserver, sandbox, web, webcontent

## Blood 0.0.25 idioms that bite

Verified on this device (full detail in `C:\Users\MOBPC\redfox-swarm\specs\blood-capabilities.md`):

- `let x = ...` is mutable; `let mut x` is a **parse error**. `mut` only on parameters and at call sites (`f(mut x)`).
- No imports. Files declare `namespace pkg.name`; reference other packages by full path (`dom.Document`, `net.http.Response`). `@prelude` names (`Vec`, `Map`, `Set`, `Option`, `Result`, `Ordering`, `NotFound`) resolve bare.
- Method declarations are `pub fn Type.method(receiver, ...)`; a `mut` receiver is supplied automatically by dot calls (`doc.append_child(...)`), but free function calls need `mut` at the call site.
- `str` is owned UTF-8 text; `view str` is a borrow. A slice `s[a..b]` without an expected `view str` already has type `str` — use `.clone()` to duplicate it. Only a real `view str` binding uses `.to_owned()`. Assigning a view to an owned field is a type error.
- `@derive(Copy)` only on types whose fields all copy (integers, bools, enums, `core.Color`/`Rect`). Any struct/enum holding `str` or `Vec` must not derive `Copy` (but `Eq`/`Show`/`Clone` are structural and fine).
- `try { f()? }` without `catch` wraps **exactly one** failure type into `Result<T, E>`. Functions failing with two types (`std.sys.Fs.read_text` → `IoError, Malformed`; `std.sys.Process.run` → `IoError, Nonzero`) need an explicit `catch` with every arm, or `?? fallback`.
- `catch` arms must be exhaustive: name each variant (`Error.Unsupported { .. } => ...`), or end with `_ => ...`.
- `??` binds looser than `==`: write `(opt ?? default) == value`.
- Signature order: `-> R needs { ... } fails { ... }` (`needs` before `fails`).
- `const` only at top level, never inside a function. `let` needs an initializer.
- `for x in move vec` needs an owned vec; for a field of a `mut` parameter use `let old = std.mem.take(mut v.field)` first. Iterating a borrowed `Vec` borrows each item.
- Moving a read parameter into a returned value/container is rejected: use `.clone()`, or declare the parameter `move`.
- `@overflow(wrap)` on a function wraps integer `+ - *` and masks shift counts (used by `crypto.sha256` and `compress.crc32`).
- `std.os.args()` returns the user arguments (no program name). `main` can declare `needs { std.sys.Stdio, std.sys.Fs, std.sys.Env, std.sys.Process }`; tests are roots and use `provide { std.sys.Host }`.
- `std.sys.Stdio.write_out(s)` fails `std.sys.IoError`; in CLI helpers write `std.sys.Stdio.write_out(s) ?? ()`.
- Don't add external Blood packages without the spine's approval: `blood pkg add` asks for authority flags and pins the release tag; the skeleton intentionally has zero external dependencies. Seam owners may wrap verified Blood packages behind their own contract when their brief allows it.

## Definition of done for a seam task

1. Implementation in `libs/<seam>/` with doc comments on public contracts.
2. Tests in `libs/<seam>/lib_tests.blood` covering the new behaviour (including edge cases / standard vectors where applicable).
3. `blood check`, `blood test`, `blood build redfox.main -o out/redfox.exe`, `blood lint` all green.
4. CLI smoke: `.\out\redfox.exe render tests\pages\hello.html -o out\hello.bmp` still succeeds (and any new feature is visible through `redfox render/fetch/eval/dump` if your seam is on that path).
5. Report at `C:\Users\MOBPC\redfox-swarm\reports\<your-thread-code>.md` with outcome, files, verified commands, needs, lesson.

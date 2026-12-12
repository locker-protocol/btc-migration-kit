# The custodian's window

The custodian mode of the kit ([docs/CUSTODY.md](../docs/CUSTODY.md)) step by step in a desktop
window (lot M4d): policy, plan, signers, finalize, after, export, audit log. Every step is a call of
the kit's local API ([docs/API.md](../docs/API.md)), answered in the window's own process; the
window holds no key and connects nowhere.

## Layout

* `ui/`: the page. Plain HTML, CSS and a JavaScript module, no framework and nothing loaded from
  another origin: the Inter font, the Lucide icons (`icons.js`) and the QR code generator
  (`vendor/qrcode-generator-2.0.4.mjs`, MIT, SHA-256 `ea91d711...`) are carried here with their
  licences. Its CSP allows its own files and the window's commands only, and no style attribute.
* `src-tauri/`: the native side (Tauri 2), a Cargo workspace of its own: Tauri brings an async
  runtime and a web view that the kit's workspace refuses. The kit's crates come in by path,
  unchanged, at the versions of the kit's lock. Three commands: `rpc` (a call of the API, with the
  audit log chosen), `choose_log` (open an audit log or start one), `save_text` (save what the kit
  wrote, where the custodian says).
* `dev/`: the page in a browser, for development and for its proofs. `serve.mjs` serves `ui/` on
  a loopback address and passes its calls to a `bmk-api` it starts (with a cookie and an audit
  log); `demo.mjs` writes a custodian's files from the migration vectors, with test keys.

## Run

```
cd desktop/src-tauri
cargo run
```

On Linux, the WebKitGTK and GTK development packages are needed first (on Debian and Ubuntu:
`libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev`).

In a browser, on the real kit, with the demo's files:

```
cargo build -p bmk-api -p bmk-custody
node desktop/dev/demo.mjs --custody target/debug/bmk-custody --out /tmp/demo
node desktop/dev/serve.mjs --api target/debug/bmk-api --log /tmp/demo/audit.log
```

The demo's keys are test keys (32 times 0x11, 0x22 and 0x33): never send coins to its descriptors.

## Proofs

* `node --test desktop/dev/window.test.mjs`: the development server and the page's helpers against
  the real `bmk-api` (five classes);
* `cd desktop/src-tauri && cargo test`: the native side on Tauri's mock runtime, the page's calls
  as the window sends them, with and without an audit log, and the window's configuration held to
  its page (five classes);
* `CHROME_BIN=... node desktop/dev/smoke.mjs`: a person's walk through the seven steps in a
  headless Chrome, refusals included (twenty checks in five classes; `SMOKE_SHOTS=dir` saves a
  picture of each state). Not part of `scripts/ci.sh`: it needs a browser.

`scripts/ci.sh desktop` runs the first two.

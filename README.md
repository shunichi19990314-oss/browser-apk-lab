# Browser APK Lab 📦

Inspect an APK **entirely in your browser** — no server, no upload, zero dependencies.

**Live demo:** https://shunichi19990314-oss.github.io/browser-apk-lab/

![CI](https://github.com/shunichi19990314-oss/browser-apk-lab/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

## What's new (技術的な新規性)

Running APKs in a browser starts with *understanding* them — and until now that
meant installing `apktool`, `aapt2` or a decompiler. This lab does the whole
front door in the browser, with **hand-written parsers** (no libraries, no
WASM blob, no server round-trip):

- **ZIP reader/writer** — parses the APK container, lists entries, extracts
  stored and deflated files via `DecompressionStream`.
- **Binary AndroidManifest.xml (AXML) decoder** — reads the string pool,
  typed values and element tree, and extracts package, version, SDK levels,
  permissions and activities. It can also *build* a valid binary manifest —
  the demo APK is generated in your browser by the same code the tests cover.
- **DEX inspector** — parses the DEX header, string/type/proto/method tables
  and class definitions, and resolves real method signatures
  (`Lcom/example/helloapk/MainActivity;->main([Ljava/lang/String;)V`).
  The sample DEX is built by the app itself with a real Adler-32 checksum
  and SHA-1 signature (a tiny synchronous SHA-1 is included so the same code
  runs in browsers and in Node tests).
- **Dalvik bytecode disassembler** — decodes ~50 common opcodes
  (`const/4`, `invoke-static`, `if-eqz`, `goto`, …) with register and
  method-reference resolution.
- **One-click NekoDroid fixture** — loads
  [`hello.apk`](https://github.com/nishal21/NekoDroid/blob/main/testdata/hello.apk)
  straight from the [NekoDroid](https://github.com/nishal21/NekoDroid) repo,
  the WASM ARM + Dalvik HLE emulator this project builds toward. The lab
  understands NekoDroid's plain-text manifest format as well as real binary
  AXML, so the fixture's `main` disassembles to
  `const-string v0, "Hello from NekoDroid"; invoke-static {v0}, Hle.println`.
  If the fetch fails (offline / CORS), the lab falls back to its generated
  sample APK, so the demo is never a blank page.

## Usage

1. Open the [live demo](https://shunichi19990314-oss.github.io/browser-apk-lab/).
2. Drop an `.apk` file, pick one, or press **Load generated sample APK** /
   **Load NekoDroid hello.apk**.
3. Switch tabs: **Overview** (package, SDK, permissions, activities),
   **Files** (ZIP entries), **Manifest** (decoded AXML tree), **DEX**
   (header, strings, methods), **Dalvik** (disassembly).

The UI is in English, with a 日本語 toggle in the header.

## Development

```sh
npm test            # node:test — 16 tests, no dependencies
# open index.html directly, or serve it:
npx serve .
```

## Project layout

```
index.html          UI shell
styles.css          dark theme
app.js              UI + i18n (EN/JA) + NekoDroid fixture loading
apk.js              ZIP, AXML, DEX, Dalvik disassembler, sample APK builder
tests/              node:test suites (checksums, ZIP, AXML, DEX, disassembler)
```

## Limits

Arbitrary Play Store APKs may use features this inspector does not decode yet:
multidex (`classes2.dex` is listed but only the first DEX is shown in detail),
resource tables (`resources.arsc`), native `.so` libraries, and obfuscated
names. The sample DEX is synthetic — it is structurally valid, but it is a
fixture for the inspector, not a runnable app.

## 日本語での説明

APKをブラウザだけで解析するツールです。APK（ZIP）の展開、バイナリ形式の
AndroidManifest.xml のデコード、DEXヘッダー・文字列・メソッド一覧の表示、
Dalvikバイトコードの逆アセンブルまで、すべて手書きパーサでブラウザ内で
行います。サーバへのアップロードは一切ありません。APKをブラウザで「動かす」
ための第一歩として、WASM製Androidエミュレータ
[NekoDroid](https://github.com/nishal21/NekoDroid) の `hello.apk` を直接
読み込むボタンも備えています。

## License

MIT — see [LICENSE](LICENSE).

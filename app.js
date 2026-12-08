// Browser APK Lab — UI. All parsing happens in apk.js, locally.
import {
  readZip, extractZipEntry, parseAxml, extractManifest, parseTextManifest,
  parseDexHeader, parseDexStrings, parseDexMethods, parseDexClasses,
  readCodeItem, disassemble, buildSampleApk,
} from './apk.js';

const NEKO_HELLO_APK = 'https://raw.githubusercontent.com/nishal21/NekoDroid/main/testdata/hello.apk';

const I18N = {
  en: {
    title: '📦 Browser APK Lab',
    subtitle: 'Inspect an APK entirely in your browser — ZIP, binary AndroidManifest.xml, DEX and Dalvik bytecode. No server, no upload.',
    dropTitle: 'Drop an .apk file here',
    dropHint: 'or pick a file — it is parsed locally and never uploaded.',
    pickFile: 'Choose .apk file',
    loadSample: 'Load generated sample APK',
    loadNeko: 'Load NekoDroid hello.apk',
    tabOverview: 'Overview', tabFiles: 'Files', tabManifest: 'Manifest', tabDex: 'DEX', tabDalvik: 'Dalvik',
    permissions: 'Permissions', activities: 'Activities',
    colName: 'Name', colMethod: 'Method', colSize: 'Size', colCompressed: 'Compressed',
    manifestHint: 'Decoded binary AndroidManifest.xml (AXML) tree.',
    dexHeader: 'DEX header', dexStrings: 'Strings', dexMethods: 'Methods',
    dalvikHint: 'Dalvik bytecode disassembly of the first method with code in the first class.',
    methodLabel: 'Method',
    aboutTitle: 'Why this exists',
    aboutBody: 'Running APKs in a browser starts with understanding them. This lab parses the APK container (ZIP), decodes the binary manifest (AXML), reads the DEX tables and disassembles Dalvik bytecode — all with hand-written parsers, zero dependencies, zero uploads. For actual execution, see NekoDroid, the WASM ARM + Dalvik HLE emulator this project builds toward: you can load its hello.apk fixture directly from the button above.',
    limits: 'Limits: arbitrary Play Store APKs may use features this inspector does not decode yet (multidex, resource tables, native .so files, obfuscated names). The sample APK is generated in your browser by the same code the tests cover.',
    footer: 'Browser APK Lab — MIT License. Your APK never leaves this tab.',
    loading: 'Loading…', parsing: 'Parsing…', done: 'Parsed',
    noDex: 'No classes.dex found in this APK.',
    noManifest: 'No AndroidManifest.xml found in this APK.',
    noCode: 'No method with code found in the first class.',
    noPerms: 'No permissions declared.',
    noActivities: 'No activities declared.',
    entries: (n, total) => `${n} entries, ${total} total`,
    fetchFailed: 'Could not fetch the NekoDroid hello.apk (network or CORS). Try the generated sample APK instead.',
    noMethods: 'No methods found.',
    langBtn: '日本語',
  },
  ja: {
    title: '📦 Browser APK Lab',
    subtitle: 'APKをブラウザだけで調べる — ZIP、バイナリAndroidManifest.xml、DEX、Dalvikバイトコード。サーバ不要・アップロードなし。',
    dropTitle: 'ここに .apk ファイルをドロップ',
    dropHint: 'またはファイルを選択 — ローカルで解析され、アップロードされません。',
    pickFile: '.apk ファイルを選択',
    loadSample: '生成サンプルAPKを読み込む',
    loadNeko: 'NekoDroid hello.apk を読み込む',
    tabOverview: '概要', tabFiles: 'ファイル', tabManifest: 'マニフェスト', tabDex: 'DEX', tabDalvik: 'Dalvik',
    permissions: 'パーミッション', activities: 'アクティビティ',
    colName: '名前', colMethod: '方式', colSize: 'サイズ', colCompressed: '圧縮後',
    manifestHint: 'デコード済みバイナリ AndroidManifest.xml（AXML）ツリー。',
    dexHeader: 'DEXヘッダー', dexStrings: '文字列', dexMethods: 'メソッド',
    dalvikHint: '最初のクラスの、コードを持つ最初のメソッドのDalvikバイトコード逆アセンブル。',
    methodLabel: 'メソッド',
    aboutTitle: 'なぜこれを作ったか',
    aboutBody: 'ブラウザでAPKを動かす第一歩は、APKを理解することです。このラボはAPKコンテナ（ZIP）の解析、バイナリマニフェスト（AXML）のデコード、DEXテーブルの読み取り、Dalvikバイトコードの逆アセンブルを、すべて自作パーサ・依存ゼロ・アップロードゼロで行います。実際の実行には、このプロジェクトが目指す先である WASM ARM + Dalvik HLE エミュレータ NekoDroid をご覧ください。上のボタンから hello.apk を直接読み込めます。',
    limits: '制限：任意のPlayストアAPKには未対応の要素がある場合があります（multidex、リソーステーブル、ネイティブ .so、難読化された名前など）。サンプルAPKはテストと同じコードでブラウザ内で生成されます。',
    footer: 'Browser APK Lab — MITライセンス。APKがこのタブから出ることはありません。',
    loading: '読み込み中…', parsing: '解析中…', done: '解析完了',
    noDex: 'このAPKに classes.dex が見つかりません。',
    noManifest: 'このAPKに AndroidManifest.xml が見つかりません。',
    noCode: '最初のクラスにコードを持つメソッドが見つかりません。',
    noPerms: '宣言されたパーミッションはありません。',
    noActivities: '宣言されたアクティビティはありません。',
    entries: (n, total) => `${n}件のエントリ、合計 ${total}`,
    fetchFailed: 'NekoDroid hello.apk を取得できませんでした（ネットワークまたはCORS）。生成サンプルAPKをお試しください。',
    noMethods: 'メソッドが見つかりません。',
    langBtn: 'English',
  },
};

let lang = (navigator.language || 'en').startsWith('ja') ? 'ja' : 'en';
const t = (key, ...args) => {
  const v = I18N[lang][key];
  return typeof v === 'function' ? v(...args) : v;
};

const $ = (id) => document.getElementById(id);
const statusEl = $('status');
let currentDex = null; // { bytes, header, methods, classes }

function setStatus(msg, kind = '') {
  statusEl.textContent = msg;
  statusEl.className = `status ${kind}`;
}

function applyI18n() {
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const key = el.dataset.i18n;
    if (I18N[lang][key] && typeof I18N[lang][key] === 'string') el.textContent = I18N[lang][key];
  });
  $('langToggle').textContent = I18N[lang].langBtn;
  document.documentElement.lang = lang;
}

function kv(container, pairs) {
  container.innerHTML = pairs.map(([k, v]) => `<div><dt>${k}</dt><dd>${v ?? '—'}</dd></div>`).join('');
}

function treeText(node, depth = 0) {
  const attrs = Object.entries(node.attrs || {})
    .map(([k, v]) => `${k}="${v}"`).join(' ');
  const pad = '  '.repeat(depth);
  let s = `${pad}<${node.name}${attrs ? ' ' + attrs : ''}>`;
  if (!node.children?.length) return s;
  return s + '\n' + node.children.map((c) => treeText(c, depth + 1)).join('\n');
}

async function analyzeApk(bytes, sourceName) {
  setStatus(`${t('parsing')} ${sourceName}…`);
  const { entries } = readZip(bytes);
  const total = entries.reduce((s, e) => s + e.size, 0);
  $('fileSummary').textContent = t('entries', entries.length, fmtBytes(total));
  $('fileTable').innerHTML = entries.map((e) => `<tr><td>${escapeHtml(e.name)}</td><td>${e.method === 0 ? 'stored' : e.method === 8 ? 'deflate' : e.method}</td><td>${fmtBytes(e.size)}</td><td>${fmtBytes(e.compressedSize)}</td><td>0x${e.crc.toString(16).padStart(8, '0')}</td></tr>`).join('');

  // Manifest — binary AXML first, NekoDroid text manifest as fallback.
  const manifestEntry = entries.find((e) => e.name === 'AndroidManifest.xml');
  if (manifestEntry) {
    const mBytes = await extractZipEntry(bytes, manifestEntry);
    let tree = null;
    let m = null;
    try {
      tree = parseAxml(mBytes);
      m = extractManifest(tree);
    } catch (axmlErr) {
      try {
        m = parseTextManifest(mBytes);
      } catch {
        throw new Error(`AndroidManifest.xml is neither binary AXML nor a NekoDroid text manifest: ${axmlErr.message}`);
      }
    }
    kv($('overviewGrid'), [
      ['Package', escapeHtml(m.package)],
      ['Version', `${escapeHtml(m.versionName ?? '')} (${m.versionCode ?? '?'})`],
      ['Min SDK', m.minSdkVersion], ['Target SDK', m.targetSdkVersion],
      ['App label', escapeHtml(m.applicationLabel)],
      ['Permissions', m.permissions.length], ['Activities', m.activities.length],
    ]);
    $('permList').innerHTML = m.permissions.length
      ? m.permissions.map((p) => `<li>${escapeHtml(p)}</li>`).join('')
      : `<li>${t('noPerms')}</li>`;
    $('activityList').innerHTML = m.activities.length
      ? m.activities.map((a) => {
          const filters = a.intentFilters.map((f) =>
            [...f.actions, ...f.categories].map(escapeHtml).join(', ')).join(' | ');
          return `<div>${escapeHtml(a.name)}${a.exported === true ? ' (exported)' : ''}${filters ? ` — ${filters}` : ''}</div>`;
        }).join('')
      : `<p class="muted">${t('noActivities')}</p>`;
    $('manifestTree').textContent = tree ? treeText(tree) : (m.rawText ?? t('noManifest'));
  } else {
    $('overviewGrid').innerHTML = '';
    $('permList').innerHTML = `<li>${t('noManifest')}</li>`;
    $('activityList').innerHTML = `<p class="muted">${t('noManifest')}</p>`;
    $('manifestTree').textContent = t('noManifest');
  }

  // DEX
  const dexEntry = entries.find((e) => e.name === 'classes.dex')
    || entries.find((e) => e.name.endsWith('.dex'));
  if (dexEntry) {
    const dexBytes = await extractZipEntry(bytes, dexEntry);
    const header = parseDexHeader(dexBytes);
    const methods = parseDexMethods(dexBytes, header);
    const classes = parseDexClasses(dexBytes, header);
    const strings = parseDexStrings(dexBytes, header, 100);
    currentDex = { bytes: dexBytes, header, methods, classes };
    kv($('dexGrid'), [
      ['Version', `dex ${header.version}`], ['Checksum', header.checksum],
      ['File size', fmtBytes(header.fileSize)],
      ['Strings', header.stringIdsSize], ['Types', header.typeIdsSize],
      ['Protos', header.protoIdsSize], ['Fields', header.fieldIdsSize],
      ['Methods', header.methodIdsSize], ['Classes', header.classDefsSize],
    ]);
    $('dexStrings').innerHTML = strings.map((s) => `<li>${escapeHtml(s)}</li>`).join('');
    $('dexMethods').innerHTML = methods.length
      ? methods.map((m) => `<li>${escapeHtml(m.signature)}</li>`).join('')
      : `<li>${t('noMethods')}</li>`;
    fillMethodSelect();
  } else {
    currentDex = null;
    $('dexGrid').innerHTML = '';
    $('dexStrings').innerHTML = `<li>${t('noDex')}</li>`;
    $('dexMethods').innerHTML = `<li>${t('noDex')}</li>`;
    $('methodSelect').innerHTML = '';
    $('disasm').textContent = t('noDex');
  }

  $('results').classList.remove('hidden');
  setStatus(`${t('done')}: ${sourceName}`, 'ok');
}

function fillMethodSelect() {
  const select = $('methodSelect');
  const options = [];
  currentDex.classes.forEach((cls) => {
    cls.methods.forEach((m) => {
      const method = currentDex.methods[m.methodIdx];
      if (method && m.codeOff) {
        options.push({ label: method.signature, cls: cls.class, codeOff: m.codeOff, methodIdx: m.methodIdx });
      }
    });
  });
  if (!options.length) {
    select.innerHTML = '';
    $('disasm').textContent = t('noCode');
    return;
  }
  select.innerHTML = options.map((o, i) => `<option value="${i}">${escapeHtml(o.label)}</option>`).join('');
  select.onchange = () => showDisasm(options[Number(select.value)]);
  showDisasm(options[0]);
}

function showDisasm(opt) {
  const code = readCodeItem(currentDex.bytes, opt.codeOff);
  if (!code) { $('disasm').textContent = t('noCode'); return; }
  const strings = parseDexStrings(currentDex.bytes, currentDex.header, currentDex.header.stringIdsSize);
  const lines = disassemble(code.insns, {
    method: (i) => currentDex.methods[i]?.signature ?? `method#${i}`,
    string: (i) => strings[i] ? `"${strings[i]}"` : `string#${i}`,
  });
  $('disasm').textContent =
    `; ${opt.label}\n; registers=${code.registers} ins=${code.insSize} outs=${code.outsSize}\n` +
    lines.map((l) => `${String(l.addr).padStart(4)}: ${l.text}`).join('\n');
}

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(2)} MiB`;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

async function loadSample() {
  try {
    const apk = buildSampleApk();
    await analyzeApk(apk, 'sample.apk (generated in-browser)');
  } catch (err) {
    setStatus(`Error: ${err.message}`, 'error');
  }
}

async function loadNeko() {
  setStatus(`${t('loading')} ${NEKO_HELLO_APK}…`);
  try {
    const res = await fetch(NEKO_HELLO_APK);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const buf = new Uint8Array(await res.arrayBuffer());
    await analyzeApk(buf, 'hello.apk (NekoDroid testdata)');
  } catch (err) {
    setStatus(t('fetchFailed'), 'error');
  }
}

async function loadFile(file) {
  try {
    const buf = new Uint8Array(await file.arrayBuffer());
    await analyzeApk(buf, file.name);
  } catch (err) {
    setStatus(`Error: ${err.message}`, 'error');
  }
}

// Tabs
document.querySelectorAll('.tab').forEach((tab) => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((x) => x.classList.toggle('active', x === tab));
    document.querySelectorAll('.panel').forEach((p) => p.classList.add('hidden'));
    $(`tab-${tab.dataset.tab}`).classList.remove('hidden');
  });
});

$('langToggle').addEventListener('click', () => {
  lang = lang === 'en' ? 'ja' : 'en';
  applyI18n();
});
$('pickBtn').addEventListener('click', () => $('fileInput').click());
$('sampleBtn').addEventListener('click', loadSample);
$('nekoBtn').addEventListener('click', loadNeko);
$('fileInput').addEventListener('change', (e) => {
  if (e.target.files[0]) loadFile(e.target.files[0]);
  e.target.value = '';
});
const dz = $('dropZone');
dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('drag'); });
dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
dz.addEventListener('drop', (e) => {
  e.preventDefault();
  dz.classList.remove('drag');
  if (e.dataTransfer.files[0]) loadFile(e.dataTransfer.files[0]);
});
dz.addEventListener('click', (e) => {
  if (e.target.closest('button') || e.target.closest('input')) return;
  $('fileInput').click();
});
dz.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('fileInput').click(); }
});

applyI18n();
// Load the generated sample on start so the demo is never a blank page.
loadSample();

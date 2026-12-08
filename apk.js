// browser-apk-lab — apk.js
// Pure client-side APK analysis: ZIP reader, binary AndroidManifest.xml
// (AXML) parser, DEX header parser and a Dalvik bytecode disassembler.
// Zero dependencies. Works in the browser and in Node (tests).
// No file ever leaves the device: everything is parsed locally.

'use strict';

// ---------------------------------------------------------------------------
// Checksums
// ---------------------------------------------------------------------------

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function adler32(bytes, start = 0) {
  let a = 1;
  let b = 0;
  for (let i = start; i < bytes.length; i++) {
    a = (a + bytes[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

// Small synchronous SHA-1 (needed to build a valid DEX signature without
// async crypto.subtle, so the same code runs in browsers and in Node tests).
export function sha1(bytes) {
  const ml = bytes.length * 8;
  const withPad = (((bytes.length + 9 + 63) >> 6) << 6);
  const buf = new Uint8Array(withPad);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(withPad - 4, ml >>> 0);
  dv.setUint32(withPad - 8, Math.floor(ml / 0x100000000));
  let h0 = 0x67452301; let h1 = 0xefcdab89; let h2 = 0x98badcfe;
  let h3 = 0x10325476; let h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);
  const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
  for (let off = 0; off < withPad; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 80; i++) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    let a = h0; let b = h1; let c = h2; let d = h3; let e = h4;
    for (let i = 0; i < 80; i++) {
      let f; let k;
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const t = (rotl(a, 5) + f + e + k + w[i]) >>> 0;
      e = d; d = c; c = rotl(b, 30); b = a; a = t;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
  }
  const out = new Uint8Array(20);
  const od = new DataView(out.buffer);
  od.setUint32(0, h0); od.setUint32(4, h1); od.setUint32(8, h2);
  od.setUint32(12, h3); od.setUint32(16, h4);
  return out;
}

// ---------------------------------------------------------------------------
// Small binary helpers
// ---------------------------------------------------------------------------

export function uleb128Encode(value) {
  const out = [];
  do {
    let b = value & 0x7f;
    value >>>= 7;
    if (value) b |= 0x80;
    out.push(b);
  } while (value);
  return Uint8Array.from(out);
}

export function uleb128Decode(bytes, offset) {
  let result = 0;
  let shift = 0;
  let i = offset;
  for (;;) {
    const b = bytes[i++];
    result |= (b & 0x7f) << shift;
    if (!(b & 0x80)) break;
    shift += 7;
  }
  return { value: result >>> 0, next: i };
}

function utf16Bytes(str) {
  const out = new Uint8Array(str.length * 2);
  for (let i = 0; i < str.length; i++) {
    out[i * 2] = str.charCodeAt(i) & 0xff;
    out[i * 2 + 1] = (str.charCodeAt(i) >> 8) & 0xff;
  }
  return out;
}

// ---------------------------------------------------------------------------
// ZIP (APK container): reader + minimal stored-entry writer
// ---------------------------------------------------------------------------

export function readZip(bytes) {
  if (bytes.length < 22) throw new Error('File too small to be a ZIP/APK');
  // Find End Of Central Directory (scan last 64 KiB + 22 bytes).
  let eocd = -1;
  const scanStart = Math.max(0, bytes.length - 65557);
  for (let i = bytes.length - 22; i >= scanStart; i--) {
    if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x05 && bytes[i + 3] === 0x06) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error('Not a ZIP file (no End of Central Directory record)');
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const totalEntries = dv.getUint16(eocd + 10, true);
  const cdOffset = dv.getUint32(eocd + 16, true);
  const commentLen = dv.getUint16(eocd + 20, true);
  const entries = [];
  let p = cdOffset;
  for (let n = 0; n < totalEntries; n++) {
    if (dv.getUint32(p, true) !== 0x02014b50) throw new Error(`Bad central directory entry at ${p}`);
    const method = dv.getUint16(p + 10, true);
    const crc = dv.getUint32(p + 16, true);
    const compressedSize = dv.getUint32(p + 20, true);
    const size = dv.getUint32(p + 24, true);
    const nameLen = dv.getUint16(p + 28, true);
    const extraLen = dv.getUint16(p + 30, true);
    const commentLenEntry = dv.getUint16(p + 32, true);
    const localOffset = dv.getUint32(p + 42, true);
    const nameBytes = bytes.subarray(p + 46, p + 46 + nameLen);
    const name = new TextDecoder().decode(nameBytes);
    entries.push({ name, method, crc, compressedSize, size, localOffset });
    p += 46 + nameLen + extraLen + commentLenEntry;
  }
  return { entries, comment: new TextDecoder().decode(bytes.subarray(eocd + 22, eocd + 22 + commentLen)) };
}

export async function extractZipEntry(bytes, entry) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const p = entry.localOffset;
  if (dv.getUint32(p, true) !== 0x04034b50) throw new Error(`Bad local header for ${entry.name}`);
  const nameLen = dv.getUint16(p + 26, true);
  const extraLen = dv.getUint16(p + 28, true);
  const dataStart = p + 30 + nameLen + extraLen;
  const raw = bytes.subarray(dataStart, dataStart + entry.compressedSize);
  if (entry.method === 0) return raw.slice();
  if (entry.method === 8) {
    const stream = new Blob([raw]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
    const out = await new Response(stream).arrayBuffer();
    return new Uint8Array(out);
  }
  throw new Error(`Unsupported ZIP compression method ${entry.method} for ${entry.name}`);
}

export function buildZip(entries) {
  // entries: [{name, data: Uint8Array}] — stored (method 0), no compression.
  const enc = new TextEncoder();
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const nameBytes = enc.encode(name);
    const crc = crc32(data);
    const lh = new DataView(new ArrayBuffer(30));
    lh.setUint32(0, 0x04034b50, true);
    lh.setUint16(4, 20, true);
    lh.setUint16(8, 0, true);
    lh.setUint32(14, crc, true);
    lh.setUint32(18, data.length, true);
    lh.setUint32(22, data.length, true);
    lh.setUint16(26, nameBytes.length, true);
    localParts.push(new Uint8Array(lh.buffer), nameBytes, data);
    const ch = new DataView(new ArrayBuffer(46));
    ch.setUint32(0, 0x02014b50, true);
    ch.setUint16(4, 20, true);
    ch.setUint16(6, 20, true);
    ch.setUint16(10, 0, true);
    ch.setUint32(16, crc, true);
    ch.setUint32(20, data.length, true);
    ch.setUint32(24, data.length, true);
    ch.setUint16(28, nameBytes.length, true);
    ch.setUint32(42, offset, true);
    centralParts.push(new Uint8Array(ch.buffer), nameBytes);
    offset += 30 + nameBytes.length + data.length;
  }
  const cdSize = centralParts.reduce((s, p) => s + p.length, 0);
  const eocd = new DataView(new ArrayBuffer(22));
  eocd.setUint32(0, 0x06054b50, true);
  eocd.setUint16(8, entries.length, true);
  eocd.setUint16(10, entries.length, true);
  eocd.setUint32(12, cdSize, true);
  eocd.setUint32(16, offset, true);
  const parts = [...localParts, ...centralParts, new Uint8Array(eocd.buffer)];
  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const part of parts) { out.set(part, pos); pos += part.length; }
  return out;
}

// ---------------------------------------------------------------------------
// Binary AndroidManifest.xml (AXML)
// Chunk types: 0x0001 string pool, 0x0100 start namespace, 0x0102 start
// element, 0x0103 end element. All integers little-endian.
// ---------------------------------------------------------------------------

const TYPE_STRING = 0x03;
const TYPE_INT_DEC = 0x10;
const TYPE_INT_HEX = 0x11;
const TYPE_INT_BOOLEAN = 0x12;
const TYPE_REFERENCE = 0x01;

function chunkHeader(type, headerSize, size) {
  const h = new DataView(new ArrayBuffer(8));
  h.setUint16(0, type, true);
  h.setUint16(2, headerSize, true);
  h.setUint32(4, size, true);
  return new Uint8Array(h.buffer);
}

function concat(parts) {
  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) { out.set(p, pos); pos += p.length; }
  return out;
}

// Build a binary AXML document from a plain tree:
// { name, attrs: [{ name, value: string | {type:'int'|'hex'|'bool'|'ref', value} }], children: [...] }
export function buildAxml(tree) {
  const strings = [];
  const stringIndex = new Map();
  const intern = (s) => {
    if (!stringIndex.has(s)) { stringIndex.set(s, strings.length); strings.push(s); }
    return stringIndex.get(s);
  };
  const collect = (node) => {
    intern(node.name);
    for (const a of node.attrs || []) {
      intern(a.name);
      if (typeof a.value === 'string') intern(a.value);
    }
    for (const c of node.children || []) collect(c);
  };
  collect(tree);

  // String pool chunk (UTF-16, no styles).
  const stringData = [];
  const offsets = [];
  let dataLen = 0;
  for (const s of strings) {
    offsets.push(dataLen);
    const body = utf16Bytes(s);
    // u16 length + chars + u16 NUL, padded to a 4-byte boundary.
    const rawLen = 2 + body.length + 2;
    const padded = (rawLen + 3) & ~3;
    const buf = new Uint8Array(padded);
    const dv = new DataView(buf.buffer);
    dv.setUint16(0, s.length, true);
    buf.set(body, 2);
    stringData.push(buf);
    dataLen += padded;
  }
  const poolHeaderSize = 28;
  const poolSize = poolHeaderSize + strings.length * 4 + dataLen;
  const pool = new DataView(new ArrayBuffer(poolSize));
  pool.setUint16(0, 0x0001, true);
  pool.setUint16(2, poolHeaderSize, true);
  pool.setUint32(4, poolSize, true);
  pool.setUint32(8, strings.length, true);
  pool.setUint32(12, 0, true); // style count
  pool.setUint32(16, 0, true); // flags: UTF-16
  pool.setUint32(20, poolHeaderSize + strings.length * 4, true);
  pool.setUint32(24, 0, true); // styles start
  for (let i = 0; i < offsets.length; i++) pool.setUint32(28 + i * 4, offsets[i], true);
  let pos = poolHeaderSize + strings.length * 4;
  for (const buf of stringData) { new Uint8Array(pool.buffer).set(buf, pos); pos += buf.length; }

  // Element chunks.
  const chunks = [new Uint8Array(pool.buffer)];
  const emit = (node) => {
    const attrs = node.attrs || [];
    const attrStart = 20;
    const size = 16 + attrStart + attrs.length * 20;
    const se = new DataView(new ArrayBuffer(size));
    se.setUint16(0, 0x0102, true);
    se.setUint16(2, 16, true);
    se.setUint32(4, size, true);
    se.setUint32(8, 0, true); // line number
    se.setUint32(12, 0xffffffff, true); // comment
    se.setUint32(16, 0xffffffff, true); // namespace
    se.setUint32(20, intern(node.name), true);
    se.setUint16(24, attrStart, true);
    se.setUint16(26, 20, true); // attribute size
    se.setUint16(28, attrs.length, true);
    se.setUint16(30, 0, true); // id index
    se.setUint16(32, 0, true); // class index
    se.setUint16(34, 0, true); // style index
    attrs.forEach((a, i) => {
      const o = 36 + i * 20;
      se.setUint32(o, 0xffffffff, true); // attribute namespace
      se.setUint32(o + 4, intern(a.name), true);
      let rawValue = 0xffffffff;
      let dataType;
      let data;
      if (typeof a.value === 'string') {
        rawValue = intern(a.value);
        dataType = TYPE_STRING;
        data = rawValue;
      } else if (a.value.type === 'int') { dataType = TYPE_INT_DEC; data = a.value.value >>> 0; }
      else if (a.value.type === 'hex') { dataType = TYPE_INT_HEX; data = a.value.value >>> 0; }
      else if (a.value.type === 'bool') { dataType = TYPE_INT_BOOLEAN; data = a.value.value ? 1 : 0; }
      else if (a.value.type === 'ref') { dataType = TYPE_REFERENCE; data = a.value.value >>> 0; }
      else throw new Error(`Unknown attribute value type: ${JSON.stringify(a.value)}`);
      se.setUint32(o + 8, rawValue, true);
      se.setUint16(o + 12, 8, true); // typed value size
      se.setUint8(o + 14, 0);
      se.setUint8(o + 15, dataType);
      se.setUint32(o + 16, data, true);
    });
    chunks.push(new Uint8Array(se.buffer));
    for (const c of node.children || []) emit(c);
    const ee = new DataView(new ArrayBuffer(24));
    ee.setUint16(0, 0x0103, true);
    ee.setUint16(2, 16, true);
    ee.setUint32(4, 24, true);
    ee.setUint32(8, 0, true);
    ee.setUint32(12, 0xffffffff, true);
    ee.setUint32(16, 0xffffffff, true);
    ee.setUint32(20, intern(node.name), true);
    chunks.push(new Uint8Array(ee.buffer));
  };
  emit(tree);

  const body = concat(chunks);
  const file = new DataView(new ArrayBuffer(8 + body.length));
  file.setUint32(0, 0x00080003, true);
  file.setUint32(4, 8 + body.length, true);
  const out = new Uint8Array(file.buffer);
  out.set(body, 8);
  return out;
}

export function parseAxml(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (dv.getUint32(0, true) !== 0x00080003) throw new Error('Not a binary AndroidManifest.xml (bad magic)');
  let strings = [];
  const root = { name: null, attrs: {}, children: [] };
  const stack = [root];
  let p = 8;
  while (p + 8 <= bytes.length) {
    const type = dv.getUint16(p, true);
    const headerSize = dv.getUint16(p + 2, true);
    const size = dv.getUint32(p + 4, true);
    if (size < 8 || p + size > bytes.length) throw new Error(`Bad AXML chunk at offset ${p}`);
    if (type === 0x0001) {
      const count = dv.getUint32(p + 8, true);
      const flags = dv.getUint32(p + 16, true);
      const stringsStart = dv.getUint32(p + 20, true);
      const isUtf8 = (flags & 0x100) !== 0;
      strings = [];
      for (let i = 0; i < count; i++) {
        const off = dv.getUint32(p + 28 + i * 4, true);
        const sp = p + stringsStart + off;
        if (isUtf8) {
          let len = bytes[sp];
          let q = sp + 1;
          if (len & 0x80) { len = ((len & 0x7f) << 8) | bytes[q]; q++; }
          let byteLen = bytes[q];
          q++;
          if (byteLen & 0x80) { byteLen = ((byteLen & 0x7f) << 8) | bytes[q]; q++; }
          strings.push(new TextDecoder().decode(bytes.subarray(q, q + byteLen)));
        } else {
          const len = dv.getUint16(sp, true);
          let s = '';
          for (let j = 0; j < len; j++) s += String.fromCharCode(dv.getUint16(sp + 2 + j * 2, true));
          strings.push(s);
        }
      }
    } else if (type === 0x0102) {
      const nameIdx = dv.getUint32(p + 20, true);
      const attrCount = dv.getUint16(p + 28, true);
      const node = { name: strings[nameIdx] ?? `?${nameIdx}`, attrs: {}, children: [] };
      for (let i = 0; i < attrCount; i++) {
        const o = p + 36 + i * 20;
        const aName = strings[dv.getUint32(o + 4, true)] ?? `?attr${i}`;
        const rawValue = dv.getUint32(o + 8, true);
        const dataType = dv.getUint8(o + 15);
        const data = dv.getUint32(o + 16, true);
        let value;
        if (dataType === TYPE_STRING) value = strings[data] ?? '';
        else if (dataType === TYPE_INT_BOOLEAN) value = data !== 0;
        else if (dataType === TYPE_REFERENCE) value = `@0x${data.toString(16).padStart(8, '0')}`;
        else if (dataType === TYPE_INT_DEC) value = data | 0;
        else if (dataType === TYPE_INT_HEX) value = `0x${data.toString(16)}`;
        else if (rawValue !== 0xffffffff) value = strings[rawValue] ?? '';
        else value = data;
        node.attrs[aName] = value;
      }
      stack[stack.length - 1].children.push(node);
      stack.push(node);
    } else if (type === 0x0103) {
      stack.pop();
    }
    // 0x0100 start namespace, 0x0101 end namespace, 0x0180 resource map,
    // 0x0104 CDATA: skipped via chunk size.
    p += size;
  }
  if (root.children.length === 0) throw new Error('No manifest element found in AXML');
  return root.children[0];
}

export function extractManifest(tree) {
  const find = (name) => tree.children.filter((c) => c.name === name);
  const activities = find('application').flatMap((app) =>
    app.children.filter((c) => c.name === 'activity').map((a) => ({
      name: a.attrs['android:name'],
      exported: a.attrs['android:exported'] ?? null,
      intentFilters: a.children.filter((c) => c.name === 'intent-filter').map((f) => ({
        actions: f.children.filter((c) => c.name === 'action').map((x) => x.attrs['android:name']),
        categories: f.children.filter((c) => c.name === 'category').map((x) => x.attrs['android:name']),
      })),
    })));
  const app = find('application')[0];
  const sdk = find('uses-sdk')[0];
  return {
    package: tree.attrs['package'] ?? null,
    versionCode: tree.attrs['android:versionCode'] ?? null,
    versionName: tree.attrs['android:versionName'] ?? null,
    minSdkVersion: sdk?.attrs['android:minSdkVersion'] ?? null,
    targetSdkVersion: sdk?.attrs['android:targetSdkVersion'] ?? null,
    permissions: find('uses-permission').map((x) => x.attrs['android:name']),
    applicationLabel: app?.attrs['android:label'] ?? null,
    activities,
  };
}

// ---------------------------------------------------------------------------
// DEX (Dalvik Executable) — header / string / type / method tables
// ---------------------------------------------------------------------------

export function parseDexHeader(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (bytes.length < 112) throw new Error('File too small to be a DEX file');
  const magic = new TextDecoder().decode(bytes.subarray(0, 8));
  if (!magic.startsWith('dex\n') || bytes[7] !== 0) throw new Error('Not a DEX file (bad magic)');
  const u32 = (o) => dv.getUint32(o, true);
  const u16 = (o) => dv.getUint16(o, true);
  return {
    version: magic.slice(4, 7),
    checksum: `0x${u32(8).toString(16).padStart(8, '0')}`,
    fileSize: u32(32),
    headerSize: u32(36),
    endianTag: `0x${u32(40).toString(16).padStart(8, '0')}`,
    stringIdsSize: u32(56), stringIdsOff: u32(60),
    typeIdsSize: u32(64), typeIdsOff: u32(68),
    protoIdsSize: u32(72), protoIdsOff: u32(76),
    fieldIdsSize: u32(80), fieldIdsOff: u32(84),
    methodIdsSize: u32(88), methodIdsOff: u32(92),
    classDefsSize: u32(96), classDefsOff: u32(100),
    dataSize: u32(104), dataOff: u32(108),
    _u16: u16, _u32: u32,
  };
}

export function parseDexStrings(bytes, header, limit = 200) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const out = [];
  const n = Math.min(header.stringIdsSize, limit);
  for (let i = 0; i < n; i++) {
    const off = dv.getUint32(header.stringIdsOff + i * 4, true);
    const { next } = uleb128Decode(bytes, off); // utf16 length, then MUTF-8 bytes
    let end = next;
    while (bytes[end] !== 0) end++;
    out.push(new TextDecoder().decode(bytes.subarray(next, end)));
  }
  return out;
}

export function parseDexMethods(bytes, header) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const strings = parseDexStrings(bytes, header, header.stringIdsSize);
  const typeAt = (i) => {
    const sIdx = dv.getUint32(header.typeIdsOff + i * 4, true);
    return strings[sIdx] ?? `?type${i}`;
  };
  const methods = [];
  for (let i = 0; i < header.methodIdsSize; i++) {
    const o = header.methodIdsOff + i * 8;
    const classIdx = dv.getUint16(o, true);
    const protoIdx = dv.getUint16(o + 2, true);
    const nameIdx = dv.getUint32(o + 4, true);
    const po = header.protoIdsOff + protoIdx * 12;
    const returnType = typeAt(dv.getUint32(po + 4, true));
    const paramsOff = dv.getUint32(po + 8, true);
    let params = [];
    if (paramsOff) {
      const count = dv.getUint32(paramsOff, true);
      for (let j = 0; j < count; j++) params.push(typeAt(dv.getUint16(paramsOff + 4 + j * 2, true)));
    }
    methods.push({
      class: typeAt(classIdx),
      name: strings[nameIdx] ?? `?method${i}`,
      returnType,
      params,
      signature: `${typeAt(classIdx)}->${strings[nameIdx]}(${params.join('')})${returnType}`,
    });
  }
  return methods;
}

export function parseDexClasses(bytes, header) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const strings = parseDexStrings(bytes, header, header.stringIdsSize);
  const typeAt = (i) => strings[dv.getUint32(header.typeIdsOff + i * 4, true)] ?? `?type${i}`;
  const classes = [];
  for (let i = 0; i < header.classDefsSize; i++) {
    const o = header.classDefsOff + i * 32;
    const classIdx = dv.getUint32(o, true);
    const accessFlags = dv.getUint32(o + 4, true);
    const superclassIdx = dv.getUint32(o + 8, true);
    const sourceFileIdx = dv.getUint32(o + 16, true);
    const classDataOff = dv.getUint32(o + 24, true);
    const methods = [];
    if (classDataOff) {
      let p = classDataOff;
      let r;
      r = uleb128Decode(bytes, p); p = r.next; // static fields
      r = uleb128Decode(bytes, p); p = r.next; // instance fields
      r = uleb128Decode(bytes, p); const directCount = r.value; p = r.next;
      r = uleb128Decode(bytes, p); const virtualCount = r.value; p = r.next;
      let methodIdx = 0;
      for (const count of [directCount, virtualCount]) {
        methodIdx = 0; // index diffs restart at 0 for each method list
        for (let m = 0; m < count; m++) {
          r = uleb128Decode(bytes, p); methodIdx += r.value; p = r.next;
          r = uleb128Decode(bytes, p); const access = r.value; p = r.next;
          r = uleb128Decode(bytes, p); const codeOff = r.value; p = r.next;
          methods.push({ methodIdx, accessFlags: access, codeOff });
        }
      }
    }
    classes.push({
      class: typeAt(classIdx),
      accessFlags: `0x${accessFlags.toString(16)}`,
      superclass: superclassIdx === 0xffffffff ? null : typeAt(superclassIdx),
      sourceFile: sourceFileIdx === 0xffffffff ? null : strings[sourceFileIdx],
      methods,
    });
  }
  return classes;
}

export function readCodeItem(bytes, codeOff) {
  if (!codeOff) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const registers = dv.getUint16(codeOff, true);
  const insSize = dv.getUint16(codeOff + 2, true);
  const outsSize = dv.getUint16(codeOff + 4, true);
  const triesSize = dv.getUint16(codeOff + 6, true);
  const debugInfoOff = dv.getUint32(codeOff + 8, true);
  const insnsSize = dv.getUint32(codeOff + 12, true);
  const insns = new Uint16Array(bytes.buffer, bytes.byteOffset + codeOff + 16, insnsSize);
  return { registers, insSize, outsSize, triesSize, debugInfoOff, insnsSize, insns };
}

// ---------------------------------------------------------------------------
// Dalvik bytecode disassembler (common-opcode subset)
// ---------------------------------------------------------------------------

// opcode -> [mnemonic, format, length in 16-bit code units]
// formats: 10x, 11x, 12x, 11n, 21s, 21h, 31i, 21c, 31c, 22c, 10t, 20t, 30t,
// 21t, 22t, 23x, 22b, 35c, 3rc
const OPCODES = {
  0x00: ['nop', '10x', 1], 0x01: ['move', '12x', 1],
  0x02: ['move/from16', '22x', 2], 0x03: ['move/16', '32x', 3],
  0x04: ['move-wide', '12x', 1], 0x07: ['move-object', '12x', 1],
  0x0e: ['return-void', '10x', 1], 0x0f: ['return', '11x', 1],
  0x10: ['return-wide', '11x', 1], 0x11: ['return-object', '11x', 1],
  0x12: ['const/4', '11n', 1], 0x13: ['const/16', '21s', 2],
  0x14: ['const', '31i', 3], 0x15: ['const/high16', '21h', 2],
  0x16: ['const-wide/16', '21s', 2], 0x17: ['const-wide/32', '31i', 3],
  0x18: ['const-wide', '51l', 5], 0x19: ['const-wide/high16', '21h', 2],
  0x1a: ['const-string', '21c', 2], 0x1b: ['const-string/jumbo', '31c', 3],
  0x1c: ['const-class', '21c', 2], 0x1d: ['monitor-enter', '11x', 1],
  0x1e: ['monitor-exit', '11x', 1], 0x1f: ['check-cast', '21c', 2],
  0x20: ['instance-of', '22c', 2], 0x21: ['array-length', '12x', 1],
  0x22: ['new-instance', '21c', 2], 0x23: ['new-array', '22c', 2],
  0x24: ['filled-new-array', '35c', 3], 0x25: ['filled-new-array/range', '3rc', 3],
  0x26: ['fill-array-data', '31t', 3], 0x27: ['throw', '11x', 1],
  0x28: ['goto', '10t', 1], 0x29: ['goto/16', '20t', 2], 0x2a: ['goto/32', '30t', 3],
  0x2b: ['packed-switch', '31t', 3], 0x2c: ['sparse-switch', '31t', 3],
  0x32: ['if-eq', '22t', 2], 0x33: ['if-ne', '22t', 2],
  0x34: ['if-lt', '22t', 2], 0x35: ['if-ge', '22t', 2],
  0x36: ['if-gt', '22t', 2], 0x37: ['if-le', '22t', 2],
  0x38: ['if-eqz', '21t', 2], 0x39: ['if-nez', '21t', 2],
  0x3a: ['if-ltz', '21t', 2], 0x3b: ['if-gez', '21t', 2],
  0x3c: ['if-gtz', '21t', 2], 0x3d: ['if-lez', '21t', 2],
  0x52: ['iget', '22c', 2], 0x53: ['iget-wide', '22c', 2],
  0x54: ['iget-object', '22c', 2], 0x59: ['iput', '22c', 2],
  0x5b: ['iput-object', '22c', 2],
  0x60: ['sget', '21c', 2], 0x62: ['sget-object', '21c', 2],
  0x67: ['sput', '21c', 2], 0x69: ['sput-object', '21c', 2],
  0x6e: ['invoke-virtual', '35c', 3], 0x6f: ['invoke-super', '35c', 3],
  0x70: ['invoke-direct', '35c', 3], 0x71: ['invoke-static', '35c', 3],
  0x72: ['invoke-interface', '35c', 3], 0x74: ['invoke-virtual/range', '3rc', 3],
  0x75: ['invoke-super/range', '3rc', 3], 0x76: ['invoke-direct/range', '3rc', 3],
  0x77: ['invoke-static/range', '3rc', 3], 0x78: ['invoke-interface/range', '3rc', 3],
  0x90: ['add-int', '23x', 2], 0x91: ['sub-int', '23x', 2],
  0x92: ['mul-int', '23x', 2], 0xb0: ['add-int/2addr', '12x', 1],
  0xb1: ['sub-int/2addr', '12x', 1], 0xd0: ['add-int/lit16', '22s', 2],
  0xd8: ['add-int/lit8', '22b', 2],
};

function sign(value, bits) {
  const shift = 32 - bits;
  return (value << shift) >> shift;
}

export function disassemble(insns, resolver = {}) {
  const out = [];
  let pc = 0;
  while (pc < insns.length) {
    const unit = insns[pc];
    const op = unit & 0xff;
    const info = OPCODES[op];
    if (!info) {
      out.push({ addr: pc, bytes: [unit], text: `unknown 0x${op.toString(16).padStart(2, '0')}` });
      pc += 1;
      continue;
    }
    const [mnemonic, format, len] = info;
    const units = Array.from(insns.subarray(pc, Math.min(pc + len, insns.length)));
    const hi = (unit >> 8) & 0xff;
    const a = hi & 0x0f;
    const b = (hi >> 4) & 0x0f;
    const u16at = (i) => units[i] ?? 0;
    const u32at = (i) => ((u16at(i + 1) << 16) | u16at(i)) >>> 0;
    let text = mnemonic;
    switch (format) {
      case '10x': break;
      case '11x': text += ` v${a}`; break;
      case '12x': text += ` v${a}, v${b}`; break;
      case '11n': text += ` v${a}, #${sign(b, 4)}`; break;
      case '21s': text += ` v${a}, #${sign(u16at(1), 16)}`; break;
      case '21h': text += ` v${a}, #${sign(u16at(1), 16) << 16}`; break;
      case '31i': text += ` v${a}, #${sign(u32at(1), 32)}`; break;
      case '51l': {
        const lo = u32at(1); const hi32 = u32at(3);
        text += ` v${a}, #${(BigInt(hi32) << 32n) | BigInt(lo)}`;
        break;
      }
      case '21c': {
        const idx = u16at(1);
        const ref = resolver.string ? resolver.string(idx) : `#${idx}`;
        text += ` v${a}, ${ref}`;
        break;
      }
      case '31c': {
        const idx = u32at(1);
        const ref = resolver.string ? resolver.string(idx) : `#${idx}`;
        text += ` v${a}, ${ref}`;
        break;
      }
      case '22c': {
        const idx = u16at(1);
        const ref = resolver.field ? resolver.field(idx) : `field#${idx}`;
        text += ` v${a}, v${b}, ${ref}`;
        break;
      }
      case '22x': text += ` v${a}, v${u16at(1)}`; break;
      case '32x': text += ` v${u16at(1)}, v${u16at(2)}`; break;
      case '10t': text += ` ${pc + sign(hi, 8)}`; break;
      case '20t': text += ` ${pc + sign(u16at(1), 16)}`; break;
      case '30t': text += ` ${pc + sign(u32at(1), 32)}`; break;
      case '21t': text += ` v${a}, ${pc + sign(u16at(1), 16)}`; break;
      case '22t': text += ` v${a}, v${b}, ${pc + sign(u16at(1), 16)}`; break;
      case '23x': text += ` v${a}, v${b}, v${u16at(1) & 0xff}`; break;
      case '22s': text += ` v${a}, v${b}, #${sign(u16at(1), 16)}`; break;
      case '22b': text += ` v${a}, v${b}, #${sign(u16at(1) & 0xff, 8)}`; break;
      case '31t': text += ` v${a}, +${sign(u32at(1), 32)}`; break;
      case '35c': {
        const idx = u16at(1);
        // First unit's high byte is (A << 4) | G: A = argument count in the
        // high nibble, G = 5th register in the low nibble (verified against
        // NekoDroid's real hello.apk: 0x1071 == invoke-static {v0}).
        const count = hi >> 4;
        const regs = [];
        const regBits = u16at(2);
        for (let i = 0; i < Math.min(count, 4); i++) regs.push(`v${(regBits >> (i * 4)) & 0x0f}`);
        if (count === 5) regs.push(`v${hi & 0x0f}`); // 5th register lives in the low nibble
        const ref = resolver.method ? resolver.method(idx) : `method#${idx}`;
        text += ` {${regs.join(', ')}}, ${ref}`;
        break;
      }
      case '3rc': {
        const idx = u16at(1);
        const count = hi;
        const first = u16at(2);
        const ref = resolver.method ? resolver.method(idx) : `method#${idx}`;
        text += ` {v${first}..v${first + count - 1}}, ${ref}`;
        break;
      }
      default: break;
    }
    out.push({ addr: pc, bytes: units, text });
    pc += len;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Synthetic sample DEX + sample APK builders (demo fixtures)
// The generated DEX is structurally valid: real Adler-32 checksum and
// SHA-1 signature, real string/type/proto/method tables, one class with
// two tiny methods whose bytecode the disassembler can show.
// ---------------------------------------------------------------------------

export const SAMPLE_MANIFEST_TREE = {
  name: 'manifest',
  attrs: [
    { name: 'package', value: 'com.example.helloapk' },
    { name: 'android:versionCode', value: { type: 'int', value: 1 } },
    { name: 'android:versionName', value: '1.0' },
  ],
  children: [
    {
      name: 'uses-sdk',
      attrs: [
        { name: 'android:minSdkVersion', value: { type: 'int', value: 21 } },
        { name: 'android:targetSdkVersion', value: { type: 'int', value: 34 } },
      ],
    },
    { name: 'uses-permission', attrs: [{ name: 'android:name', value: 'android.permission.INTERNET' }] },
    { name: 'uses-permission', attrs: [{ name: 'android:name', value: 'android.permission.ACCESS_NETWORK_STATE' }] },
    {
      name: 'application',
      attrs: [
        { name: 'android:label', value: 'Hello APK' },
        { name: 'android:icon', value: { type: 'ref', value: 0x7f020000 } },
      ],
      children: [
        {
          name: 'activity',
          attrs: [
            { name: 'android:name', value: '.MainActivity' },
            { name: 'android:exported', value: { type: 'bool', value: true } },
          ],
          children: [
            {
              name: 'intent-filter',
              children: [
                { name: 'action', attrs: [{ name: 'android:name', value: 'android.intent.action.MAIN' }] },
                { name: 'category', attrs: [{ name: 'android:name', value: 'android.intent.category.LAUNCHER' }] },
              ],
            },
          ],
        },
      ],
    },
  ],
};

function align4(n) { return (n + 3) & ~3; }

function buildCodeItem(registers, insSize, insns) {
  const buf = new DataView(new ArrayBuffer(16 + insns.length * 2));
  buf.setUint16(0, registers, true);
  buf.setUint16(2, insSize, true);
  buf.setUint16(4, 0, true); // outs
  buf.setUint16(6, 0, true); // tries
  buf.setUint32(8, 0, true); // debug info
  buf.setUint32(12, insns.length, true);
  for (let i = 0; i < insns.length; i++) buf.setUint16(16 + i * 2, insns[i], true);
  return new Uint8Array(buf.buffer);
}

export function buildSampleDex() {
  const strings = [
    'Lcom/example/helloapk/MainActivity;',
    'Landroid/app/Activity;',
    'V',
    'Ljava/lang/String;',
    'main',
    'onCreate',
    'MainActivity.java',
    'Hello from browser APK lab!',
    '[Ljava/lang/String;',
  ];
  const types = [0, 1, 2, 3, 8];
  const protos = [
    { shorty: 2, ret: 2, params: [] },
    { shorty: 2, ret: 2, params: [4] },
  ];
  const methods = [
    { cls: 0, proto: 0, name: 5 },
    { cls: 0, proto: 1, name: 4 },
  ];

  // Data section layout (computed arithmetically before assembling):
  // string data, type lists, class data, code items — all 4-byte aligned.
  const mainCode = buildCodeItem(1, 1, [0x1012, 0x000e]); // const/4 v0, 1; return-void
  const onCreateCode = buildCodeItem(1, 1, [0x000e]); // return-void

  const classDataBuf = concat([
    uleb128Encode(0), uleb128Encode(0), uleb128Encode(1), uleb128Encode(1),
    // direct method: method_idx_diff=1 (main), access=0x9, code_off=2-byte placeholder
    uleb128Encode(1), uleb128Encode(0x0009), uleb128Encode(0x3fff),
    // virtual method: method_idx_diff=0 (onCreate), access=0x4, code_off=2-byte placeholder
    uleb128Encode(0), uleb128Encode(0x0004), uleb128Encode(0x3fff),
  ]);
  // We cannot know code offsets until the header size is known, so build the
  // file in two passes: first with zero code offsets, then patch. Simpler:
  // compute all offsets arithmetically before assembling.
  const headerSize = 0x70;
  const stringIdsOff = headerSize;
  const typeIdsOff = stringIdsOff + strings.length * 4;
  const protoIdsOff = typeIdsOff + types.length * 4;
  const methodIdsOff = protoIdsOff + protos.length * 12;
  const classDefsOff = methodIdsOff + methods.length * 8;
  const dataStart = classDefsOff + 32;
  const abs = (rel) => dataStart + rel;

  // Recompute data offsets with alignment gaps included.
  let rel = 0;
  const strOffs = [];
  for (const s of strings) {
    strOffs.push(rel);
    rel += uleb128Encode(s.length).length + new TextEncoder().encode(s).length + 1;
  }
  rel = align4(rel);
  const tlOffs = [];
  for (const proto of protos) {
    if (!proto.params.length) { tlOffs.push(0); continue; }
    tlOffs.push(rel);
    rel += 4 + proto.params.length * 2;
    rel = align4(rel);
  }
  const classDataRel = rel;
  // class_data length depends on the uleb128 size of code offsets, which are
  // ~3-4 digit numbers (2 bytes each). Compute iteratively: assume 2 bytes.
  const mainCodeRel = align4(classDataRel + classDataBuf.length);
  const onCreateCodeRel = align4(mainCodeRel + mainCode.length);
  const dataSize = onCreateCodeRel + onCreateCode.length;
  const mainCodeOff = abs(mainCodeRel);
  const onCreateCodeOff = abs(onCreateCodeRel);

  // Rebuild class data with real code offsets.
  const classData = concat([
    uleb128Encode(0), uleb128Encode(0), uleb128Encode(1), uleb128Encode(1),
    uleb128Encode(1), uleb128Encode(0x0009), uleb128Encode(mainCodeOff),
    uleb128Encode(0), uleb128Encode(0x0004), uleb128Encode(onCreateCodeOff),
  ]);
  // If the real class-data length changed the alignment, sizes shift; assert.
  if (classData.length !== classDataBuf.length) {
    throw new Error('class_data size assumption broken — rebuild logic needs a fix');
  }

  const totalSize = dataStart + dataSize;
  const file = new Uint8Array(totalSize);
  const dv = new DataView(file.buffer);
  const enc = new TextEncoder();
  file.set(enc.encode('dex\n035\0'), 0);
  dv.setUint32(32, totalSize, true); // file_size
  dv.setUint32(36, 0x70, true); // header_size
  dv.setUint32(40, 0x12345678, true); // endian_tag
  dv.setUint32(56, strings.length, true); dv.setUint32(60, stringIdsOff, true);
  dv.setUint32(64, types.length, true); dv.setUint32(68, typeIdsOff, true);
  dv.setUint32(72, protos.length, true); dv.setUint32(76, protoIdsOff, true);
  dv.setUint32(80, 0, true); dv.setUint32(84, 0, true); // fields
  dv.setUint32(88, methods.length, true); dv.setUint32(92, methodIdsOff, true);
  dv.setUint32(96, 1, true); dv.setUint32(100, classDefsOff, true);
  dv.setUint32(104, dataSize, true); dv.setUint32(108, dataStart, true);
  strings.forEach((_, i) => dv.setUint32(stringIdsOff + i * 4, abs(strOffs[i]), true));
  types.forEach((sIdx, i) => dv.setUint32(typeIdsOff + i * 4, sIdx, true));
  protos.forEach((p, i) => {
    const o = protoIdsOff + i * 12;
    dv.setUint32(o, p.shorty, true);
    dv.setUint32(o + 4, p.ret, true);
    dv.setUint32(o + 8, tlOffs[i] ? abs(tlOffs[i]) : 0, true);
  });
  methods.forEach((m, i) => {
    const o = methodIdsOff + i * 8;
    dv.setUint16(o, m.cls, true);
    dv.setUint16(o + 2, m.proto, true);
    dv.setUint32(o + 4, m.name, true);
  });
  // class def
  dv.setUint32(classDefsOff, 0, true); // class_idx
  dv.setUint32(classDefsOff + 4, 0x0001, true); // public
  dv.setUint32(classDefsOff + 8, 1, true); // superclass Activity
  dv.setUint32(classDefsOff + 12, 0, true); // interfaces
  dv.setUint32(classDefsOff + 16, 6, true); // source file "MainActivity.java"
  dv.setUint32(classDefsOff + 20, 0, true); // annotations
  dv.setUint32(classDefsOff + 24, abs(classDataRel), true);
  dv.setUint32(classDefsOff + 28, 0, true); // static values

  // Data section.
  let w = dataStart;
  for (let i = 0; i < strings.length; i++) {
    const s = strings[i];
    const item = concat([uleb128Encode(s.length), enc.encode(s), new Uint8Array([0])]);
    file.set(item, w);
    w += item.length;
  }
  w = dataStart + align4(w - dataStart);
  for (let i = 0; i < protos.length; i++) {
    if (!protos[i].params.length) continue;
    const buf = new DataView(new ArrayBuffer(4 + protos[i].params.length * 2));
    buf.setUint32(0, protos[i].params.length, true);
    protos[i].params.forEach((t, j) => buf.setUint16(4 + j * 2, t, true));
    file.set(new Uint8Array(buf.buffer), w);
    w += buf.byteLength;
    w = dataStart + align4(w - dataStart);
  }
  file.set(classData, dataStart + classDataRel);
  file.set(mainCode, mainCodeOff);
  file.set(onCreateCode, onCreateCodeOff);

  // Signature (SHA-1 of everything after offset 32), then checksum
  // (Adler-32 of everything after offset 12).
  file.set(sha1(file.subarray(32)), 12);
  dv.setUint32(8, adler32(file, 12), true);
  return file;
}

export function buildSampleApk() {
  const manifest = new TextEncoder().encode(
    'Manifest-Version: 1.0\nCreated-By: browser-apk-lab (sample APK)\n\n',
  );
  return buildZip([
    { name: 'AndroidManifest.xml', data: buildAxml(SAMPLE_MANIFEST_TREE) },
    { name: 'classes.dex', data: buildSampleDex() },
    { name: 'META-INF/MANIFEST.MF', data: manifest },
  ]);
}

// NekoDroid's hello.apk fixture ships a plain-text manifest instead of a
// binary AXML file ("#nekodroid-manifest\npackage=...\nactivity=...").
// Parse it into the same shape extractManifest() returns, so the lab can
// inspect the emulator's own fixtures.
export function parseTextManifest(bytes) {
  const text = new TextDecoder().decode(bytes);
  if (!text.startsWith('#nekodroid-manifest')) {
    throw new Error('Not a NekoDroid text manifest');
  }
  const fields = {};
  for (const line of text.split('\n')) {
    const m = line.match(/^([A-Za-z0-9_.]+)=(.*)$/);
    if (m) fields[m[1]] = m[2].trim();
  }
  return {
    package: fields.package ?? null,
    versionCode: null,
    versionName: null,
    minSdkVersion: null,
    targetSdkVersion: null,
    permissions: [],
    applicationLabel: null,
    activities: fields.activity
      ? [{ name: fields.activity, exported: null, intentFilters: [] }]
      : [],
    format: 'nekodroid-text',
    rawText: text,
  };
}

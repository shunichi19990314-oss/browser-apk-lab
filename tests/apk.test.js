import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  crc32, adler32, sha1, uleb128Encode, uleb128Decode,
  buildZip, readZip, extractZipEntry,
  buildAxml, parseAxml, extractManifest, parseTextManifest, SAMPLE_MANIFEST_TREE,
} from '../apk.js';

test('crc32 matches the well-known vector', () => {
  const bytes = new TextEncoder().encode('123456789');
  assert.equal(crc32(bytes), 0xcbf43926);
});

test('adler32 matches the well-known vector', () => {
  const bytes = new TextEncoder().encode('Wikipedia');
  assert.equal(adler32(bytes), 0x11e60398);
});

test('sha1 matches Node crypto for a known vector', async () => {
  const { createHash } = await import('node:crypto');
  const bytes = new TextEncoder().encode('abc');
  const expected = createHash('sha1').update(bytes).digest();
  assert.deepEqual(sha1(bytes), new Uint8Array(expected));
});

test('uleb128 round-trips small and large values', () => {
  for (const v of [0, 1, 63, 64, 127, 128, 300, 16383, 16384, 400000]) {
    const enc = uleb128Encode(v);
    const { value, next } = uleb128Decode(enc, 0);
    assert.equal(value, v);
    assert.equal(next, enc.length);
  }
});

test('ZIP build/parse/extract round-trips stored and deflated entries', async () => {
  const data = new TextEncoder().encode('hello apk lab');
  const zip = buildZip([
    { name: 'a.txt', data },
    { name: 'dir/b.bin', data: new Uint8Array([1, 2, 3, 255]) },
  ]);
  const { entries } = readZip(zip);
  assert.deepEqual(entries.map((e) => e.name), ['a.txt', 'dir/b.bin']);
  assert.equal(entries[0].method, 0);
  assert.equal(entries[0].crc, crc32(data));
  assert.deepEqual(await extractZipEntry(zip, entries[0]), data);
  assert.deepEqual(await extractZipEntry(zip, entries[1]), new Uint8Array([1, 2, 3, 255]));
});

test('readZip rejects non-ZIP input', () => {
  assert.throws(() => readZip(new Uint8Array([1, 2, 3])), /too small|Not a ZIP/);
});

test('AXML build/parse round-trips the sample manifest tree', () => {
  const bytes = buildAxml(SAMPLE_MANIFEST_TREE);
  const tree = parseAxml(bytes);
  assert.equal(tree.name, 'manifest');
  assert.equal(tree.attrs.package, 'com.example.helloapk');
  assert.equal(tree.attrs['android:versionCode'], 1);
  assert.equal(tree.attrs['android:versionName'], '1.0');
  const sdk = tree.children.find((c) => c.name === 'uses-sdk');
  assert.equal(sdk.attrs['android:minSdkVersion'], 21);
  assert.equal(sdk.attrs['android:targetSdkVersion'], 34);
  const perms = tree.children.filter((c) => c.name === 'uses-permission');
  assert.deepEqual(perms.map((p) => p.attrs['android:name']), [
    'android.permission.INTERNET',
    'android.permission.ACCESS_NETWORK_STATE',
  ]);
  const app = tree.children.find((c) => c.name === 'application');
  assert.equal(app.attrs['android:label'], 'Hello APK');
  assert.equal(app.attrs['android:icon'], '@0x7f020000');
  const activity = app.children.find((c) => c.name === 'activity');
  assert.equal(activity.attrs['android:name'], '.MainActivity');
  assert.equal(activity.attrs['android:exported'], true);
  const filter = activity.children.find((c) => c.name === 'intent-filter');
  assert.equal(filter.children[0].attrs['android:name'], 'android.intent.action.MAIN');
});

test('extractManifest pulls the overview fields', () => {
  const tree = parseAxml(buildAxml(SAMPLE_MANIFEST_TREE));
  const m = extractManifest(tree);
  assert.equal(m.package, 'com.example.helloapk');
  assert.equal(m.versionCode, 1);
  assert.equal(m.versionName, '1.0');
  assert.equal(m.minSdkVersion, 21);
  assert.equal(m.targetSdkVersion, 34);
  assert.equal(m.permissions.length, 2);
  assert.equal(m.applicationLabel, 'Hello APK');
  assert.equal(m.activities.length, 1);
  assert.equal(m.activities[0].name, '.MainActivity');
  assert.equal(m.activities[0].exported, true);
  assert.deepEqual(m.activities[0].intentFilters[0].actions, ['android.intent.action.MAIN']);
  assert.deepEqual(m.activities[0].intentFilters[0].categories, ['android.intent.category.LAUNCHER']);
});

test('parseTextManifest reads a NekoDroid text manifest', () => {
  const text = '#nekodroid-manifest\npackage=com.nekodroid\nactivity=Lcom/nekodroid/Hello;\n';
  const m = parseTextManifest(new TextEncoder().encode(text));
  assert.equal(m.package, 'com.nekodroid');
  assert.equal(m.activities.length, 1);
  assert.equal(m.activities[0].name, 'Lcom/nekodroid/Hello;');
  assert.equal(m.format, 'nekodroid-text');
  assert.throws(() => parseTextManifest(new TextEncoder().encode('<?xml version="1.0"?>')), /Not a NekoDroid/);
});

test('AXML parser tolerates a resource-map chunk and namespaces', () => {
  // Build a file with a fake 0x0180 resource-map chunk inserted after the
  // string pool, and check the manifest still parses.
  const axml = buildAxml(SAMPLE_MANIFEST_TREE);
  const poolEnd = 8 + 8 + 4 + 4; // not used; find pool size instead
  const dv = new DataView(axml.buffer);
  const poolSize = dv.getUint32(8 + 4, true);
  const before = axml.subarray(0, 8 + poolSize);
  const after = axml.subarray(8 + poolSize);
  const resMap = new DataView(new ArrayBuffer(16));
  resMap.setUint16(0, 0x0180, true);
  resMap.setUint16(2, 8, true);
  resMap.setUint32(4, 16, true);
  resMap.setUint32(8, 0x01010000, true);
  resMap.setUint32(12, 0x01010001, true);
  const merged = new Uint8Array(before.length + 16 + after.length);
  merged.set(before, 0);
  merged.set(new Uint8Array(resMap.buffer), before.length);
  merged.set(after, before.length + 16);
  new DataView(merged.buffer).setUint32(4, merged.length, true);
  const tree = parseAxml(merged);
  assert.equal(tree.attrs.package, 'com.example.helloapk');
  void poolEnd;
});

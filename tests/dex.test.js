import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  buildSampleDex, parseDexHeader, parseDexStrings, parseDexMethods,
  parseDexClasses, readCodeItem, disassemble,
  buildSampleApk, readZip, extractZipEntry, parseAxml, extractManifest,
  adler32, sha1,
} from '../apk.js';

test('sample DEX has a valid magic, checksum and SHA-1 signature', () => {
  const dex = buildSampleDex();
  const dv = new DataView(dex.buffer);
  assert.equal(new TextDecoder().decode(dex.subarray(0, 8)), 'dex\n035\0');
  assert.equal(dv.getUint32(8, true), adler32(dex, 12));
  assert.deepEqual(dex.subarray(12, 32), sha1(dex.subarray(32)));
  assert.equal(dv.getUint32(32, true), dex.length);
  // Cross-check SHA-1 against Node crypto.
  assert.deepEqual(sha1(dex.subarray(32)), new Uint8Array(createHash('sha1').update(dex.subarray(32)).digest()));
});

test('sample DEX header reports the built tables', () => {
  const dex = buildSampleDex();
  const h = parseDexHeader(dex);
  assert.equal(h.version, '035');
  assert.equal(h.stringIdsSize, 9);
  assert.equal(h.typeIdsSize, 5);
  assert.equal(h.protoIdsSize, 2);
  assert.equal(h.fieldIdsSize, 0);
  assert.equal(h.methodIdsSize, 2);
  assert.equal(h.classDefsSize, 1);
  assert.equal(h.endianTag, '0x12345678');
});

test('sample DEX strings and methods resolve', () => {
  const dex = buildSampleDex();
  const h = parseDexHeader(dex);
  const strings = parseDexStrings(dex, h);
  assert.ok(strings.includes('Lcom/example/helloapk/MainActivity;'));
  assert.ok(strings.includes('main'));
  assert.ok(strings.includes('Hello from browser APK lab!'));
  const methods = parseDexMethods(dex, h);
  assert.equal(methods.length, 2);
  assert.equal(methods[0].signature, 'Lcom/example/helloapk/MainActivity;->onCreate()V');
  assert.equal(methods[1].signature, 'Lcom/example/helloapk/MainActivity;->main([Ljava/lang/String;)V');
  assert.deepEqual(methods[1].params, ['[Ljava/lang/String;']);
});

test('sample DEX class def exposes both methods with code offsets', () => {
  const dex = buildSampleDex();
  const h = parseDexHeader(dex);
  const classes = parseDexClasses(dex, h);
  assert.equal(classes.length, 1);
  assert.equal(classes[0].class, 'Lcom/example/helloapk/MainActivity;');
  assert.equal(classes[0].superclass, 'Landroid/app/Activity;');
  assert.equal(classes[0].sourceFile, 'MainActivity.java');
  assert.equal(classes[0].methods.length, 2);
  const [direct, virtual] = classes[0].methods;
  assert.equal(direct.methodIdx, 1); // main
  assert.equal(virtual.methodIdx, 0); // onCreate (diffs restart per list)
  assert.ok(direct.codeOff > 0 && virtual.codeOff > 0);
  const mainCode = readCodeItem(dex, direct.codeOff);
  assert.equal(mainCode.insnsSize, 2);
  assert.deepEqual(Array.from(mainCode.insns), [0x1012, 0x000e]);
  const onCreateCode = readCodeItem(dex, virtual.codeOff);
  assert.equal(onCreateCode.insnsSize, 1);
  assert.deepEqual(Array.from(onCreateCode.insns), [0x000e]);
});

test('disassembler decodes the sample method bytecode', () => {
  const lines = disassemble(new Uint16Array([0x1012, 0x000e]));
  assert.equal(lines.length, 2);
  assert.equal(lines[0].text, 'const/4 v0, #1');
  assert.equal(lines[1].text, 'return-void');
});

test('disassembler handles branches, invokes and unknown opcodes', () => {
  const resolver = { method: (i) => `method#${i}`, string: (i) => `"str${i}"` };
  const lines = disassemble(new Uint16Array([
    0x000e, // return-void
    0x1238, 0x0005, // if-eqz v2, +5 -> addr 1 + 5 = 6
    0x2071, 0x0003, 0x0020, // invoke-static {v0, v2}, method#3 (A=2 in high nibble)
    0xffff, // unknown
  ]), resolver);
  assert.equal(lines[0].text, 'return-void');
  assert.equal(lines[1].text, 'if-eqz v2, 6');
  assert.equal(lines[2].text, 'invoke-static {v0, v2}, method#3');
  assert.match(lines[3].text, /unknown 0xff/);
});

test('sample APK is a valid ZIP whose manifest and DEX both parse', async () => {
  const apk = buildSampleApk();
  const { entries } = readZip(apk);
  assert.deepEqual(entries.map((e) => e.name), [
    'AndroidManifest.xml', 'classes.dex', 'META-INF/MANIFEST.MF',
  ]);
  const manifestBytes = await extractZipEntry(apk, entries[0]);
  const m = extractManifest(parseAxml(manifestBytes));
  assert.equal(m.package, 'com.example.helloapk');
  const dexBytes = await extractZipEntry(apk, entries[1]);
  const h = parseDexHeader(dexBytes);
  assert.equal(h.methodIdsSize, 2);
  const classes = parseDexClasses(dexBytes, h);
  assert.equal(classes[0].methods.length, 2);
});

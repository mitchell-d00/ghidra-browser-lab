'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const cp = require('node:child_process');
const crypto = require('node:crypto');
const {chromium, webkit} = require('playwright');
const {rawJump, elfBinary} = require('./fixtures/indirect-fixtures.cjs');

const root = path.resolve(__dirname, '..');
const type = process.env.BROWSER || 'chromium';
const out = path.join(root, 'test-results', type + '-indirect-' + (process.env.RUN_LABEL || 'current'));
fs.mkdirSync(out, {recursive: true});
const server = http.createServer((req, res) => {
  const name = new URL(req.url, 'http://localhost').pathname;
  const file = path.resolve(root, 'site', '.' + (name === '/' ? '/index.html' : name));
  if (!file.startsWith(path.join(root, 'site') + path.sep) || !fs.existsSync(file)) return res.writeHead(404).end();
  res.setHeader('Content-Type', file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html');
  fs.createReadStream(file).pipe(res);
});
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');

(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + server.address().port;
  const browser = await (type === 'webkit' ? webkit : chromium).launch(type === 'webkit'
    ? {headless: true, executablePath: process.env.WEBKIT_PATH || undefined}
    : {headless: true, executablePath: process.env.CHROMIUM_PATH || '/usr/bin/chromium', args: ['--no-sandbox', '--disable-dev-shm-usage']});
  const errors = [], external = [], writes = [];
  const contexts = [];
  async function newPage() {
    const context = await browser.newContext({viewport: {width: 820, height: 1180}, hasTouch: true, isMobile: true});
    contexts.push(context);
    context.on('request', req => {
      if (/^https?:/.test(req.url()) && !req.url().startsWith(base + '/')) external.push(req.url());
      if (req.method() !== 'GET') writes.push(req.url());
    });
    const page = await context.newPage(); page.setDefaultTimeout(90000);
    page.on('pageerror', error => errors.push(error.message));
    return page;
  }
  async function call(page, command, params = {}, expected = true) {
    const reply = await page.evaluate(async value => GhidraLab.request(value.command, value.params), {command, params});
    assert.equal(reply.ok, expected, command + ': ' + JSON.stringify(reply.error));
    return reply.result || reply.error;
  }
  try {
    const page = await newPage(); await page.goto(base);
    await page.waitForFunction(() => !!globalThis.GhidraLab);
    await call(page, 'load', {name: 'owned-jump.bin', bytes: rawJump().toString('base64'), settings: {architecture: 'x86-64', base: '0x100000'}});
    const jump = await call(page, 'recover');
    assert.equal(jump.functions.length, 2);
    assert.equal(jump.functions[0].blocks[0].edges[0].resolved, false);
    assert.equal(jump.controlTargets.candidates[0].decoded, true);
    assert.equal(jump.indirectSourceSha256, sha(fs.readFileSync(path.join(root, 'indirect-targets.js'))));
    await call(page, 'select', {offset: 10, view: 'references', functionIndex: 0});
    await page.locator('[data-indirect-target="0x100020"]').tap();
    assert.equal(await page.locator('#candidateFunctionSelect').inputValue(), '1');
    assert.match(await page.locator('#engineNotice').innerText(), /candidate/);

    const retained = Buffer.alloc(64, 0xcc);
    Buffer.from('e81b00000090c3','hex').copy(retained);
    Buffer.from('48b80500100000000000ffe0','hex').copy(retained,32);
    await call(page,'load',{name:'owned-retained-range.bin',bytes:retained.toString('base64'),settings:{architecture:'x86-64',base:'0x100000'}});
    const retainedReport=await call(page,'recover');
    assert.equal(retainedReport.controlTargets.candidates[0].status,'retained-instruction');
    await call(page,'select',{offset:42,view:'references',functionIndex:1});
    await page.locator('[data-indirect-target="0x100005"]').tap();
    assert.equal(await page.locator('#candidateFunctionSelect').inputValue(),'0');
    assert.equal((await call(page,'status')).selectedOffset,5);

    const bytes = elfBinary(); bytes[304] = 0xc3;
    await call(page, 'load', {name: 'owned-readonly.elf', bytes: bytes.toString('base64'), settings: {architecture: 'auto'}});
    const pointer = await call(page, 'recover');
    fs.writeFileSync(path.join(out, 'pointer-report.json'), JSON.stringify(pointer, null, 2));
    assert.equal(typeof pointer.sha256,'string','worker report input pin');
    assert.equal(pointer.architectureSource, 'file headers');
    assert.equal(pointer.functions[1].offset, 288);
    assert.equal(pointer.controlTargets.candidates[0].pointerOffset, 512);
    const references = await call(page, 'getReferences', {address: '0x401000', direction: 'from'});
    const candidate = references.items.find(row => row.kind === 'call-candidate');
    assert.equal(candidate.pointerBytes, '20 10 40 00 00 00 00 00');
    assert.equal(candidate.provenance, 'static-readonly-pointer');
    assert.equal(references.pins.indirectSourceSha256, pointer.indirectSourceSha256);
    const cursor = await call(page, 'getReferences', {limit: 1}); assert.ok(cursor.nextCursor);

    await call(page, 'annotate', {offset: 288, kind: 'poi', text: 'Static candidate, not runtime proof'});
    const savedId = (await call(page, 'save', {name: 'Indirect candidate evidence'})).id;
    assert.match(savedId,/^saved-agent-/);
    // save() acknowledges its named snapshot, not the debounced current slot.
    await page.waitForFunction(() => document.querySelector('#storageStatus').textContent.startsWith('Saved locally')); 
    fs.writeFileSync(path.join(out, 'before-reload.json'), JSON.stringify(await page.evaluate(async()=>{const value=await GhidraWorkspace.load('current');return {storage:document.querySelector('#storageStatus').textContent,name:value.name,report:value.disassemblyResult,byteHex:Array.from(new Uint8Array(value.bytes))};}), null, 2));
    await page.reload(); await page.waitForFunction(() => !!globalThis.GhidraLab);
    assert.deepEqual((await call(page, 'report', {engine: 'capstone'})).controlTargets, pointer.controlTargets);
    const archive = await call(page, 'exportInvestigation');
    const zipPath = path.join(out, 'indirect-investigation.zip');
    fs.writeFileSync(zipPath, Buffer.from(archive.data, 'base64'));
    cp.execFileSync('python3', ['-c', `import zipfile,json,hashlib,sys
with zipfile.ZipFile(sys.argv[1]) as z:
 assert z.testzip() is None
 m=json.loads(z.read('manifest.json')); w=json.loads(z.read('workspace.json'))
 assert m['schema']=='browser-lab-investigation-v3'
 for name,pin in m['files'].items(): assert hashlib.sha256(z.read(name)).hexdigest()==pin['sha256']
 r=w['disassemblyResult']; p=next(p for p in m['analysisPasses'] if p['id']=='capstone-recovery')
 assert p['indirectSourceSha256']==r['indirectSourceSha256']
 assert r['controlTargets']['candidates'][0]['pointerBytes']=='20 10 40 00 00 00 00 00'
 assert b'Static indirect targets' in z.read('REVIEW.md')
`, zipPath]);

    const badPath = path.join(out, 'bad-module-pin.zip');
    cp.execFileSync('python3', ['-c', `import zipfile,json,sys,struct,zlib
raw=bytearray(open(sys.argv[1],'rb').read())
with zipfile.ZipFile(sys.argv[1]) as z:
 info=z.getinfo('manifest.json');old=z.read(info);m=json.loads(old)
 pin=next(p for p in m['analysisPasses'] if p['id']=='capstone-recovery')['indirectSourceSha256']
 changed=old.replace(pin.encode(),b'0'*64,1);assert len(changed)==len(old)
 name,extra=struct.unpack_from('<HH',raw,info.header_offset+26);at=info.header_offset+30+name+extra
 raw[at:at+len(old)]=changed;crc=zlib.crc32(changed)&0xffffffff;struct.pack_into('<I',raw,info.header_offset+14,crc)
 at=z.start_dir
 while raw[at:at+4]==b'PK\x01\x02':
  n,e,c=struct.unpack_from('<HHH',raw,at+28)
  if raw[at+46:at+46+n]==b'manifest.json':struct.pack_into('<I',raw,at+16,crc)
  at+=46+n+e+c
open(sys.argv[2],'wb').write(raw)
`, zipPath, badPath]);
    const rejected = await call(page, 'importInvestigation', {bytes: fs.readFileSync(badPath).toString('base64')}, false);
    assert.match(rejected.message, /source pin differs/);

    const patchCursor = await call(page, 'getReferences', {limit: 1}); assert.ok(patchCursor.nextCursor);
    await call(page, 'patch', {offset: 512, value: 0x30, expected: 0x20});
    await call(page, 'report', {engine: 'capstone'}, false);
    const stale = await call(page, 'getReferences', {limit: 1, cursor: patchCursor.nextCursor}, false);
    assert.equal(stale.code, 'STALE_CURSOR');
    const patched = await call(page, 'recover'); assert.equal(patched.functions[1].offset, 304);
    assert.notEqual(patched.sha256, pointer.sha256);

    await call(page, 'load', {name: 'owned-writable.elf', bytes: elfBinary(true).toString('base64'), settings: {architecture: 'auto'}});
    const refused = await call(page, 'recover');
    assert.equal(refused.functions.length, 1);
    assert.match(refused.controlTargets.candidates[0].reason, /read-only/);

    await page.close();
    const offline = await newPage();
    await offline.goto(base + '/Ghidra_Browser_Lab.html');
    await offline.waitForFunction(() => !!globalThis.GhidraLab);
    await call(offline, 'status');
    await new Promise(resolve => {server.close(resolve); server.closeAllConnections();});
    await call(offline, 'importInvestigation', {bytes: archive.data});
    assert.deepEqual((await call(offline, 'report', {engine: 'capstone'})).controlTargets, pointer.controlTargets);
    await call(offline, 'emulate', {action: 'step'}, false);
    const fresh = await call(offline, 'recover');
    assert.equal(fresh.functions[1].offset, 288);
    assert.equal(fresh.indirectSourceSha256, pointer.indirectSourceSha256);
    await call(offline, 'select', {offset: 256, view: 'references', functionIndex: 0});
    await offline.locator('[data-indirect-target="0x401020"]').tap();
    assert.equal(await offline.locator('#candidateFunctionSelect').inputValue(), '1');
    await offline.screenshot({path: path.join(out, 'offline-candidate.png')});
    assert.deepEqual(errors, []); assert.deepEqual(external, []); assert.deepEqual(writes, []);
    const receipt = {status: 'PASS', browser: type, inputSha256: pointer.sha256, indirectSourceSha256: pointer.indirectSourceSha256,
      controls: ['actual worker source pin', 'constant jump continuation and unresolved original edge', 'touch candidate navigation',
        'actual Python ELF read-only mapping', 'bounded API pointer evidence', 'IndexedDB saved evidence',
        'independent ZIP CRC/member/source-pin review', 'pointer patch invalidation and stale cursor',
        'writable-slot refusal', 'import without guest resume', 'fresh offline worker recovery after HTTP shutdown'],
      physicalIPad: 'User reported working on an unspecified earlier build; this slice NOT_RUN physically', nativeGhidra: 'NOT_RUN'};
    fs.writeFileSync(path.join(out, 'qualification.json'), JSON.stringify(receipt, null, 2));
    console.log(JSON.stringify(receipt, null, 2));
  } catch (error) {
    fs.writeFileSync(path.join(out, 'failure.log'), error.stack);
    for(const context of contexts) for(const page of context.pages()) {
      try { fs.writeFileSync(path.join(out, 'failure-state.json'), JSON.stringify(await page.evaluate(async()=>({storage:document.querySelector('#storageStatus')?.textContent,targetsLoaded:!!globalThis.GhidraIndirectTargets,status:await GhidraLab.status()})), null, 2)); } catch {}
    }
    throw error;
  } finally {
    for (const context of contexts) await context.close();
    await browser.close(); if (server.listening) await new Promise(resolve => server.close(resolve));
  }
})().catch(error => { console.error(error); process.exitCode = 1; });

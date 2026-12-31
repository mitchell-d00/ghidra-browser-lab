'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),http=require('node:http'),cp=require('node:child_process');
const {chromium,webkit}=require('playwright'),root=path.resolve(__dirname,'..'),type=process.env.BROWSER||'chromium';
const output=path.join(root,'test-results',type+'-phase2');fs.mkdirSync(output,{recursive:true});
const server=http.createServer((req,res)=>{const name=new URL(req.url,'http://localhost').pathname;const file=path.resolve(root,'site','.'+(name==='/'?'/index.html':name));if(!file.startsWith(path.join(root,'site')+path.sep)||!fs.existsSync(file)){res.writeHead(404);res.end();return;}res.setHeader('Content-Type',file.endsWith('.js')?'text/javascript':file.endsWith('.html')?'text/html':file.endsWith('.css')?'text/css':'application/octet-stream');fs.createReadStream(file).pipe(res);});
(async()=>{
 await new Promise(r=>server.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+server.address().port;
 const browser=await(type==='webkit'?webkit:chromium).launch(type==='webkit'?{headless:true,executablePath:process.env.WEBKIT_PATH||undefined}:{headless:true,executablePath:process.env.CHROMIUM_PATH||(fs.existsSync('/usr/bin/chromium')?'/usr/bin/chromium':undefined),args:['--no-sandbox','--disable-dev-shm-usage']});
 const context=await browser.newContext({viewport:{width:820,height:1180},hasTouch:true,isMobile:true,acceptDownloads:true});const page=await context.newPage(),errors=[],external=[];page.on('pageerror',e=>errors.push(e.message));context.on('request',r=>{if(/^https?:/.test(r.url())&&!r.url().startsWith(base+'/'))external.push(r.url());});
 page.setDefaultTimeout(30000);
 const click=async id=>{await page.locator('#'+id).click();};
 const idle=()=>page.waitForFunction(()=>!document.querySelector('#emuInit').disabled,{},{timeout:95000});
 const init=async()=>{await click('emuInit');await idle();assert.match(await page.locator('#emuStatus').innerText(),/ready/);};
 try{
  await page.goto(base);await page.waitForFunction(()=>document.querySelector('#storageStatus').textContent.includes('ready'));
  await click('emuDemo');await page.waitForFunction(()=>document.querySelector('#filename').textContent==='unicorn-add.bin');
  console.log('Step: initialize Unicorn');await init();assert.match(await page.locator('#emuSummary').innerText(),/0 instructions/);
  await click('emuStep');await idle();assert.match(await page.locator('#emuSummary').innerText(),/1 instructions/);assert.match(await page.locator('#emuReport').innerText(),/0x7/);
  await click('emuBreakpoint');await click('emuRun');await idle();assert.match(await page.locator('#emuSummary').innerText(),/breakpoint/);
  await click('emuRun');await idle();assert.match(await page.locator('#emuSummary').innerText(),/returned/);assert.match(await page.locator('#emuReport').innerText(),/0xc/);
  const dl=page.waitForEvent('download');await click('exportInvestigation');const z=path.join(output,'unicorn-investigation.zip');await(await dl).saveAs(z);
  const inv=require('../investigation.js');const data=fs.readFileSync(z),workspace=await inv.unpack(data.buffer.slice(data.byteOffset,data.byteOffset+data.byteLength));
  assert.equal(workspace.emulationResult.total,3);assert.equal(workspace.investigationManifest.analysisPasses[0].engine,'Unicorn WASM');
  await page.waitForFunction(()=>document.querySelector('#storageStatus').textContent.startsWith('Saved locally'));await page.reload();await page.waitForFunction(()=>document.querySelector('#storageStatus').textContent.includes('restored'));
  assert.equal(await page.locator('#emuStep').isDisabled(),true);assert.match(await page.locator('#emuReport').innerText(),/saved trace, not resumed/);assert.equal(await page.locator('#emuExport').isDisabled(),false);
  await init();await page.locator('.emulation-controls details').first().locator('summary').click();await page.locator('#emuRegister').selectOption('RAX');await page.locator('#emuValue').fill('0x44');await click('emuRegisterWrite');await idle();assert.match(await page.locator('#emuReport').innerText(),/0x44/);
  await page.locator('#emuMemoryHex').fill('12 34');await click('emuMemoryWrite');await idle();assert.match(await page.locator('#emuMemoryOutput').innerText(),/12 34/);
  await click('emuStop');assert.equal(await page.locator('#emuStep').isDisabled(),true);
  await click('armDemoBtn');await page.waitForFunction(()=>document.querySelector('#filename').textContent==='arm64-branch.bin');await init();await click('emuRun');await idle();assert.match(await page.locator('#emuSummary').innerText(),/returned/);
  // Patching invalidates the active VM and trace, independently of worker state.
  await page.locator('.cell').first().click();await page.locator('#byteValue').fill('90');await click('patchBtn');assert.equal(await page.locator('#emuStep').isDisabled(),true);assert.equal(await page.locator('#emuExport').isDisabled(),true);
  console.log('PASS UI real Unicorn x64/ARM64, breakpoints, registers, memory, ZIP, restore and patch invalidation');
  cp.execFileSync('python3',['-c',"import sys;sys.path.insert(0,'tests');from test_macho_phase2 import universal_fixture,rich_macho;from pathlib import Path;p=Path('test-results');(p/'fat-macho.bin').write_bytes(universal_fixture());(p/'encrypted-macho.bin').write_bytes(rich_macho(True))"],{cwd:root});
  await page.locator('#fileInput').setInputFiles(path.join(root,'test-results/fat-macho.bin'));await page.waitForFunction(()=>document.querySelector('#filename').textContent==='fat-macho.bin');await click('pythonRunBtn');await page.waitForFunction(()=>!document.querySelector('#pythonRunBtn').disabled,{},{timeout:95000});
  assert.match(await page.locator('#pythonStatus').innerText(),/complete/);assert.equal(await page.locator('#machoSlice option').count(),3);assert.equal(await page.locator('#machoSlice').inputValue(),'');
  await click('recoverBtn');await page.waitForFunction(()=>!document.querySelector('#recoverBtn').disabled,{},{timeout:95000});assert.match(await page.locator('#recoveryStatus').innerText(),/slice explicitly/);
  await page.locator('#machoSlice').selectOption('1');await click('pythonRunBtn');await page.waitForFunction(()=>!document.querySelector('#pythonRunBtn').disabled,{},{timeout:95000});assert.match(await page.locator('#structure').innerText(),/AArch64/);assert.match(await page.locator('#structure').innerText(),/0x3100/);assert.equal(await page.locator('#machoSlice').inputValue(),'1');
  await click('recoverBtn');await page.waitForFunction(()=>!document.querySelector('#recoverBtn').disabled,{},{timeout:95000});assert.match(await page.locator('#recoveryStatus').innerText(),/complete/);await init();await click('emuRun');await idle();assert.match(await page.locator('#emuSummary').innerText(),/returned/);
  await page.locator('#fileInput').setInputFiles(path.join(root,'test-results/encrypted-macho.bin'));await page.waitForFunction(()=>document.querySelector('#filename').textContent==='encrypted-macho.bin');await page.locator('#analysisArch').selectOption('arm64');await click('emuInit');await idle();assert.match(await page.locator('#emuStatus').innerText(),/Encrypted/);assert.equal(await page.locator('#emuStep').isDisabled(),true);
  console.log('PASS universal explicit slice, Python/Capstone/Unicorn container offsets and encrypted-image refusal');
  // Fresh worker in the closed HTML, then remove the HTTP host before initializing.
  const offline=await browser.newContext({viewport:{width:820,height:1180},hasTouch:true,isMobile:true});const single=await offline.newPage();single.on('pageerror',e=>errors.push(e.message));
  await single.goto(base+'/Ghidra_Browser_Lab.html');await single.waitForFunction(()=>document.querySelector('#storageStatus').textContent.includes('ready'));await single.locator('#emuDemo').click();await single.waitForFunction(()=>document.querySelector('#filename').textContent==='unicorn-add.bin');
  await new Promise(r=>server.close(r));await single.locator('#emuInit').click();await single.waitForFunction(()=>!document.querySelector('#emuInit').disabled,{},{timeout:95000});assert.match(await single.locator('#emuStatus').innerText(),/ready/);await single.locator('#emuRun').click();await single.waitForFunction(()=>!document.querySelector('#emuInit').disabled,{},{timeout:95000});assert.match(await single.locator('#emuSummary').innerText(),/returned/);
  for(const id of ['emuInit','emuStep','emuRun','emuStop'])assert.ok((await single.locator('#'+id).boundingBox()).height>=44);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);await single.screenshot({path:path.join(output,'unicorn-tablet.png'),fullPage:true});
  const result={status:'PASS',browser:type,checks:['actual x86-64 and ARM64 Unicorn in module worker','explicit initialization, stepping, breakpoint stop/resume','register and memory edits','trace ZIP/hash/source identity and non-resuming IndexedDB restore','patch invalidation','universal Mach-O explicit selection and absolute file offsets across engines','encrypted Mach-O blocked with manual architecture','self-contained HTML, host disconnected before fresh Unicorn initialization','touch control targets >=44px','no external HTTP requests or page errors'],physicalDevice:'NOT_RUN'};fs.writeFileSync(path.join(output,'qualification.json'),JSON.stringify(result,null,2)+'\n');console.log(JSON.stringify(result));await offline.close();
 }catch(e){await page.screenshot({path:path.join(output,'failure.png'),fullPage:true}).catch(()=>{});console.error(String(e.stack||e));console.error('page errors',errors);process.exitCode=1;}finally{await browser.close();server.close();}
})().catch(e=>{console.error(String(e.stack||e));process.exitCode=1;server.close();});

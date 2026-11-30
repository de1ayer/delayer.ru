import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';

export async function audit(base) {
  const browser=await chromium.launch({headless:true,args:['--no-sandbox']});
  let passed=0;
  async function check(name, scenario, options={}) {
    if(process.env.PATCHKITE_CASE && !name.includes(process.env.PATCHKITE_CASE)) return;
    const page=await browser.newPage({viewport:{width:1280,height:900},hasTouch:true});
    const errors=[];
    page.on('pageerror',error=>errors.push(error.message));
    page.on('console',message=>{if(message.type()==='error')errors.push(message.text());});
    // Test-only seam: exercise the real module and tick without exposing debug APIs in production.
    await page.route('**/src/app.mjs',async route=>{
      const response=await route.fetch();
      await route.fulfill({response,body:await response.text()+`\nwindow.__probe={run:code=>eval(code)};`});
    });
    if(options.setup) await options.setup(page);
    await page.clock.install();
    try {
      await page.goto(base+'/');
      await page.waitForFunction(()=>document.querySelector('#wave-count').textContent.includes('60 CVE'),null,{timeout:5000}).catch(error=>{throw new Error(`${name}: initialization failed: ${errors.join('; ')||error.message}`);});
      await page.clock.pauseAt(new Date(await page.evaluate(()=>Date.now())+100));
      await scenario(page);
      assert.deepEqual(errors,[],`${name}: browser errors`);
      console.log('PASS audit:',name); passed++;
    } finally {await page.close();}
  }
  try {
    await check('ten racks retain ten HP at every viewport',async page=>{
      for(const width of [320,390,768,1280,1920]) {
        await page.setViewportSize({width,height:900});
        await page.locator('#start').click();
        const racks=await page.evaluate(()=>window.__probe.run('servers'));
        assert.equal(racks.length,10,`${width}px must have ten racks`);
        assert.ok(racks.every(r=>r.hp===10&&r.maxHp===10));
        assert.equal(racks.reduce((sum,r)=>sum+r.hp,0),100);
      }
    });
    await check('keyboard controls respect button activation and clear on blur',async page=>{
      await page.locator('#start').focus();
      await page.keyboard.press('Space');
      assert.equal(await page.locator('#overlay').isHidden(),true,'Space activates Start');
      await page.keyboard.down('ArrowRight');
      await page.clock.runFor(200);
      await page.locator('#year').focus();
      const afterBlur=await page.evaluate(()=>window.__probe.run('playerX'));
      await page.clock.runFor(200);
      assert.equal(await page.evaluate(()=>window.__probe.run('playerX')),afterBlur,'blur stops movement');
      const prevented=await page.locator('#year').evaluate(el=>!el.dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',bubbles:true,cancelable:true})));
      assert.equal(prevented,false,'native select keys are not stolen');
      await page.keyboard.up('ArrowRight');
      await page.locator('#arena').focus();
      await page.keyboard.down('a');await page.clock.runFor(200);await page.keyboard.up('a');
      assert.ok(await page.evaluate(()=>window.__probe.run('playerX'))<afterBlur,'A moves in the arena');
    });
    await check('arrow keys move the kite five times faster than A and D',async page=>{
      await page.locator('#start').click();
      await page.evaluate(()=>window.__probe.run('playerX=canvas.clientWidth/2'));
      await page.locator('#arena').focus();
      await page.keyboard.down('ArrowRight');await page.clock.runFor(500);await page.keyboard.up('ArrowRight');
      const arrowDelta=await page.evaluate(()=>window.__probe.run('playerX-canvas.clientWidth/2'));
      await page.evaluate(()=>window.__probe.run('playerX=canvas.clientWidth/2'));
      await page.keyboard.down('d');await page.clock.runFor(500);await page.keyboard.up('d');
      const wasdDelta=await page.evaluate(()=>window.__probe.run('playerX-canvas.clientWidth/2'));
      assert.ok(Math.abs(arrowDelta/wasdDelta-5)<.5,`expected 5x arrow movement, got ${arrowDelta}/${wasdDelta}`);
      await page.evaluate(()=>window.__probe.run('playerX=canvas.clientWidth/2'));
      await page.keyboard.down('ArrowLeft');await page.clock.runFor(500);await page.keyboard.up('ArrowLeft');
      const arrowLeftDelta=await page.evaluate(()=>window.__probe.run('canvas.clientWidth/2-playerX'));
      assert.ok(Math.abs(arrowLeftDelta/wasdDelta-5)<.5,`expected 5x ArrowLeft movement, got ${arrowLeftDelta}/${wasdDelta}`);
      await page.evaluate(()=>window.__probe.run('playerX=canvas.clientWidth/2'));
      await page.keyboard.down('ArrowRight');await page.keyboard.down('d');await page.clock.runFor(500);await page.keyboard.up('d');await page.keyboard.up('ArrowRight');
      const combinedDelta=await page.evaluate(()=>window.__probe.run('playerX-canvas.clientWidth/2'));
      assert.ok(Math.abs(combinedDelta/wasdDelta-5)<.5,`same-direction aliases must not stack: ${combinedDelta}/${wasdDelta}`);
      const rightBound=await page.locator('#arena').evaluate(el=>el.clientWidth-24);
      assert.ok(await page.evaluate(()=>window.__probe.run('playerX'))<=rightBound);
      await page.evaluate(()=>window.__probe.run('playerX=canvas.clientWidth-29'));
      await page.keyboard.down('ArrowRight');await page.clock.runFor(200);await page.keyboard.up('ArrowRight');
      assert.equal(await page.evaluate(()=>window.__probe.run('playerX')),rightBound,'right arrow clamps at right edge');
      await page.evaluate(()=>window.__probe.run('playerX=29'));
      await page.keyboard.down('ArrowLeft');await page.clock.runFor(200);await page.keyboard.up('ArrowLeft');
      assert.equal(await page.evaluate(()=>window.__probe.run('playerX')),24,'left arrow clamps at left edge');
    });
    await check('unavailable storage does not disable local play',async page=>{
      await page.locator('#start').click();
      await page.evaluate(()=>window.__probe.run('score=250; endGame()'));
      assert.equal(await page.locator('#best').textContent(),'250');
      assert.equal(await page.locator('#overlay').isVisible(),true);
    },{setup:page=>page.addInitScript(()=>{
      for(const method of ['getItem','setItem']) Storage.prototype[method]=()=>{throw new DOMException('Storage blocked','SecurityError');};
    })});
    await check('language toggle translates the whole page without changing schedule',async page=>{
      const initial=await page.locator('html').getAttribute('lang');
      await page.locator('#lang').click();
      const en=initial==='ru';
      assert.equal(await page.locator('h1').textContent(),en?'CVE frontline defense':'Защита рубежа CVE');
      assert.equal(await page.title(),en?'Patchkite — CVE frontline defense':'Patchkite — защита рубежа CVE');
      assert.equal(await page.locator('.contact-block h2 a').textContent(),en?'Contacts':'Контакты');
      assert.equal(await page.locator('#arena').getAttribute('aria-label'),en?'Patchkite game field':'Игровое поле Patchkite');
      assert.match(await page.locator('#wave-count').textContent(),/^60 CVE/);
      await page.locator('#start').click();
      await page.evaluate(()=>window.__probe.run(`wave=[{id:'CVE-2022-10001'},{id:'CVE-2022-10002'},{id:'CVE-2022-10003'}];spawnRequired=3;outcomes=new Map([['CVE-2022-10001','reflected'],['CVE-2022-10002','unreflected']]);reflected=[wave[0]];score=250;hits=1;endGame()`));
      await page.locator('#lang').click();
      assert.equal(await page.locator('#overlay > strong').textContent(),initial==='ru'?'Защита завершена':'Defense complete');
      assert.match(await page.locator('#controls-desktop').textContent(),/250/);
      assert.equal(await page.locator('#round-report > strong').textContent(),initial==='ru'?'ОТЧЁТ РАУНДА':'ROUND REPORT');
      const sections=page.locator('#round-report > section');
      assert.deepEqual(await sections.locator('h3').allTextContents(),initial==='ru'?['НЕ ОТРАЖЕНЫ — ПРОПУСКИ (1)','ОТРАЖЁННЫЕ CVE (1)','ИСХОД НЕИЗВЕСТЕН (1)']:['NOT REFLECTED — MISSED (1)','REFLECTED CVEs (1)','OUTCOME UNKNOWN (1)']);
      assert.deepEqual(await sections.locator('a').allTextContents(),['CVE-2022-10002','CVE-2022-10001','CVE-2022-10003']);
      assert.deepEqual(await sections.first().locator('th').allTextContents(),initial==='ru'?['CVE','Результат']:['CVE','Outcome']);
      assert.equal(await sections.first().locator('th').first().getAttribute('scope'),'col');
      assert.equal(await sections.nth(0).getAttribute('class'),'report-section report-unreflected');
    });
    await check('year loading stops the old round and rejects stale responses',async page=>{
      await page.locator('#start').click();await page.clock.runFor(1000);
      let release,seen;const started=new Promise(resolve=>seen=resolve);
      await page.route('**/assets/cve/2025.json',async route=>{seen();await new Promise(resolve=>release=resolve);await route.continue();});
      await page.locator('#year').selectOption('2025');await started;
      assert.equal(await page.locator('#start').isDisabled(),true,'Start disabled while loading');
      assert.equal(await page.locator('#overlay').isVisible(),true,'old round stops');
      await page.locator('#year').selectOption('2023');
      await page.waitForFunction(()=>document.querySelector('#wave-label').textContent.includes('2023'));
      await page.waitForFunction(()=>!document.querySelector('#start').disabled);
      const oldResponse=page.waitForResponse(response=>response.url().endsWith('/2025.json'));
      release();await (await oldResponse).finished();
      await page.waitForTimeout(100);
      assert.equal(await page.evaluate(()=>window.__probe.run('records[0].year')),2023);
      assert.match(await page.locator('#wave-label').textContent(),/^2023/);
      assert.equal(await page.locator('#start').isEnabled(),true);
      assert.equal(await page.locator('#clock').textContent(),'01:00');
      await page.locator('#start').click();
      assert.equal(await page.evaluate(()=>window.__probe.run('spawnIndex')),0);
    });
    await check('round results have a polite accessible status and best label',async page=>{
      assert.equal(await page.locator('#game-status').count(),1,'result status exists');
      assert.equal(await page.locator('#game-status').getAttribute('role'),'status');
      assert.ok((await page.locator('.personal-best').textContent()).match(/Личный рекорд|Personal best/));
      await page.locator('#start').click();
      await page.evaluate(()=>window.__probe.run('score=250;hits=1;endGame()'));
      assert.match(await page.locator('#game-status').textContent(),/250/);
      await page.locator('#lang').click();
      assert.match(await page.locator('#game-status').textContent(),/250/);
      await page.locator('#start').click();
      assert.equal(await page.locator('#game-status').textContent(),'');
    });
    await check('pointer returns keyboard focus to arena',async page=>{
      await page.locator('#start').click();await page.locator('#lang').click();
      await page.locator('#arena').click({position:{x:100,y:100}});
      assert.equal(await page.evaluate(()=>document.activeElement.id),'arena');
      await page.keyboard.down('d');await page.clock.runFor(200);await page.keyboard.up('d');
      assert.ok(await page.evaluate(()=>window.__probe.run('playerX'))>100);
    });
    await check('restart resets progress before the first animation frame',async page=>{
      await page.locator('#start').click();await page.clock.runFor(10000);
      assert.notEqual(await page.locator('#progress').evaluate(el=>el.style.width),'0%');
      await page.locator('#start').click();
      assert.equal(await page.locator('#progress').evaluate(el=>el.style.width),'0%');
    });
    await check('corrupted personal best recovers to zero',async page=>{
      assert.equal(await page.locator('#best').textContent(),'0');
      await page.locator('#start').click();await page.evaluate(()=>window.__probe.run('score=100;endGame()'));
      assert.equal(await page.locator('#best').textContent(),'100');
    },{setup:page=>page.addInitScript(()=>localStorage.setItem('patchkite.personalBest.v1','not-a-number'))});
    await check('real tick applies fractional CVSS only to the reached rack',async page=>{
      await page.locator('#start').click();
      const state=await page.evaluate(()=>window.__probe.run(`
        cancelAnimationFrame(animation);spawnIndex=spawnRequired;
        for(let hit=0;hit<2;hit++){
          threats=[{record:{id:'CVE-2022-99999',cvss:{score:9.8}},x:rackLayout(canvas.clientWidth,servers.length).centers[3],y:canvas.clientHeight-102,vx:0,vy:0,r:15,critical:true}];
          tick(performance.now());cancelAnimationFrame(animation);
          if(hit===0)window.__firstHp=servers[3].hp;
        }
        ({firstHp:window.__firstHp,servers,health,misses})`));
      assert.ok(Math.abs(state.firstHp-0.2)<1e-12);
      assert.equal(state.servers[3].hp,0);assert.equal(state.servers[3].destroyed,true);
      assert.equal(state.health,90);assert.equal(state.misses,2);
      assert.ok(state.servers.filter(r=>r.index!==3).every(r=>r.hp===10));
    });
    await check('projectile destroys one critical target without rack damage',async page=>{
      await page.locator('#start').click();
      const state=await page.evaluate(()=>window.__probe.run(`
        cancelAnimationFrame(animation);spawnIndex=spawnRequired;
        threats=[{record:{id:'CVE-2022-99999',cvss:{score:9.8}},x:100,y:100,vx:0,vy:0,r:15,critical:true}];
        shots=[{x:100,y:100,vx:0,vy:0,life:1}];tick(performance.now());cancelAnimationFrame(animation);
        ({hits,score,health,shots:shots.length,threats:threats.length,reflected:reflected.length})`));
      assert.deepEqual(state,{hits:1,score:250,health:100,shots:0,threats:0,reflected:1});
    });
    await check('all scheduled targets spawn through complete key-year rounds',async page=>{
      for(const year of ['1999','2021','2022','2023','2025','2026']){
        await page.locator('#year').selectOption(year);
        await page.waitForFunction(()=>!document.querySelector('#start').disabled);
        await page.locator('#start').click();
        // Use the real source IDs/schedule, but neutralize damage only to observe a full minute deterministically.
        const expected=await page.evaluate(()=>window.__probe.run('wave=wave.map(record=>({...record,cvss:null}));spawnRequired'));
        await page.clock.runFor(60020);
        const state=await page.evaluate(()=>window.__probe.run('({spawnIndex,spawnRequired,queue:wave.length,running,health,elapsed})'));
        assert.equal(state.spawnIndex,expected,year);assert.equal(state.running,false,year);
        assert.equal(state.health,100,year);assert.equal(state.elapsed,60,year);
        assert.equal(state.queue,Math.ceil(expected*1.2));
        assert.equal(await page.locator('#clock').textContent(),'00:00');
        console.log(JSON.stringify({year,...state}));
      }
    });
    await check('responsive layout keeps contacts and controls in bounds',async page=>{
      for(const [width,height] of [[320,568],[390,844],[768,1024],[844,390],[1280,900],[1920,1080]]){
        await page.setViewportSize({width,height});
        const state=await page.evaluate(()=>{
          const arena=document.querySelector('.arena-wrap').getBoundingClientRect(),contacts=document.querySelector('.contact-block').getBoundingClientRect();
          return {overflow:document.documentElement.scrollWidth>innerWidth,stacked:contacts.top>=arena.bottom-1,beside:contacts.left>=arena.right-1};
        });
        assert.equal(state.overflow,false,`${width} horizontal overflow`);
        assert.equal(width<=850?state.stacked:state.beside,true,`${width} contacts layout`);
      }
    });
    await check('failed year download cannot start stale data',async page=>{
      await page.route('**/assets/cve/2024.json',route=>route.fulfill({status:200,contentType:'application/json',body:'{"totalPublished":1,"records":[]}'}));
      await page.locator('#year').selectOption('2024');
      await page.waitForFunction(()=>document.querySelector('#wave-count').textContent.includes('empty source'));
      assert.equal(await page.locator('#start').isDisabled(),true);
      assert.equal(await page.evaluate(()=>window.__probe.run('records.length')),0);
      await page.locator('#year').selectOption('2022');await page.waitForFunction(()=>!document.querySelector('#start').disabled);
      await page.locator('#start').click();assert.equal(await page.locator('#overlay').isHidden(),true);
    });
    await check('unmodified 2026 passive wave ends with a consistent result',async page=>{
      await page.locator('#year').selectOption('2026');await page.waitForFunction(()=>!document.querySelector('#start').disabled);
      await page.locator('#start').click();await page.clock.runFor(60020);
      const state=await page.evaluate(()=>window.__probe.run('({running,elapsed,score,hits,misses,health,total:servers.reduce((sum,r)=>sum+r.hp,0),spawnIndex,spawnRequired})'));
      assert.equal(state.running,false);assert.equal(state.hits,0);assert.equal(state.score,0);
      assert.equal(state.total,state.health);assert.ok(state.health>=0&&state.health<=100);
      assert.ok(state.misses>0);assert.ok(state.elapsed<=60);
      assert.ok(state.health===0||state.elapsed===60);
      assert.equal(await page.locator('#overlay').isVisible(),true);
      console.log(JSON.stringify({passive2026:state}));
      await page.locator('#year').selectOption('2022');await page.waitForFunction(()=>!document.querySelector('#start').disabled);
      assert.match(await page.locator('#overlay > strong').textContent(),/Защити стойки|Defend the racks/);
    });
  } finally {await browser.close();}
  console.log(JSON.stringify({auditCases:passed,base}));
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) await audit(`http://127.0.0.1:${process.env.PATCHKITE_PORT||8768}`);

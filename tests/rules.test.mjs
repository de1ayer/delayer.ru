import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {waveCount, chooseWave, isCriticalPixel, outcomeAfterMiss, formatClock, kiteSpeed, moveKite, pointerKitePosition, threatTuning, impactEffectFrame, scheduledWaveCount, buildWaveQueue, spawnTimes, createServerHealth, damageServer, missedThreatDamage, indicatorColor} from '../src/rules.mjs';
const records = [
  {id:'CVE-2022-00001', cvss:{score:9.8}},
  {id:'CVE-2022-00002', cvss:{score:8.1}},
  {id:'CVE-2022-00003', cvss:{score:5.0}},
  {id:'CVE-2022-00004', cvss:null},
  {id:'CVE-2022-00005', cvss:{score:3.1}},
];
test('wave count scales source-snapshot totals from a reference year', () => {
  assert.equal(waveCount(25059), 24);
  assert.equal(waveCount(48244), 46);
  assert.equal(waveCount(26469, 26469), 24);
});
test('wave sampling is stable, exact-sized and retains unscored records explicitly', () => {
  const first = chooseWave(records, 5, 123);
  assert.deepEqual(chooseWave(records, 5, 123), first);
  assert.equal(first.length, 5);
  assert.ok(first.some((item) => item.cvss === null));
});
test('only CVSS 9.5 and above uses tiny critical pixel rule', () => {
  assert.equal(isCriticalPixel({cvss:{score:9.5}}), true);
  assert.equal(isCriticalPixel({cvss:{score:9.4}}), false);
  assert.equal(isCriticalPixel({cvss:null}), false);
});
test('remaining wave time formats a full minute as 01:00', () => {
  assert.equal(formatClock(60), '01:00');
  assert.equal(formatClock(59.2), '00:59');
  assert.equal(formatClock(0), '00:00');
});
test('real 2022 CVE sample makes a critical CVE reachable in its wave', () => {
  const year = JSON.parse(readFileSync(new URL('../assets/cve/2022.json', import.meta.url), 'utf8'));
  const index = JSON.parse(readFileSync(new URL('../assets/cve/index.json', import.meta.url), 'utf8'));
  const baseline = index.years.find((row) => row.year === index.baselineYear).totalPublished;
  const selected = chooseWave(year.records, waveCount(year.totalPublished, baseline), 2022);
  assert.ok(year.records.some(isCriticalPixel), 'source snapshot must include a critical CVE');
  assert.ok(selected.some(isCriticalPixel), 'at least one critical CVE must be available to play');
});

test('miss reduces integrity and ends game at zero', () => {
  assert.deepEqual(outcomeAfterMiss(10, 10), {health:0, ended:true});
  assert.deepEqual(outcomeAfterMiss(10, 4), {health:6, ended:false});
});
test('server damage is isolated and clamped to each rack own hit points', async () => {
  const racks = createServerHealth(10);
  damageServer(racks, 3, 4);
  assert.equal(racks.length, 10);
  assert.equal(racks[3].hp, 6);
  assert.equal(racks[2].hp, 10);
  assert.equal(racks[4].hp, 10);
  damageServer(racks, 3, 99);
  assert.equal(racks[3].hp, 0);
});
test('projectile aim rejects targets at or below the kite and only aims upward', async () => {
  const {aimAngle, projectileVelocity} = await import('../src/rules.mjs');
  assert.equal(aimAngle(100, 300, 120, 340), null);
  assert.equal(aimAngle(100, 300, 120, 300), null);
  const angle = aimAngle(100, 300, 120, 200);
  assert.ok(angle !== null);
  const velocity = projectileVelocity(angle);
  assert.ok(velocity.vy < 0);
  assert.ok(aimAngle(100, 300, 80, 200) < 0);
});
test('kite traverses the scene within one second at desktop and mobile widths', () => {
  for (const width of [390, 768, 1280, 1920]) assert.ok(width / kiteSpeed(width) <= 1);
});

test('critical target is guaranteed in a wave when the source year contains one', () => {
  const critical = {id:'CVE-2022-99999', cvss:{score:9.8}};
  const chosen = chooseWave([...records, critical], 1, 17);
  assert.ok(chosen.some((item) => item.id === critical.id));
});

test('touch and pointer input place the kite inside the playfield', () => {
  assert.equal(pointerKitePosition(390, 5), 24);
  assert.equal(pointerKitePosition(390, 200), 200);
  assert.equal(pointerKitePosition(390, 500), 366);
  assert.equal(moveKite(195, 390, 0.25, -1), 24);
  assert.equal(moveKite(195, 390, 0.25, 1), 366);
});

test('keyboard movement remains responsive and bounded', () => {
  assert.equal(moveKite(195, 390, 0.1, -1), 121);
  assert.equal(moveKite(195, 390, 0.1, 1), 269);
});

test('falling target speed increases by ten percent without changing spawn interval', () => {
  const pacing = threatTuning(24);
  assert.equal(pacing.spawnInterval, 60 / 24);
  assert.equal(pacing.densityMultiplier, 1.25);
  assert.equal(pacing.verticalSpeed.normalMin, 74.25);
  assert.equal(pacing.verticalSpeed.normalMax, 113.85);
  assert.equal(pacing.verticalSpeed.critical, 272.25);
  assert.equal(pacing.criticalHorizontalSpeed, 82.5);
  assert.ok((24 - 1) * pacing.spawnInterval < 60);
});

test('ten racks share a 100 HP pool and CVSS damage preserves fractions and destroys at zero', () => {
  const racks = createServerHealth(10);
  assert.equal(racks.length, 10);
  assert.equal(racks.reduce((sum, rack) => sum + rack.maxHp, 0), 100);
  assert.ok(racks.every((rack) => rack.hp === 10 && rack.maxHp === 10));
  damageServer(racks, 2, 7.5);
  assert.equal(racks[2].hp, 2.5);
  damageServer(racks, 2, 9.8);
  assert.equal(racks[2].hp, 0);
  assert.equal(racks[2].destroyed, true);
  damageServer(racks, 3, 9.8);
  assert.ok(Math.abs(racks[3].hp - 0.2) < 1e-12);
  assert.equal(racks[3].destroyed, false);
});

test('target year remains selectable but year and cube tier markers are absent from presentation', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const app = readFileSync(new URL('../src/app.mjs', import.meta.url), 'utf8');
  assert.match(html, /id="year"/);
  assert.doesNotMatch(html, /tierLegend|year-legend|🟩|🟨|🟥/);
  assert.doesNotMatch(app, /fillText\(t\.record\.id|yearTier|tierLegend|record\.id,t\.x/);
});

test('only a missed CVE applies its numeric CVSS to a rack, never a player shot', () => {
  const app = readFileSync(new URL('../src/app.mjs', import.meta.url), 'utf8');
  assert.equal((app.match(/damageServer\(/g) || []).length, 1);
  assert.match(app, /damageServer\(servers,rack,missedThreatDamage\(t\.record\)\)/);
  assert.match(app, /if\(health===0\)\{endGame\(\);return;\}/);
  assert.match(app, /function drawRack\(x,y,rw,rh,index,now\)\{if\(servers\[index\]\.destroyed\)return;/);
});

test('a missed blue CVE target deals its numeric CVSS damage to the reached rack', () => {
  const blueTarget = {id:'CVE-2022-00003', cvss:{score:5.0}};
  const racks = createServerHealth(10);
  const damage = missedThreatDamage(blueTarget);
  damageServer(racks, 4, damage);
  assert.equal(damage, 5);
  assert.equal(racks[4].hp, 5);
  assert.equal(racks[3].hp, 10);
});

test('missed CVEs preserve fractional CVSS and player shots have no rack damage path', () => {
  assert.equal(missedThreatDamage({cvss:{score:7.5}}), 7.5);
  assert.equal(missedThreatDamage({cvss:null}), 0);
  const app = readFileSync(new URL('../src/app.mjs', import.meta.url), 'utf8');
  assert.equal((app.match(/damageServer\(/g) || []).length, 1);
  assert.match(app, /missedThreatDamage\(t\.record\)/);
});

test('rack indicators blink at different rates and all turn red during hit feedback', () => {
  const rack = createServerHealth(1)[0];
  const samples = [0, 100, 200, 300, 400, 500, 600, 700, 800, 900];
  assert.notDeepEqual(samples.map(now => indicatorColor(rack, 0, now)), samples.map(now => indicatorColor(rack, 1, now)));
  rack.hitUntil = 1200;
  assert.ok([0, 1, 2, 3].every(index => indicatorColor(rack, index, 1100) === '#fb7185'));
  assert.notEqual(indicatorColor(rack, 0, 1300), '#fb7185');
});

test('targets carry a centered hanging charge and nested thin orthogonal cables avoid crossing routes', () => {
  const app = readFileSync(new URL('../src/app.mjs', import.meta.url), 'utf8');
  assert.match(app, /pixelRect\(t\.x-1,t\.y\+t\.r-1,3,10,'#c0a777'\)/);
  assert.match(app, /pixelRect\(t\.x-4,t\.y\+t\.r\+9,9,7,'#d62828'\)/);
  assert.match(app, /const cablePairs=\[\[0,9\],\[1,8\],\[2,7\],\[3,6\],\[4,5\]\]/);
  assert.match(app, /bend=ground-8-\(cablePairs\.length-c-1\)\*5/);
  assert.match(app, /ctx\.lineWidth=1;ctx\.beginPath\(\);ctx\.moveTo\(ax,ay\);ctx\.lineTo\(ax,bend\);ctx\.lineTo\(bx,bend\);ctx\.lineTo\(bx,by\);ctx\.stroke\(\)/);
  assert.match(app, /ctx\.arc\(px,py,3,0,Math\.PI\*2\)/);
});

test('every standard round has scheduled spawns through 60s and a 20 percent queue reserve', () => {
  const required = scheduledWaveCount(24);
  const queue = buildWaveQueue(records, required, 2022);
  const times = spawnTimes(required);
  assert.equal(required, 60);
  assert.equal(queue.length, 72);
  assert.ok(queue.length >= Math.ceil(required * 1.2));
  assert.equal(times.length, required);
  assert.equal(times[0], 0);
  assert.ok(times.at(-1) < 60 && times.at(-1) >= 59);
  assert.ok(times.every((time, index) => index === 0 || time - times[index - 1] <= 1));
  assert.ok(new Set(queue.map((item) => item.id)).size < queue.length, 'scarce years reuse source CVEs without mutating them');
});

test('high-volume years retain their existing event rate and receive reserve', () => {
  const required = scheduledWaveCount(88);
  const queue = buildWaveQueue(records, required, 2026);
  assert.equal(required, 158);
  assert.equal(queue.length, 190);
  assert.ok(required / 60 >= 88 / (42 * 0.8));
  assert.ok(spawnTimes(required).at(-1) < 60);
});

test('bundled year schedules never lower the previous appearance rate', () => {
  const index = JSON.parse(readFileSync(new URL('../assets/cve/index.json', import.meta.url), 'utf8'));
  const baseline = index.years.find((row) => row.year === index.baselineYear).totalPublished;
  for (const year of index.years) {
    const current = waveCount(year.totalPublished, baseline);
    const scheduled = scheduledWaveCount(current);
    assert.ok(scheduled / 60 >= current / (42 * 0.8), `${year.year} appearance rate must be preserved`);
  }
});

test('rack impact animation has a short bounded lifetime', () => {
  assert.deepEqual(impactEffectFrame({startedAt:100, x:20, y:30}, 100), {progress:0, x:20, y:30});
  assert.ok(impactEffectFrame({startedAt:100, x:20, y:30}, 280).progress > 0);
  assert.equal(impactEffectFrame({startedAt:100, x:20, y:30}, 460), null);
});

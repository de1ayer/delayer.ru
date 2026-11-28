import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {waveCount, chooseWave, isCriticalPixel, outcomeAfterMiss, formatClock, kiteSpeed} from '../src/rules.mjs';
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
  const {createServerHealth, damageServer} = await import('../src/rules.mjs');
  const racks = createServerHealth(10, 10);
  damageServer(racks, 3, 4);
  assert.equal(racks.length, 10);
  assert.equal(racks[3].hp, 6);
  assert.equal(racks[2].hp, 10);
  assert.equal(racks[4].hp, 10);
  damageServer(racks, 3, 99);
  assert.equal(racks[3].hp, 0);
});
test('projectile velocity is immutable aim direction and keyboard fire is vertical', async () => {
  const {projectileVelocity} = await import('../src/rules.mjs');
  assert.deepEqual(projectileVelocity(0), {vx:0, vy:-520});
  const diagonal = projectileVelocity(Math.PI / 4);
  assert.ok(diagonal.vx > 0 && diagonal.vy < 0);
});
test('kite traverses the scene within one second at desktop and mobile widths', () => {
  for (const width of [390, 768, 1280, 1920]) assert.ok(width / kiteSpeed(width) <= 1);
});

test('critical target is guaranteed in a wave when the source year contains one', () => {
  const critical = {id:'CVE-2022-99999', cvss:{score:9.8}};
  const chosen = chooseWave([...records, critical], 1, 17);
  assert.ok(chosen.some((item) => item.id === critical.id));
});

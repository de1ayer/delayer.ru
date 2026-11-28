import test from 'node:test';
import assert from 'node:assert/strict';
import {waveCount, chooseWave, isCriticalPixel, outcomeAfterMiss, formatClock} from '../src/rules.mjs';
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
test('miss reduces integrity and ends game at zero', () => {
  assert.deepEqual(outcomeAfterMiss(10, 10), {health:0, ended:true});
  assert.deepEqual(outcomeAfterMiss(10, 4), {health:6, ended:false});
});

const BANDS = ['critical', 'high', 'medium', 'low', 'unscored'];

export function waveCount(publishedTotal, baselineTotal = 25059) {
  if (!Number.isInteger(publishedTotal) || publishedTotal < 0 || !Number.isInteger(baselineTotal) || baselineTotal <= 0) throw new RangeError('counts must be non-negative and baselineTotal positive');
  return Math.max(1, Math.floor((24 * publishedTotal / baselineTotal) + 0.5));
}

function band(record) {
  const score = record?.cvss?.score;
  if (score == null) return 'unscored';
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

function seededOrder(items, seed, group) {
  let state = (Number(seed) ^ group.charCodeAt(0) * 2654435761) >>> 0;
  return [...items].sort((a, b) => {
    const hash = (id) => {
      let h = state;
      for (const c of id) h = Math.imul(h ^ c.charCodeAt(0), 16777619) >>> 0;
      return h;
    };
    return hash(a.id) - hash(b.id) || a.id.localeCompare(b.id);
  });
}

export function chooseWave(records, count, seed = 1) {
  if (!Array.isArray(records) || !Number.isInteger(count) || count < 0) throw new TypeError('invalid wave input');
  if (!records.length || !count) return [];
  const groups = Object.fromEntries(BANDS.map((key) => [key, []]));
  for (const record of records) groups[band(record)].push(record);
  const exact = BANDS.map((key, index) => {
    const value = count * groups[key].length / records.length;
    return {key, index, floor: Math.floor(value), remainder: value - Math.floor(value)};
  });
  const assigned = exact.reduce((sum, row) => sum + row.floor, 0);
  exact.sort((a, b) => b.remainder - a.remainder || a.index - b.index);
  for (let i = 0; i < count - assigned; i++) exact[i % exact.length].floor++;
  const selected = [];
  for (const row of exact) {
    const take = Math.min(row.floor, groups[row.key].length);
    selected.push(...seededOrder(groups[row.key], seed, row.key).slice(0, take));
  }
  const criticalPool = seededOrder(records.filter(isCriticalPixel), seed, 'critical-target');
  if (count > 0 && criticalPool.length && !selected.some(isCriticalPixel)) {
    const replaceAt = selected.findIndex((item) => !isCriticalPixel(item));
    if (replaceAt >= 0) selected[replaceAt] = criticalPool[0];
    else selected.push(criticalPool[0]);
  }
  if (selected.length < Math.min(count, records.length)) {
    const used = new Set(selected.map((item) => item.id));
    selected.push(...seededOrder(records.filter((item) => !used.has(item.id)), seed, 'overflow').slice(0, Math.min(count, records.length) - selected.length));
  }
  return seededOrder(selected, seed, 'shuffle');
}

export function isCriticalPixel(record) {
  return record?.cvss?.score >= 9.5;
}

export function createServerHealth(count = 10, totalHp = 100) {
  if (!Number.isInteger(count) || count < 1 || !Number.isFinite(totalHp) || totalHp <= 0) throw new RangeError('count and totalHp must be positive');
  const maxHp = totalHp / count;
  return Array.from({length: count}, (_, index) => ({index, hp: maxHp, maxHp, destroyed: false}));
}

export function damageServer(servers, index, amount = 1) {
  if (!Array.isArray(servers) || !Number.isInteger(index) || !Number.isFinite(amount) || amount < 0) throw new TypeError('invalid server damage input');
  const server = servers[index];
  if (!server) return null;
  server.hp = Math.max(0, server.hp - amount);
  server.destroyed = server.hp === 0;
  return server.hp;
}

export function missedThreatDamage(record) {
  const score = record?.cvss?.score;
  return Number.isFinite(score) && score > 0 ? score : 0;
}

export function indicatorColor(server, indicatorIndex, now) {
  if (!server || !Number.isInteger(indicatorIndex) || indicatorIndex < 0 || !Number.isFinite(now)) throw new TypeError('invalid indicator input');
  if (now < (server.hitUntil || 0)) return '#fb7185';
  const period = 360 + indicatorIndex * 170;
  const phase = ((now + indicatorIndex * 137) % period) / period;
  return phase < 0.56 ? '#a3e635' : '#34445c';
}

export function kiteSpeed(width) {
  if (!Number.isFinite(width) || width <= 0) throw new RangeError('width must be positive and finite');
  return Math.max(74, width * 0.135);
}

export function cvssLabel(record, missing = '—') {
  const score = record?.cvss?.score;
  return Number.isFinite(score) ? score.toFixed(1) : missing;
}

export function cvssTargetColor(record) {
  const score = record?.cvss?.score;
  if (!Number.isFinite(score)) return '#d1d5db';
  if (score >= 9.5) return '#ef476f';
  if (score >= 9) return '#ff7b54';
  if (score >= 7) return '#f9c74f';
  if (score >= 4) return '#4cc9f0';
  return '#80ed99';
}

export function fallingSpeed(record, pacing, random = Math.random) {
  const speeds = pacing?.verticalSpeed;
  if (!speeds || !['unscored','lowMin','lowMax','mediumMin','mediumMax','highMin','highMax','critical'].every(key=>Number.isFinite(speeds[key])) || typeof random !== 'function') throw new TypeError('invalid falling speed input');
  const score = record?.cvss?.score;
  if (!Number.isFinite(score)) return speeds.unscored;
  if (score >= 9) return speeds.critical;
  const range = score >= 7 ? [speeds.highMin,speeds.highMax] : score >= 4 ? [speeds.mediumMin,speeds.mediumMax] : [speeds.lowMin,speeds.lowMax];
  return range[0] + random() * (range[1] - range[0]);
}

export function rackLayout(width, count = null) {
  if (!Number.isFinite(width) || width <= 0) throw new RangeError('width must be positive and finite');
  const margin = 15, maxRackWidth = 56, maxGap = 8, minRackWidth = 18;
  const rackCount = count ?? Math.max(10, Math.ceil((width - margin * 2 + maxGap) / (maxRackWidth + maxGap)));
  if (!Number.isInteger(rackCount) || rackCount < 1) throw new RangeError('rack count must be a positive integer');
  let gap = rackCount === 1 ? 0 : Math.min(maxGap, Math.max(0, (width - margin * 2 - rackCount * minRackWidth) / (rackCount - 1)));
  const rackWidth = Math.max(1, Math.min(maxRackWidth, (width - margin * 2 - gap * (rackCount - 1)) / rackCount));
  if(count !== null && rackCount > 1) gap = Math.max(gap, (width - margin * 2 - rackCount * rackWidth) / (rackCount - 1));
  const usedWidth = rackCount * rackWidth + (rackCount - 1) * gap;
  const left = (width - usedWidth) / 2;
  const centers = Array.from({length: rackCount}, (_, index) => left + index * (rackWidth + gap) + rackWidth / 2);
  return {width, count: rackCount, rackWidth, gap, left, centers};
}

export function rackIndexAt(x, layout) {
  if (!Number.isFinite(x) || !layout || !Array.isArray(layout.centers) || !layout.centers.length || !layout.centers.every(Number.isFinite)) throw new TypeError('invalid rack mapping input');
  let nearest = 0;
  for (let index = 1; index < layout.centers.length; index++) {
    if (Math.abs(x - layout.centers[index]) < Math.abs(x - layout.centers[nearest])) nearest = index;
  }
  return nearest;
}

export function pointerKitePosition(width, pointerX) {
  if (!Number.isFinite(width) || width <= 0 || !Number.isFinite(pointerX)) throw new RangeError('width and pointerX must be finite; width must be positive');
  return Math.max(24, Math.min(width - 24, pointerX));
}

export function moveKite(currentX, width, seconds, direction, speedMultiplier = 1) {
  if (![currentX, width, seconds, direction, speedMultiplier].every(Number.isFinite) || width <= 0 || seconds < 0 || speedMultiplier <= 0) throw new RangeError('invalid kite movement input');
  return pointerKitePosition(width, currentX + Math.sign(direction) * kiteSpeed(width) * seconds * speedMultiplier);
}

export function threatTuning(waveLength) {
  if (!Number.isInteger(waveLength) || waveLength < 1) throw new RangeError('waveLength must be a positive integer');
  const speedMultiplier = 1.65;
  return {
    spawnInterval: 60 / waveLength,
    densityMultiplier: 1.25,
    // Disjoint ranges preserve strict CVSS ordering; critical retains the former 165 × 1.65 cap.
    verticalSpeed: {unscored: 45 * speedMultiplier, lowMin: 46 * speedMultiplier, lowMax: 50 * speedMultiplier, mediumMin: 51 * speedMultiplier, mediumMax: 60 * speedMultiplier, highMin: 61 * speedMultiplier, highMax: 69 * speedMultiplier, critical: 165 * speedMultiplier},
    criticalHorizontalSpeed: 55 * 1.5,
  };
}

export function scheduledWaveCount(currentCount) {
  if (!Number.isInteger(currentCount) || currentCount < 1) throw new RangeError('currentCount must be a positive integer');
  return Math.max(60, Math.ceil(currentCount * 60 / (42 * 0.8)));
}

export function buildWaveQueue(records, scheduledCount, seed = 1) {
  if (!Array.isArray(records) || !Number.isInteger(scheduledCount) || scheduledCount < 1) throw new TypeError('invalid wave queue input');
  if (!records.length) return [];
  const needed = Math.ceil(scheduledCount * 1.2);
  const sample = chooseWave(records, Math.min(scheduledCount, records.length), seed);
  return Array.from({length: needed}, (_, index) => sample[index % sample.length]);
}

export function spawnTimes(scheduledCount) {
  if (!Number.isInteger(scheduledCount) || scheduledCount < 1) throw new RangeError('scheduledCount must be a positive integer');
  return Array.from({length: scheduledCount}, (_, index) => index * 60 / scheduledCount);
}


export function impactEffectFrame(effect, now, duration = 360) {
  if (!effect || !Number.isFinite(effect.startedAt) || !Number.isFinite(effect.x) || !Number.isFinite(effect.y) || !Number.isFinite(now) || !Number.isFinite(duration) || duration <= 0) throw new TypeError('invalid impact effect input');
  const age = now - effect.startedAt;
  if (age < 0 || age >= duration) return null;
  return {progress: age / duration, x: effect.x, y: effect.y};
}

export function aimAngle(originX, originY, targetX, targetY) {
  if (![originX, originY, targetX, targetY].every(Number.isFinite)) throw new TypeError('aim coordinates must be finite');
  const rise = originY - targetY;
  if (rise <= 0) return null;
  return Math.atan2(targetX - originX, rise);
}

export function projectileVelocity(angle = 0, speed = 520) {
  if (!Number.isFinite(angle) || !Number.isFinite(speed) || speed <= 0) throw new RangeError('angle must be finite and speed positive');
  return {vx: Math.sin(angle) * speed, vy: -Math.cos(angle) * speed};
}

export function formatClock(seconds) {
  const remaining = Math.max(0, Math.floor(seconds));
  return `${String(Math.floor(remaining / 60)).padStart(2, '0')}:${String(remaining % 60).padStart(2, '0')}`;
}

export function recordReportOutcome(outcomes, id, status) {
  if (status === 'unreflected' || outcomes.get(id) !== 'unreflected') outcomes.set(id, status);
}

export function partitionReportRecords(records, outcomes) {
  const groups = {unreflected: [], reflected: [], unknown: []};
  const seen = new Set();
  for (const record of records) {
    if (!record?.id || seen.has(record.id)) continue;
    seen.add(record.id);
    const status = outcomes.get(record.id);
    groups[status === 'unreflected' ? 'unreflected' : status === 'reflected' ? 'reflected' : 'unknown'].push(record);
  }
  return groups;
}

export function outcomeAfterMiss(health, damage = 10) {
  const next = Math.max(0, health - damage);
  return {health: next, ended: next === 0};
}

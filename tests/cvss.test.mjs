import test from 'node:test';
import assert from 'node:assert/strict';
import { calculateCvss31, parseVectorString } from '../src/cvss/cvss_calculator.mjs';

test('CVSS v3.1 Calculator - exact base score calculation for standard vectors', () => {
  // Classic Network Critical RCE vector
  const critical = calculateCvss31({
    av: 'N',
    ac: 'L',
    pr: 'N',
    ui: 'N',
    s: 'U',
    c: 'H',
    i: 'H',
    a: 'H',
  });
  assert.equal(critical.score, 9.8);
  assert.equal(critical.severity, 'CRITICAL');

  // Heartbleed vector
  const heartbleed = calculateCvss31({
    av: 'N',
    ac: 'L',
    pr: 'N',
    ui: 'N',
    s: 'U',
    c: 'H',
    i: 'N',
    a: 'N',
  });
  assert.equal(heartbleed.score, 7.5);
  assert.equal(heartbleed.severity, 'HIGH');

  // Local Low impact
  const low = calculateCvss31({
    av: 'P',
    ac: 'H',
    pr: 'H',
    ui: 'R',
    s: 'U',
    c: 'L',
    i: 'N',
    a: 'N',
  });
  assert.ok(low.score <= 3.9);
  assert.ok(low.severity === 'LOW' || low.severity === 'NONE');
});

test('CVSS v3.1 Calculator - parseVectorString', () => {
  const vec = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
  const result = parseVectorString(vec);
  assert.equal(result.score, 9.8);
  assert.equal(result.severity, 'CRITICAL');
});

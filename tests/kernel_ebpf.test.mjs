import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { RuleManager } from '../src/rules/rule_manager.mjs';

const manager = new RuleManager();

test('C-SEC-015 - detects sleeping function and GFP_KERNEL inside spinlock', () => {
  const vulnPath = path.resolve('fixtures/vulnerable/c_sec_015_kernel_sleep.c');
  const source = fs.readFileSync(vulnPath, 'utf8');
  const findings = manager.auditSource(source, vulnPath);

  const r15Findings = findings.filter((f) => f.ruleId === 'C-SEC-015');
  assert.equal(r15Findings.length, 2, 'Expected 2 findings for C-SEC-015');
  assert.ok(r15Findings.some((f) => f.message.includes('msleep')));
  assert.ok(r15Findings.some((f) => f.message.includes('GFP_KERNEL')));
});

test('C-SEC-015 - allows GFP_ATOMIC and sleeping after unlock', () => {
  const safePath = path.resolve('fixtures/safe/c_sec_015_kernel_sleep.c');
  const source = fs.readFileSync(safePath, 'utf8');
  const findings = manager.auditSource(source, safePath);

  const r15Findings = findings.filter((f) => f.ruleId === 'C-SEC-015');
  assert.equal(r15Findings.length, 0, 'Expected 0 findings for safe fixture');
});

test('C-SEC-016 - detects missing unlock on early exit and double locking', () => {
  const vulnPath = path.resolve('fixtures/vulnerable/c_sec_016_kernel_lock_balance.c');
  const source = fs.readFileSync(vulnPath, 'utf8');
  const findings = manager.auditSource(source, vulnPath);

  const r16Findings = findings.filter((f) => f.ruleId === 'C-SEC-016');
  assert.ok(r16Findings.length >= 2, 'Expected at least 2 findings for C-SEC-016');
  assert.ok(r16Findings.some((f) => f.message.includes('Early exit')));
  assert.ok(r16Findings.some((f) => f.message.includes('Double acquisition')));
});

test('C-SEC-016 - allows balanced unlock and sequential re-locking', () => {
  const safePath = path.resolve('fixtures/safe/c_sec_016_kernel_lock_balance.c');
  const source = fs.readFileSync(safePath, 'utf8');
  const findings = manager.auditSource(source, safePath);

  const r16Findings = findings.filter((f) => f.ruleId === 'C-SEC-016');
  assert.equal(r16Findings.length, 0, 'Expected 0 findings for safe fixture');
});

test('C-SEC-017 - detects packet access without bounds check and stack exceeding 512B', () => {
  const vulnPath = path.resolve('fixtures/vulnerable/c_sec_017_ebpf_bounds.c');
  const source = fs.readFileSync(vulnPath, 'utf8');
  const findings = manager.auditSource(source, vulnPath);

  const r17Findings = findings.filter((f) => f.ruleId === 'C-SEC-017');
  assert.equal(r17Findings.length, 2, 'Expected 2 findings for C-SEC-017');
  assert.ok(r17Findings.some((f) => f.message.includes('Direct packet access')));
  assert.ok(r17Findings.some((f) => f.message.includes('512-byte')));
});

test('C-SEC-017 - allows guarded packet access and stack usage under 512B', () => {
  const safePath = path.resolve('fixtures/safe/c_sec_017_ebpf_bounds.c');
  const source = fs.readFileSync(safePath, 'utf8');
  const findings = manager.auditSource(source, safePath);

  const r17Findings = findings.filter((f) => f.ruleId === 'C-SEC-017');
  assert.equal(r17Findings.length, 0, 'Expected 0 findings for safe fixture');
});

test('C-SEC-018 - detects socket buffer UAF and skb_put without tailroom check', () => {
  const vulnPath = path.resolve('fixtures/vulnerable/c_sec_018_sk_buff_lifecycle.c');
  const source = fs.readFileSync(vulnPath, 'utf8');
  const findings = manager.auditSource(source, vulnPath);

  const r18Findings = findings.filter((f) => f.ruleId === 'C-SEC-018');
  assert.equal(r18Findings.length, 2, 'Expected 2 findings for C-SEC-018');
  assert.ok(r18Findings.some((f) => f.message.includes('Use-After-Free')));
  assert.ok(r18Findings.some((f) => f.message.includes('skb_tailroom')));
});

test('C-SEC-018 - allows guarded tailroom check and zero-after-free', () => {
  const safePath = path.resolve('fixtures/safe/c_sec_018_sk_buff_lifecycle.c');
  const source = fs.readFileSync(safePath, 'utf8');
  const findings = manager.auditSource(source, safePath);

  const r18Findings = findings.filter((f) => f.ruleId === 'C-SEC-018');
  assert.equal(r18Findings.length, 0, 'Expected 0 findings for safe fixture');
});

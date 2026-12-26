import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  parseCompileCommands,
  extractCompilerFlags,
  auditCompileCommands,
} from '../src/core/compile_commands.mjs';
import { RuleManager } from '../src/rules/rule_manager.mjs';

const ccPath = path.resolve('fixtures/compile_commands/compile_commands.json');
const cliPath = path.resolve('bin/c-vulncore.mjs');

test('compile_commands - parses compile_commands.json array', () => {
  const entries = parseCompileCommands(ccPath);
  assert.ok(Array.isArray(entries));
  assert.equal(entries.length, 1);
  assert.equal(entries[0].file, 'src/main.c');
});

test('compile_commands - extracts compiler flags, definitions, and includes', () => {
  const entries = parseCompileCommands(ccPath);
  const flags = extractCompilerFlags(entries[0]);

  assert.equal(flags.file.replace(/\\/g, '/'), path.resolve('fixtures/compile_commands/src/main.c').replace(/\\/g, '/'));
  assert.equal(flags.defines.get('APP_VERSION'), '1.1.0');
  assert.ok(flags.includeDirs.some((dir) => dir.replace(/\\/g, '/').endsWith('fixtures/compile_commands/include')));
  assert.ok(flags.flags.includes('-Wall'));
});

test('compile_commands - audits compilation database and flags vulnerabilities', () => {
  const manager = new RuleManager();
  const res = auditCompileCommands(ccPath, manager);

  assert.equal(res.totalUnits, 1);
  assert.equal(res.auditedFiles, 1);
  assert.ok(res.findings.length > 0);
  assert.equal(res.findings[0].ruleId, 'C-SEC-001');
});

test('compile_commands - CLI runs scan with -p / --compile-commands', () => {
  const res = spawnSync(process.execPath, [cliPath, '-p', ccPath, '--format', 'json'], {
    encoding: 'utf8',
  });
  assert.equal(res.status, 0);

  const json = JSON.parse(res.stdout);
  assert.equal(json.engine, 'c-vulncore');
  assert.ok(json.findings.length > 0);
  assert.equal(json.findings[0].ruleId, 'C-SEC-001');
});

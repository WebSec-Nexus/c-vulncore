import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';

const cliPath = path.resolve('bin/c-vulncore.mjs');

test('CLI - prints version flag --version', () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve('package.json'), 'utf8'));
  const res = spawnSync(process.execPath, [cliPath, '--version'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  assert.ok(res.stdout.includes(`c-vulncore v${pkg.version}`));
});

test('CLI - prints help flag --help', () => {
  const res = spawnSync(process.execPath, [cliPath, '--help'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  assert.ok(res.stdout.includes('Enterprise C/C++'));
});

test('CLI - runs scan with --format json', () => {
  const target = path.resolve('fixtures/vulnerable/c_sec_001_buffer_overflow.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', target, '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);

  const json = JSON.parse(res.stdout);
  assert.equal(json.engine, 'c-vulncore');
  assert.ok(json.findings.length > 0);
  assert.equal(json.findings[0].ruleId, 'C-SEC-001');
});

test('CLI - runs scan with --format sarif', () => {
  const target = path.resolve('fixtures/vulnerable/c_sec_001_buffer_overflow.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', target, '--format', 'sarif'], { encoding: 'utf8' });
  assert.equal(res.status, 0);

  const sarif = JSON.parse(res.stdout);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'c-vulncore');
  assert.ok(sarif.runs[0].results.length > 0);
});

test('CLI - exits with code 1 on --fail-on critical when critical findings exist', () => {
  const target = path.resolve('fixtures/vulnerable/c_sec_001_buffer_overflow.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', target, '--fail-on', 'critical'], { encoding: 'utf8' });
  assert.equal(res.status, 1);
});

test('CLI - respects --sast-only and --sca-only flags', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_001_buffer_overflow.c');

  // Scanning C file with --sca-only should yield 0 findings because it skips SAST
  const resScaOnly = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--sca-only', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(resScaOnly.status, 0);
  const jsonSca = JSON.parse(resScaOnly.stdout);
  assert.equal(jsonSca.summary.total, 0, 'Expected 0 findings when scanning C source with --sca-only');

  // Scanning with --sast-only should find the vulnerability
  const resSastOnly = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--sast-only', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(resSastOnly.status, 0);
  const jsonSast = JSON.parse(resSastOnly.stdout);
  assert.ok(jsonSast.summary.total > 0, 'Expected findings when scanning C source with --sast-only');
});

test('CLI - runs scan with --formal and --smt-dump', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_019_formal_bounds.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--formal', '--smt-dump'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  assert.ok(res.stdout.includes('Formal Verification (SMT)'));
  assert.ok(res.stdout.includes('=== Formal Verification SMT Proofs & Invariants ==='));
  assert.ok(res.stdout.includes('PROVEN_VULNERABLE'));
});

test('CLI - runs scan with --fuzz flag and detects divergent crash', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_020_fuzz_crash.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--fuzz', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  const fuzzFinding = json.findings.find((f) => f.ruleId === 'C-SEC-020');
  assert.ok(fuzzFinding, 'Expected C-SEC-020 finding');
  assert.equal(fuzzFinding.sanitizerVerdict, 'CONFIRMED_BY_ASAN');
  assert.ok(json.summary.fuzzing);
  assert.ok(json.summary.fuzzing.divergentCrashes >= 1);
});

test('CLI - runs scan with --ebpf flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_026_ebpf_verifier.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--ebpf', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.ebpf);
  assert.ok(json.summary.ebpf.verifierRejectedCount > 0);
});

test('CLI - runs scan with --confidential flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_030_confidential_page_state.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--confidential', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.confidential);
  assert.ok(json.summary.confidential.totalConfidentialViolations > 0);
});

test('CLI - runs scan with --pqc flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_032_pqc_migration.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--pqc', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.pqc);
  assert.ok(json.summary.pqc.totalPqcViolations > 0);
  assert.ok(json.summary.pqc.pqcMigrationViolations > 0);
});

test('CLI - runs scan with --enclave flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_034_enclave_aep.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--enclave', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.enclave);
  assert.ok(json.summary.enclave.totalEnclaveViolations > 0);
});

test('CLI - runs scan with --qkd flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_036_qkd_sifting.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--qkd', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.qkd);
  assert.ok(json.summary.qkd.totalQkdPhotonicViolations > 0);
  assert.ok(json.summary.qkd.qberAbortViolations > 0);
});

test('CLI - runs scan with --neural flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_038_neural_tensor_dim.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--neural', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.neural);
  assert.ok(json.summary.neural.totalNeuralAiViolations > 0);
  assert.ok(json.summary.neural.tensorDimViolations > 0);
});

test('CLI - runs scan with --microcode flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_040_microcode_fault.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--microcode', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.microcode);
  assert.ok(json.summary.microcode.totalMicrocodeBootromViolations > 0);
  assert.ok(json.summary.microcode.microcodeFaultViolations > 0);
});

test('CLI - runs scan with --gpu flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_042_gpu_shared_bounds.cu');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--gpu', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.gpu);
  assert.ok(json.summary.gpu.totalGpuViolations > 0);
  assert.ok(json.summary.gpu.sharedBoundsOverflows > 0);
});

test('CLI - runs scan with --zk flag', () => {
  const vulnCpp = path.resolve('fixtures/vulnerable/c_sec_044_zk_underconstrained.cpp');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnCpp, '--zk', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.zk);
  assert.ok(json.summary.zk.totalZkViolations > 0);
  assert.ok(json.summary.zk.underconstrainedDivisions > 0);
});

test('CLI - runs scan with --ebpf-lsm flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_046_ebpf_lsm_bypass.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--ebpf-lsm', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.ebpf);
  assert.ok(json.summary.ebpf.lsmSecurityBypasses > 0);
});

test('CLI - runs scan with --qkd-reconciliation flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_048_qkd_reconciliation.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--qkd-reconciliation', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.qkd);
  assert.ok(json.summary.qkd.reconciliationLeakViolations > 0);
});

test('CLI - runs scan with --privacy-amplification flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_049_privacy_amplification.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--privacy-amplification', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.qkd);
  assert.ok(json.summary.qkd.privacyAmplificationViolations > 0);
});

test('CLI - runs scan with --cloaking flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_050_memory_cloaking.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--cloaking', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.confidential);
  assert.ok(json.summary.confidential.memoryCloakingViolations > 0);
});

test('CLI - runs scan with --gpa-aliasing flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_051_gpa_aliasing.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--gpa-aliasing', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.confidential);
  assert.ok(json.summary.confidential.gpaAliasingViolations > 0);
});

test('CLI - runs scan with --rot flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_054_hardware_bus_interception.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--rot', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-054'));
  assert.ok(json.summary.rot);
  assert.ok(json.summary.rot.totalRotViolations > 0);
  assert.ok(json.summary.rot.busInterceptionViolations > 0);
});

test('CLI - runs scan with --bus-crypto flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_054_hardware_bus_interception.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--bus-crypto', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-054'));
  assert.ok(json.summary.rot);
  assert.ok(json.summary.rot.unencryptedTransferViolations > 0);
  assert.ok(json.summary.rot.missingHmacAuthViolations > 0);
  assert.ok(json.summary.rot.commandReplayViolations > 0);
  assert.ok(json.summary.rot.physicalTamperViolations > 0);
});

test('CLI - runs scan with --tpm-state flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_055_tpm_command_state.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--tpm-state', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-055'));
  assert.ok(json.summary.rot);
  assert.ok(json.summary.rot.totalRotViolations > 0);
  assert.ok(json.summary.rot.tpmStateViolations > 0);
  assert.ok(json.summary.rot.staleQuoteNonceViolations > 0);
  assert.ok(json.summary.rot.commandSequenceDesyncViolations > 0);
  assert.ok(json.summary.rot.policyAuthorizeUnverifiedViolations > 0);
  assert.ok(json.summary.rot.handleLeakViolations > 0);
});

test('CLI - runs scan with --rot-protocol flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_054_hardware_bus_interception.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--rot-protocol', 'spi', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.summary.rot);
  assert.ok(json.summary.rot.totalRotViolations > 0);
  assert.ok(json.summary.rot.rotProtocol);
});

test('CLI - runs scan with --shs flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_056_shs_ots_key_reuse.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--shs', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-056'));
  assert.ok(json.summary.shs);
  assert.ok(json.summary.shs.totalShsViolations > 0);
});

test('CLI - runs scan with --state-persistence flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_057_shs_state_persistence.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--state-persistence', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-057'));
  assert.ok(json.summary.shs);
  assert.ok(json.summary.shs.totalShsViolations > 0);
  assert.ok(json.summary.shs.statePersistenceViolations > 0);
});

test('CLI - runs scan with --cxl flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_058_cxl_cache_invalidation.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--cxl', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-058'));
  assert.ok(json.summary.cxl);
  assert.ok(json.summary.cxl.totalCxlViolations > 0);
});

test('CLI - runs scan with --pcie-ide flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_059_pcie_ide_key_desync.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--pcie-ide', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-059'));
  assert.ok(json.summary.cxl);
  assert.ok(json.summary.cxl.totalCxlViolations > 0);
});

test('CLI - runs scan with --cv-qkd flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_060_cv_qkd_lo_tampering.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--cv-qkd', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-060'));
  assert.ok(json.summary.qkd);
  assert.ok(json.summary.qkd.totalQkdPhotonicViolations > 0);
  assert.ok(json.summary.qkd.cvQkdLoViolations > 0);
});

test('CLI - runs scan with --lo-monitor flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_060_cv_qkd_lo_tampering.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--lo-monitor', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-060'));
  assert.ok(json.summary.qkd);
  assert.ok(json.summary.qkd.loIntensityViolations > 0 || json.summary.qkd.cvQkdLoViolations > 0);
});

test('CLI - runs scan with --excess-noise flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_061_cv_qkd_excess_noise.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--excess-noise', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-061'));
  assert.ok(json.summary.qkd);
  assert.ok(json.summary.qkd.excessNoiseThresholdViolations > 0 || json.summary.qkd.cvQkdExcessNoiseViolations > 0);
});

test('CLI - runs scan with --ucie flag and detects C-SEC-062', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_062_ucie_link_unencrypted_replay.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--ucie', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-062'));
  assert.ok(json.summary.ucie);
  assert.ok(json.summary.ucie.ucieLinkViolations > 0);
});

test('CLI - runs scan with --ucie-link flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_062_ucie_link_unencrypted_replay.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--ucie-link', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-062'));
  assert.ok(json.summary.ucie);
  assert.ok(json.summary.ucie.unencryptedTransmits > 0);
});

test('CLI - runs scan with --die-attestation flag and detects C-SEC-063', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_063_multi_die_attestation_debug_bypass.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--die-attestation', '--ucie-protocol', 'streaming', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-063'));
  assert.ok(json.summary.ucie);
  assert.ok(json.summary.ucie.dieAttestationViolations > 0);
  assert.equal(json.summary.ucie.ucieProtocol, 'streaming');
});

test('CLI - runs scan with --neuromorphic flag and detects C-SEC-064', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_064_neuromorphic_spike_potential_overflow.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--neuromorphic', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.length > 0);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-064'));
  assert.ok(json.summary.neuromorphic);
  assert.ok(json.summary.neuromorphic.spikeViolations > 0);
});

test('CLI - runs scan with --spike-overflow flag', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_064_neuromorphic_spike_potential_overflow.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--spike-overflow', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-064'));
  assert.ok(json.summary.neuromorphic);
  assert.ok(json.summary.neuromorphic.potentialOverflows > 0);
});

test('CLI - runs scan with --memristor-drift flag and detects C-SEC-065', () => {
  const vulnC = path.resolve('fixtures/vulnerable/c_sec_065_memristor_conductance_drift.c');
  const res = spawnSync(process.execPath, [cliPath, 'scan', vulnC, '--memristor-drift', '--neuromorphic-model', 'memristor_crossbar', '--format', 'json'], { encoding: 'utf8' });
  assert.equal(res.status, 0);
  const json = JSON.parse(res.stdout);
  assert.ok(json.findings.some((f) => f.ruleId === 'C-SEC-065'));
  assert.ok(json.summary.neuromorphic);
  assert.ok(json.summary.neuromorphic.memristorViolations > 0);
  assert.equal(json.summary.neuromorphic.neuromorphicModel, 'memristor_crossbar');
});






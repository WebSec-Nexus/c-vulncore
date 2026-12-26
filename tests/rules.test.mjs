import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { RuleManager } from '../src/rules/rule_manager.mjs';

const fixturesBase = path.resolve('fixtures');
const manager = new RuleManager();

const RULE_MAP = [
  { id: 'C-SEC-001', file: 'c_sec_001_buffer_overflow.c' },
  { id: 'C-SEC-002', file: 'c_sec_002_use_after_free.c' },
  { id: 'C-SEC-003', file: 'c_sec_003_double_free.c' },
  { id: 'C-SEC-004', file: 'c_sec_004_format_string.c' },
  { id: 'C-SEC-005', file: 'c_sec_005_integer_overflow.c' },
  { id: 'C-SEC-006', file: 'c_sec_006_command_injection.c' },
  { id: 'C-SEC-007', file: 'c_sec_007_path_traversal.c' },
  { id: 'C-SEC-008', file: 'c_sec_008_hardcoded_secrets.c' },
  { id: 'C-SEC-009', file: 'c_sec_009_insecure_prng.c' },
  { id: 'C-SEC-010', file: 'c_sec_010_null_deref.c' },
  { id: 'C-SEC-011', file: 'c_sec_011_oob_read.c' },
  { id: 'C-SEC-012', file: 'c_sec_012_insecure_tempfile.c' },
  { id: 'C-SEC-013', file: 'c_sec_013_smart_ptr_escape.cpp' },
  { id: 'C-SEC-014', file: 'c_sec_014_use_after_move.cpp' },
  { id: 'C-SEC-015', file: 'c_sec_015_kernel_sleep.c' },
  { id: 'C-SEC-016', file: 'c_sec_016_kernel_lock_balance.c' },
  { id: 'C-SEC-017', file: 'c_sec_017_ebpf_bounds.c' },
  { id: 'C-SEC-018', file: 'c_sec_018_sk_buff_lifecycle.c' },
  { id: 'C-SEC-019', file: 'c_sec_019_formal_bounds.c' },
  { id: 'C-SEC-020', file: 'c_sec_020_fuzz_crash.c' },
  { id: 'C-SEC-021', file: 'c_sec_021_mte_tag_violation.c' },
  { id: 'C-SEC-022', file: 'c_sec_022_cheri_capability.c' },
  { id: 'C-SEC-023', file: 'c_sec_023_hotpatch_integrity.c' },
  { id: 'C-SEC-024', file: 'c_sec_024_spectre_v1.c' },
  { id: 'C-SEC-025', file: 'c_sec_025_cache_timing.c' },
  { id: 'C-SEC-026', file: 'c_sec_026_ebpf_verifier.c' },
  { id: 'C-SEC-027', file: 'c_sec_027_ebpf_jit.c' },
  { id: 'C-SEC-028', file: 'c_sec_028_crypto_constant_time.c' },
  { id: 'C-SEC-029', file: 'c_sec_029_fault_injection.c' },
  { id: 'C-SEC-030', file: 'c_sec_030_confidential_page_state.c' },
  { id: 'C-SEC-031', file: 'c_sec_031_confidential_attestation.c' },
  { id: 'C-SEC-032', file: 'c_sec_032_pqc_migration.c' },
  { id: 'C-SEC-033', file: 'c_sec_033_lattice_ntt.c' },
  { id: 'C-SEC-034', file: 'c_sec_034_enclave_aep.c' },
  { id: 'C-SEC-035', file: 'c_sec_035_trustzone_transition.c' },
  { id: 'C-SEC-036', file: 'c_sec_036_qkd_sifting.c' },
  { id: 'C-SEC-037', file: 'c_sec_037_photonic_entropy.c' },
  { id: 'C-SEC-038', file: 'c_sec_038_neural_tensor_dim.c' },
  { id: 'C-SEC-039', file: 'c_sec_039_ai_runtime_sandbox.c' },
  { id: 'C-SEC-040', file: 'c_sec_040_microcode_fault.c' },
  { id: 'C-SEC-041', file: 'c_sec_041_bootrom_glitch.c' },
  { id: 'C-SEC-042', file: 'c_sec_042_gpu_shared_bounds.cu' },
  { id: 'C-SEC-043', file: 'c_sec_043_subgroup_leak.cu' },
  { id: 'C-SEC-044', file: 'c_sec_044_zk_underconstrained.cpp' },
  { id: 'C-SEC-045', file: 'c_sec_045_zk_witness_soundness.cpp' },
  { id: 'C-SEC-046', file: 'c_sec_046_ebpf_lsm_bypass.c' },
  { id: 'C-SEC-047', file: 'c_sec_047_kernel_cred_race.c' },
  { id: 'C-SEC-048', file: 'c_sec_048_qkd_reconciliation.c' },
  { id: 'C-SEC-049', file: 'c_sec_049_privacy_amplification.c' },
  { id: 'C-SEC-050', file: 'c_sec_050_memory_cloaking.c' },
  { id: 'C-SEC-051', file: 'c_sec_051_gpa_aliasing.c' },
  { id: 'C-SEC-052', file: 'c_sec_052_neural_kernel_bounds.c' },
  { id: 'C-SEC-053', file: 'c_sec_053_tensor_non_interference.c' },
  { id: 'C-SEC-054', file: 'c_sec_054_hardware_bus_interception.c' },
  { id: 'C-SEC-055', file: 'c_sec_055_tpm_command_state.c' },
  { id: 'C-SEC-056', file: 'c_sec_056_shs_ots_key_reuse.c' },
  { id: 'C-SEC-057', file: 'c_sec_057_shs_state_persistence.c' },
  { id: 'C-SEC-058', file: 'c_sec_058_cxl_cache_invalidation.c' },
  { id: 'C-SEC-059', file: 'c_sec_059_pcie_ide_key_desync.c' },
  { id: 'C-SEC-060', file: 'c_sec_060_cv_qkd_lo_tampering.c' },
  { id: 'C-SEC-061', file: 'c_sec_061_cv_qkd_excess_noise.c' },
  { id: 'C-SEC-062', file: 'c_sec_062_ucie_link_unencrypted_replay.c' },
  { id: 'C-SEC-063', file: 'c_sec_063_multi_die_attestation_debug_bypass.c' },
  { id: 'C-SEC-064', file: 'c_sec_064_neuromorphic_spike_potential_overflow.c' },
  { id: 'C-SEC-065', file: 'c_sec_065_memristor_conductance_drift.c' },
];

test('65 Core Security Rules - 100% Detection Rate on Vulnerable Fixtures', () => {
  for (const item of RULE_MAP) {
    const vulnPath = path.join(fixturesBase, 'vulnerable', item.file);
    const findings = manager.auditFile(vulnPath);

    assert.ok(
      findings.length > 0,
      `Expected rule ${item.id} to trigger on vulnerable fixture ${item.file}, but 0 findings detected.`
    );

    const matchingRule = findings.find((f) => f.ruleId === item.id);
    assert.ok(
      matchingRule,
      `Expected finding with ruleId '${item.id}' in ${item.file}, but got: ${findings.map((f) => f.ruleId).join(', ')}`
    );
  }
});

test('65 Core Security Rules - 0 False Positives on Safe Fixtures', () => {
  for (const item of RULE_MAP) {
    const safePath = path.join(fixturesBase, 'safe', item.file);
    const findings = manager.auditFile(safePath);

    const matchingRule = findings.filter((f) => f.ruleId === item.id);
    assert.equal(
      matchingRule.length,
      0,
      `False positive detected! Rule ${item.id} should NOT trigger on safe fixture ${item.file}, but found: ${JSON.stringify(matchingRule)}`
    );
  }
});

test('Multi-Function Scope Isolation - no false positives across independent functions', () => {
  const code = `
    #include <stdlib.h>
    void task_a(void) {
        char *buf = (char *)malloc(32);
        if (!buf) return;
        free(buf);
    }
    void task_b(void) {
        char *buf = (char *)malloc(64);
        if (!buf) return;
        *buf = 'X';
        free(buf);
    }
  `;
  const findings = manager.auditSource(code);
  const uaf = findings.filter((f) => f.ruleId === 'C-SEC-002');
  const doubleFree = findings.filter((f) => f.ruleId === 'C-SEC-003');

  assert.equal(uaf.length, 0, 'Cross-function UAF false positive detected');
  assert.equal(doubleFree.length, 0, 'Cross-function Double Free false positive detected');
});

test('Dead code elimination - preprocessor #if 0 eliminates false positive vulnerabilities', () => {
  const code = `
    #include <stdio.h>
    #include <string.h>
    int main(void) {
    #if 0
        char buf[16];
        gets(buf);
    #endif
        return 0;
    }
  `;
  const findings = manager.auditSource(code);
  const bufferOverflow = findings.filter((f) => f.ruleId === 'C-SEC-001');
  assert.equal(bufferOverflow.length, 0, 'Preprocessed #if 0 dead code should not trigger vulnerabilities');
});

test('C-SEC-008 - detects hardcoded API key assigned to variable', () => {
  const code = `
    const char *api_key = "abcdef123456789012345678";
    int main(void) { return 0; }
  `;
  const findings = manager.auditSource(code);
  const secretFinding = findings.find((f) => f.ruleId === 'C-SEC-008');
  assert.ok(secretFinding, 'Expected C-SEC-008 finding for hardcoded api_key variable');
});


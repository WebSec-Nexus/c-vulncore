// Enterprise Rule Manager & C/C++ Multi-File SAST Engine
// Zero external runtime dependencies - pure Node.js ESM

import fs from 'node:fs';
import path from 'node:path';
import { parse } from '../core/c_ast_parser.mjs';
import { preprocess } from '../core/c_preprocessor.mjs';
import { auditCompileCommands } from '../core/compile_commands.mjs';
import { CallGraph } from '../triage/call_graph.mjs';
import { rule as r01 } from './r01_buffer_overflow.mjs';
import { rule as r02 } from './r02_use_after_free.mjs';
import { rule as r03 } from './r03_double_free.mjs';
import { rule as r04 } from './r04_format_string.mjs';
import { rule as r05 } from './r05_integer_overflow.mjs';
import { rule as r06 } from './r06_command_injection.mjs';
import { rule as r07 } from './r07_path_traversal.mjs';
import { rule as r08 } from './r08_hardcoded_secrets.mjs';
import { rule as r09 } from './r09_insecure_prng.mjs';
import { rule as r10 } from './r10_null_deref.mjs';
import { rule as r11 } from './r11_oob_read.mjs';
import { rule as r12 } from './r12_insecure_tempfile.mjs';
import { rule as r13 } from './r13_smart_ptr_escape.mjs';
import { rule as r14 } from './r14_use_after_move.mjs';
import { rule as r15 } from './r15_kernel_sleep_in_atomic.mjs';
import { rule as r16 } from './r16_kernel_lock_balance.mjs';
import { rule as r17 } from './r17_ebpf_bounds.mjs';
import { rule as r18 } from './r18_sk_buff_lifecycle.mjs';
import { rule as r19 } from './r19_formal_bounds.mjs';
import { rule as r20 } from './r20_fuzz_crash_divergence.mjs';
import { rule as r21 } from './r21_mte_tag_violation.mjs';
import { rule as r22 } from './r22_cheri_capability_bounds.mjs';
import { rule as r23 } from './r23_hotpatch_trampoline_integrity.mjs';
import { rule as r24 } from './r24_spectre_v1_bounds_bypass.mjs';
import { rule as r25 } from './r25_speculative_cache_sidechannel.mjs';
import { rule as r26 } from './r26_ebpf_bytecode_verifier_violation.mjs';
import { rule as r27 } from './r27_ebpf_jit_privilege_boundary.mjs';
import { rule as r28 } from './r28_crypto_constant_time.mjs';
import { rule as r29 } from './r29_fault_injection_glitch.mjs';
import { rule as r30 } from './r30_confidential_page_state.mjs';
import { rule as r31 } from './r31_confidential_attestation.mjs';
import { rule as r32 } from './r32_pqc_migration.mjs';
import { rule as r33 } from './r33_lattice_ntt_sidechannel.mjs';
import { rule as r34 } from './r34_enclave_aep_controlled_channel.mjs';
import { rule as r35 } from './r35_trustzone_transition_leak.mjs';
import { rule as r36 } from './r36_qkd_sifting_qber_bypass.mjs';
import { rule as r37 } from './r37_photonic_entropy_predictability.mjs';
import { rule as r38 } from './r38_neural_tensor_dim_overflow.mjs';
import { rule as r39 } from './r39_ai_runtime_sandbox_escape.mjs';
import { rule as r40 } from './r40_microcode_fault_injection.mjs';
import { rule as r41 } from './r41_bootrom_glitch_window.mjs';
import { rule as r42 } from './r42_gpu_shared_memory_bounds.mjs';
import { rule as r43 } from './r43_heterogeneous_subgroup_leak.mjs';
import { rule as r44 } from './r44_zk_underconstrained_gate.mjs';
import { rule as r45 } from './r45_zk_witness_soundness.mjs';
import { rule as r46 } from './r46_ebpf_lsm_security_bypass.mjs';
import { rule as r47 } from './r47_kernel_cred_mutation_race.mjs';
import { rule as r48 } from './r48_qkd_reconciliation_leak.mjs';
import { rule as r49 } from './r49_qkd_privacy_amplification_defect.mjs';
import { rule as r50 } from './r50_enclave_memory_cloaking.mjs';
import { rule as r51 } from './r51_hypervisor_gpa_aliasing.mjs';
import { rule as r52 } from './r52_neural_kernel_formal_bounds.mjs';
import { rule as r53 } from './r53_tensor_non_interference.mjs';
import { rule as r54 } from './r54_hardware_bus_interception.mjs';
import { rule as r55 } from './r55_tpm_command_state_desync.mjs';
import { rule as r56 } from './r56_shs_ots_key_reuse.mjs';
import { rule as r57 } from './r57_shs_state_persistence_race.mjs';
import { rule as r58 } from './r58_cxl_cache_invalidation_bypass.mjs';
import { rule as r59 } from './r59_pcie_ide_key_desync.mjs';
import { rule as r60 } from './r60_cv_qkd_lo_tampering.mjs';
import { rule as r61 } from './r61_cv_qkd_excess_noise.mjs';
import { rule as r62 } from './r62_ucie_link_unencrypted_replay.mjs';
import { rule as r63 } from './r63_multi_die_attestation_debug_bypass.mjs';
import { rule as r64 } from './r64_neuromorphic_spike_potential_overflow.mjs';
import { rule as r65 } from './r65_memristor_conductance_drift.mjs';

export const ALL_RULES = [
  r01, r02, r03, r04, r05, r06,
  r07, r08, r09, r10, r11, r12,
  r13, r14, r15, r16, r17, r18,
  r19, r20, r21, r22, r23, r24,
  r25, r26, r27, r28, r29, r30,
  r31, r32, r33, r34, r35, r36,
  r37, r38, r39, r40, r41, r42,
  r43, r44, r45, r46, r47, r48,
  r49, r50, r51, r52, r53, r54,
  r55, r56, r57, r58, r59, r60,
  r61, r62, r63, r64, r65,
];

export class RuleManager {
  constructor(options = {}) {
    this.rules = options.rules || ALL_RULES;
    this.options = options;
    this.callGraph = new CallGraph();
    this.formalProofs = [];
    this.fuzzResults = [];
    this.hardwareResults = [];
    this.patchResults = [];
    this.speculationResults = [];
    this.ebpfResults = [];
    this.cryptoResults = [];
    this.confidentialResults = [];
    this.pqcResults = [];
    this.enclaveResults = [];
    this.qkdResults = [];
    this.neuralResults = [];
    this.microcodeResults = [];
    this.gpuResults = [];
    this.zkResults = [];
    this.lsmResults = [];
    this.rotResults = [];
    this.shsResults = [];
    this.cxlResults = [];
    this.ucieResults = [];
    this.neuromorphicResults = [];
  }

  getCallGraph() {
    return this.callGraph;
  }

  getFormalProofs() {
    return this.formalProofs;
  }

  getFuzzResults() {
    return this.fuzzResults;
  }

  getHardwareResults() {
    return this.hardwareResults;
  }

  getPatchResults() {
    return this.patchResults;
  }

  getSpeculationResults() {
    return this.speculationResults;
  }

  getEbpfResults() {
    return this.ebpfResults;
  }

  getCryptoResults() {
    return this.cryptoResults;
  }

  getConfidentialResults() {
    return this.confidentialResults;
  }

  getPqcResults() {
    return this.pqcResults;
  }

  getEnclaveResults() {
    return this.enclaveResults;
  }

  getQkdResults() {
    return this.qkdResults;
  }

  getNeuralResults() {
    return this.neuralResults;
  }

  getMicrocodeResults() {
    return this.microcodeResults;
  }

  getGpuResults() {
    return this.gpuResults;
  }

  getZkResults() {
    return this.zkResults;
  }

  getLsmResults() {
    return this.lsmResults;
  }

  getRotResults() {
    return this.rotResults;
  }

  getShsResults() {
    return this.shsResults;
  }

  getCxlResults() {
    return this.cxlResults;
  }

  getUcieResults() {
    return this.ucieResults;
  }

  getNeuromorphicResults() {
    return this.neuromorphicResults;
  }

  auditSource(source, filePath = 'anonymous.c') {
    const lines = source.split(/\r?\n/);
    const lineOffsets = [0];
    for (let i = 0; i < source.length; i++) {
      if (source[i] === '\n') {
        lineOffsets.push(i + 1);
      }
    }

    let preprocessed = null;
    try {
      preprocessed = preprocess(source);
    } catch {
      preprocessed = { preprocessedSource: source, macros: new Map(), includes: [] };
    }

    const context = {
      filePath,
      source,
      preprocessedSource: preprocessed.preprocessedSource,
      macros: preprocessed.macros,
      includes: preprocessed.includes,
      lines,
      options: this.options,
      formalProofs: this.formalProofs,
      fuzzResults: this.fuzzResults,
      hardwareResults: this.hardwareResults,
      patchResults: this.patchResults,
      speculationResults: this.speculationResults,
      ebpfResults: this.ebpfResults,
      cryptoResults: this.cryptoResults,
      confidentialResults: this.confidentialResults,
      pqcResults: this.pqcResults,
      enclaveResults: this.enclaveResults,
      qkdResults: this.qkdResults,
      neuralResults: this.neuralResults,
      microcodeResults: this.microcodeResults,
      gpuResults: this.gpuResults,
      zkResults: this.zkResults,
      lsmResults: this.lsmResults,
      rotResults: this.rotResults,
      shsResults: this.shsResults,
      cxlResults: this.cxlResults,
      ucieResults: this.ucieResults,
      neuromorphicResults: this.neuromorphicResults,
      getLineText(lineNum) {
        return (lineNum >= 1 && lineNum <= lines.length) ? lines[lineNum - 1] : '';
      },
      getLineOffset(lineNum) {
        return (lineNum >= 1 && lineNum <= lineOffsets.length)
          ? lineOffsets[lineNum - 1]
          : source.length;
      },
    };

    let ast = null;
    try {
      ast = parse(preprocessed.preprocessedSource);
      ast.macros = preprocessed.macros;
      ast.includes = preprocessed.includes;
      this.callGraph.buildFromAST(ast, filePath, preprocessed.preprocessedSource);
    } catch (err) {
      // Return syntax parse error as finding if completely unparseable
      return [
        {
          ruleId: 'C-CORE-PARSE',
          title: 'C/C++ AST Parse Warning',
          line: 1,
          file: filePath,
          message: `AST Parser warning: ${err.message}`,
          cwe: 'CWE-20',
          severity: 'LOW',
        },
      ];
    }

    const findings = [];
    for (const rule of this.rules) {
      try {
        const res = rule.check(ast, context);
        if (Array.isArray(res)) {
          for (const item of res) {
            findings.push({
              file: filePath,
              ...item,
            });
          }
        }
      } catch (ruleErr) {
        // Continue checking other rules
      }
    }

    // Sort findings by line number
    findings.sort((a, b) => (a.line || 0) - (b.line || 0));
    return findings;
  }

  auditFile(filePath) {
    const source = fs.readFileSync(filePath, 'utf8');
    return this.auditSource(source, filePath);
  }

  auditDirectory(dirPath, extensions = ['.c', '.h', '.cpp', '.hpp', '.cc', '.cxx']) {
    const extSet = new Set(extensions.map((e) => e.toLowerCase()));
    const targetFiles = [];

    const walkDir = (d) => {
      for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
        if (ent.isDirectory()) {
          if (ent.name !== 'node_modules' && ent.name !== '.git' && ent.name !== 'build') {
            walkDir(path.join(d, ent.name));
          }
        } else if (ent.isFile()) {
          const ext = path.extname(ent.name).toLowerCase();
          if (extSet.has(ext)) {
            targetFiles.push(path.join(d, ent.name));
          }
        }
      }
    };

    if (fs.existsSync(dirPath)) {
      walkDir(dirPath);
    }

    const allFindings = [];
    for (const file of targetFiles) {
      allFindings.push(...this.auditFile(file));
    }
    return allFindings;
  }

  auditCompilationDatabase(compileCommandsPath, options = {}) {
    return auditCompileCommands(compileCommandsPath, this, options);
  }
}

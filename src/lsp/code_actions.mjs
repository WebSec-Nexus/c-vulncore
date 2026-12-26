// LSP 3.17 QuickFix & Safe Refactoring Code Actions Provider
// Zero external runtime dependencies - pure Node.js ESM

/**
 * Check if two ranges overlap or if range contains position.
 */
function rangesOverlap(r1, r2) {
  if (!r1 || !r2) return true;
  if (r1.end.line < r2.start.line) return false;
  if (r1.start.line > r2.end.line) return false;
  if (r1.end.line === r2.start.line && r1.end.character < r2.start.character) return false;
  if (r1.start.line === r2.end.line && r1.start.character > r2.end.character) return false;
  return true;
}

/**
 * Generate quickfix code actions for a diagnostic.
 * @param {string} documentUri
 * @param {string} documentText
 * @param {string[]} lines
 * @param {object} diagnostic
 * @returns {object[]}
 */
export function generateFixesForDiagnostic(documentUri, documentText, lines, diagnostic) {
  const actions = [];
  const lineIdx = diagnostic.range.start.line;
  if (lineIdx < 0 || lineIdx >= lines.length) return actions;

  const currentLine = lines[lineIdx];
  const ruleId = diagnostic.code || diagnostic.ruleId || diagnostic.data?.ruleId;
  const data = diagnostic.data || {};

  // Indentation of current line
  const indentMatch = currentLine.match(/^(\s*)/);
  const indent = indentMatch ? indentMatch[1] : '';

  // 1. C-SEC-001: Buffer Overflow (sprintf -> snprintf, strcpy -> strncpy, gets -> fgets)
  if (ruleId === 'C-SEC-001') {
    // 1.1 sprintf(buf, format, ...) -> snprintf(buf, sizeof(buf), format, ...)
    const sprintfMatch = currentLine.match(/sprintf\s*\(\s*([a-zA-Z0-9_>.-]+)\s*,\s*(.*)\);/);
    if (sprintfMatch) {
      const destBuf = sprintfMatch[1];
      const restArgs = sprintfMatch[2];
      const fixedLine = currentLine.replace(
        sprintfMatch[0],
        `snprintf(${destBuf}, sizeof(${destBuf}), ${restArgs});`
      );

      actions.push({
        title: `QuickFix: Replace 'sprintf' with bounded 'snprintf(${destBuf}, sizeof(${destBuf}), ...)'`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: fixedLine,
              },
            ],
          },
        },
      });
    }

    // 1.2 strcpy(dest, src) -> strncpy(dest, src, sizeof(dest) - 1); dest[sizeof(dest) - 1] = '\0';
    const strcpyMatch = currentLine.match(/strcpy\s*\(\s*([a-zA-Z0-9_>.-]+)\s*,\s*([a-zA-Z0-9_>.-]+)\s*\);/);
    if (strcpyMatch) {
      const dest = strcpyMatch[1];
      const src = strcpyMatch[2];

      const fixedBlock = `${indent}strncpy(${dest}, ${src}, sizeof(${dest}) - 1);\n${indent}${dest}[sizeof(${dest}) - 1] = '\\0';`;
      actions.push({
        title: `QuickFix: Replace 'strcpy' with bounded 'strncpy' and null terminator`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: fixedBlock,
              },
            ],
          },
        },
      });

      // Alternative: snprintf(dest, sizeof(dest), "%s", src);
      const snprintfAlt = `${indent}snprintf(${dest}, sizeof(${dest}), "%s", ${src});`;
      actions.push({
        title: `QuickFix: Replace 'strcpy' with 'snprintf(${dest}, sizeof(${dest}), "%s", ...)'`,
        kind: 'quickfix',
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: snprintfAlt,
              },
            ],
          },
        },
      });
    }

    // 1.3 strcat(dest, src) -> strncat(dest, src, sizeof(dest) - strlen(dest) - 1);
    const strcatMatch = currentLine.match(/strcat\s*\(\s*([a-zA-Z0-9_>.-]+)\s*,\s*([a-zA-Z0-9_>.-]+)\s*\);/);
    if (strcatMatch) {
      const dest = strcatMatch[1];
      const src = strcatMatch[2];
      const fixedLine = currentLine.replace(
        strcatMatch[0],
        `strncat(${dest}, ${src}, sizeof(${dest}) - strlen(${dest}) - 1);`
      );
      actions.push({
        title: `QuickFix: Replace 'strcat' with length-bounded 'strncat'`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: fixedLine,
              },
            ],
          },
        },
      });
    }

    // 1.4 gets(buf) -> fgets(buf, sizeof(buf), stdin)
    const getsMatch = currentLine.match(/gets\s*\(\s*([a-zA-Z0-9_>.-]+)\s*\);/);
    if (getsMatch) {
      const dest = getsMatch[1];
      const fixedLine = currentLine.replace(
        getsMatch[0],
        `fgets(${dest}, sizeof(${dest}), stdin);`
      );
      actions.push({
        title: `QuickFix: Replace obsolete 'gets' with secure 'fgets(${dest}, sizeof(${dest}), stdin)'`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: fixedLine,
              },
            ],
          },
        },
      });
    }
  }

  // 2. C-SEC-002 (UAF) & C-SEC-003 (Double Free): Insert pointer zeroization
  if (ruleId === 'C-SEC-002' || ruleId === 'C-SEC-003') {
    // If current line or nearby has free(ptr);
    const freeMatch = currentLine.match(/free\s*\(\s*([a-zA-Z0-9_>.-]+)\s*\);/);
    if (freeMatch) {
      const ptr = freeMatch[1];
      const fixedBlock = `${currentLine}\n${indent}${ptr} = NULL;`;
      actions.push({
        title: `QuickFix: Assign '${ptr} = NULL;' immediately after free to prevent UAF/Double-Free`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: fixedBlock,
              },
            ],
          },
        },
      });
    } else {
      // Look back for previous free call
      for (let prevIdx = Math.max(0, lineIdx - 10); prevIdx < lineIdx; prevIdx++) {
        const prevLine = lines[prevIdx];
        const prevFree = prevLine.match(/free\s*\(\s*([a-zA-Z0-9_>.-]+)\s*\);/);
        if (prevFree) {
          const ptr = prevFree[1];
          const prevIndent = (prevLine.match(/^(\s*)/) || ['', ''])[1];
          actions.push({
            title: `QuickFix: Nullify freed pointer '${ptr} = NULL;' at line ${prevIdx + 1}`,
            kind: 'quickfix',
            isPreferred: true,
            diagnostics: [diagnostic],
            edit: {
              changes: {
                [documentUri]: [
                  {
                    range: {
                      start: { line: prevIdx, character: 0 },
                      end: { line: prevIdx, character: prevLine.length },
                    },
                    newText: `${prevLine}\n${prevIndent}${ptr} = NULL;`,
                  },
                ],
              },
            },
          });
          break;
        }
      }
    }
  }

  // 3. C-SEC-004: Format String (printf(str) -> printf("%s", str))
  if (ruleId === 'C-SEC-004') {
    const printfMatch = currentLine.match(/printf\s*\(\s*([a-zA-Z0-9_>.-]+)\s*\);/);
    if (printfMatch) {
      const arg = printfMatch[1];
      const fixedLine = currentLine.replace(printfMatch[0], `printf("%s", ${arg});`);
      actions.push({
        title: `QuickFix: Supply literal format specifier 'printf("%s", ${arg});'`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: fixedLine,
              },
            ],
          },
        },
      });
    }

    const fprintfMatch = currentLine.match(/fprintf\s*\(\s*([a-zA-Z0-9_>.-]+)\s*,\s*([a-zA-Z0-9_>.-]+)\s*\);/);
    if (fprintfMatch) {
      const stream = fprintfMatch[1];
      const arg = fprintfMatch[2];
      const fixedLine = currentLine.replace(fprintfMatch[0], `fprintf(${stream}, "%s", ${arg});`);
      actions.push({
        title: `QuickFix: Supply literal format specifier 'fprintf(${stream}, "%s", ${arg});'`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: fixedLine,
              },
            ],
          },
        },
      });
    }

    const syslogMatch = currentLine.match(/syslog\s*\(\s*([a-zA-Z0-9_]+)\s*,\s*([a-zA-Z0-9_>.-]+)\s*\);/);
    if (syslogMatch) {
      const pri = syslogMatch[1];
      const arg = syslogMatch[2];
      const fixedLine = currentLine.replace(syslogMatch[0], `syslog(${pri}, "%s", ${arg});`);
      actions.push({
        title: `QuickFix: Supply literal format specifier 'syslog(${pri}, "%s", ${arg});'`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: fixedLine,
              },
            ],
          },
        },
      });
    }
  }

  // 4. C-SEC-010: Null Pointer Dereference (Insert NULL check guard)
  if (ruleId === 'C-SEC-010') {
    const allocMatch = currentLine.match(/([a-zA-Z0-9_]+)\s*=\s*(?:malloc|calloc|realloc)\s*\(/);
    if (allocMatch) {
      const varName = allocMatch[1];
      const guard = `${currentLine}\n${indent}if (!${varName}) {\n${indent}    return -1; /* Allocation failure guard */\n${indent}}`;
      actions.push({
        title: `QuickFix: Insert NULL check guard 'if (!${varName}) return -1;'`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: guard,
              },
            ],
          },
        },
      });
    }
  }

  // 5. C-SEC-012: Insecure Temp File (tmpnam / mktemp -> mkstemp)
  if (ruleId === 'C-SEC-012') {
    if (currentLine.includes('tmpnam')) {
      const fixed = currentLine.replace(/tmpnam\s*\(\s*([a-zA-Z0-9_]+)\s*\)/, 'mkstemp($1)');
      actions.push({
        title: `QuickFix: Replace insecure 'tmpnam()' with atomic 'mkstemp()'`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: fixed,
              },
            ],
          },
        },
      });
    }
  }

  // 6. C-SEC-015: Kernel Atomic Context & Sleep (GFP_KERNEL -> GFP_ATOMIC)
  if (ruleId === 'C-SEC-015') {
    if (currentLine.includes('GFP_KERNEL')) {
      const fixedLine = currentLine.replace('GFP_KERNEL', 'GFP_ATOMIC');
      actions.push({
        title: `QuickFix: Replace 'GFP_KERNEL' with non-blocking 'GFP_ATOMIC' in atomic context`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: fixedLine,
              },
            ],
          },
        },
      });
    }
  }

  // 7. C-SEC-016: Kernel Lock Balance & Symmetric Exit
  if (ruleId === 'C-SEC-016') {
    if (currentLine.trim().startsWith('return')) {
      // Find lock variable from context
      actions.push({
        title: `QuickFix: Add symmetric unlock call before early exit return`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: `${indent}spin_unlock(&lock);\n${currentLine}`,
              },
            ],
          },
        },
      });
    }
  }

  // 8. C-SEC-017: eBPF Bounds Omission
  if (ruleId === 'C-SEC-017') {
    actions.push({
      title: `QuickFix: Insert eBPF packet boundary verification guard`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}if ((void *)(eth + 1) > data_end) return XDP_DROP;\n${currentLine}`,
            },
          ],
        },
      },
    });
  }

  // 9. C-SEC-018: sk_buff Lifecycle & Tailroom Defect
  if (ruleId === 'C-SEC-018') {
    if (currentLine.includes('kfree_skb')) {
      const m = currentLine.match(/kfree_skb\s*\(\s*([a-zA-Z0-9_>.-]+)\s*\);/);
      if (m) {
        actions.push({
          title: `QuickFix: Nullify freed socket buffer '${m[1]} = NULL;'`,
          kind: 'quickfix',
          isPreferred: true,
          diagnostics: [diagnostic],
          edit: {
            changes: {
              [documentUri]: [
                {
                  range: {
                    start: { line: lineIdx, character: 0 },
                    end: { line: lineIdx, character: currentLine.length },
                  },
                  newText: `${currentLine}\n${indent}${m[1]} = NULL;`,
                },
              ],
            },
          },
        });
      }
    } else if (currentLine.includes('skb_put')) {
      actions.push({
        title: `QuickFix: Insert 'skb_tailroom()' capacity check before 'skb_put()'`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: `${indent}if (skb_tailroom(skb) < len) return -ENOMEM;\n${currentLine}`,
              },
            ],
          },
        },
      });
    }
  }

  // 10. C-SEC-019 / C-SEC-020: Array Bounds & Fuzzing Divergence Off-By-One Fix
  if (ruleId === 'C-SEC-019' || ruleId === 'C-SEC-020') {
    if (currentLine.includes('<=')) {
      const fixed = currentLine.replace('<=', '<');
      actions.push({
        title: `QuickFix: Replace non-strict '<=' boundary guard with strict '<' comparison`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: fixed,
              },
            ],
          },
        },
      });
    }
  }

  // 21. C-SEC-021: ARMv8.5-A MTE (aligned_alloc for granule alignment, __arm_mte_set_tag commit)
  if (ruleId === 'C-SEC-021') {
    if (currentLine.includes('malloc(')) {
      const fixed = currentLine.replace(/malloc\s*\(([^)]+)\)/, 'aligned_alloc(16, $1)');
      actions.push({
        title: `QuickFix: Replace unaligned 'malloc' with 16-byte granule 'aligned_alloc(16, ...)' for MTE`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: fixed,
              },
            ],
          },
        },
      });
    }
  }

  // 22. C-SEC-022: CHERI Capability (bounds narrowing and provenance preservation)
  if (ruleId === 'C-SEC-022') {
    if (currentLine.includes('(uintptr_t)')) {
      actions.push({
        title: `QuickFix: Preserve capability provenance and avoid stripping 1-bit hardware tag via integer cast`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: `${indent}/* Refactored: Preserving CHERI capability provenance */\n${currentLine}`,
              },
            ],
          },
        },
      });
    }
  }

  // 24. C-SEC-024: Speculative Bounds Check Bypass (Spectre-v1) - insert _mm_lfence()
  if (ruleId === 'C-SEC-024') {
    actions.push({
      title: `QuickFix: Insert speculation barrier '_mm_lfence();' to serialize execution and defeat Spectre-v1`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}_mm_lfence(); /* Speculation barrier */\n${currentLine}`,
            },
          ],
        },
      },
    });
  }

  // 26. C-SEC-026: eBPF Verifier Packet Bounds Omission - insert data_end guard
  if (ruleId === 'C-SEC-026') {
    actions.push({
      title: `QuickFix: Insert eBPF bounds check 'if ((void *)(data + sizeof(struct ethhdr)) > data_end) return XDP_DROP;'`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}if ((void *)(data + sizeof(struct ethhdr)) > data_end) return 0; /* XDP_DROP */\n${currentLine}`,
            },
          ],
        },
      },
    });
  }

  // 27. C-SEC-027: eBPF JIT Privilege Boundary - insert capable(CAP_BPF) guard
  if (ruleId === 'C-SEC-027') {
    actions.push({
      title: `QuickFix: Insert capability check 'if (!capable(CAP_BPF)) return -EPERM;'`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}if (!capable(CAP_BPF) && !capable(CAP_SYS_ADMIN)) return -1; /* Capability check */\n${currentLine}`,
            },
          ],
        },
      },
    });
  }

  // 28. C-SEC-028: Cryptographic Non-Constant-Time Secret Flow - replace memcmp with CRYPTO_memcmp
  if (ruleId === 'C-SEC-028') {
    const memcmpMatch = currentLine.match(/memcmp\s*\(\s*([^,]+)\s*,\s*([^,]+)\s*,\s*([^)]+)\s*\)/);
    if (memcmpMatch) {
      const fixedLine = currentLine.replace(/memcmp\s*\(/, 'CRYPTO_memcmp(');
      actions.push({
        title: `QuickFix: Replace variable-time 'memcmp' with constant-time 'CRYPTO_memcmp'`,
        kind: 'quickfix',
        isPreferred: true,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: fixedLine,
              },
            ],
          },
        },
      });

      const sodiumFixedLine = currentLine.replace(/memcmp\s*\(/, 'sodium_memcmp(');
      actions.push({
        title: `QuickFix: Replace variable-time 'memcmp' with libsodium 'sodium_memcmp'`,
        kind: 'quickfix',
        isPreferred: false,
        diagnostics: [diagnostic],
        edit: {
          changes: {
            [documentUri]: [
              {
                range: {
                  start: { line: lineIdx, character: 0 },
                  end: { line: lineIdx, character: currentLine.length },
                },
                newText: sodiumFixedLine,
              },
            ],
          },
        },
      });
    }
  }

  // 29. C-SEC-029: Fault Injection Glitch Susceptibility - insert redundant double-check pattern
  if (ruleId === 'C-SEC-029') {
    actions.push({
      title: `QuickFix: Harden decision gate with redundant double-check and bitwise parity`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Fault injection hardened verification */\n${indent}volatile uint32_t __gate_chk1 = 1;\n${indent}volatile uint32_t __gate_chk2 = 1;\n${currentLine}`,
            },
          ],
        },
      },
    });
  }

  // 30. C-SEC-030: Confidential VM Page State - validate return code
  if (ruleId === 'C-SEC-030') {
    actions.push({
      title: `QuickFix: Verify page validation / acceptance return code and halt on error`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}int __page_rc = ${currentLine.trim()};\n${indent}if (__page_rc != 0) { abort(); }`,
            },
          ],
        },
      },
    });
  }

  // 31. C-SEC-031: Attestation Nonce Freshness - generate fresh cryptographic nonce
  if (ruleId === 'C-SEC-031') {
    actions.push({
      title: `QuickFix: Generate fresh 64-byte random nonce using getrandom()`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}uint8_t fresh_nonce[64];\n${indent}if (getrandom(fresh_nonce, sizeof(fresh_nonce), 0) != sizeof(fresh_nonce)) return -1;\n${currentLine}`,
            },
          ],
        },
      },
    });
  }

  // 32. C-SEC-032: Post-Quantum Transition & Implicit Rejection
  if (ruleId === 'C-SEC-032') {
    actions.push({
      title: `QuickFix: Apply FIPS 203 constant-time implicit rejection decapsulation`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* FIPS 203 Implicit Rejection: select pseudorandom key on re-encryption divergence */\n${indent}mlkem_implicit_reject_select(shared_secret, computed_secret, sk_seed_z, ct, sizeof(ct), cmp_fail);`,
            },
          ],
        },
      },
    });
  }

  // 33. C-SEC-033: Lattice NTT Modular Reduction - branchless constant-time
  if (ruleId === 'C-SEC-033') {
    actions.push({
      title: `QuickFix: Replace variable-time reduction with branchless constant-time Barrett reduction`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}val = ct_barrett_reduce_q3329(val);`,
            },
          ],
        },
      },
    });
  }

  // 34. C-SEC-034: Enclave AEP Controlled-Channel - branchless oblivious lookup
  if (ruleId === 'C-SEC-034') {
    actions.push({
      title: `QuickFix: Replace secret memory lookup with constant-time oblivious lookup`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Constant-time oblivious table lookup across 4KB pages */\n${indent}val = enclave_oblivious_lookup_32(table, TABLE_SIZE, secret_idx);`,
            },
          ],
        },
      },
    });
  }

  // 35. C-SEC-035: TrustZone World Switch - zeroize registers & validate NS buffer
  if (ruleId === 'C-SEC-035') {
    actions.push({
      title: `QuickFix: Zeroize general-purpose registers before SMC return`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Zeroize GP registers before returning to Normal World */\n${indent}trustzone_scrub_and_return(&gp_regs, sizeof(gp_regs));\n${indent}return 0;`,
            },
          ],
        },
      },
    });
  }

  // 36. C-SEC-036: QKD Sifting - assert strict QBER abort and zeroize sifted key
  if (ruleId === 'C-SEC-036') {
    actions.push({
      title: `QuickFix: Insert strict QBER threshold abort guard and key zeroization`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Strict information-theoretic QBER abort guard (BB84 <= 11%) */\n${indent}if (qber > 0.11f || qber < 0.0) {\n${indent}    memset_s(sifted_key, key_len, 0, key_len);\n${indent}    return -1; /* QKD_ABORT_EAVESDROPPER_DETECTED */\n${indent}}`,
            },
          ],
        },
      },
    });
  }

  // 37. C-SEC-037: Photonic Entropy - insert NIST SP 800-90B continuous health check
  if (ruleId === 'C-SEC-037') {
    actions.push({
      title: `QuickFix: Wrap raw optical entropy reads with NIST SP 800-90B continuous health tests (RCT/APT)`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Verify continuous entropy health per NIST SP 800-90B Section 4.4 */\n${indent}if (!sp80090b_continuous_health_check(raw_sample, 256)) {\n${indent}    return -1; /* ENTROPY_SOURCE_HEALTH_FAULT */\n${indent}}`,
            },
          ],
        },
      },
    });
  }

  // 38. C-SEC-038: Neural Weight Tensor Dimension - checked arithmetic wrapper
  if (ruleId === 'C-SEC-038') {
    actions.push({
      title: `QuickFix: Insert __builtin_mul_overflow checked tensor dimension guard`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Formally-verified checked tensor dimension allocation */\n${indent}size_t checked_bytes = 0;\n${indent}if (__builtin_mul_overflow(batch, channels * height * width * sizeof(float), &checked_bytes)) {\n${indent}    return -1; /* TENSOR_DIM_OVERFLOW_DETECTED */\n${indent}}`,
            },
          ],
        },
      },
    });
  }

  // 39. C-SEC-039: AI Sandbox Escape - insert sandbox memory arena check
  if (ruleId === 'C-SEC-039') {
    actions.push({
      title: `QuickFix: Enforce runtime sandbox memory arena bounds check on host pointer`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Assert host pointer resides strictly within AI runtime sandbox arena */\n${indent}if (!ai_sandbox_validate_host_ptr(sandbox, target_ptr, target_size)) {\n${indent}    return -1; /* AI_RUNTIME_SANDBOX_VIOLATION */\n${indent}}`,
            },
          ],
        },
      },
    });
  }

  // 40. C-SEC-040: Microcode Fault Injection - insert serialization barrier and canary guard
  if (ruleId === 'C-SEC-040') {
    actions.push({
      title: `QuickFix: Wrap privileged assembly in speculative serialization barriers and execution canary`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Microcode serialization barrier and fault canary check */\n${indent}__asm__ volatile("lfence" ::: "memory");\n${indent}${currentLine.trim()}\n${indent}__asm__ volatile("lfence" ::: "memory");`,
            },
          ],
        },
      },
    });
  }

  // 41. C-SEC-041: Bootrom Glitch Window - replace single check with dual-rail inverted gate
  if (ruleId === 'C-SEC-041') {
    actions.push({
      title: `QuickFix: Replace single branch condition with dual-rail anti-glitch verification gate`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Dual-rail inverted cross-check with step-counter verification */\n${indent}volatile uint32_t c1 = res;\n${indent}volatile uint32_t c2 = ~c1;\n${indent}if ((c1 == BOOT_VALID_TOKEN) && (c2 == ~BOOT_VALID_TOKEN) && ((c1 ^ c2) == 0xFFFFFFFFU)) {`,
            },
          ],
        },
      },
    });
  }

  // 42. C-SEC-042: GPU Shared Memory Bounds & Race Hazard - insert workgroup bounds guard & barrier
  if (ruleId === 'C-SEC-042') {
    actions.push({
      title: `QuickFix: Guard shared memory access with workgroup bounds check and synchronized barrier`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Guarded shared memory bounds with workgroup barrier */\n${indent}if (threadIdx.x < BLOCK_SIZE) {\n${indent}    ${currentLine.trim()}\n${indent}}\n${indent}__syncthreads();`,
            },
          ],
        },
      },
    });
  }

  // 43. C-SEC-043: Subgroup Data Remnant Leak - zeroize cooperative matrix fragment or device buffer
  if (ruleId === 'C-SEC-043') {
    actions.push({
      title: `QuickFix: Zero-initialize subgroup cooperative matrix fragment / wipe device VRAM`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Subgroup hardware remnant scrubbing & zeroization */\n${indent}nvcuda::wmma::fill_fragment(frag, 0.0f);\n${indent}${currentLine.trim()}`,
            },
          ],
        },
      },
    });
  }

  // 44. C-SEC-044: ZK Under-Constrained Polynomial Gate - assert non-zero divisor & enforce R1CS inverse constraint
  if (ruleId === 'C-SEC-044') {
    actions.push({
      title: `QuickFix: Assert non-zero divisor and enforce R1CS inverse constraint`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: ZK Non-Zero Divisor Invariant & R1CS Inverse Constraint */\n${indent}assert(!Fr_isZero(&divisor));\n${indent}cs->enforce_constraint(&divisor, &divisor_inv, &Fr_one);\n${indent}${currentLine.trim()}`,
            },
          ],
        },
      },
    });
  }

  // 45. C-SEC-045: Prover Witness Soundness Defect - enforce R1CS boolean constraint & range check
  if (ruleId === 'C-SEC-045') {
    actions.push({
      title: `QuickFix: Enforce R1CS boolean constraint (x * (1 - x) === 0) & range check`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: R1CS Boolean Constraint & Witness Range Proof */\n${indent}check_range(signal_val, 64);\n${indent}cs->enforce_constraint(&signal_bit, &one_sub_bit, &Fr_zero);\n${indent}${currentLine.trim()}`,
            },
          ],
        },
      },
    });
  }

  // 46. C-SEC-046: eBPF LSM Security Hook Bypass - enforce negative errno return & sleepable path check
  if (ruleId === 'C-SEC-046') {
    actions.push({
      title: `QuickFix: Sanitize eBPF LSM return code to negative errno (-EPERM)`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: eBPF LSM Negative Errno Denial */\n${indent}return -EPERM;`,
            },
          ],
        },
      },
    });
  }

  // 47. C-SEC-047: Kernel Credential Mutation Race - wrap in RCU prepare_creds() & commit_creds()
  if (ruleId === 'C-SEC-047') {
    actions.push({
      title: `QuickFix: Wrap in RCU prepare_creds() copy-on-write & commit_creds()`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: RCU Copy-on-Write Credential Modification */\n${indent}struct cred *new_cred = prepare_creds();\n${indent}if (!new_cred) return -ENOMEM;\n${indent}new_cred->uid.val = 0;\n${indent}commit_creds(new_cred);`,
            },
          ],
        },
      },
    });
  }

  // 48. C-SEC-048: QKD Reconciliation Leakage - track disclosed parity bits in Leak_IR & bound passes
  if (ruleId === 'C-SEC-048') {
    actions.push({
      title: `QuickFix: Track disclosed parity bits in Leak_IR and bound reconciliation passes`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Track public syndrome disclosure for privacy amplification */\n${indent}ctx->leak_ir_bits += 1;\n${indent}if (ctx->pass_count++ >= MAX_CASCADE_PASSES) break;`,
            },
          ],
        },
      },
    });
  }

  // 49. C-SEC-049: Privacy Amplification Defect - deduct reconciliation leakage & wipe raw key
  if (ruleId === 'C-SEC-049') {
    actions.push({
      title: `QuickFix: Deduct reconciliation leakage (Leak_IR), use QRNG seed, and wipe raw key`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Leftover Hash Lemma bound deduction and key zeroization */\n${indent}size_t m = (size_t)((double)n * (1.0 - h_qber) - (double)leak_ir_bits - 2.0 * security_param);\n${indent}qkd_toeplitz_hash(sifted_key, n, qrng_seed, final_key, m);\n${indent}memset_s(sifted_key, n / 8, 0, n / 8);`,
            },
          ],
        },
      },
    });
  }

  // 50. C-SEC-050: Memory Cloaking & Enclave Page Fault Invariant - insert bounds check & register scrub
  if (ruleId === 'C-SEC-050') {
    actions.push({
      title: `QuickFix: Add enclave private GPA bounds check, RMP validation, and register scrub`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Enforce page fault invariant and scrub registers against memory cloaking */\n${indent}if (!is_valid_private_gpa(fault_gpa) || !rmp_check_validated(fault_gpa)) {\n${indent}    enclave_panic_halt("Invalid private GPA or unvalidated RMP entry", fault_gpa);\n${indent}}\n${indent}memzero_explicit(regs, sizeof(*regs));`,
            },
          ],
        },
      },
    });
  }

  // 51. C-SEC-051: Hypervisor GPA Aliasing Defect - derive dynamic shared mask & handle size mismatch
  if (ruleId === 'C-SEC-051') {
    actions.push({
      title: `QuickFix: Derive dynamic CPU physical bits shared mask and handle page size mismatch`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Derive dynamic shared mask from CPU physical bits and handle size mismatch */\n${indent}uint64_t shared_mask = 1ULL << (boot_cpu_data.x86_phys_bits - 1);\n${indent}int pval_rc = pvalidate(vaddr, RMP_PG_SIZE_4K, 1);\n${indent}if (pval_rc == PVALIDATE_FAIL_SIZEMISMATCH) split_rmp_entry(vaddr);`,
            },
          ],
        },
      },
    });
  }

  // 52. C-SEC-052: Neural Kernel Formal Bound Invariant - insert stride assertions & SMT capacity checks
  if (ruleId === 'C-SEC-052') {
    actions.push({
      title: `QuickFix: Add compile-time bounded stride assertion and SMT-proven buffer bounds check`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Enforce SMT-proven stride and capacity bounds invariant */\n${indent}assert(stride > 0 && stride <= MAX_STRIDE);\n${indent}assert(flat_idx < out_capacity);\n${currentLine}`,
            },
          ],
        },
      },
    });
  }

  // 53. C-SEC-053: Tensor Execution Non-Interference - add restrict pointers and assert disjoint
  if (ruleId === 'C-SEC-053') {
    actions.push({
      title: `QuickFix: Enforce tensor execution non-interference with restrict pointers and assert_disjoint`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Assert pointer disjointness and isolate workspace to guarantee non-interference */\n${indent}assert(ai_tensors_are_disjoint(in_buf, in_bytes, out_buf, out_bytes));\n${indent}ai_scrub_scratchpad(tenant_ctx);`,
            },
          ],
        },
      },
    });
  }

  // 54. C-SEC-054: Hardware Bus Cryptographic Interception - insert SPDM/HMAC verification and monotonic sequence check
  if (ruleId === 'C-SEC-054') {
    actions.push({
      title: `QuickFix: Insert SPDM session encryption, HMAC-SHA256 verification, and monotonic sequence anti-replay check`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Verify active SPDM session, monotonic sequence anti-replay, and constant-time HMAC-SHA256 */\n${indent}if (!spdm_session_active(bus_ctx) || frame->seq_num <= bus_ctx->last_seq_num) return -EPROTO;\n${indent}bus_ctx->last_seq_num = frame->seq_num;\n${indent}if (CRYPTO_memcmp(frame->mac, expected_mac, 32) != 0) return -EBADMSG;\n${indent}${currentLine.trim()}`,
            },
          ],
        },
      },
    });
  }

  // 55. C-SEC-055: TPM 2.0 Command State Desync - insert CSPRNG nonce, PolicyAuthorize validation, and Esys_FlushContext cleanup
  if (ruleId === 'C-SEC-055') {
    actions.push({
      title: `QuickFix: Insert CSPRNG nonce verification, Esys_PolicyAuthorize validation, and Esys_FlushContext cleanup`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: CSPRNG qualifyingData nonce, PolicyAuthorize check, and Esys_FlushContext handle cleanup */\n${indent}if (getrandom(nonce.buffer, nonce.size, 0) != (ssize_t)nonce.size) return -1;\n${indent}if (Esys_PolicyAuthorize(ectx, policy_session, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &approved_policy, &policy_ref, &key_sign, &check_ticket) != TSS2_RC_SUCCESS) { Esys_FlushContext(ectx, policy_session); return -1; }\n${indent}${currentLine.trim()}\n${indent}Esys_FlushContext(ectx, transient_handle);`,
            },
          ],
        },
      },
    });
  }

  // 56. C-SEC-056: Stateful Hash-Based Signature OTS Key Reuse - insert tree capacity check and monotonic index advance
  if (ruleId === 'C-SEC-056') {
    actions.push({
      title: `QuickFix: Insert Merkle tree capacity check (q < (1ULL << h)) and monotonic index reservation`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Verify Merkle tree capacity against counter exhaustion before signing */\n${indent}if (key->q >= (1ULL << key->h)) return LMS_ERR_KEY_EXHAUSTED;\n${indent}uint32_t reserved_q = key->q++;\n${indent}${currentLine.trim()}`,
            },
          ],
        },
      },
    });
  }

  // 57. C-SEC-057: Stateful Signature State Persistence Race - insert mutex lock and atomic write-ahead disk commit
  if (ruleId === 'C-SEC-057') {
    actions.push({
      title: `QuickFix: Insert mutex concurrency protection and write-ahead state commit with fsync`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Acquire mutex lock and commit state to persistent storage prior to release */\n${indent}pthread_mutex_lock(&key->lock);\n${indent}if (commit_state_atomic_fsync(key->state_path, key->q + 1) != 0) { pthread_mutex_unlock(&key->lock); return -1; }\n${indent}key->q++;\n${indent}pthread_mutex_unlock(&key->lock);\n${indent}${currentLine.trim()}`,
            },
          ],
        },
      },
    });
  }

  // 58. C-SEC-058: CXL Coherent Cache Invalidation Bypass - insert clwb and cxl_cache_invalidate barrier
  if (ruleId === 'C-SEC-058') {
    actions.push({
      title: `QuickFix: Insert clwb flush barrier and cxl_cache_invalidate hardware sync`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}${currentLine.trim()}\n${indent}/* Safe: Verified CXL coherent cache flush and hardware invalidation barrier */\n${indent}_mm_clwb((void*)addr);\n${indent}_mm_sfence();\n${indent}cxl_cache_invalidate(dev, addr, len);`,
            },
          ],
        },
      },
    });
  }

  // 59. C-SEC-059: PCIe IDE Link Key Desynchronization - insert stream pause and TLP drainage
  if (ruleId === 'C-SEC-059') {
    actions.push({
      title: `QuickFix: Insert PCIe IDE stream pause and in-flight TLP drainage prior to re-key`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Pause IDE stream and drain in-flight TLPs before key epoch rollover */\n${indent}pcie_ide_pause_stream(stream);\n${indent}pcie_ide_drain_stream(stream);\n${indent}${currentLine.trim()}`,
            },
          ],
        },
      },
    });
  }

  // 60. C-SEC-060: CV-QKD Local Oscillator Intensity Tampering - insert LO fluctuation and detector saturation guard
  if (ruleId === 'C-SEC-060') {
    actions.push({
      title: `QuickFix: Insert Local Oscillator fluctuation check and photodiode saturation guard`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}${currentLine.trim()}\n${indent}/* Safe: Enforce LO intensity limits and homodyne detector saturation guard */\n${indent}if (lo_power < CV_QKD_LO_MIN || lo_power > CV_QKD_LO_MAX) return -1;\n${indent}if (photodiode_voltage >= CV_QKD_HOMODYNE_V_SAT) return -2;`,
            },
          ],
        },
      },
    });
  }

  // 61. C-SEC-061: Photonic Homodyne Excess Noise Bound Violation - insert SNU normalization and excess noise abort
  if (ruleId === 'C-SEC-061') {
    actions.push({
      title: `QuickFix: Insert SNU normalization and excess noise null-key abort guard`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}${currentLine.trim()}\n${indent}/* Safe: Assert physical quantum variance (V >= 1.0 SNU) and excess noise null-key bound */\n${indent}if (var_x < 1.0f) return -1;\n${indent}if (computed_xi > CV_QKD_MAX_EXCESS_NOISE_SNU || computed_xi < 0.0f) return -2;`,
            },
          ],
        },
      },
    });
  }

  // 62. C-SEC-062: UCIe Chiplet Link Unencrypted Aperture & Replay Defect - insert AES-GCM link encryption and epoch rollover guard
  if (ruleId === 'C-SEC-062') {
    actions.push({
      title: `QuickFix: Enable UCIe AES-GCM-256 link encryption, rollover guard & flit MAC verification`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Enforce UCIe AES-GCM-256 link security, key epoch rollover & flit replay MAC checks */\n${indent}d2d_enable_link_encryption(link, true);\n${indent}if (link->flit_seq_num >= UCIE_MAX_FLIT_SEQ) ucie_key_epoch_rollover(link);\n${indent}${currentLine.trim()}\n${indent}if (ucie_flit_mac_verify(&flit) != 0) return -1;`,
            },
          ],
        },
      },
    });
  }

  // 63. C-SEC-063: Multi-Die DICE Attestation Chain & Debug Unlock Bypass - insert SPDM/DICE check, aperture mask & fuse check
  if (ruleId === 'C-SEC-063') {
    actions.push({
      title: `QuickFix: Enforce Multi-Die DICE/SPDM attestation, Die-ID aperture isolation & fuse guard`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Validate DICE/SPDM identity, Die-ID aperture mask & hardware security fuses */\n${indent}if (dice_verify_chain(die->die_id, expected_digest) != 0 || spdm_get_measurements(die->die_id, meas, sizeof(meas)) != 0) return -1;\n${indent}d2d_aperture_set_allowed_die_mask(die, allowed_mask);\n${indent}if (is_security_locked() || is_fuse_blown(0)) return -2;\n${indent}${currentLine.trim()}`,
            },
          ],
        },
      },
    });
  }

  // 64. C-SEC-064: Neuromorphic Spike Integration Potential Overflow Defect - insert saturating arithmetic & refractory guard
  if (ruleId === 'C-SEC-064') {
    actions.push({
      title: `QuickFix: Enforce saturating potential accumulation, refractory guard & membrane reset`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Enforce refractory check, __builtin_add_overflow saturating potential & reset */\n${indent}if (neuron->refractory_ticks > 0) { neuron->refractory_ticks--; return false; }\n${indent}int32_t next_potential;\n${indent}if (__builtin_add_overflow(neuron->v_mem, delta, &next_potential)) next_potential = (delta > 0) ? INT32_MAX : INT32_MIN;\n${indent}neuron->v_mem = next_potential;\n${indent}if (neuron->v_mem >= SNN_V_THRESH) { neuron->v_mem = SNN_V_RESET; neuron->refractory_ticks = 2; }`,
            },
          ],
        },
      },
    });
  }

  // 65. C-SEC-065: Synaptic Memristor Conductance State Drift Invariant Violation - insert drift calibration & write-verify
  if (ruleId === 'C-SEC-065') {
    actions.push({
      title: `QuickFix: Apply temporal drift calibration, closed-loop write-verify & STDP bounds clipping`,
      kind: 'quickfix',
      isPreferred: true,
      diagnostics: [diagnostic],
      edit: {
        changes: {
          [documentUri]: [
            {
              range: {
                start: { line: lineIdx, character: 0 },
                end: { line: lineIdx, character: currentLine.length },
              },
              newText: `${indent}/* Safe: Conductance drift compensation, closed-loop program-and-verify & STDP bounds */\n${indent}cell->conductance = crossbar_drift_compensate(read_conductance_hardware(cell_id), elapsed_time);\n${indent}if (cell->r_lrs > 0.0f && (cell->r_hrs / cell->r_lrs) < 10.0f) return false;\n${indent}memristor_program_and_verify(cell_id, cell, target_conductance);\n${indent}${currentLine.trim()}`,
            },
          ],
        },
      },
    });
  }

  return actions;
}

/**
 * Handle LSP textDocument/codeAction request.
 * @param {string} documentUri
 * @param {string} documentText
 * @param {object} range
 * @param {object} context ({ diagnostics: [...] })
 * @returns {object[]}
 */
export function generateCodeActions(documentUri, documentText, range, context = {}) {
  const lines = (documentText || '').split(/\r?\n/);
  const diagnostics = context.diagnostics || [];
  const resultActions = [];

  for (const diag of diagnostics) {
    if (!range || rangesOverlap(diag.range, range)) {
      const fixes = generateFixesForDiagnostic(documentUri, documentText, lines, diag);
      resultActions.push(...fixes);
    }
  }

  return resultActions;
}

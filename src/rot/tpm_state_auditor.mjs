// Enterprise Hardware Root-of-Trust (RoT) Subsystem: TPM 2.0 Command State & Handle Lifetime Verifier
// Symbolic State-Machine Analysis of TSS2/Esys/TPM2 Command Sequences, Quote Nonces, PolicyAuthorize & Transient Handles
// CWE-294: Authentication Bypass by Capture-replay
// CWE-345: Insufficient Verification of Data Authenticity
// CWE-862: Missing Authorization
// CWE-401: Missing Release of Memory after Effective Lifetime (TPM Handle Exhaustion)
// OWASP: A02:2026 - Cryptographic Failures & A04:2026 - Insecure Design
// Pure Node.js ESM - Zero third-party runtime dependencies

import { walk } from '../core/c_ast_parser.mjs';

/**
 * Symbolic TPM 2.0 Command State Machine Phases.
 */
export const TpmCommandPhase = {
  IDLE: 'IDLE',
  PRIMARY_CREATED: 'PRIMARY_CREATED',
  SESSION_STARTED: 'SESSION_STARTED',
  POLICY_BOUND: 'POLICY_BOUND',
  QUOTED_OR_UNSEALED: 'QUOTED_OR_UNSEALED',
  FLUSHED: 'FLUSHED',
};

/**
 * TPM 2.0 Command State Finding Types (C-SEC-055).
 */
export const TpmStateFindingType = {
  TPM_STALE_QUOTE_NONCE: 'TPM_STALE_QUOTE_NONCE',
  TPM_COMMAND_SEQUENCE_DESYNC: 'TPM_COMMAND_SEQUENCE_DESYNC',
  TPM_POLICY_AUTHORIZE_UNVERIFIED: 'TPM_POLICY_AUTHORIZE_UNVERIFIED',
  TPM_HANDLE_LEAK_UNFLUSHED: 'TPM_HANDLE_LEAK_UNFLUSHED',
};

const TPM_CALL_PREFIX_PATTERN = /^(Esys_|TPM2_|Tss2_Sys_|Fapi_|tpm2_)/;
const TPM_TYPE_IDENT_PATTERN =
  /^(ESYS_CONTEXT|ESYS_TR|TSS2_SYS_CONTEXT|FAPI_CONTEXT|TSS2_RC|TPM2_RC_SUCCESS|TSS2_RC_SUCCESS|TPM2B_DATA|TPMT_TK_VERIFIED|TPM2_HANDLE|TPM2_RH_NULL|ESYS_TR_RH_NULL|TPM2_SE_POLICY)$/;

const QUOTE_FUNCS = new Set(['TPM2_Quote', 'Esys_Quote', 'Tss2_Sys_Quote', 'tpm2_quote', 'Fapi_Quote']);
const UNSEAL_FUNCS = new Set(['TPM2_Unseal', 'Esys_Unseal', 'Tss2_Sys_Unseal', 'tpm2_unseal', 'Fapi_Unseal']);
const CREATE_PRIMARY_FUNCS = new Set(['TPM2_CreatePrimary', 'Esys_CreatePrimary', 'Tss2_Sys_CreatePrimary']);
const START_SESSION_FUNCS = new Set(['TPM2_StartAuthSession', 'Esys_StartAuthSession', 'Tss2_Sys_StartAuthSession']);
const LOAD_FUNCS = new Set(['TPM2_Load', 'Esys_Load', 'Tss2_Sys_Load']);
const POLICY_AUTHORIZE_FUNCS = new Set(['TPM2_PolicyAuthorize', 'Esys_PolicyAuthorize', 'Tss2_Sys_PolicyAuthorize']);
const POLICY_PCR_FUNCS = new Set(['TPM2_PolicyPCR', 'Esys_PolicyPCR', 'Tss2_Sys_PolicyPCR']);
const VERIFY_SIG_FUNCS = new Set(['TPM2_VerifySignature', 'Esys_VerifySignature', 'Tss2_Sys_VerifySignature']);
const FLUSH_FUNCS = new Set(['TPM2_FlushContext', 'Esys_FlushContext', 'Tss2_Sys_FlushContext']);

const CSPRNG_FUNCS = new Set([
  'getrandom',
  'get_random_bytes',
  'RAND_bytes',
  'RAND_priv_bytes',
  'Esys_GetRandom',
  'TPM2_GetRandom',
  'arc4random_buf',
  'BCryptGenRandom',
  'sodium_randombytes_buf',
  'crypto_random',
]);

const NONCE_VERIFY_FUNCS = new Set(['const_time_memeq', 'verify_quote_nonce', 'verify_attest_nonce', 'CRYPTO_memcmp']);
const HANDLE_TYPES_PATTERN = /\b(ESYS_TR|TPM2_HANDLE|TPMI_DH_OBJECT|TPMI_SH_AUTH_SESSION)\b/;

function stripComment(str) {
  return (str || '').replace(/\/\/.*|\/\*[\s\S]*?\*\//g, '');
}

function walkTree(node, callback) {
  walk(node, {
    enter(child) {
      if (child && child.type) {
        callback(child);
      }
    },
  });
}

function exprToString(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (node.type === 'Identifier') return node.name || '';
  if (node.type === 'Literal') return String(node.value !== undefined ? node.value : '');
  if (node.type === 'BinaryExpression') {
    return `${exprToString(node.left)} ${node.operator || ''} ${exprToString(node.right)}`;
  }
  if (node.type === 'AssignmentExpression') {
    return `${exprToString(node.left)} ${node.operator || '='} ${exprToString(node.right)}`;
  }
  if (node.type === 'CallExpression') {
    const callee = node.callee ? (node.callee.name || exprToString(node.callee)) : '';
    const rawArgs = node.args || node.arguments || [];
    const args = rawArgs.map(exprToString).join(', ');
    return `${callee}(${args})`;
  }
  if (node.type === 'MemberExpression') {
    const op = node.pointerDeref ? '->' : '.';
    return `${exprToString(node.object)}${op}${exprToString(node.property)}`;
  }
  if (node.type === 'ArrayAccessExpression') {
    return `${exprToString(node.object)}[${exprToString(node.index)}]`;
  }
  if (node.type === 'UnaryExpression') {
    return `${node.operator || ''}${exprToString(node.argument)}`;
  }
  if (node.type === 'UpdateExpression') {
    const argStr = exprToString(node.argument);
    return node.prefix ? `${node.operator || ''}${argStr}` : `${argStr}${node.operator || ''}`;
  }
  if (node.type === 'CastExpression') {
    return `(${node.targetType || ''})${exprToString(node.expression)}`;
  }
  if (node.type === 'SizeofExpression') {
    const argStr = node.argument ? (node.argument.value || exprToString(node.argument)) : '';
    return `sizeof(${argStr})`;
  }
  if (node.type === 'InitializerList') {
    return `{${(node.elements || []).map(exprToString).join(', ')}}`;
  }
  if (node.type === 'ScopeResolutionExpression') {
    return node.name || `${exprToString(node.qualifier)}::${exprToString(node.member)}`;
  }
  return '';
}

function getCalleeName(callNode) {
  if (!callNode || !callNode.callee) return '';
  return callNode.callee.name || exprToString(callNode.callee);
}

function extractRootIdentifier(node) {
  if (!node) return null;
  if (typeof node === 'string') return node;
  if (node.type === 'Identifier') return node.name || null;
  if (node.type === 'UnaryExpression' || node.type === 'UpdateExpression') {
    return extractRootIdentifier(node.argument);
  }
  if (node.type === 'CastExpression') {
    return extractRootIdentifier(node.expression);
  }
  if (node.type === 'MemberExpression' || node.type === 'ArrayAccessExpression') {
    return extractRootIdentifier(node.object);
  }
  return null;
}

function collectIdentifiers(node) {
  const ids = new Set();
  if (!node) return ids;
  walkTree(node, (child) => {
    if (child.type === 'Identifier' && child.name) {
      ids.add(child.name);
    }
  });
  return ids;
}

function isZeroOrConstantLiteral(node) {
  if (!node) return false;
  if (node.type === 'Literal') {
    if (node.isString) return true;
    const v = String(node.value ?? '').trim().toLowerCase();
    return v === '0' || v === '0x0' || v === '0x00' || v === 'null';
  }
  if (node.type === 'Identifier') {
    return node.name === 'NULL' || node.name === 'nullptr';
  }
  if (node.type === 'InitializerList') {
    const elems = node.elements || [];
    if (elems.length === 0) return true;
    return elems.every((el) => isZeroOrConstantLiteral(el));
  }
  return false;
}

function isStaticOrLiteralInitializer(node) {
  if (!node) return false;
  if (node.type === 'Literal') return true;
  if (node.type === 'Identifier') return node.name === 'NULL' || node.name === 'nullptr';
  if (node.type === 'InitializerList') {
    const elems = node.elements || [];
    return elems.length === 0 || elems.every((el) => isStaticOrLiteralInitializer(el));
  }
  return false;
}

function isAddressOfVar(node) {
  return node && node.type === 'UnaryExpression' && node.operator === '&' && extractRootIdentifier(node.argument);
}

function computeFunctionLineRange(fn, nextFnStartLine, totalLines) {
  const start = fn.line || 1;
  if (fn.endLine) return { start, end: fn.endLine };
  let maxLine = start;
  walkTree(fn, (child) => {
    if (child.line && child.line > maxLine) {
      maxLine = child.line;
    }
  });
  const boundedByNext = nextFnStartLine ? Math.min(nextFnStartLine - 1, maxLine + 3) : maxLine + 3;
  const end = totalLines > 0 ? Math.min(totalLines, Math.max(start, boundedByNext)) : Math.max(start, maxLine);
  return { start, end };
}

export class TpmStateAuditor {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Audit C/C++ AST for TPM 2.0 command state desynchronization, stale quote nonces,
   * unverified PolicyAuthorize tickets, and transient handle leaks (C-SEC-055).
   * @param {object} ast
   * @param {string} filePath
   * @param {object} context
   * @returns {{ findings: object[], summary: object }}
   */
  auditTpmStateAst(ast, filePath = 'anonymous.c', context = {}) {
    const findings = [];
    const summary = {
      tpmStateAudited: true,
      totalTpmStateViolations: 0,
      staleQuoteNonceViolations: 0,
      commandSequenceDesyncViolations: 0,
      policyAuthorizeUnverifiedViolations: 0,
      handleLeakViolations: 0,
    };

    if (!ast) return { findings, summary };

    const sourceText = context.source || '';
    const rawLines = context.lines || (sourceText ? sourceText.split(/\r?\n/) : []);
    const lines = rawLines.map(stripComment);

    const functions = [];
    walkTree(ast, (node) => {
      if (node.type === 'FunctionDeclaration') {
        functions.push(node);
      }
    });

    for (let idx = 0; idx < functions.length; idx++) {
      const fn = functions[idx];
      const nextFnLine = idx + 1 < functions.length ? functions[idx + 1].line : null;
      const { start: fnStartLine, end: fnEndLine } = computeFunctionLineRange(fn, nextFnLine, lines.length);
      const fnSnippet = lines.slice(Math.max(0, fnStartLine - 1), fnEndLine).join('\n');

      if (!this._isTpmFunctionContext(fn, fnSnippet)) {
        continue;
      }

      this._auditTpmFunction(fn, fnSnippet, filePath, findings, summary);
    }

    summary.totalTpmStateViolations = findings.length;
    return { findings, summary };
  }

  _isTpmFunctionContext(fn, fnSnippet) {
    let hasTpmSymbol = false;
    walkTree(fn, (node) => {
      if (node.type === 'CallExpression') {
        const callee = getCalleeName(node);
        if (TPM_CALL_PREFIX_PATTERN.test(callee)) {
          hasTpmSymbol = true;
        }
      } else if (node.type === 'Identifier' && TPM_TYPE_IDENT_PATTERN.test(node.name || '')) {
        hasTpmSymbol = true;
      } else if (node.type === 'VariableDeclaration' && TPM_TYPE_IDENT_PATTERN.test(node.dataType || '')) {
        hasTpmSymbol = true;
      }
    });
    if (!hasTpmSymbol && /\b(Esys_|TPM2_|Tss2_Sys_|Fapi_|TSS2_RC|ESYS_TR)\b/.test(fnSnippet)) {
      hasTpmSymbol = true;
    }
    return hasTpmSymbol;
  }

  _collectLabelFlushes(fn) {
    // Map labelName -> Set of handle names flushed in statements following label:
    const labelFlushes = new Map();
    const stmts = fn.body?.body || [];

    const collectFlushesFromStmts = (slice) => {
      const flushed = new Set();
      for (const s of slice) {
        walkTree(s, (node) => {
          if (node.type === 'CallExpression') {
            const callee = getCalleeName(node);
            if (FLUSH_FUNCS.has(callee)) {
              const args = node.args || node.arguments || [];
              const hArg = callee === 'TPM2_FlushContext' ? args[0] : (args[1] || args[0]);
              const hName = extractRootIdentifier(hArg);
              if (hName) flushed.add(hName);
            }
          }
        });
        if (s.type === 'ReturnStatement') break;
      }
      return flushed;
    };

    for (let i = 0; i < stmts.length - 1; i++) {
      const cur = stmts[i];
      const next = stmts[i + 1];
      if (
        cur?.type === 'ExpressionStatement' &&
        cur.expression?.type === 'Identifier' &&
        cur.expression.name !== 'goto' &&
        next?.type === 'ExpressionStatement' &&
        next.expression?.type === 'Identifier' &&
        next.expression.name === ':'
      ) {
        const labelName = cur.expression.name;
        labelFlushes.set(labelName, collectFlushesFromStmts(stmts.slice(i + 2)));
      }
    }
    return labelFlushes;
  }

  _extractCreatedHandleName(callNode, callee, handleTypedVars) {
    const args = callNode.args || callNode.arguments || [];
    let canonicalIdx = -1;
    if (CREATE_PRIMARY_FUNCS.has(callee)) canonicalIdx = 9;
    else if (START_SESSION_FUNCS.has(callee)) canonicalIdx = 10;
    else if (LOAD_FUNCS.has(callee)) canonicalIdx = 7;

    if (canonicalIdx >= 0 && canonicalIdx < args.length && isAddressOfVar(args[canonicalIdx])) {
      return extractRootIdentifier(args[canonicalIdx]);
    }
    // Check declared ESYS_TR / TPM2_HANDLE pointer targets from right to left
    for (let i = args.length - 1; i >= 0; i--) {
      if (isAddressOfVar(args[i])) {
        const v = extractRootIdentifier(args[i]);
        if (v && handleTypedVars.has(v)) return v;
      }
    }
    for (let i = args.length - 1; i >= 0; i--) {
      if (isAddressOfVar(args[i])) {
        const v = extractRootIdentifier(args[i]);
        if (v && /handle|session|primary|key|obj|tr/i.test(v)) return v;
      }
    }
    return null;
  }

  _extractQualifyingDataArg(callNode, callee) {
    const args = callNode.args || callNode.arguments || [];
    if (callee === 'Esys_Quote' && args.length >= 6) {
      return args[5];
    }
    for (const arg of args) {
      const s = exprToString(arg);
      if (/qualifying|nonce|extraData|chall|qd/i.test(s)) {
        return arg;
      }
    }
    if (args.length >= 2) {
      return args[args.length - 1];
    }
    return args[0] || null;
  }

  _extractVerifyTicketArg(callNode, callee) {
    const args = callNode.args || callNode.arguments || [];
    if (callee === 'Esys_VerifySignature' && args.length >= 8) {
      return args[7];
    }
    for (let i = args.length - 1; i >= 0; i--) {
      const s = exprToString(args[i]);
      if (/ticket|validation|verified/i.test(s)) return args[i];
    }
    return args.length > 0 ? args[args.length - 1] : null;
  }

  _extractPolicyAuthTicketArg(callNode, callee) {
    const args = callNode.args || callNode.arguments || [];
    if (callee === 'Esys_PolicyAuthorize' && args.length >= 9) {
      return args[8];
    }
    for (let i = args.length - 1; i >= 0; i--) {
      const s = exprToString(args[i]);
      if (/ticket|validation|checkTicket/i.test(s)) return args[i];
    }
    return args.length > 1 ? args[args.length - 1] : null;
  }

  _auditTpmFunction(fn, fnSnippet, filePath, findings, summary) {
    const fnName = fn.name || 'anonymous_fn';
    const fnLine = fn.line || 1;
    const stmts = fn.body?.body || [];

    // Pre-collect handle-typed declarations, out-params, and label flushes
    const handleTypedVars = new Set();
    const outParamPtrs = new Set();
    for (const param of fn.params || []) {
      if (param?.isPointer && /out|handle|session|key/i.test(param.name || '')) {
        outParamPtrs.add(param.name);
      }
    }
    walkTree(fn, (node) => {
      if (node.type === 'VariableDeclaration' && HANDLE_TYPES_PATTERN.test(node.dataType || '')) {
        for (const d of node.declarators || []) {
          if (d.name) handleTypedVars.add(d.name);
        }
      }
    });

    const labelFlushes = this._collectLabelFlushes(fn);

    // Symbolic state for this function
    const state = {
      phase: TpmCommandPhase.IDLE,
      hasCreatePrimary: false,
      hasStartAuthSession: false,
      hasPolicySession: /TPM2_SE_POLICY|policy_?session/i.test(fnSnippet),
      hasPolicyBound: false,
      hasVerifiedSignature: false,
      verifiedTickets: new Set(),
      zeroedVars: new Set(),
      nonceVars: new Map(),
      pendingRcCmd: null,
      liveHandles: new Map(),
      allCreatedHandles: [],
      flushedHandles: new Set(),
      exportedHandles: new Set(),
      quoteCalls: [],
      postQuoteNonceVerified: false,
      justCreatedHandle: null,
      justCreatedHandleRcVar: null,
      earlyLeakReported: new Set(),
      sequenceDesyncReported: new Set(),
    };

    for (const param of fn.params || []) {
      if (param?.name) state.nonceVars.set(param.name, 'PARAM');
    }

    const emitFinding = (finding) => {
      findings.push({
        ruleId: 'C-SEC-055',
        file: filePath,
        function: fnName,
        ...finding,
      });
    };

    const isRcCheckExpr = (expr, rcVar) => {
      if (!expr) return false;
      let matched = false;
      walkTree(expr, (node) => {
        if (node.type === 'Identifier' && (node.name === 'TPM2_RC_SUCCESS' || node.name === 'TSS2_RC_SUCCESS')) {
          matched = true;
        } else if (rcVar && node.type === 'Identifier' && node.name === rcVar) {
          matched = true;
        }
      });
      return matched;
    };

    const checkPostQuoteVerify = (callNode, callee) => {
      const argsStr = (callNode.args || callNode.arguments || []).map(exprToString).join(', ');
      if (NONCE_VERIFY_FUNCS.has(callee)) {
        return true;
      }
      if (/^(memcmp|bcmp|timingsafe_memcmp)$/i.test(callee)) {
        if (/extraData|quoted|attest|qualifying|nonce|challenge|expected/i.test(argsStr)) {
          return true;
        }
      }
      return false;
    };

    const processCall = (callNode, wrapperInfo = {}) => {
      const callee = getCalleeName(callNode);
      const args = callNode.args || callNode.arguments || [];
      const line = callNode.line || wrapperInfo.line || fnLine;

      // Track CSPRNG seeding
      if (CSPRNG_FUNCS.has(callee) && args.length > 0) {
        const targetArg = (callee === 'Esys_GetRandom' || callee === 'TPM2_GetRandom')
          ? args[args.length - 1]
          : args[0];
        const root = extractRootIdentifier(targetArg);
        if (root) {
          state.nonceVars.set(root, 'FRESH');
          state.zeroedVars.delete(root);
        }
      }

      // Track memset(..., 0, ...)
      if (callee === 'memset' && args.length >= 2) {
        if (isZeroOrConstantLiteral(args[1])) {
          const root = extractRootIdentifier(args[0]);
          if (root) {
            state.nonceVars.set(root, 'ZERO_OR_STATIC');
            state.zeroedVars.add(root);
            state.verifiedTickets.delete(root);
          }
        }
      }

      // Track memcpy propagation for nonce / qualifyingData
      if (/^(memcpy|memmove)$/i.test(callee) && args.length >= 2) {
        const dstRoot = extractRootIdentifier(args[0]);
        const srcRoot = extractRootIdentifier(args[1]);
        if (dstRoot) {
          if (args[1]?.type === 'Literal') {
            state.nonceVars.set(dstRoot, 'ZERO_OR_STATIC');
          } else if (srcRoot) {
            const srcOrigin = state.nonceVars.get(srcRoot);
            if (srcOrigin === 'FRESH' || srcOrigin === 'PARAM') {
              state.nonceVars.set(dstRoot, 'FRESH');
              state.zeroedVars.delete(dstRoot);
            } else if (srcOrigin === 'ZERO_OR_STATIC') {
              state.nonceVars.set(dstRoot, 'ZERO_OR_STATIC');
            }
          }
        }
      }

      // Track post-Quote nonce verification
      if (state.quoteCalls.length > 0 && checkPostQuoteVerify(callNode, callee)) {
        state.postQuoteNonceVerified = true;
      }

      // Check if this is a tracked TPM command phase (excluding FlushContext & free helpers)
      const isTrackedTpmCmd =
        TPM_CALL_PREFIX_PATTERN.test(callee) &&
        !FLUSH_FUNCS.has(callee) &&
        !/^(Esys_Free|Tss2_MU_|Esys_GetRandom|TPM2_GetRandom)/.test(callee);

      if (isTrackedTpmCmd && state.pendingRcCmd) {
        const prev = state.pendingRcCmd;
        const desyncKey = `rc:${prev.line}:${prev.name}`;
        if (!state.sequenceDesyncReported.has(desyncKey)) {
          state.sequenceDesyncReported.add(desyncKey);
          summary.commandSequenceDesyncViolations++;
          emitFinding({
            title: 'TPM 2.0 Command Sequence Return Code Validation Omission',
            findingType: TpmStateFindingType.TPM_COMMAND_SEQUENCE_DESYNC,
            severity: 'HIGH',
            cwe: 'CWE-345',
            owasp: 'A04:2026 - Insecure Design',
            cvss: {
              score: 8.8,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
            },
            line: prev.line,
            message: `TPM command '${prev.name}()' chains into '${callee}()' without verifying 'rc != TPM2_RC_SUCCESS' / 'rc != TSS2_RC_SUCCESS' between command phases. Unchecked TPM failures desynchronize session state and leave authorization or cryptographic objects uninitialized.`,
            recommendation: `Check 'if (rc != TSS2_RC_SUCCESS) goto cleanup;' immediately after '${prev.name}()' before issuing subsequent TPM commands.`,
          });
        }
        state.pendingRcCmd = null;
      }

      if (isTrackedTpmCmd && !wrapperInfo.checkedInline) {
        state.pendingRcCmd = { name: callee, line, rcVar: wrapperInfo.assignedVar || null };
      }

      // Handle VerifySignature
      if (VERIFY_SIG_FUNCS.has(callee)) {
        state.hasVerifiedSignature = true;
        const ticketArg = this._extractVerifyTicketArg(callNode, callee);
        const ticketRoot = extractRootIdentifier(ticketArg);
        if (ticketRoot) {
          state.verifiedTickets.add(ticketRoot);
          state.zeroedVars.delete(ticketRoot);
        }
      }

      // Handle PolicyAuthorize
      if (POLICY_AUTHORIZE_FUNCS.has(callee)) {
        const ticketArg = this._extractPolicyAuthTicketArg(callNode, callee);
        const ticketRoot = extractRootIdentifier(ticketArg);
        const isNullOrZeroTicket =
          !ticketArg ||
          isZeroOrConstantLiteral(ticketArg) ||
          (ticketRoot && state.zeroedVars.has(ticketRoot) && !state.verifiedTickets.has(ticketRoot));

        if (!state.hasVerifiedSignature || isNullOrZeroTicket) {
          summary.policyAuthorizeUnverifiedViolations++;
          emitFinding({
            title: 'TPM 2.0 PolicyAuthorize Executed Without Verified Signature Ticket',
            findingType: TpmStateFindingType.TPM_POLICY_AUTHORIZE_UNVERIFIED,
            severity: 'HIGH',
            cwe: 'CWE-862',
            owasp: 'A01:2026 - Broken Access Control',
            cvss: {
              score: 8.4,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            },
            line,
            message: `TPM policy command '${callee}()' authorizes policy execution ${!state.hasVerifiedSignature ? 'without prior TPM2_VerifySignature / Esys_VerifySignature verification' : 'with an unverified or zero-filled TPMT_TK_VERIFIED checkTicket'}. Attackers can substitute unauthorized policy digests to unseal keys or forge PCR policies.`,
            recommendation: `Verify the signed policy digest with Esys_VerifySignature() to obtain a TPM-validated TPMT_TK_VERIFIED checkTicket prior to calling '${callee}()'.`,
          });
        }
        state.phase = TpmCommandPhase.POLICY_BOUND;
        state.hasPolicyBound = true;
      }

      // Handle PolicyPCR
      if (POLICY_PCR_FUNCS.has(callee)) {
        state.phase = TpmCommandPhase.POLICY_BOUND;
        state.hasPolicyBound = true;
      }

      // Handle CreatePrimary
      if (CREATE_PRIMARY_FUNCS.has(callee)) {
        state.hasCreatePrimary = true;
        if (state.phase === TpmCommandPhase.IDLE) {
          state.phase = TpmCommandPhase.PRIMARY_CREATED;
        }
        const usesNullHierarchy = args.some((a) => {
          const s = exprToString(a);
          return /\b(TPM2_RH_NULL|ESYS_TR_RH_NULL)\b/.test(s);
        });
        if (usesNullHierarchy) {
          summary.commandSequenceDesyncViolations++;
          emitFinding({
            title: 'TPM 2.0 Primary Key Created Under Volatile Null Hierarchy',
            findingType: TpmStateFindingType.TPM_COMMAND_SEQUENCE_DESYNC,
            severity: 'HIGH',
            cwe: 'CWE-345',
            owasp: 'A04:2026 - Insecure Design',
            cvss: {
              score: 8.8,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
            },
            line,
            message: `TPM command '${callee}()' creates primary object under volatile TPM2_RH_NULL / ESYS_TR_RH_NULL hierarchy. Null-hierarchy keys regenerate an ephemeral seed across resets and cannot anchor persistent sealing or attestation identity.`,
            recommendation: `Create primary keys under TPM2_RH_OWNER / ESYS_TR_RH_OWNER or TPM2_RH_ENDORSEMENT hierarchy for persistent sealing and attestation.`,
          });
        }
      }

      // Handle StartAuthSession
      if (START_SESSION_FUNCS.has(callee)) {
        state.hasStartAuthSession = true;
        if (args.some((a) => /TPM2_SE_POLICY/i.test(exprToString(a)))) {
          state.hasPolicySession = true;
        }
        if (state.phase === TpmCommandPhase.IDLE || state.phase === TpmCommandPhase.PRIMARY_CREATED) {
          state.phase = TpmCommandPhase.SESSION_STARTED;
        }
      }

      // Handle Unseal
      if (UNSEAL_FUNCS.has(callee)) {
        if (!state.hasPolicyBound) {
          summary.commandSequenceDesyncViolations++;
          emitFinding({
            title: 'TPM 2.0 Unseal Executed Without Policy Authorization Binding',
            findingType: TpmStateFindingType.TPM_COMMAND_SEQUENCE_DESYNC,
            severity: 'HIGH',
            cwe: 'CWE-345',
            owasp: 'A04:2026 - Insecure Design',
            cvss: {
              score: 8.8,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
            },
            line,
            message: `TPM secret retrieval '${callee}()' executes in phase '${state.phase}' without prior TPM2_PolicyAuthorize / Esys_PolicyAuthorize or TPM2_PolicyPCR / Esys_PolicyPCR authorization binding.`,
            recommendation: `Bind and satisfy a PCR/signed authorization policy via Esys_PolicyPCR() or Esys_PolicyAuthorize() before invoking '${callee}()'.`,
          });
        }
        state.phase = TpmCommandPhase.QUOTED_OR_UNSEALED;
      }

      // Handle Quote
      if (QUOTE_FUNCS.has(callee)) {
        if (!state.hasPolicyBound && (state.hasPolicySession || (state.hasCreatePrimary && state.hasStartAuthSession))) {
          summary.commandSequenceDesyncViolations++;
          emitFinding({
            title: 'TPM 2.0 Quote Executed in Policy Sequence Without Policy Binding',
            findingType: TpmStateFindingType.TPM_COMMAND_SEQUENCE_DESYNC,
            severity: 'HIGH',
            cwe: 'CWE-345',
            owasp: 'A04:2026 - Insecure Design',
            cvss: {
              score: 8.8,
              severity: 'HIGH',
              vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
            },
            line,
            message: `TPM attestation command '${callee}()' executes in active TPM session sequence (phase '${state.phase}') without prior PolicyAuthorize / PolicyPCR binding.`,
            recommendation: `Complete Esys_PolicyAuthorize() or Esys_PolicyPCR() prior to '${callee}()' when executing within an authenticated policy sequence.`,
          });
        }
        state.phase = TpmCommandPhase.QUOTED_OR_UNSEALED;

        const qdArg = this._extractQualifyingDataArg(callNode, callee);
        const qdRoot = extractRootIdentifier(qdArg);
        const qdOrigin = qdRoot ? state.nonceVars.get(qdRoot) : null;
        const isStaleQualifyingData =
          !qdArg ||
          isZeroOrConstantLiteral(qdArg) ||
          qdOrigin === 'ZERO_OR_STATIC' ||
          (qdRoot && /^(static|fixed|hardcoded|zero|dummy|stale)_/i.test(qdRoot) && qdOrigin !== 'FRESH');

        state.quoteCalls.push({
          callee,
          line,
          qdStr: exprToString(qdArg) || 'NULL',
          isStaleQualifyingData,
        });
      }

      // Handle transient handle creation
      if (CREATE_PRIMARY_FUNCS.has(callee) || START_SESSION_FUNCS.has(callee) || LOAD_FUNCS.has(callee)) {
        const hName = this._extractCreatedHandleName(callNode, callee, handleTypedVars);
        if (hName) {
          const info = { name: hName, createdLine: line, creatorFunc: callee };
          state.liveHandles.set(hName, info);
          state.allCreatedHandles.push(info);
          state.justCreatedHandle = hName;
          state.justCreatedHandleRcVar = wrapperInfo.assignedVar || null;
        }
      }

      // Handle transient handle flush
      if (FLUSH_FUNCS.has(callee)) {
        const hArg = callee === 'TPM2_FlushContext' ? args[0] : (args[1] || args[0]);
        const hName = extractRootIdentifier(hArg);
        if (hName) {
          state.flushedHandles.add(hName);
          state.liveHandles.delete(hName);
          if (state.liveHandles.size === 0) {
            state.phase = TpmCommandPhase.FLUSHED;
          }
        }
      }
    };

    const branchExitsVia = (stmtBlock) => {
      let hasReturn = false;
      let gotoLabel = null;
      const flushedInBranch = new Set();

      walkTree(stmtBlock, (node) => {
        if (node.type === 'ReturnStatement') hasReturn = true;
        if (node.type === 'CallExpression' && FLUSH_FUNCS.has(getCalleeName(node))) {
          const args = node.args || node.arguments || [];
          const callee = getCalleeName(node);
          const hArg = callee === 'TPM2_FlushContext' ? args[0] : (args[1] || args[0]);
          const hName = extractRootIdentifier(hArg);
          if (hName) flushedInBranch.add(hName);
        }
      });

      // Detect `goto <label>;` in CompoundStatement or consecutive ExpressionStatements
      const scanGoto = (node) => {
        if (!node || typeof node !== 'object') return;
        const bodyArr = Array.isArray(node.body) ? node.body : null;
        if (bodyArr) {
          for (let j = 0; j < bodyArr.length - 1; j++) {
            const a = bodyArr[j];
            const b = bodyArr[j + 1];
            if (
              a?.type === 'ExpressionStatement' &&
              a.expression?.type === 'Identifier' &&
              a.expression.name === 'goto' &&
              b?.type === 'ExpressionStatement' &&
              b.expression?.type === 'Identifier'
            ) {
              gotoLabel = b.expression.name;
            }
          }
        }
      };
      scanGoto(stmtBlock);
      return { hasReturn, gotoLabel, flushedInBranch };
    };

    const scanExprCalls = (expr, assignedVar = null, checkedInline = false) => {
      if (!expr) return;
      const calls = [];
      walkTree(expr, (node) => {
        if (node.type === 'CallExpression') {
          calls.push(node);
        }
      });
      for (const c of calls) {
        processCall(c, { assignedVar, checkedInline, line: expr.line });
      }
    };

    const walkStmtList = (stmtList, inConditionalBranch = false) => {
      for (let i = 0; i < stmtList.length; i++) {
        const stmt = stmtList[i];
        if (!stmt) continue;

        if (stmt.type === 'VariableDeclaration') {
          const isStaticOrConst = /\bstatic\b/.test(stmt.dataType || '');
          for (const decl of stmt.declarators || []) {
            if (!decl.name) continue;
            if (decl.init?.type === 'CallExpression') {
              scanExprCalls(decl.init, decl.name, false);
            } else if (decl.init) {
              scanExprCalls(decl.init, null, false);
              if (isStaticOrConst || isStaticOrLiteralInitializer(decl.init)) {
                state.nonceVars.set(decl.name, 'ZERO_OR_STATIC');
              }
              if (isStaticOrConst || isZeroOrConstantLiteral(decl.init)) {
                state.zeroedVars.add(decl.name);
              }
            } else if (isStaticOrConst) {
              state.nonceVars.set(decl.name, 'ZERO_OR_STATIC');
            }
          }
          continue;
        }

        if (stmt.type === 'ExpressionStatement') {
          const expr = stmt.expression;
          if (!expr) continue;

          // Check out-param export (*out_handle = h)
          if (expr.type === 'AssignmentExpression' && expr.operator === '=') {
            const lhsRoot = extractRootIdentifier(expr.left);
            const rhsRoot = extractRootIdentifier(expr.right);
            if (lhsRoot && outParamPtrs.has(lhsRoot) && rhsRoot) {
              state.exportedHandles.add(rhsRoot);
            }
            if (expr.right?.type === 'CallExpression') {
              scanExprCalls(expr.right, lhsRoot, false);
            } else {
              scanExprCalls(expr, lhsRoot, false);
              if (lhsRoot && isZeroOrConstantLiteral(expr.right)) {
                state.nonceVars.set(lhsRoot, 'ZERO_OR_STATIC');
                state.zeroedVars.add(lhsRoot);
              }
            }
          } else {
            scanExprCalls(expr, null, false);
          }
          continue;
        }

        if (stmt.type === 'IfStatement') {
          // Inspect condition for inline call and rc validation
          const testHasCall = (() => {
            let found = false;
            walkTree(stmt.test, (n) => {
              if (n.type === 'CallExpression') found = true;
            });
            return found;
          })();
          if (testHasCall) {
            const isInlineChecked = /!=|==/.test(exprToString(stmt.test));
            scanExprCalls(stmt.test, null, isInlineChecked);
          }
          if (state.pendingRcCmd && isRcCheckExpr(stmt.test, state.pendingRcCmd.rcVar)) {
            state.pendingRcCmd = null;
          }

          // Check early error-exit handle leak on consequent/alternate
          const createdJustNow = state.justCreatedHandle;
          const createdRcVar = state.justCreatedHandleRcVar;
          state.justCreatedHandle = null;
          state.justCreatedHandleRcVar = null;

          const isCreatorFailureCheck = (testExpr) => {
            if (!testExpr) return false;
            if (isRcCheckExpr(testExpr, createdRcVar)) return true;
            const testStr = exprToString(testExpr);
            return /\b(rc|ret|err|status)\b/.test(testStr) && /!=|<|>|\b0\b/.test(testStr);
          };

          const checkBranchForEarlyLeak = (branchNode) => {
            if (!branchNode) return;
            const { hasReturn, gotoLabel, flushedInBranch } = branchExitsVia(branchNode);
            if (hasReturn && !gotoLabel) {
              for (const [hName, info] of state.liveHandles.entries()) {
                // If this branch is the immediate error handler for hName itself, hName failed creation
                if (createdJustNow && hName === createdJustNow && isCreatorFailureCheck(stmt.test)) {
                  continue;
                }
                if (!flushedInBranch.has(hName)) {
                  const leakKey = `early:${hName}:${branchNode.line || stmt.line}`;
                  if (!state.earlyLeakReported.has(leakKey)) {
                    state.earlyLeakReported.add(leakKey);
                    summary.handleLeakViolations++;
                    emitFinding({
                      title: 'TPM 2.0 Transient Handle Leak on Early Error Return',
                      findingType: TpmStateFindingType.TPM_HANDLE_LEAK_UNFLUSHED,
                      severity: 'MEDIUM',
                      cwe: 'CWE-401',
                      owasp: 'A05:2026 - Security Misconfiguration',
                      cvss: {
                        score: 6.5,
                        severity: 'MEDIUM',
                        vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H',
                      },
                      line: branchNode.line || stmt.line || fnLine,
                      message: `Early error return in '${fnName}' leaks live TPM transient handle '${hName}' (created at line ${info.createdLine} via ${info.creatorFunc}) without invoking Esys_FlushContext / TPM2_FlushContext or branching to cleanup label.`,
                      recommendation: `Use a deterministic 'goto cleanup;' pattern that invokes Esys_FlushContext() for all non-ESYS_TR_NONE handles before returning.`,
                    });
                  }
                }
              }
            } else if (gotoLabel) {
              const flushedAtLabel = labelFlushes.get(gotoLabel) || new Set();
              for (const [hName, info] of state.liveHandles.entries()) {
                if (createdJustNow && hName === createdJustNow && isCreatorFailureCheck(stmt.test)) {
                  continue;
                }
                if (!flushedInBranch.has(hName) && !flushedAtLabel.has(hName)) {
                  const leakKey = `goto:${gotoLabel}:${hName}:${branchNode.line || stmt.line}`;
                  if (!state.earlyLeakReported.has(leakKey)) {
                    state.earlyLeakReported.add(leakKey);
                    summary.handleLeakViolations++;
                    emitFinding({
                      title: 'TPM 2.0 Transient Handle Omitted in Goto Cleanup Path',
                      findingType: TpmStateFindingType.TPM_HANDLE_LEAK_UNFLUSHED,
                      severity: 'MEDIUM',
                      cwe: 'CWE-401',
                      owasp: 'A05:2026 - Security Misconfiguration',
                      cvss: {
                        score: 6.5,
                        severity: 'MEDIUM',
                        vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H',
                      },
                      line: branchNode.line || stmt.line || fnLine,
                      message: `Error path 'goto ${gotoLabel};' in '${fnName}' omits Esys_FlushContext / TPM2_FlushContext cleanup for live TPM transient handle '${hName}' (created at line ${info.createdLine}).`,
                      recommendation: `Ensure label '${gotoLabel}:' invokes Esys_FlushContext() for '${hName}' whenever '${hName} != ESYS_TR_NONE'.`,
                    });
                  }
                }
              }
            }
          };

          checkBranchForEarlyLeak(stmt.consequent);
          checkBranchForEarlyLeak(stmt.alternate);

          const walkBranchIsolatedIfTerminates = (branchNode) => {
            if (!branchNode) return;
            const exitInfo = branchExitsVia(branchNode);
            const terminates = exitInfo.hasReturn || Boolean(exitInfo.gotoLabel);
            const savedLive = terminates ? new Map(state.liveHandles) : null;
            const savedFlushed = terminates ? new Set(state.flushedHandles) : null;
            const savedPhase = terminates ? state.phase : null;
            const savedPolicyBound = terminates ? state.hasPolicyBound : null;
            const savedVerifiedSig = terminates ? state.hasVerifiedSignature : null;
            const savedPendingRc = terminates ? state.pendingRcCmd : null;

            const sub = branchNode.type === 'CompoundStatement' ? branchNode.body : [branchNode];
            walkStmtList(sub, true);

            if (terminates) {
              state.liveHandles = savedLive;
              state.flushedHandles = savedFlushed;
              state.phase = savedPhase;
              state.hasPolicyBound = savedPolicyBound;
              state.hasVerifiedSignature = savedVerifiedSig;
              state.pendingRcCmd = savedPendingRc;
            }
          };

          walkBranchIsolatedIfTerminates(stmt.consequent);
          walkBranchIsolatedIfTerminates(stmt.alternate);
          continue;
        }

        if (stmt.type === 'CompoundStatement') {
          walkStmtList(stmt.body || [], inConditionalBranch);
          continue;
        }

        if (stmt.type === 'ForStatement' || stmt.type === 'WhileStatement' || stmt.type === 'DoWhileStatement') {
          if (stmt.body) {
            const sub = stmt.body.type === 'CompoundStatement' ? stmt.body.body : [stmt.body];
            walkStmtList(sub, true);
          }
          continue;
        }

        if (stmt.type === 'ReturnStatement') {
          if (stmt.argument) {
            scanExprCalls(stmt.argument, null, false);
            const retRoot = extractRootIdentifier(stmt.argument);
            if (retRoot) state.exportedHandles.add(retRoot);
          }
          continue;
        }

        // Any other statement: scan for calls / assert rc checks
        if (state.pendingRcCmd && isRcCheckExpr(stmt, state.pendingRcCmd.rcVar)) {
          state.pendingRcCmd = null;
        }
        scanExprCalls(stmt, null, false);
      }
    };

    walkStmtList(stmts, false);

    // Finalize Quote nonce findings (stale qualifyingData OR missing post-Quote extraData verification)
    for (const qc of state.quoteCalls) {
      if (qc.isStaleQualifyingData || !state.postQuoteNonceVerified) {
        summary.staleQuoteNonceViolations++;
        const reason = qc.isStaleQualifyingData
          ? `static, zero-initialized, or hardcoded qualifying data '${qc.qdStr}'`
          : `missing post-quote verification of returned quoted->extraData / attest->extraData against expected challenge nonce (const_time_memeq / verify_quote_nonce)`;
        emitFinding({
          title: 'TPM 2.0 Quote Freshness Failure & Stale Qualifying Nonce Replay',
          findingType: TpmStateFindingType.TPM_STALE_QUOTE_NONCE,
          severity: 'HIGH',
          cwe: 'CWE-294',
          owasp: 'A02:2026 - Cryptographic Failures',
          cvss: {
            score: 8.6,
            severity: 'HIGH',
            vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L',
          },
          line: qc.line,
          message: `TPM attestation call '${qc.callee}()' in '${fnName}' exhibits ${reason}. Replayed TPM2_Quote responses bypass platform freshness guarantees.`,
          recommendation: `Seed qualifyingData with CSPRNG entropy (getrandom / RAND_bytes / Esys_GetRandom) and verify quoted->extraData via const_time_memeq() against the challenge nonce.`,
        });
      }
    }

    // Finalize any created TPM transient handles that were never flushed
    for (const hInfo of state.allCreatedHandles) {
      if (!state.flushedHandles.has(hInfo.name) && !state.exportedHandles.has(hInfo.name)) {
        summary.handleLeakViolations++;
        emitFinding({
          title: 'TPM 2.0 Transient Handle Exhaustion Leak (Missing FlushContext)',
          findingType: TpmStateFindingType.TPM_HANDLE_LEAK_UNFLUSHED,
          severity: 'MEDIUM',
          cwe: 'CWE-401',
          owasp: 'A05:2026 - Security Misconfiguration',
          cvss: {
            score: 6.5,
            severity: 'MEDIUM',
            vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H',
          },
          line: hInfo.createdLine,
          message: `Transient TPM handle '${hInfo.name}' created by '${hInfo.creatorFunc}()' in '${fnName}' is never released via Esys_FlushContext() or TPM2_FlushContext() before function exit, exhausting limited TPM NV/transient object slots.`,
          recommendation: `Invoke Esys_FlushContext(ctx, ${hInfo.name}) along all normal and error exit paths before returning from '${fnName}'.`,
        });
      }
    }
  }
}

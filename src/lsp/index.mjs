// Language Server Protocol (LSP 3.17) Public API
// Zero external runtime dependencies - pure Node.js ESM

export {
  LspServer,
  createLspServer,
  startLspStdio,
  TextDocumentSyncKind,
} from './lsp_server.mjs';

export {
  JsonRpcCodec,
} from './json_rpc.mjs';

export {
  DiagnosticSeverity,
  DiagnosticTag,
  mapSeverityToLsp,
  extractCweNumber,
  resolveColumnRange,
  findingToDiagnostic,
  convertFindingsToDiagnostics,
} from './diagnostics.mjs';

export {
  generateFixesForDiagnostic,
  generateCodeActions,
} from './code_actions.mjs';

export {
  generateHover,
  formatHoverMarkdown,
} from './hover.mjs';

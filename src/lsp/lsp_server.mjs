// Language Server Protocol (LSP 3.17) Daemon Server
// Zero external runtime dependencies - pure Node.js ESM

import { EventEmitter } from 'node:events';
import { fileURLToPath } from 'node:url';
import { RuleManager } from '../rules/rule_manager.mjs';
import { JsonRpcCodec } from './json_rpc.mjs';
import { convertFindingsToDiagnostics } from './diagnostics.mjs';
import { generateCodeActions } from './code_actions.mjs';
import { generateHover } from './hover.mjs';

/**
 * Standard LSP TextDocumentSyncKind
 */
export const TextDocumentSyncKind = {
  None: 0,
  Full: 1,
  Incremental: 2,
};

export class LspServer extends EventEmitter {
  constructor(options = {}) {
    super();
    this.ruleManager = options.ruleManager || new RuleManager(options);
    this.documents = new Map(); // uri -> { uri, languageId, version, text }
    this.diagnosticsMap = new Map(); // uri -> Diagnostic[]
    this.findingsMap = new Map(); // uri -> Finding[]
    this.isInitialized = false;
    this.isShutdown = false;
    this.clientCapabilities = null;
    this.codec = new JsonRpcCodec();
    this.outputStream = null;
    this.onExit = options.onExit || null;

    this.codec.on('message', (msg) => this.handleMessage(msg));
    this.codec.on('error', (err) => this.emit('error', err));
  }

  /**
   * Bind the language server to readable and writable streams.
   * @param {NodeJS.ReadableStream} inStream
   * @param {NodeJS.WritableStream} outStream
   */
  listen(inStream = process.stdin, outStream = process.stdout) {
    this.outputStream = outStream;
    inStream.on('data', (chunk) => this.codec.feed(chunk));
    inStream.on('end', () => this.emit('close'));
  }

  /**
   * Send a JSON-RPC 2.0 response to client.
   * @param {number|string} id
   * @param {*} result
   * @param {object|null} error
   */
  sendResponse(id, result = null, error = null) {
    if (!this.outputStream) return;
    const msg = { jsonrpc: '2.0', id };
    if (error) {
      msg.error = error;
    } else {
      msg.result = result;
    }
    this.outputStream.write(JsonRpcCodec.encode(msg));
  }

  /**
   * Send a JSON-RPC 2.0 notification to client.
   * @param {string} method
   * @param {object} params
   */
  sendNotification(method, params = {}) {
    if (!this.outputStream) return;
    const msg = { jsonrpc: '2.0', method, params };
    this.outputStream.write(JsonRpcCodec.encode(msg));
  }

  /**
   * Resolve file path from file:// URI.
   * @param {string} uri
   * @returns {string}
   */
  uriToFilePath(uri) {
    try {
      if (uri.startsWith('file://')) {
        return fileURLToPath(uri);
      }
    } catch {}
    return uri.replace(/^file:\/\//, '');
  }

  /**
   * Audit an in-memory document and publish real-time security diagnostics.
   * @param {string} uri
   * @param {string} text
   * @param {number} [version]
   */
  auditDocument(uri, text, version) {
    const filePath = this.uriToFilePath(uri);
    const findings = this.ruleManager.auditSource(text, filePath);
    const diagnostics = convertFindingsToDiagnostics(findings, text);

    this.diagnosticsMap.set(uri, diagnostics);
    this.findingsMap.set(uri, findings);

    this.sendNotification('textDocument/publishDiagnostics', {
      uri,
      version: version !== undefined ? version : undefined,
      diagnostics,
    });

    this.emit('diagnostics', { uri, diagnostics, findings });
    return diagnostics;
  }

  /**
   * Dispatch incoming JSON-RPC 2.0 messages.
   * @param {object} msg
   */
  handleMessage(msg) {
    if (!msg || typeof msg !== 'object') return;

    const { id, method, params } = msg;

    // Handle requests (messages with id)
    if (id !== undefined && id !== null) {
      this.handleRequest(id, method, params);
      return;
    }

    // Handle notifications (messages without id)
    if (method) {
      this.handleNotification(method, params);
    }
  }

  /**
   * Dispatch JSON-RPC requests.
   */
  handleRequest(id, method, params = {}) {
    if (this.isShutdown && method !== 'exit') {
      this.sendResponse(id, null, {
        code: -32600,
        message: 'Server is already shut down.',
      });
      return;
    }

    switch (method) {
      case 'initialize': {
        this.isInitialized = true;
        this.clientCapabilities = params.capabilities || {};

        const serverCapabilities = {
          capabilities: {
            textDocumentSync: {
              openClose: true,
              change: TextDocumentSyncKind.Full,
              save: { includeText: true },
            },
            hoverProvider: true,
            codeActionProvider: {
              codeActionKinds: ['quickfix'],
            },
            executeCommandProvider: {
              commands: [
                'c-vulncore.applyQuickFix',
                'c-vulncore.scanWorkspace',
                'c-vulncore.clearDiagnostics',
              ],
            },
          },
          serverInfo: {
            name: 'c-vulncore-lsp',
            version: '1.3.0',
          },
        };

        this.sendResponse(id, serverCapabilities);
        this.emit('initialized', params);
        break;
      }

      case 'shutdown': {
        this.isShutdown = true;
        this.sendResponse(id, null);
        this.emit('shutdown');
        break;
      }

      case 'textDocument/hover': {
        const uri = params.textDocument?.uri;
        const position = params.position;
        const diagnostics = this.diagnosticsMap.get(uri) || [];

        const hover = generateHover(position, diagnostics);
        this.sendResponse(id, hover);
        break;
      }

      case 'textDocument/codeAction': {
        const uri = params.textDocument?.uri;
        const doc = this.documents.get(uri);
        const docText = doc ? doc.text : '';
        const range = params.range;
        const context = params.context || {};

        // Merge active document diagnostics with context diagnostics
        if (!context.diagnostics || context.diagnostics.length === 0) {
          context.diagnostics = this.diagnosticsMap.get(uri) || [];
        }

        const actions = generateCodeActions(uri, docText, range, context);
        this.sendResponse(id, actions);
        break;
      }

      case 'workspace/executeCommand': {
        const command = params.command;
        const cmdArgs = params.arguments || [];

        if (command === 'c-vulncore.clearDiagnostics') {
          const uri = cmdArgs[0];
          if (uri) {
            this.diagnosticsMap.delete(uri);
            this.findingsMap.delete(uri);
            this.sendNotification('textDocument/publishDiagnostics', { uri, diagnostics: [] });
          }
          this.sendResponse(id, { success: true });
        } else if (command === 'c-vulncore.scanWorkspace') {
          // Re-audit all currently open documents
          for (const [uri, doc] of this.documents.entries()) {
            this.auditDocument(uri, doc.text, doc.version);
          }
          this.sendResponse(id, { auditedDocuments: this.documents.size });
        } else {
          this.sendResponse(id, { executed: true, command });
        }
        break;
      }

      default:
        this.sendResponse(id, null, {
          code: -32601,
          message: `Method not found: ${method}`,
        });
        break;
    }
  }

  /**
   * Dispatch JSON-RPC notifications.
   */
  handleNotification(method, params = {}) {
    switch (method) {
      case 'initialized':
        // Client acknowledgment
        break;

      case 'textDocument/didOpen': {
        const { textDocument } = params;
        if (textDocument && textDocument.uri) {
          this.documents.set(textDocument.uri, {
            uri: textDocument.uri,
            languageId: textDocument.languageId,
            version: textDocument.version,
            text: textDocument.text,
          });
          this.auditDocument(textDocument.uri, textDocument.text, textDocument.version);
        }
        break;
      }

      case 'textDocument/didChange': {
        const { textDocument, contentChanges } = params;
        if (textDocument && textDocument.uri && contentChanges && contentChanges.length > 0) {
          // Under TextDocumentSyncKind.Full, the latest change contains entire document text
          const latestText = contentChanges[contentChanges.length - 1].text;
          const currentDoc = this.documents.get(textDocument.uri) || {};
          currentDoc.text = latestText;
          currentDoc.version = textDocument.version;
          this.documents.set(textDocument.uri, currentDoc);

          this.auditDocument(textDocument.uri, latestText, textDocument.version);
        }
        break;
      }

      case 'textDocument/didSave': {
        const { textDocument, text } = params;
        if (textDocument && textDocument.uri) {
          let docText = text;
          if (!docText) {
            const doc = this.documents.get(textDocument.uri);
            if (doc) docText = doc.text;
          }
          if (docText) {
            this.auditDocument(textDocument.uri, docText, textDocument.version);
          }
        }
        break;
      }

      case 'textDocument/didClose': {
        const { textDocument } = params;
        if (textDocument && textDocument.uri) {
          this.documents.delete(textDocument.uri);
          this.diagnosticsMap.delete(textDocument.uri);
          this.findingsMap.delete(textDocument.uri);
          // Publish empty diagnostics to clear editor markers
          this.sendNotification('textDocument/publishDiagnostics', {
            uri: textDocument.uri,
            diagnostics: [],
          });
        }
        break;
      }

      case 'exit': {
        if (typeof this.onExit === 'function') {
          this.onExit(this.isShutdown ? 0 : 1);
        } else {
          process.exit(this.isShutdown ? 0 : 1);
        }
        break;
      }

      default:
        // Ignore unknown notifications gracefully
        break;
    }
  }
}

/**
 * Factory to create and start an LSP server on stdio.
 * @param {object} options
 * @returns {LspServer}
 */
export function startLspStdio(options = {}) {
  const server = new LspServer(options);
  server.listen(process.stdin, process.stdout);
  return server;
}

/**
 * Factory to create an in-memory LSP server instance.
 * @param {object} options
 * @returns {LspServer}
 */
export function createLspServer(options = {}) {
  return new LspServer(options);
}

// JSON-RPC 2.0 Framing & Transport Engine for Language Server Protocol (LSP 3.17)
// Zero external runtime dependencies - pure Node.js ESM

import { EventEmitter } from 'node:events';

/**
 * JsonRpcCodec handles framing and parsing of LSP messages over Node.js streams.
 * LSP wire protocol:
 *   Content-Length: <n>\r\n
 *   [Content-Type: ...\r\n]
 *   \r\n
 *   <json payload of n utf8 bytes>
 */
export class JsonRpcCodec extends EventEmitter {
  constructor() {
    super();
    this.buffer = Buffer.alloc(0);
    this.contentLength = null;
  }

  /**
   * Feed raw bytes from a readable stream.
   * @param {Buffer|string} chunk
   */
  feed(chunk) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    this.buffer = Buffer.concat([this.buffer, buf]);
    this._processBuffer();
  }

  _processBuffer() {
    while (true) {
      if (this.contentLength === null) {
        // Look for header boundary \r\n\r\n
        const delimiterIndex = this.buffer.indexOf('\r\n\r\n');
        if (delimiterIndex === -1) {
          // Incomplete header, wait for more data
          break;
        }

        const headerText = this.buffer.slice(0, delimiterIndex).toString('utf8');
        const headerLines = headerText.split('\r\n');
        let len = null;

        for (const line of headerLines) {
          const colonIdx = line.indexOf(':');
          if (colonIdx !== -1) {
            const key = line.slice(0, colonIdx).trim().toLowerCase();
            const val = line.slice(colonIdx + 1).trim();
            if (key === 'content-length') {
              len = parseInt(val, 10);
            }
          }
        }

        if (len === null || isNaN(len) || len < 0) {
          this.emit('error', new Error(`Invalid or missing Content-Length header: "${headerText}"`));
          this.buffer = this.buffer.slice(delimiterIndex + 4);
          continue;
        }

        this.contentLength = len;
        // Slice past the \r\n\r\n delimiter
        this.buffer = this.buffer.slice(delimiterIndex + 4);
      }

      // Check if we have received enough bytes for the JSON payload
      if (this.buffer.length < this.contentLength) {
        // Incomplete payload, wait for more data
        break;
      }

      // Extract exact payload
      const payloadBuf = this.buffer.slice(0, this.contentLength);
      this.buffer = this.buffer.slice(this.contentLength);
      this.contentLength = null;

      const payloadStr = payloadBuf.toString('utf8');
      try {
        const msg = JSON.parse(payloadStr);
        this.emit('message', msg);
      } catch (err) {
        this.emit('error', new Error(`JSON-RPC parse error: ${err.message}`));
      }
    }
  }

  /**
   * Format a JSON-RPC 2.0 object into framed Buffer.
   * @param {object} obj
   * @returns {Buffer}
   */
  static encode(obj) {
    const jsonStr = JSON.stringify(obj);
    const byteLen = Buffer.byteLength(jsonStr, 'utf8');
    const header = `Content-Length: ${byteLen}\r\n\r\n`;
    return Buffer.concat([Buffer.from(header, 'ascii'), Buffer.from(jsonStr, 'utf8')]);
  }
}

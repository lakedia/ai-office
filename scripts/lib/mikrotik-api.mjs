// Klien ringan RouterOS Native Binary API (port 8728 TCP / 8729 TLS) tanpa dependensi eksternal.
// Mendukung RouterOS v6.43+ (login langsung) & fallback challenge MD5 (pre-6.43) serta v7+.
import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import { assertReadOnlyMikrotikCommand } from './readonly-guard.mjs';

export function encodeWordLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  if (len < 0x4000) return Buffer.from([(len >> 8) | 0x80, len & 0xff]);
  if (len < 0x200000) return Buffer.from([(len >> 16) | 0xc0, (len >> 8) & 0xff, len & 0xff]);
  if (len < 0x10000000) {
    return Buffer.from([(len >> 24) | 0xe0, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff]);
  }
  const b = Buffer.allocUnsafe(5);
  b[0] = 0xf0;
  b.writeUInt32BE(len >>> 0, 1);
  return b;
}

export function encodeSentence(words) {
  const parts = [];
  for (const w of words) {
    const data = Buffer.from(String(w), 'utf8');
    parts.push(encodeWordLength(data.length), data);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

export function decodeWordLength(buf, offset = 0) {
  if (offset >= buf.length) return null;
  const b0 = buf[offset];
  if ((b0 & 0x80) === 0x00) return { length: b0, bytesRead: 1 };
  if ((b0 & 0xc0) === 0x80) {
    if (offset + 2 > buf.length) return null;
    return { length: ((b0 & 0x3f) << 8) | buf[offset + 1], bytesRead: 2 };
  }
  if ((b0 & 0xe0) === 0xc0) {
    if (offset + 3 > buf.length) return null;
    return { length: ((b0 & 0x1f) << 16) | (buf[offset + 1] << 8) | buf[offset + 2], bytesRead: 3 };
  }
  if ((b0 & 0xf0) === 0xe0) {
    if (offset + 4 > buf.length) return null;
    return {
      length: (((b0 & 0x0f) << 24) | (buf[offset + 1] << 16) | (buf[offset + 2] << 8) | buf[offset + 3]) >>> 0,
      bytesRead: 4,
    };
  }
  if (b0 === 0xf0) {
    if (offset + 5 > buf.length) return null;
    return { length: buf.readUInt32BE(offset + 1), bytesRead: 5 };
  }
  throw new Error(`Invalid RouterOS API word length prefix: 0x${b0.toString(16)}`);
}

export function parseSentence(words) {
  const type = words[0] || '';
  const data = {};
  for (let i = 1; i < words.length; i++) {
    const w = words[i];
    if (w.startsWith('=')) {
      const idx = w.indexOf('=', 1);
      if (idx > 1) data[w.slice(1, idx)] = w.slice(idx + 1);
      else data[w.slice(1)] = '';
    } else if (w.startsWith('.')) {
      const idx = w.indexOf('=', 1);
      if (idx > 1) data[w.slice(0, idx)] = w.slice(idx + 1);
    }
  }
  return { type, data };
}

export class RouterOsApiClient {
  constructor({ host, port = 8728, useTls = false, insecure = true, timeoutMs = 8000 }) {
    this.host = host;
    this.port = port;
    this.useTls = useTls;
    this.insecure = insecure;
    this.timeoutMs = timeoutMs;
    this.socket = null;
    this.buffer = Buffer.alloc(0);
    this.currentWords = [];
    this.pending = null;
  }

  connect() {
    return new Promise((resolve, reject) => {
      const onError = (err) => {
        this.close();
        reject(err);
      };
      const onConnect = () => {
        this.socket.setTimeout(this.timeoutMs);
        this.socket.removeListener('error', onError);
        this.socket.on('error', (err) => this._failPending(err));
        this.socket.on('timeout', () => {
          const err = new Error('ETIMEDOUT');
          err.code = 'ETIMEDOUT';
          this._failPending(err);
          this.close();
        });
        this.socket.on('close', () => {
          if (this.pending) {
            const err = new Error('Connection closed by MikroTik');
            err.code = 'ECONNRESET';
            this._failPending(err);
          }
        });
        this.socket.on('data', (chunk) => this._onData(chunk));
        resolve();
      };

      if (this.useTls) {
        this.socket = tls.connect(
          {
            host: this.host,
            port: this.port,
            rejectUnauthorized: !this.insecure,
            timeout: this.timeoutMs,
          },
          onConnect
        );
      } else {
        this.socket = net.connect({ host: this.host, port: this.port, timeout: this.timeoutMs }, onConnect);
      }

      this.socket.once('error', onError);
      this.socket.once('timeout', () => {
        const err = new Error('ETIMEDOUT');
        err.code = 'ETIMEDOUT';
        onError(err);
      });
    });
  }

  _failPending(err) {
    if (!this.pending) return;
    const { reject, timer } = this.pending;
    clearTimeout(timer);
    this.pending = null;
    reject(err);
  }

  _onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    while (this.buffer.length > 0) {
      let hdr;
      try {
        hdr = decodeWordLength(this.buffer, 0);
      } catch (err) {
        this._failPending(err);
        this.close();
        return;
      }
      if (!hdr) return;
      if (hdr.length === 0) {
        this.buffer = this.buffer.subarray(hdr.bytesRead);
        const sentence = parseSentence(this.currentWords);
        this.currentWords = [];
        this._handleSentence(sentence);
        continue;
      }
      const total = hdr.bytesRead + hdr.length;
      if (this.buffer.length < total) return;
      const word = this.buffer.subarray(hdr.bytesRead, total).toString('utf8');
      this.buffer = this.buffer.subarray(total);
      this.currentWords.push(word);
    }
  }

  _handleSentence(sentence) {
    if (!this.pending) return;
    const { records, resolve, reject, timer } = this.pending;
    if (sentence.type === '!re') {
      records.push(sentence.data);
      return;
    }
    if (sentence.type === '!trap') {
      this.pending.trap = sentence.data;
      return;
    }
    if (sentence.type === '!fatal') {
      clearTimeout(timer);
      this.pending = null;
      const err = new Error(sentence.data.message || 'RouterOS API fatal error');
      err.code = 'API_FATAL';
      reject(err);
      return;
    }
    if (sentence.type === '!done') {
      clearTimeout(timer);
      const trap = this.pending.trap;
      this.pending = null;
      if (trap) {
        const err = new Error(trap.message || 'RouterOS API trap');
        err.code = 'API_TRAP';
        err.category = trap.category;
        reject(err);
      } else {
        resolve({ records, done: sentence.data });
      }
    }
  }

  command(words, timeoutMs = this.timeoutMs) {
    assertReadOnlyMikrotikCommand(words);
    if (!this.socket || this.socket.destroyed) {
      return Promise.reject(Object.assign(new Error('Socket not connected'), { code: 'ENOTCONN' }));
    }
    if (this.pending) {
      return Promise.reject(new Error('Concurrent command not supported on single RouterOS API socket'));
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const err = new Error('ETIMEDOUT');
        err.code = 'ETIMEDOUT';
        this._failPending(err);
      }, timeoutMs);
      this.pending = { records: [], trap: null, resolve, reject, timer };
      this.socket.write(encodeSentence(words));
    });
  }

  async login(user, pass) {
    try {
      const res = await this.command(['/login', `=name=${user}`, `=password=${pass}`]);
      if (res.done?.ret) {
        // Fallback autentikasi challenge-response MD5 untuk RouterOS < 6.43
        const challenge = Buffer.from(res.done.ret, 'hex');
        const md5 = crypto
          .createHash('md5')
          .update(Buffer.concat([Buffer.from([0]), Buffer.from(pass, 'utf8'), challenge]))
          .digest('hex');
        await this.command(['/login', `=name=${user}`, `=response=00${md5}`]);
      }
    } catch (err) {
      err.isAuthError = true;
      throw err;
    }
  }

  close() {
    if (this.socket && !this.socket.destroyed) {
      this.socket.destroy();
    }
    this.socket = null;
  }
}

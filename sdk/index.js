// Client for Kekkai. Plain JavaScript with no dependencies, so it can be installed straight
// from the repository: npm install github:habituallyidle/kekkai
// There is no daemon to connect to. Lifecycle calls run the kekkai command (cmd/kekkai); calls
// addressed to a running sandbox go to that sandbox's own socket (internal/adapters/httpapi).
// Types are in index.d.ts.
import { execFile } from 'node:child_process';
import http from 'node:http';
import { join } from 'node:path';
import { Readable } from 'node:stream';

export class KekkaiError extends Error {
  constructor(code, message, status) {
    super(message);
    this.name = 'KekkaiError';
    this.code = code;
    this.status = status;
  }
}

/** connect({ dir, bin }): dir is the host's data directory, bin the kekkai executable. */
export function connect({ dir = process.env.KEKKAI_DIR, bin = process.env.KEKKAI_BIN ?? 'kekkai' } = {}) {
  if (!dir) throw new KekkaiError('invalid', 'connect needs dir, or $KEKKAI_DIR', 0);

  function command(args, input) {
    return new Promise((resolve, reject) => {
      const child = execFile(bin, ['-dir', dir, ...args], { maxBuffer: 64 << 20 }, (error, stdout, stderr) => {
        let answer;
        try {
          answer = JSON.parse(stdout);
        } catch {}
        if (!error && answer !== undefined) return resolve(answer);
        if (answer?.code) return reject(new KekkaiError(answer.code, answer.error, 0));
        reject(new KekkaiError('host_error', `cannot run ${bin}: ${error?.message ?? stderr}`, 0));
      });
      child.stdin.on('error', () => {}); // a command that fails before reading: its answer says why
      child.stdin.end(input ?? '');
    });
  }

  // One HTTP exchange with a running sandbox. A socket that does not answer means the sandbox
  // is not running, or does not exist: get tells which.
  function exchange(id, options, body, respond) {
    return new Promise((resolve, reject) => {
      if (typeof id !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,62}$/.test(id)) return reject(new KekkaiError('invalid', `${JSON.stringify(id)} is not a sandbox ID`, 400));
      const request = http.request({ socketPath: join(dir, 'sandboxes', id, 'ctl.sock'), ...options }, (response) => respond(response, resolve, reject));
      request.on('error', (error) => {
        if (error.name === 'AbortError') return reject(error);
        command(['get', id]).then(() => reject(new KekkaiError('not_running', `sandbox ${id} is not running`, 409)), reject);
      });
      request.end(body);
    });
  }
  function call(id, method, path, body, signal) {
    const payload = body === undefined ? undefined : body instanceof Uint8Array ? body : Buffer.from(JSON.stringify(body));
    const headers = payload ? { 'Content-Length': payload.length } : {};
    return exchange(id, { method, path, signal, headers }, payload, (response, resolve, reject) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('error', (error) => reject(new KekkaiError('host_error', error.message, 0)));
      response.on('end', () => {
        const data = Buffer.concat(chunks);
        if (response.statusCode < 300) return resolve(data);
        let answer = {};
        try {
          answer = JSON.parse(data.toString());
        } catch {}
        reject(new KekkaiError(answer.code ?? 'host_error', answer.error ?? `HTTP ${response.statusCode}`, response.statusCode));
      });
    });
  }
  const file = (path, mode) => `/files?path=${encodeURIComponent(path)}${mode === undefined ? '' : `&mode=${mode.toString(8)}`}`;

  return {
    create: (id, spec) => command(['create', id], JSON.stringify(spec)),
    get: (id) => command(['get', id]),
    list: () => command(['list']),
    start: (id) => command(['start', id]),
    stop: async (id) => void (await command(['stop', id])),
    sleep: async (id) => void (await command(['sleep', id])),
    destroy: async (id) => void (await command(['destroy', id])),
    log: (id, offset = 0) => command(['log', id, String(offset)]),
    exportVolume: async (volume, file) => void (await command(['volume', 'export', volume, file])),
    importVolume: async (volume, file) => void (await command(['volume', 'import', volume, file])),
    removeVolume: async (volume) => void (await command(['volume', 'remove', volume])),
    request: (id, port, { method = 'GET', path = '/', headers = {}, body, signal } = {}) =>
      exchange(id, { method, signal, headers, path: `/ports/${port}/${path.replace(/^\//, '')}` }, body, (response, resolve) =>
        resolve({ status: response.statusCode, headers: response.headers, body: Readable.toWeb(response) }),
      ),
    exec: async (id, request, { signal } = {}) => JSON.parse((await call(id, 'POST', '/exec', request, signal)).toString()),
    readFile: async (id, path) => new Uint8Array(await call(id, 'GET', file(path))),
    writeFile: async (id, path, data, mode) => void (await call(id, 'PUT', file(path, mode), typeof data === 'string' ? Buffer.from(data) : data)),
  };
}

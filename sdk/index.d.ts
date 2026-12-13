export type Spec = {
  /** An image installed in the host's images directory. */
  image: string;
  /**
   * The root disk is the image itself, shared and never written: nothing is copied, and what
   * the sandbox keeps it keeps on its volume or in memory.
   */
  readOnly?: boolean;
  /** Default 1. */
  vcpus?: number;
  /** Default 256. */
  memMiB?: number;
  /** Default persistent. A disposable sandbox boots once; its first stop destroys it. */
  lifetime?: 'persistent' | 'disposable';
  /** Disposable only: destroyed this long after creation. */
  ttlSeconds?: number;
  /** Hosts the sandbox may reach: "example.com", "*.example.com" or "*". Absent: no network. */
  egress?: string[];
  /**
   * Host names the host's operator gave an address to (`kekkai init -service
   * api.internal=127.0.0.1:3000`), which may be on the operator's own network. A plain http
   * request to one carries the sandbox's id in `Kekkai-Sandbox`, set by the host.
   */
  services?: string[];
  /**
   * Folders of the host its operator offers (`kekkai init -share NAME=/PATH`), each
   * `"NAME:ro"` or `"NAME:rw"`, mounted at /shares/NAME. A sandbox with shares cannot sleep:
   * `sleep` stops it.
   */
  shares?: string[];
  /**
   * A disk mounted at /data that outlives the sandbox: a later sandbox with the same volume
   * finds what this one left. One sandbox at a time has a volume (`volume_in_use`).
   */
  volume?: string;
  /** The volume's size when it is first made. Default 1024. */
  volumeMiB?: number;
  /**
   * The program the sandbox boots into: the agent it exists to run. It starts on every start,
   * runs with no time limit, and when it exits the sandbox ends (a persistent one stops, a
   * disposable one is destroyed). Its output is the sandbox's log. `root` runs it as root
   * inside the sandbox, not as the unprivileged user.
   */
  workload?: { argv: string[]; cwd?: string; env?: Record<string, string>; root?: boolean };
  /**
   * What every program in the sandbox starts with: the workload, each exec, each terminal
   * (`kekkai shell ID -- PROGRAM`, which this client does not offer: it needs a terminal of its
   * own). What one of them names itself wins. It is where a key goes; it is never shown back.
   */
  env?: Record<string, string>;
};
export type Phase = 'stopped' | 'starting' | 'running' | 'stopping' | 'suspending' | 'asleep' | 'destroying';
export type Sandbox = Required<Pick<Spec, 'image' | 'vcpus' | 'memMiB' | 'lifetime'>> & {
  id: string;
  readOnly?: boolean;
  ttlSeconds?: number;
  egress?: string[];
  services?: string[];
  shares?: string[];
  volume?: string;
  /** The VM's process on the host, while the sandbox runs. */
  pid?: number;
  /** The workload's argv; its environment is not shown. */
  workload?: string[];
  phase: Phase;
};
export type ExecRequest = {
  /** Run directly, without a shell. */
  argv: string[];
  cwd?: string;
  env?: Record<string, string>;
  stdin?: string;
  /** Default 60, at most 600. */
  timeoutSeconds?: number;
};
export type ExecResult = {
  /** null when the program was killed, by the timeout or a signal. */
  exitCode: number | null;
  stdout: string;
  stderr: string;
  /** A stream was cut at 1 MiB. */
  truncated: boolean;
  timedOut: boolean;
};
export type Code =
  | 'invalid'
  | 'not_found'
  | 'conflict'
  | 'being_destroyed'
  | 'not_running'
  | 'no_memory'
  | 'no_slot'
  | 'did_not_start'
  | 'volume_in_use'
  | 'port_closed'
  | 'unauthorized'
  | 'host_error';
export class KekkaiError extends Error {
  code: Code;
  /** HTTP status, 0 when the answer did not come over HTTP. */
  status: number;
}
/** `dir` is the host's data directory (default $KEKKAI_DIR); `bin` the kekkai executable (default $KEKKAI_BIN, else `kekkai` on the PATH). */
export type Options = { dir?: string; bin?: string };
export interface Kekkai {
  /** Creates a stopped sandbox. The same id and spec again changes nothing; another spec is a conflict. */
  create(id: string, spec: Spec): Promise<Sandbox>;
  get(id: string): Promise<Sandbox>;
  list(): Promise<Sandbox[]>;
  /** Resolves once programs can be run in it. */
  start(id: string): Promise<Sandbox>;
  /** Stops a persistent sandbox, keeping its disk; destroys a disposable one. */
  stop(id: string): Promise<void>;
  /**
   * Suspends a running sandbox: its memory is saved, it stops using memory, and `start`
   * brings the same VM back with its programs where they were. Where the host cannot save
   * memory (the local driver) this is `stop`.
   */
  sleep(id: string): Promise<void>;
  /** Removes the sandbox and its disk. An unknown id succeeds. */
  destroy(id: string): Promise<void>;
  /**
   * Copies a volume to a new file on the host. A sandbox running on it is flushed and paused
   * for the copy.
   */
  exportVolume(volume: string, file: string): Promise<void>;
  /**
   * Replaces a volume's content with such a file's. Refused (`volume_in_use`) while a sandbox
   * runs on the volume or sleeps with it.
   */
  importVolume(volume: string, file: string): Promise<void>;
  /** Deletes a volume and what it holds, refused as an import is. An unknown volume succeeds. */
  removeVolume(volume: string): Promise<void>;
  exec(id: string, request: ExecRequest, options?: { signal?: AbortSignal }): Promise<ExecResult>;
  /** Up to 8 MiB. */
  readFile(id: string, path: string): Promise<Uint8Array>;
  /** Up to 8 MiB; parent directories are created. `mode` is permission bits, such as 0o600. */
  writeFile(id: string, path: string, data: Uint8Array | string, mode?: number): Promise<void>;
  /**
   * What the sandbox printed since its last boot, from a byte offset; pass `next` back to
   * follow it. Readable while the sandbox is stopped, until its next start.
   */
  log(id: string, offset?: number): Promise<{ text: string; next: number }>;
  /**
   * One HTTP request to a program listening on a port inside the sandbox. The answer is the
   * program's own, streamed; when Kekkai answers instead (sandbox not running, nothing
   * listening) the status is 409 or 502 and the body is `{ error, code }`.
   * `new Response(answer.body, answer)` gives a fetch Response.
   */
  request(
    id: string,
    port: number,
    init?: { method?: string; path?: string; headers?: Record<string, string>; body?: Uint8Array | string; signal?: AbortSignal },
  ): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: ReadableStream<Uint8Array> }>;
}
export function connect(options?: Options): Kekkai;

// Runs the SDK against the real kekkai command with the local driver. Usage: node --test
// sdk/test.mjs, with KEKKAI_BIN and KEKKAI_GUEST naming the built binaries (make sdk-test).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { after, before, test } from 'node:test';
import { connect, KekkaiError } from './index.js';

const dir = mkdtempSync('/tmp/kk'); // Unix socket paths are short
const kekkai = connect({ dir });
const code = (expected) => (error) => error instanceof KekkaiError && error.code === expected;

before(() => {
  execFileSync(process.env.KEKKAI_BIN, ['-dir', dir, 'init', '-driver', 'local', '-guest', process.env.KEKKAI_GUEST, '-memory-mib', '512']);
});
after(async () => {
  for (const sandbox of await kekkai.list()) await kekkai.destroy(sandbox.id);
  rmSync(dir, { recursive: true, force: true });
});

test('lifecycle, exec and files', async () => {
  const spec = { image: 'base', memMiB: 128, env: { KEY: 's3cret' } };
  const made = await kekkai.create('one', spec);
  assert.doesNotMatch(JSON.stringify(made), /s3cret/);
  assert.deepEqual({ id: made.id, phase: made.phase, vcpus: made.vcpus, lifetime: made.lifetime }, { id: 'one', phase: 'stopped', vcpus: 1, lifetime: 'persistent' });
  assert.equal((await kekkai.create('one', spec)).id, 'one');
  await assert.rejects(kekkai.create('one', { image: 'base', memMiB: 256 }), code('conflict'));
  await assert.rejects(kekkai.exec('one', { argv: ['true'] }), code('not_running'));
  await assert.rejects(kekkai.get('nope'), code('not_found'));
  await assert.rejects(kekkai.create('Bad Name', spec), code('invalid'));

  assert.equal((await kekkai.start('one')).phase, 'running');
  const result = await kekkai.exec('one', { argv: ['sh', '-c', 'cat; echo $GREETING >&2; exit 3'], stdin: 'in', env: { GREETING: 'hi' } });
  assert.deepEqual(result, { exitCode: 3, stdout: 'in', stderr: 'hi\n', truncated: false, timedOut: false });
  assert.equal((await kekkai.exec('one', { argv: ['sh', '-c', 'echo $KEY'] })).stdout, 's3cret\n');
  const slow = await kekkai.exec('one', { argv: ['sleep', '30'], timeoutSeconds: 1 });
  assert.deepEqual([slow.exitCode, slow.timedOut], [null, true]);

  await kekkai.writeFile('one', '/notes/a.bin', new Uint8Array([0, 255, 10]), 0o600);
  assert.deepEqual([...(await kekkai.readFile('one', '/notes/a.bin'))], [0, 255, 10]);
  await kekkai.writeFile('one', '/notes/b.txt', 'text');
  assert.equal(Buffer.from(await kekkai.readFile('one', '/notes/b.txt')).toString(), 'text');
  await assert.rejects(kekkai.readFile('one', '/missing'), code('not_found'));

  await kekkai.stop('one');
  assert.equal((await kekkai.get('one')).phase, 'stopped');
  await kekkai.start('one');
  assert.equal(Buffer.from(await kekkai.readFile('one', '/notes/b.txt')).toString(), 'text');
  assert.deepEqual((await kekkai.list()).map((s) => s.id), ['one']);
  await kekkai.destroy('one');
  await kekkai.destroy('one');
  await assert.rejects(kekkai.get('one'), code('not_found'));
});

test('disposable', async () => {
  await kekkai.create('once', { image: 'base', memMiB: 128, lifetime: 'disposable' });
  await kekkai.start('once');
  await kekkai.stop('once');
  await assert.rejects(kekkai.get('once'), code('not_found'));
  await assert.rejects(kekkai.create('big', { image: 'base', memMiB: 4096 }), code('invalid'));
  await assert.rejects(kekkai.exec('nope', { argv: ['true'] }), code('not_found'));
  await assert.rejects(kekkai.exec('../elsewhere', { argv: ['true'] }), code('invalid'));
  const huge = { image: 'base', workload: { argv: ['true'], env: { A: 'x'.repeat(200000) } } };
  await assert.rejects(connect({ dir: '/tmp/kk-no-such' }).create('big', huge), code('host_error'));
});

test('a sandbox boots into its workload', async () => {
  const made = await kekkai.create('agent', {
    image: 'base', memMiB: 128,
    workload: { argv: ['sh', '-c', 'echo "up as $ROLE"; sleep 1; exit 4'], env: { ROLE: 'worker' } },
  });
  assert.deepEqual(made.workload, ['sh', '-c', 'echo "up as $ROLE"; sleep 1; exit 4']);
  await kekkai.start('agent');
  let seen = '', offset = 0;
  for (let i = 0; i < 100 && !seen.includes('workload exited: code 4'); i++) {
    const piece = await kekkai.log('agent', offset);
    seen += piece.text;
    offset = piece.next;
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.match(seen, /up as worker/);
  assert.match(seen, /workload exited: code 4/);
  for (let i = 0; i < 100 && (await kekkai.get('agent')).phase !== 'stopped'; i++) await new Promise((r) => setTimeout(r, 50));
  assert.equal((await kekkai.get('agent')).phase, 'stopped');
  await kekkai.destroy('agent');
});

test('request to a port inside', async () => {
  await kekkai.create('web', { image: 'base', memMiB: 128 });
  await kekkai.start('web');
  const closed = await kekkai.request('web', 18911, { path: '/x' });
  assert.equal(closed.status, 502);
  assert.equal((await new Response(closed.body).json()).code, 'port_closed');
  await kekkai.writeFile('web', '/www/hello.txt', 'from inside');
  const serving = kekkai.exec('web', { argv: ['python3', '-m', 'http.server', '18911', '--bind', '127.0.0.1'], cwd: '/www', timeoutSeconds: 5 });
  let answer;
  for (let i = 0; i < 80; i++) {
    answer = await kekkai.request('web', 18911, { path: '/hello.txt' });
    if (answer.status === 200) break;
    await answer.body.cancel();
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.equal(answer.status, 200);
  assert.equal(await new Response(answer.body).text(), 'from inside');
  await serving;
  await kekkai.destroy('web');
});

test('a host that is not there', async () => {
  await assert.rejects(connect({ dir: '/tmp/kk-no-such' }).list(), code('host_error'));
  await assert.rejects(connect({ dir, bin: '/no/such/kekkai' }).list(), code('host_error'));
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { runChecks } from '../../bin/surface-check.mjs';

const CHECK_NAMES = [
  'health',
  'health-version',
  'agent-json',
  'agent-version',
  'llms-txt',
  'well-known-agent',
  'discovery-etag',
  'backup-verify-gated',
  'dashboard',
  'cors-not-reflected',
];

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
}

function closeServer(server) {
  return new Promise((resolve) => server.close(resolve));
}

function createStub(options = {}) {
  const {
    version = '1.8.0',
    etag = '"etag-1"',
    includeEtag = true,
    backupStatus = 401,
    agentStatus = 200,
    corsAcao = undefined,
  } = options;
  const agentDoc = { name: 'FrancoBase', version, capabilities: ['chat', 'completions'] };

  return (req, res) => {
    const url = req.url.split('?')[0];
    const origin = req.headers.origin;
    const send = (status, body, contentType, headers = {}) => {
      res.writeHead(status, { 'content-type': contentType, ...headers });
      res.end(body ?? '');
    };
    const sendJson = (status, obj, headers = {}) => send(status, JSON.stringify(obj), 'application/json', headers);

    if (url === '/health') {
      const headers = {};
      if (origin === 'https://evil.example' && corsAcao) {
        headers['access-control-allow-origin'] = corsAcao;
      }
      sendJson(200, { ok: true, version }, headers);
    } else if (url === '/agent.json') {
      if (includeEtag && req.headers['if-none-match'] === etag) {
        res.writeHead(304, { etag });
        res.end();
        return;
      }
      if (agentStatus === 200) {
        sendJson(200, agentDoc, includeEtag ? { etag } : {});
      } else {
        send(agentStatus, 'not found', 'text/plain');
      }
    } else if (url === '/.well-known/agent.json') {
      sendJson(200, agentDoc);
    } else if (url === '/llms.txt') {
      send(200, '# FrancoBase\n', 'text/plain');
    } else if (url === '/admin/backup/verify') {
      res.writeHead(backupStatus, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: backupStatus === 401 }));
    } else if (url === '/dashboard') {
      send(200, '<!doctype html><html><body>dashboard</body></html>', 'text/html');
    } else {
      send(404, 'not found', 'text/plain');
    }
  };
}

function find(result, name) {
  return result.checks.find((check) => check.name === name);
}

test('healthy surface: all checks pass, ok is true, no warnings', async () => {
  const server = createServer(createStub());
  await listen(server);
  try {
    const port = server.address().port;
    const result = await runChecks({ baseUrl: `http://127.0.0.1:${port}`, expectedVersion: '1.8.0' });
    assert.strictEqual(result.ok, true);
    assert.strictEqual(result.baseUrl, `http://127.0.0.1:${port}`);
    assert.strictEqual(result.expectedVersion, '1.8.0');
    assert.deepStrictEqual(result.checks.map((check) => check.name), CHECK_NAMES);
    for (const check of result.checks) {
      assert.strictEqual(check.status, 'pass');
    }
  } finally {
    await closeServer(server);
  }
});

test('discovery 404 fails agent-json and well-known-agent', async () => {
  const server = createServer(createStub({ agentStatus: 404 }));
  await listen(server);
  try {
    const port = server.address().port;
    const result = await runChecks({ baseUrl: `http://127.0.0.1:${port}`, expectedVersion: '1.8.0' });
    assert.strictEqual(result.ok, false);
    assert.strictEqual(find(result, 'agent-json').status, 'fail');
    assert.strictEqual(find(result, 'well-known-agent').status, 'fail');
  } finally {
    await closeServer(server);
  }
});

test('version drift fails health-version and agent-version', async () => {
  const server = createServer(createStub({ version: '1.7.0' }));
  await listen(server);
  try {
    const port = server.address().port;
    const result = await runChecks({ baseUrl: `http://127.0.0.1:${port}`, expectedVersion: '1.8.0' });
    assert.strictEqual(result.ok, false);
    assert.strictEqual(find(result, 'health').status, 'pass');
    assert.strictEqual(find(result, 'agent-json').status, 'pass');
    assert.strictEqual(find(result, 'health-version').status, 'fail');
    assert.strictEqual(find(result, 'agent-version').status, 'fail');
  } finally {
    await closeServer(server);
  }
});

test('missing etag fails discovery-etag', async () => {
  const server = createServer(createStub({ includeEtag: false }));
  await listen(server);
  try {
    const port = server.address().port;
    const result = await runChecks({ baseUrl: `http://127.0.0.1:${port}`, expectedVersion: '1.8.0' });
    assert.strictEqual(result.ok, false);
    assert.strictEqual(find(result, 'agent-json').status, 'pass');
    assert.strictEqual(find(result, 'discovery-etag').status, 'fail');
  } finally {
    await closeServer(server);
  }
});

test('backup-verify 404 fails', async () => {
  const server = createServer(createStub({ backupStatus: 404 }));
  await listen(server);
  try {
    const port = server.address().port;
    const result = await runChecks({ baseUrl: `http://127.0.0.1:${port}`, expectedVersion: '1.8.0' });
    assert.strictEqual(result.ok, false);
    assert.strictEqual(find(result, 'backup-verify-gated').status, 'fail');
  } finally {
    await closeServer(server);
  }
});

test('backup-verify 200 fails', async () => {
  const server = createServer(createStub({ backupStatus: 200 }));
  await listen(server);
  try {
    const port = server.address().port;
    const result = await runChecks({ baseUrl: `http://127.0.0.1:${port}`, expectedVersion: '1.8.0' });
    assert.strictEqual(result.ok, false);
    assert.strictEqual(find(result, 'backup-verify-gated').status, 'fail');
  } finally {
    await closeServer(server);
  }
});

test('backup-verify 401 passes', async () => {
  const server = createServer(createStub({ backupStatus: 401 }));
  await listen(server);
  try {
    const port = server.address().port;
    const result = await runChecks({ baseUrl: `http://127.0.0.1:${port}`, expectedVersion: '1.8.0' });
    assert.strictEqual(find(result, 'backup-verify-gated').status, 'pass');
    assert.strictEqual(result.ok, true);
  } finally {
    await closeServer(server);
  }
});

test('CORS wildcard warns but ok stays true', async () => {
  const server = createServer(createStub({ corsAcao: '*' }));
  await listen(server);
  try {
    const port = server.address().port;
    const result = await runChecks({ baseUrl: `http://127.0.0.1:${port}`, expectedVersion: '1.8.0' });
    assert.strictEqual(result.ok, true);
    const cors = find(result, 'cors-not-reflected');
    assert.strictEqual(cors.status, 'warn');
    assert.match(cors.detail, /wildcard/);
  } finally {
    await closeServer(server);
  }
});

test('CORS reflected evil origin fails', async () => {
  const server = createServer(createStub({ corsAcao: 'https://evil.example' }));
  await listen(server);
  try {
    const port = server.address().port;
    const result = await runChecks({ baseUrl: `http://127.0.0.1:${port}`, expectedVersion: '1.8.0' });
    assert.strictEqual(result.ok, false);
    assert.strictEqual(find(result, 'cors-not-reflected').status, 'fail');
  } finally {
    await closeServer(server);
  }
});

test('unreachable base yields error checks, ok false, no throw', async () => {
  const result = await runChecks({ baseUrl: 'http://127.0.0.1:1', expectedVersion: '1.8.0' });
  assert.strictEqual(result.ok, false);
  for (const check of result.checks) {
    assert.ok(check.status === 'fail' || check.status === 'error');
    assert.ok(typeof check.detail === 'string' && check.detail.length > 0);
  }
  assert.strictEqual(find(result, 'health').status, 'error');
});

test('invalid baseUrl throws TypeError before any fetch', async () => {
  await assert.rejects(runChecks({ baseUrl: 'ftp://example.com', expectedVersion: '1.8.0' }), TypeError);
  await assert.rejects(runChecks({ baseUrl: 'not-a-url', expectedVersion: '1.8.0' }), TypeError);
});

test('expectedVersion null warn-skips both version checks', async () => {
  const server = createServer(createStub());
  await listen(server);
  try {
    const port = server.address().port;
    const result = await runChecks({ baseUrl: `http://127.0.0.1:${port}`, expectedVersion: null });
    assert.strictEqual(result.ok, true);
    assert.strictEqual(result.expectedVersion, null);
    const healthVersion = find(result, 'health-version');
    const agentVersion = find(result, 'agent-version');
    assert.strictEqual(healthVersion.status, 'warn');
    assert.match(healthVersion.detail, /skipped/i);
    assert.strictEqual(agentVersion.status, 'warn');
    assert.match(agentVersion.detail, /skipped/i);
  } finally {
    await closeServer(server);
  }
});

// Franco review regressions (2026-12-31): builder used fs.readFile callback
// API with await, so the CLI default expected-version silently loaded null;
// baseUrl path prefixes were dropped via origin-only URL building.
test('CLI default expected-version loads from package.json', async () => {
  const { execFile } = await import('node:child_process');
  const { readFile } = await import('node:fs/promises');
  const pkg = JSON.parse(await readFile(new URL('../../package.json', import.meta.url), 'utf8'));
  const server = createServer(createStub({ version: pkg.version }));
  await listen(server);
  try {
    const { port } = server.address();
    const bin = new URL('../../bin/surface-check.mjs', import.meta.url).pathname;
    const out = await new Promise((resolve, reject) => {
      execFile(process.execPath, [bin, '--base', `http://127.0.0.1:${port}`], (err, stdout) =>
        err ? reject(Object.assign(err, { stdout })) : resolve(stdout));
    });
    assert.match(out, new RegExp(`PASS health-version — version ${pkg.version.replaceAll('.', '\\.')}`));
    assert.match(out, /RESULT PASS/);
  } finally {
    await closeServer(server);
  }
});

test('baseUrl path prefix is honored', async () => {
  const stub = createStub();
  const server = createServer((req, res) => {
    if (!req.url.startsWith('/prefix/')) { res.writeHead(404); res.end(); return; }
    req.url = req.url.slice('/prefix'.length);
    stub(req, res);
  });
  await listen(server);
  try {
    const { port } = server.address();
    const result = await runChecks({ baseUrl: `http://127.0.0.1:${port}/prefix/`, expectedVersion: '1.8.0' });
    assert.equal(result.ok, true, JSON.stringify(result.checks));
  } finally {
    await closeServer(server);
  }
});

test('invalid timeoutMs throws TypeError before any fetch', async () => {
  await assert.rejects(() => runChecks({ baseUrl: 'http://127.0.0.1:1', timeoutMs: 0 }), TypeError);
});

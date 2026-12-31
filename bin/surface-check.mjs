#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

const DEFAULT_BASE_URL = 'https://francobase-render.onrender.com';
const DEFAULT_TIMEOUT_MS = 15000;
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

function isMain() {
  const argv1 = process.argv[1];
  if (!argv1) return false;
  try {
    return import.meta.url === pathToFileURL(argv1).href;
  } catch {
    return false;
  }
}

function normalizeBaseUrl(baseUrl) {
  let url;
  try {
    url = new URL(baseUrl);
  } catch {
    throw new TypeError(`Invalid baseUrl: ${baseUrl}`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new TypeError(`Invalid baseUrl: ${baseUrl}`);
  }
  return url;
}

async function timedFetch(fetchImpl, input, init, timeoutMs) {
  return fetchImpl(input, { ...init, signal: AbortSignal.timeout(timeoutMs) });
}

async function runCheck(name, fn) {
  try {
    const result = await fn();
    return { name, ...result };
  } catch (err) {
    return { name, status: 'error', detail: String(err?.message ?? err) };
  }
}

export async function runChecks({
  baseUrl = DEFAULT_BASE_URL,
  expectedVersion = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  const base = normalizeBaseUrl(baseUrl);
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new TypeError(`Invalid timeoutMs: ${timeoutMs}`);
  }
  const basePrefix = base.origin + (base.pathname === '/' ? '' : base.pathname.replace(/\/+$/, ''));
  let healthJson = null;
  let agentJson = null;
  let agentResponse = null;

  const get = (path, headers) => timedFetch(fetchImpl, basePrefix + path, { headers }, timeoutMs);

  const health = await runCheck('health', async () => {
    let response;
    let json;
    try {
      response = await get('/health', {});
    } catch (err) {
      return { status: 'error', detail: `fetch failed: ${err.message}` };
    }
    try {
      json = await response.json();
    } catch (err) {
      return { status: 'fail', detail: `invalid JSON: ${err.message}` };
    }
    if (response.status === 200) healthJson = json;
    if (response.status !== 200) {
      return { status: 'fail', detail: `expected 200, got ${response.status}` };
    }
    if (json.ok !== true) {
      return { status: 'fail', detail: 'health.ok is not true' };
    }
    return { status: 'pass', detail: 'ok' };
  });

  const healthVersion = await runCheck('health-version', async () => {
    if (expectedVersion == null) {
      return { status: 'warn', detail: 'expectedVersion not set, skipped' };
    }
    if (!healthJson) {
      return { status: 'fail', detail: 'health check did not return JSON' };
    }
    if (healthJson.version === expectedVersion) {
      return { status: 'pass', detail: `version ${expectedVersion}` };
    }
    return {
      status: 'fail',
      detail: `version ${JSON.stringify(healthJson.version)} !== expected ${JSON.stringify(expectedVersion)}`,
    };
  });

  const agentJsonCheck = await runCheck('agent-json', async () => {
    let response;
    let json;
    try {
      response = await get('/agent.json', {});
    } catch (err) {
      return { status: 'error', detail: `fetch failed: ${err.message}` };
    }
    try {
      json = await response.json();
    } catch (err) {
      return { status: 'fail', detail: `invalid JSON: ${err.message}` };
    }
    agentResponse = response;
    if (response.status === 200) agentJson = json;
    if (response.status !== 200) {
      return { status: 'fail', detail: `expected 200, got ${response.status}` };
    }
    if (json.name !== 'FrancoBase') {
      return { status: 'fail', detail: `name is ${JSON.stringify(json.name)}` };
    }
    if (!Array.isArray(json.capabilities) || json.capabilities.length === 0) {
      return { status: 'fail', detail: 'capabilities is not a non-empty array' };
    }
    return { status: 'pass', detail: 'ok' };
  });

  const agentVersion = await runCheck('agent-version', async () => {
    if (expectedVersion == null) {
      return { status: 'warn', detail: 'expectedVersion not set, skipped' };
    }
    if (!agentJson) {
      return { status: 'fail', detail: 'no valid agent.json (see agent-json check)' };
    }
    if (agentJson.version === expectedVersion) {
      return { status: 'pass', detail: `version ${expectedVersion}` };
    }
    return {
      status: 'fail',
      detail: `version ${JSON.stringify(agentJson.version)} !== expected ${JSON.stringify(expectedVersion)}`,
    };
  });

  const llmsTxt = await runCheck('llms-txt', async () => {
    let response;
    let text;
    try {
      response = await get('/llms.txt', {});
    } catch (err) {
      return { status: 'error', detail: `fetch failed: ${err.message}` };
    }
    try {
      text = await response.text();
    } catch (err) {
      return { status: 'fail', detail: `unreadable body: ${err.message}` };
    }
    if (response.status !== 200) {
      return { status: 'fail', detail: `expected 200, got ${response.status}` };
    }
    if (!text.includes('FrancoBase')) {
      return { status: 'fail', detail: 'body does not include "FrancoBase"' };
    }
    return { status: 'pass', detail: 'ok' };
  });

  const wellKnownAgent = await runCheck('well-known-agent', async () => {
    if (!agentJson) {
      return { status: 'fail', detail: 'no valid /agent.json to compare against' };
    }
    let response;
    let json;
    try {
      response = await get('/.well-known/agent.json', {});
    } catch (err) {
      return { status: 'error', detail: `fetch failed: ${err.message}` };
    }
    try {
      json = await response.json();
    } catch (err) {
      return { status: 'fail', detail: `invalid JSON: ${err.message}` };
    }
    if (response.status !== 200) {
      return { status: 'fail', detail: `expected 200, got ${response.status}` };
    }
    if (json.name !== agentJson.name) {
      return { status: 'fail', detail: `name mismatch: ${JSON.stringify(json.name)} !== ${JSON.stringify(agentJson.name)}` };
    }
    if (json.version !== agentJson.version) {
      return { status: 'fail', detail: `version mismatch: ${JSON.stringify(json.version)} !== ${JSON.stringify(agentJson.version)}` };
    }
    return { status: 'pass', detail: 'ok' };
  });

  const discoveryEtag = await runCheck('discovery-etag', async () => {
    if (!agentResponse) {
      return { status: 'fail', detail: 'no etag header (agent.json request did not return a response)' };
    }
    const etag = agentResponse.headers.get('etag');
    if (!etag) {
      return { status: 'fail', detail: 'missing etag header on /agent.json' };
    }
    let response;
    try {
      response = await timedFetch(fetchImpl, basePrefix + '/agent.json', {
        headers: { 'If-None-Match': etag },
      }, timeoutMs);
    } catch (err) {
      return { status: 'error', detail: `conditional fetch failed: ${err.message}` };
    }
    if (response.status === 304) {
      return { status: 'pass', detail: '304 on If-None-Match' };
    }
    return { status: 'fail', detail: `expected 304, got ${response.status}` };
  });

  const backupVerifyGated = await runCheck('backup-verify-gated', async () => {
    let response;
    try {
      response = await get('/admin/backup/verify', {});
    } catch (err) {
      return { status: 'error', detail: `fetch failed: ${err.message}` };
    }
    switch (response.status) {
      case 401:
      case 403:
        return { status: 'pass', detail: `status ${response.status}` };
      case 404:
        return { status: 'fail', detail: 'status 404: stale deploy' };
      case 200:
        return { status: 'fail', detail: 'status 200: unauthenticated admin surface' };
      default:
        return { status: 'fail', detail: `unexpected status ${response.status}` };
    }
  });

  const dashboard = await runCheck('dashboard', async () => {
    let response;
    let text;
    try {
      response = await get('/dashboard', {});
    } catch (err) {
      return { status: 'error', detail: `fetch failed: ${err.message}` };
    }
    try {
      text = await response.text();
    } catch (err) {
      return { status: 'fail', detail: `unreadable body: ${err.message}` };
    }
    if (response.status !== 200) {
      return { status: 'fail', detail: `expected 200, got ${response.status}` };
    }
    const lower = text.toLowerCase();
    if (!lower.includes('<html') && !lower.includes('<!doctype')) {
      return { status: 'fail', detail: 'body is not HTML' };
    }
    return { status: 'pass', detail: 'ok' };
  });

  const corsNotReflected = await runCheck('cors-not-reflected', async () => {
    let response;
    try {
      response = await timedFetch(fetchImpl, basePrefix + '/health', {
        headers: { Origin: 'https://evil.example' },
      }, timeoutMs);
    } catch (err) {
      return { status: 'error', detail: `fetch failed: ${err.message}` };
    }
    const acao = response.headers.get('access-control-allow-origin');
    if (acao === 'https://evil.example') {
      return { status: 'fail', detail: 'evil origin reflected' };
    }
    if (acao === '*') {
      return { status: 'warn', detail: 'permissive wildcard CORS' };
    }
    return { status: 'pass', detail: 'origin not reflected' };
  });

  const results = [
    health,
    healthVersion,
    agentJsonCheck,
    agentVersion,
    llmsTxt,
    wellKnownAgent,
    discoveryEtag,
    backupVerifyGated,
    dashboard,
    corsNotReflected,
  ];
  const checks = results.map((result, index) => ({ name: CHECK_NAMES[index], ...result }));
  const ok = checks.every((check) => check.status !== 'fail' && check.status !== 'error');
  return { ok, baseUrl, expectedVersion, checks };
}

const USAGE = 'Usage: node bin/surface-check.mjs [--base URL] [--expected-version X|none] [--json] [--timeout-ms N]\n';

class UsageError extends Error {}

function parseArgs(argv) {
  const opts = { base: DEFAULT_BASE_URL, expectedVersion: undefined, expectedVersionProvided: false, json: false, timeoutMs: DEFAULT_TIMEOUT_MS };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--base') {
      if (i + 1 >= argv.length) throw new UsageError('missing value for --base');
      opts.base = argv[++i];
    } else if (arg === '--expected-version') {
      if (i + 1 >= argv.length) throw new UsageError('missing value for --expected-version');
      opts.expectedVersionProvided = true;
      opts.expectedVersion = argv[++i] === 'none' ? null : argv[i];
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--timeout-ms') {
      if (i + 1 >= argv.length) throw new UsageError('missing value for --timeout-ms');
      const n = Number(argv[++i]);
      if (!Number.isFinite(n) || n <= 0) throw new UsageError(`invalid --timeout-ms: ${argv[i]}`);
      opts.timeoutMs = n;
    } else if (arg.startsWith('-')) {
      throw new UsageError(`unknown flag: ${arg}`);
    } else {
      throw new UsageError(`unexpected argument: ${arg}`);
    }
  }
  return opts;
}

async function loadDefaultExpectedVersion() {
  try {
    const text = await readFile(new URL('../package.json', import.meta.url), 'utf8');
    const pkg = JSON.parse(text);
    return typeof pkg.version === 'string' ? pkg.version : null;
  } catch {
    return null;
  }
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(USAGE);
    process.stderr.write(`${err.message}\n`);
    process.exit(2);
  }
  try {
    const result = await runChecks({
      baseUrl: opts.base,
      expectedVersion: opts.expectedVersionProvided ? opts.expectedVersion : await loadDefaultExpectedVersion(),
      timeoutMs: opts.timeoutMs,
    });
    if (opts.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      for (const check of result.checks) {
        console.log(`${check.status.toUpperCase()} ${check.name} — ${check.detail}`);
      }
      console.log(`RESULT ${result.ok ? 'PASS' : 'FAIL'}`);
    }
    process.exit(result.ok ? 0 : result.checks.some((check) => check.status === 'error') ? 2 : 1);
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    process.exit(2);
  }
}

if (isMain()) {
  main();
}

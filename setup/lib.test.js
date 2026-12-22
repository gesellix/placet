'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const lib = require('./lib.js');

const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const releases = () => lib.parseReleases(JSON.stringify({
  format: 1,
  repository: 'o/r',
  default: 'v0.2.0',
  releases: {
    'v0.1.0': { 'placet-linux-amd64': sha('old') },
    'v0.2.0': { 'placet-linux-amd64': sha('new') },
  },
}));

test('the committed releases.json parses', () => {
  const r = lib.parseReleases(fs.readFileSync(path.join(__dirname, 'releases.json'), 'utf8'));
  if (r.default) {
    assert.ok(r.releases[r.default]);
  }
});

test('parseReleases rejects other formats and repositories', () => {
  assert.throws(() => lib.parseReleases('{"format":2,"repository":"o/r","releases":{}}'), /format 2/);
  assert.throws(() => lib.parseReleases('{"format":1,"repository":"o/r/../x","releases":{}}'), /repository/);
  assert.throws(() => lib.parseReleases('{"format":1,"repository":"o/r"}'), /no releases/);
});

test('resolveVersion', () => {
  const r = releases();
  assert.strictEqual(lib.resolveVersion(r, ''), 'v0.2.0');
  assert.strictEqual(lib.resolveVersion(r, undefined), 'v0.2.0');
  assert.strictEqual(lib.resolveVersion(r, ' v0.1.0 '), 'v0.1.0');
  assert.throws(() => lib.resolveVersion(r, 'v0.3.0'), /not recorded.*v0\.1\.0, v0\.2\.0/);
  assert.throws(() => lib.resolveVersion(r, 'latest'), /expected vMAJOR/);
  assert.throws(() => lib.resolveVersion(r, 'v0.1.0/../../x'), /expected vMAJOR/);
  assert.throws(() => lib.resolveVersion(r, 'source'), /builds placet from source/);
  r.default = '';
  assert.throws(() => lib.resolveVersion(r, ''), /no release/);
});

test('assetName', () => {
  assert.strictEqual(lib.assetName('linux', 'x64'), 'placet-linux-amd64');
  assert.strictEqual(lib.assetName('darwin', 'arm64'), 'placet-darwin-arm64');
  assert.strictEqual(lib.assetName('win32', 'x64'), 'placet-windows-amd64.exe');
  assert.throws(() => lib.assetName('freebsd', 'x64'), /no placet binary/);
  assert.throws(() => lib.assetName('linux', 'ia32'), /no placet binary/);
});

test('expectedSum refuses releases from before the rename', () => {
  const r = lib.parseReleases(JSON.stringify({
    format: 1, repository: 'o/r', default: '',
    releases: { 'v0.1.0': { 'release-it-linux-amd64': sha('old') }, 'v0.2.0': { 'placet-linux-amd64': sha('new') } },
  }));
  assert.throws(() => lib.expectedSum(r, 'v0.1.0', 'placet-linux-amd64'), /before the rename/);
  assert.strictEqual(lib.expectedSum(r, 'v0.2.0', 'placet-linux-amd64'), sha('new'));
});

test('verify', () => {
  lib.verify(Buffer.from('new'), sha('new'), 'a');
  assert.throws(() => lib.verify(Buffer.from('evil'), sha('new'), 'a'), /differs from the recorded/);
});

// fakeFetch serves a release with one asset and records the requests.
function fakeFetch({ body = Buffer.from('new'), assetURL, status = 200, length } = {}) {
  const calls = [];
  const fn = async (url, opts) => {
    calls.push({ url, opts });
    if (url.includes('/releases/tags/')) {
      const json = JSON.stringify({ assets: [{ name: 'placet-linux-amd64', url: assetURL || 'https://api.github.com/repos/o/r/releases/assets/7' }] });
      return new Response(json, { status: 200 });
    }
    const headers = length ? { 'content-length': String(length) } : {};
    return new Response(body, { status, headers });
  };
  fn.calls = calls;
  return fn;
}

test('download through the API, with the token', async () => {
  const fetch = fakeFetch();
  const data = await lib.download({ fetch, repository: 'o/r', version: 'v0.2.0', asset: 'placet-linux-amd64', token: 't0k' });
  assert.strictEqual(data.toString(), 'new');
  assert.strictEqual(fetch.calls[0].url, 'https://api.github.com/repos/o/r/releases/tags/v0.2.0');
  assert.strictEqual(fetch.calls[1].opts.headers.Accept, 'application/octet-stream');
  assert.strictEqual(fetch.calls[1].opts.headers.Authorization, 'Bearer t0k');
});

test('download refuses missing assets, foreign asset URLs, errors and oversize', async () => {
  const args = { repository: 'o/r', version: 'v0.2.0', asset: 'placet-linux-arm64' };
  await assert.rejects(lib.download({ ...args, fetch: fakeFetch() }), /no asset/);
  args.asset = 'placet-linux-amd64';
  await assert.rejects(lib.download({ ...args, fetch: fakeFetch({ assetURL: 'https://evil.example/x' }) }), /no asset/);
  await assert.rejects(lib.download({ ...args, fetch: fakeFetch({ status: 404 }) }), /HTTP 404/);
  await assert.rejects(lib.download({ ...args, fetch: fakeFetch({ length: lib.MAX_BINARY + 1 }) }), /larger than/);
});

test('expectedSum refuses malformed and missing checksums', () => {
  const r = lib.parseReleases(JSON.stringify({
    format: 1, repository: 'o/r', default: '',
    releases: { 'v0.2.0': { 'placet-linux-amd64': 'not-a-sum', 'placet-darwin-arm64': sha('x').toUpperCase() } },
  }));
  assert.throws(() => lib.expectedSum(r, 'v0.2.0', 'placet-linux-amd64'), /no checksum for placet-linux-amd64/);
  assert.throws(() => lib.expectedSum(r, 'v0.2.0', 'placet-darwin-arm64'), /no checksum/);
  assert.throws(() => lib.expectedSum(r, 'v0.2.0', 'placet-windows-amd64.exe'), /no checksum/);
});

test('download checks the size also without content-length', async () => {
  const args = { repository: 'o/r', version: 'v0.2.0', asset: 'placet-linux-amd64' };
  const big = Buffer.alloc(lib.MAX_BINARY + 1);
  await assert.rejects(lib.download({ ...args, fetch: fakeFetch({ body: big }) }), /larger than/);
});

test('download tries again after temporary failures and names the cause', async () => {
  const release = JSON.stringify({ assets: [{ name: 'a', url: 'https://api.github.com/repos/o/r/releases/assets/7' }] });
  const run = async (answers) => {
    let calls = 0;
    const fetch = async () => {
      const a = answers[Math.min(calls, answers.length - 1)];
      calls += 1;
      if (a instanceof Error) throw a;
      return new Response(a.body, { status: a.status || 200 });
    };
    const result = lib.download({ fetch, repository: 'o/r', version: 'v1.0.0', asset: 'a', retryDelaysMs: [1, 1, 1] });
    return { data: await result.catch((err) => err), calls };
  };
  const offline = Object.assign(new TypeError('fetch failed'), { cause: new Error('connect ECONNREFUSED') });

  const ok = await run([offline, { body: release }, { status: 502 }, { body: 'binary' }]);
  assert.strictEqual(String(ok.data), 'binary');
  assert.strictEqual(ok.calls, 4);

  const down = await run([offline]);
  assert.strictEqual(down.data.message, 'release v1.0.0 of o/r: fetch failed: connect ECONNREFUSED');
  assert.strictEqual(down.calls, 4);

  const missing = await run([{ status: 404 }]);
  assert.match(missing.data.message, /release v1.0.0 of o\/r: HTTP 404/);
  assert.strictEqual(missing.calls, 1);
});

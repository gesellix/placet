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
    'v0.1.0': { 'release-it-linux-amd64': sha('old') },
    'v0.2.0': { 'release-it-linux-amd64': sha('new') },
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
  assert.throws(() => lib.resolveVersion(r, 'source'), /builds release-it from source/);
  r.default = '';
  assert.throws(() => lib.resolveVersion(r, ''), /no release/);
});

test('assetName', () => {
  assert.strictEqual(lib.assetName('linux', 'x64'), 'release-it-linux-amd64');
  assert.strictEqual(lib.assetName('darwin', 'arm64'), 'release-it-darwin-arm64');
  assert.strictEqual(lib.assetName('win32', 'x64'), 'release-it-windows-amd64.exe');
  assert.throws(() => lib.assetName('freebsd', 'x64'), /no release-it binary/);
  assert.throws(() => lib.assetName('linux', 'ia32'), /no release-it binary/);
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
      const json = JSON.stringify({ assets: [{ name: 'release-it-linux-amd64', url: assetURL || 'https://api.github.com/repos/o/r/releases/assets/7' }] });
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
  const data = await lib.download({ fetch, repository: 'o/r', version: 'v0.2.0', asset: 'release-it-linux-amd64', token: 't0k' });
  assert.strictEqual(data.toString(), 'new');
  assert.strictEqual(fetch.calls[0].url, 'https://api.github.com/repos/o/r/releases/tags/v0.2.0');
  assert.strictEqual(fetch.calls[1].opts.headers.Accept, 'application/octet-stream');
  assert.strictEqual(fetch.calls[1].opts.headers.Authorization, 'Bearer t0k');
});

test('download refuses missing assets, foreign asset URLs, errors and oversize', async () => {
  const args = { repository: 'o/r', version: 'v0.2.0', asset: 'release-it-linux-arm64' };
  await assert.rejects(lib.download({ ...args, fetch: fakeFetch() }), /no asset/);
  args.asset = 'release-it-linux-amd64';
  await assert.rejects(lib.download({ ...args, fetch: fakeFetch({ assetURL: 'https://evil.example/x' }) }), /no asset/);
  await assert.rejects(lib.download({ ...args, fetch: fakeFetch({ status: 404 }) }), /HTTP 404/);
  await assert.rejects(lib.download({ ...args, fetch: fakeFetch({ length: lib.MAX_BINARY + 1 }) }), /larger than/);
});

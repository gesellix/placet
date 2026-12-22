'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { install, errorAnnotation } = require('./install.js');

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const releasesText = JSON.stringify({
  format: 1, repository: 'o/r', default: 'v0.2.0',
  releases: { 'v0.2.0': { 'placet-linux-amd64': sha('binary') } },
});

function fetchServing(body) {
  return async (url) => {
    if (url.includes('/releases/tags/')) {
      return new Response(JSON.stringify({ assets: [{ name: 'placet-linux-amd64', url: 'https://api.github.com/repos/o/r/releases/assets/7' }] }));
    }
    return new Response(body);
  };
}

function tempEnv() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'placet-setup-'));
  const out = path.join(tmp, 'output');
  const pathFile = path.join(tmp, 'path');
  fs.writeFileSync(out, '');
  fs.writeFileSync(pathFile, '');
  return { tmp, env: { RUNNER_TEMP: tmp, GITHUB_OUTPUT: out, GITHUB_PATH: pathFile, INPUT_VERSION: '' } };
}

test('install writes the binary and the step outputs', async () => {
  const { tmp, env } = tempEnv();
  const logs = [];
  const bin = await install({ env, fetch: fetchServing('binary'), platform: 'linux', arch: 'x64', releasesText, log: (l) => logs.push(l) });
  assert.strictEqual(fs.readFileSync(bin, 'utf8'), 'binary');
  if (process.platform !== 'win32') {
    assert.strictEqual(fs.statSync(bin).mode & 0o777, 0o755);
  }
  assert.strictEqual(fs.readFileSync(env.GITHUB_OUTPUT, 'utf8'), `path=${bin}\nversion=v0.2.0\n`);
  assert.strictEqual(fs.readFileSync(env.GITHUB_PATH, 'utf8'), `${path.join(tmp, 'placet-bin')}\n`);
  assert.match(logs[0], /Installed placet v0.2.0 \(placet-linux-amd64, sha256 /);
});

test('install names the binary placet.exe on Windows', async () => {
  const { tmp, env } = tempEnv();
  const name = 'placet-windows-amd64.exe';
  const text = JSON.stringify({ format: 1, repository: 'o/r', default: 'v0.2.0', releases: { 'v0.2.0': { [name]: sha('binary') } } });
  const fetch = async (url) => (url.includes('/releases/tags/')
    ? new Response(JSON.stringify({ assets: [{ name, url: 'https://api.github.com/repos/o/r/releases/assets/7' }] }))
    : new Response('binary'));
  const bin = await install({ env, fetch, platform: 'win32', arch: 'x64', releasesText: text, log: () => {} });
  assert.strictEqual(bin, path.join(tmp, 'placet-bin', 'placet.exe'));
  assert.strictEqual(fs.readFileSync(bin, 'utf8'), 'binary');
});

test('install refuses a binary with another checksum and writes nothing', async () => {
  const { tmp, env } = tempEnv();
  await assert.rejects(install({ env, fetch: fetchServing('evil'), platform: 'linux', arch: 'x64', releasesText, log: () => {} }), /differs from the recorded/);
  assert.ok(!fs.existsSync(path.join(tmp, 'placet-bin')));
  assert.strictEqual(fs.readFileSync(env.GITHUB_OUTPUT, 'utf8'), '');
});

test('install needs RUNNER_TEMP before downloading', async () => {
  const { env } = tempEnv();
  delete env.RUNNER_TEMP;
  const fetch = async () => { throw new Error('fetched'); };
  await assert.rejects(install({ env, fetch, platform: 'linux', arch: 'x64', releasesText, log: () => {} }), /RUNNER_TEMP is not set/);
});

test('errorAnnotation escapes the message', () => {
  assert.strictEqual(errorAnnotation(new Error('100% bad\r\nnext')), '::error::placet setup: 100%25 bad%0D%0Anext');
  assert.strictEqual(errorAnnotation('plain'), '::error::placet setup: plain');
});

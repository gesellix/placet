'use strict';
// Installs a release-it binary of a recorded release and checks it against
// the checksum committed next to this file.

const fs = require('node:fs');
const path = require('node:path');
const lib = require('./lib.js');

function appendFile(envName, line) {
  const file = process.env[envName];
  if (file) {
    fs.appendFileSync(file, `${line}\n`);
  }
}

async function main() {
  const releases = lib.parseReleases(fs.readFileSync(path.join(__dirname, 'releases.json'), 'utf8'));
  const version = lib.resolveVersion(releases, process.env.INPUT_VERSION);
  const asset = lib.assetName(process.platform, process.arch);
  const want = lib.expectedSum(releases, version, asset);

  const data = await lib.download({
    fetch: globalThis.fetch,
    repository: releases.repository,
    version,
    asset,
    token: process.env.INPUT_TOKEN,
  });
  lib.verify(data, want, asset);

  const tmp = process.env.RUNNER_TEMP;
  if (!tmp) {
    throw new Error('RUNNER_TEMP is not set');
  }
  const dir = path.join(tmp, 'release-it-bin');
  fs.mkdirSync(dir, { recursive: true });
  const bin = path.join(dir, process.platform === 'win32' ? 'release-it.exe' : 'release-it');
  fs.writeFileSync(bin, data, { mode: 0o755 });
  fs.chmodSync(bin, 0o755);

  appendFile('GITHUB_OUTPUT', `path=${bin}`);
  appendFile('GITHUB_OUTPUT', `version=${version}`);
  appendFile('GITHUB_PATH', dir);
  console.log(`Installed release-it ${version} (${asset}, sha256 ${want}).`);
}

main().catch((err) => {
  console.log(`::error::${String(err.message).replace(/\r?\n/g, ' ')}`);
  process.exitCode = 1;
});

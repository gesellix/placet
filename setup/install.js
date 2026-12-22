'use strict';
// The steps of the setup action, with the environment, fetch and the
// platform passed in, so that tests can run them in a temporary directory.

const fs = require('node:fs');
const path = require('node:path');
const lib = require('./lib.js');

function appendFile(env, envName, line) {
  const file = env[envName];
  if (file) {
    fs.appendFileSync(file, `${line}\n`);
  }
}

async function install({ env, fetch, platform, arch, releasesText, log }) {
  const releases = lib.parseReleases(releasesText);
  const version = lib.resolveVersion(releases, env.INPUT_VERSION);
  const asset = lib.assetName(platform, arch);
  const want = lib.expectedSum(releases, version, asset);

  const tmp = env.RUNNER_TEMP;
  if (!tmp) {
    throw new Error('RUNNER_TEMP is not set');
  }
  const data = await lib.download({ fetch, repository: releases.repository, version, asset, token: env.INPUT_TOKEN });
  lib.verify(data, want, asset);

  const dir = path.join(tmp, 'placet-bin');
  fs.mkdirSync(dir, { recursive: true });
  const bin = path.join(dir, platform === 'win32' ? 'placet.exe' : 'placet');
  fs.writeFileSync(bin, data, { mode: 0o755 });
  fs.chmodSync(bin, 0o755);

  appendFile(env, 'GITHUB_OUTPUT', `path=${bin}`);
  appendFile(env, 'GITHUB_OUTPUT', `version=${version}`);
  appendFile(env, 'GITHUB_PATH', dir);
  log(`Installed placet ${version} (${asset}, sha256 ${want}).`);
  return bin;
}

// errorAnnotation formats an error as a GitHub Actions annotation, escaped
// as the workflow command format requires.
function errorAnnotation(err) {
  const msg = String(err && err.message !== undefined ? err.message : err);
  return `::error::placet setup: ${msg.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')}`;
}

module.exports = { install, errorAnnotation };

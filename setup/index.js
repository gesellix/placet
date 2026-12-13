'use strict';
// Installs a placet binary of a recorded release and checks it against
// the checksum committed next to this file.

const fs = require('node:fs');
const path = require('node:path');
const { install, errorAnnotation } = require('./install.js');

(async () => install({
  env: process.env,
  fetch: globalThis.fetch,
  platform: process.platform,
  arch: process.arch,
  releasesText: fs.readFileSync(path.join(__dirname, 'releases.json'), 'utf8'),
  log: console.log,
}))().catch((err) => {
  console.log(errorAnnotation(err));
  process.exitCode = 1;
});

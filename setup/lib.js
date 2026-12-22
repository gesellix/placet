'use strict';
// The logic of the setup action, without side effects, so that it can be
// tested with node --test. No dependencies: only Node's own modules.

const crypto = require('node:crypto');

const RELEASES_FORMAT = 1;
const MAX_BINARY = 128 * 1024 * 1024;
const VERSION = /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$/;

// parseReleases reads releases.json of the action's own commit.
function parseReleases(text) {
  const r = JSON.parse(text);
  if (r.format !== RELEASES_FORMAT) {
    throw new Error(`releases.json: format ${r.format}, expected ${RELEASES_FORMAT}`);
  }
  if (typeof r.repository !== 'string' || !/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(r.repository)) {
    throw new Error('releases.json: invalid repository');
  }
  if (typeof r.releases !== 'object' || r.releases === null) {
    throw new Error('releases.json: no releases');
  }
  return r;
}

// resolveVersion picks the version to install: the input, or the default of
// this commit. Only versions recorded at this commit can be installed, since
// only their checksums are known here.
function resolveVersion(releases, input) {
  const v = (input || '').trim();
  if (v === 'source') {
    throw new Error('version "source" builds placet from source; the receive action does that, setup installs releases only');
  }
  if (v === '') {
    if (!releases.default) {
      throw new Error('no release of placet is recorded at this commit of the action; pin a released version of the action, or use version: source with receive');
    }
    return releases.default;
  }
  if (!VERSION.test(v)) {
    throw new Error(`version ${JSON.stringify(v)}: expected vMAJOR.MINOR.PATCH, "source", or nothing for the default`);
  }
  if (!releases.releases[v]) {
    const known = Object.keys(releases.releases).sort().join(', ') || 'none';
    throw new Error(`placet ${v} is not recorded at this commit of the action (known: ${known}); use an action version that knows it`);
  }
  return v;
}

const OS = { linux: 'linux', darwin: 'darwin', win32: 'windows' };
const ARCH = { x64: 'amd64', arm64: 'arm64' };

// assetName maps Node's platform and arch to the release asset.
function assetName(platform, arch) {
  const os = OS[platform];
  const a = ARCH[arch];
  if (!os || !a) {
    throw new Error(`no placet binary for ${platform}/${arch}`);
  }
  return `placet-${os}-${a}${os === 'windows' ? '.exe' : ''}`;
}

function expectedSum(releases, version, asset) {
  const sum = releases.releases[version][asset];
  if (sum === undefined && Object.keys(releases.releases[version]).some((k) => k.startsWith('release-it-'))) {
    throw new Error(`${version} was released before the rename to placet and cannot be installed by this action; choose a later release`);
  }
  if (typeof sum !== 'string' || !/^[0-9a-f]{64}$/.test(sum)) {
    throw new Error(`no checksum for ${asset} of ${version}`);
  }
  return sum;
}

function verify(data, want, asset) {
  const got = crypto.createHash('sha256').update(data).digest('hex');
  if (got !== want) {
    throw new Error(`${asset}: checksum ${got} differs from the recorded ${want}; refusing it`);
  }
}

function tooLarge(bytes, limit) {
  return Object.assign(new Error(`download of ${bytes} bytes is larger than ${limit}`), { tooLarge: true });
}

async function readLimited(res, limit) {
  const len = Number(res.headers.get('content-length') || 0);
  if (len > limit) {
    throw tooLarge(len, limit);
  }
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > limit) {
    throw tooLarge(buf.length, limit);
  }
  return buf;
}

const RETRY_DELAYS_MS = [1000, 2000, 4000];

// attempt runs one request and reads its answer; what names it in errors.
// Network failures, server errors and 429 are tried again, since one blip
// would otherwise fail a release job. The checksum is checked afterwards,
// so repeating a download is safe.
async function attempt(what, request, read, delays) {
  for (let n = 0; ; n += 1) {
    let failure;
    let again = true;
    try {
      const res = await request();
      if (res.ok) {
        return await read(res);
      }
      failure = `HTTP ${res.status}`;
      again = res.status >= 500 || res.status === 429;
      if (res.status === 403 || res.status === 429) {
        failure += ' (rate limit, or the token may not read the repository)';
      }
    } catch (err) {
      if (err.tooLarge) {
        throw err;
      }
      // Node's fetch says only "fetch failed" and keeps the reason in cause.
      failure = err.cause ? `${err.message}: ${err.cause.message || err.cause.code || err.cause}` : err.message;
    }
    if (!again || n >= delays.length) {
      throw new Error(`${what}: ${failure}`);
    }
    await new Promise((resolve) => { setTimeout(resolve, delays[n]); });
  }
}

// download fetches an asset through the GitHub API, which works for public
// and (with a token that can read the repository) private repositories.
async function download({ fetch, repository, version, asset, token, timeoutMs = 120000, retryDelaysMs = RETRY_DELAYS_MS }) {
  const api = 'https://api.github.com';
  const headers = { 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'placet-setup' };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const signal = () => AbortSignal.timeout(timeoutMs);
  const relURL = `${api}/repos/${repository}/releases/tags/${encodeURIComponent(version)}`;
  const rel = await attempt(
    `release ${version} of ${repository}`,
    () => fetch(relURL, { headers: { ...headers, Accept: 'application/vnd.github+json' }, signal: signal() }),
    (res) => readLimited(res, 4 * 1024 * 1024),
    retryDelaysMs,
  );
  const info = JSON.parse(rel.toString('utf8'));
  const found = (info.assets || []).find((a) => a.name === asset);
  if (!found || typeof found.url !== 'string' || !found.url.startsWith(`${api}/repos/${repository}/releases/assets/`)) {
    throw new Error(`release ${version} of ${repository} has no asset ${asset}`);
  }
  return attempt(
    `download of ${asset}`,
    () => fetch(found.url, { headers: { ...headers, Accept: 'application/octet-stream' }, signal: signal(), redirect: 'follow' }),
    (res) => readLimited(res, MAX_BINARY),
    retryDelaysMs,
  );
}

module.exports = { parseReleases, resolveVersion, assetName, expectedSum, verify, download, MAX_BINARY };

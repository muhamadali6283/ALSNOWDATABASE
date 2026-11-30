
'use strict';

const { createHash } = require('node:crypto');

function sha256(value) {
  return createHash('sha256')
    .update(String(value), 'utf8')
    .digest('hex');
}

async function assertTokenAuthorized(token) {
  if (!token || !process.env.TOKEN_GITHUB_OWNER ||
      !process.env.TOKEN_GITHUB_REPO) {
    throw new Error('Token Guard belum dikonfigurasi.');
  }

  const owner = encodeURIComponent(process.env.TOKEN_GITHUB_OWNER);
  const repo = encodeURIComponent(process.env.TOKEN_GITHUB_REPO);
  const branch = encodeURIComponent(
    process.env.TOKEN_GITHUB_BRANCH || 'main'
  );
  const path = (process.env.TOKEN_GITHUB_PATH ||
    'database/tokens.json')
    .split('/')
    .map(encodeURIComponent)
    .join('/');

  const url = `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${path}`;

  const response = await fetch(url, {
    headers: {
      'Accept': 'application/json',
      'User-Agent': 'TokenGuard/1.0'
    },
    signal: AbortSignal.timeout(10000)
  });

  if (!response.ok) {
    throw new Error('Gagal membaca database GitHub.');
  }

  const database = await response.json();

  if (!database || !Array.isArray(database.tokens)) {
    throw new Error('Format database tidak valid.');
  }

  const candidate = sha256(token);

  const authorized = database.tokens.some(entry =>
    entry &&
    entry.active === true &&
    typeof entry.hash === 'string' &&
    entry.hash === candidate
  );

  if (!authorized) {
    throw new Error('TOKEN-GUARD: Token tidak terdaftar.');
  }

  return true;
}

module.exports = {
  assertTokenAuthorized,
  sha256
};

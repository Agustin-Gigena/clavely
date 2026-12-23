#!/usr/bin/env node
const { spawnSync } = require('node:child_process');
const path = require('node:path');

const platform = process.platform;
const arch = process.arch;
const pkg = `@clavely/${platform}-${arch}`;

let binPath;
try {
  const pkgJson = require.resolve(`${pkg}/package.json`);
  const exeName = platform === 'win32' ? 'clavely.exe' : 'clavely';
  binPath = path.join(path.dirname(pkgJson), 'bin', exeName);
} catch (err) {
  console.error(
    `clavely: no prebuilt binary for ${platform}-${arch}. Install a release tarball from https://github.com/Agustin-Gigena/clavely/releases.`
  );
  process.exit(2);
}

const result = spawnSync(binPath, process.argv.slice(2), { stdio: 'inherit' });
if (result.error) {
  console.error(`clavely: failed to launch binary: ${result.error.message}`);
  process.exit(2);
}
if (result.signal) {
  process.kill(process.pid, result.signal);
} else {
  process.exit(result.status === null ? 1 : result.status);
}

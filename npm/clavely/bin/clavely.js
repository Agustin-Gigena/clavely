#!/usr/bin/env node
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const platform = `${process.platform}-${process.arch}`;
const exeName = process.platform === 'win32' ? 'clavely.exe' : 'clavely';
const binPath = path.join(__dirname, platform, exeName);

if (!fs.existsSync(binPath)) {
  console.error(
    `clavely: no prebuilt binary for ${platform}. Install the matching release tarball for your platform from the clavely GitHub releases page.`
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

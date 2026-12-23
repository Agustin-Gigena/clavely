#!/usr/bin/env node
const fs = require('node:fs');

const version = process.argv[2];
if (!version) {
  console.error('usage: node scripts/set-npm-version.js <version>');
  process.exit(2);
}

const file = 'npm/clavely/package.json';
const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
pkg.version = version;
for (const dep of Object.keys(pkg.optionalDependencies || {})) {
  pkg.optionalDependencies[dep] = version;
}
fs.writeFileSync(file, `${JSON.stringify(pkg, null, 2)}\n`);

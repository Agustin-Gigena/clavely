#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const packageDir = path.join(root, 'npm/clavely');
const repo = 'https://github.com/Agustin-Gigena/clavely';
const rawBase = `${repo}/raw/main/`;
const blobBase = `${repo}/blob/main/`;

const isRelative = (target) => !/^(?:[a-z][a-z0-9+.-]*:|#|\/)/i.test(target);
const absolute = (target) => {
  const [file, fragment] = target.split('#');
  const base = /\.(?:svg|png|jpe?g|gif|webp)$/i.test(file) ? rawBase : blobBase;
  return `${base}${file}${fragment ? `#${fragment}` : ''}`;
};

const readme = fs
  .readFileSync(path.join(root, 'README.md'), 'utf8')
  .replace(/(\b(?:src|href)=")([^"]+)(")/g, (match, open, target, close) =>
    open + (isRelative(target) ? absolute(target) : target) + close
  )
  .replace(/(\]\()([^)]+)(\))/g, (match, open, target, close) =>
    open + (isRelative(target) ? absolute(target) : target) + close
  );

fs.writeFileSync(path.join(packageDir, 'README.md'), readme);
fs.copyFileSync(path.join(root, 'LICENSE-MIT'), path.join(packageDir, 'LICENSE'));

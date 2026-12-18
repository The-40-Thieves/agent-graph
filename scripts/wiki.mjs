import assert from 'node:assert/strict';
import { copyFileSync, lstatSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const source = 'wiki';
const links = [
  'https://the40thieves.dev/agent-graph/',
  'https://docs.the40thieves.dev/agent-graph',
  'https://docs.the40thieves.dev/agent-graph/getting-started',
  'https://docs.the40thieves.dev/agent-graph/file-history',
];
const home = readFileSync(join(source, 'Home.md'), 'utf8');
for (const link of links) assert.ok(home.includes('](' + link + ')'), 'Home needs ' + link);

// Only the reviewed seed files belong to the publisher. The rest of the Wiki
// is maintained independently. Never follow links in either checkout.
function stage(dir) {
  const pages = ['Home.md'];
  const existing = readdirSync(dir);
  for (const name of pages) {
    const from = join(source, name);
    const to = join(dir, name);
    assert.ok(lstatSync(from).isFile(), 'Expected a regular file at ' + from);
    if (existing.includes(name)) {
      assert.ok(lstatSync(to).isFile(), 'Refusing to overwrite ' + to);
      assert.ok(readFileSync(to, 'utf8').startsWith('<!-- Managed from agent-graph/wiki/Home.md -->'),
        'Review the existing Home and initialize it with the approved preview first.');
    }
    copyFileSync(from, to);
  }
}

async function verify() {
  const url = 'https://github.com/The-40-Thieves/agent-graph/wiki';
  for (let attempt = 0; attempt < 6; attempt++) {
    try {
      const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(10000) });
      assert.equal(response.status, 200);
      const html = await response.text();
      const start = html.indexOf('id="wiki-body"');
      assert.ok(start >= 0, 'Missing rendered Wiki body');
      const body = html.slice(start).split('id="wiki-footer"')[0];
      for (const link of links) assert.ok(body.includes('href="' + link + '"'), 'Missing rendered link ' + link);
      console.log('Verified', url);
      return;
    } catch (error) {
      if (attempt === 5) throw error;
      await sleep(10000);
    }
  }
}

const [mode, destination] = process.argv.slice(2);
if (mode === 'stage' && destination) stage(destination);
else if (mode === 'verify') await verify();
else if (mode === 'preview') process.stdout.write(home);
else throw new Error('Expected preview, stage <directory> or verify');

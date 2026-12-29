import { builtinModules } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { domainToASCII } from 'node:url';
import { describe, expect, it } from 'vitest';
import { normalizeHost } from '../src/index.js';

/**
 * The README promises that importing the package is always safe on
 * Workers, Deno, Bun and browsers, and that `validateUrl` /
 * `guardedFetch` / the Hono middleware need no Node built-ins. A static
 * `import … from 'node:…'` anywhere in those module graphs breaks the
 * promise at load time — before any guard runs — and no behavioural test
 * on Node can notice, because on Node the import simply works.
 *
 * Dynamic `import('node:dns/promises')` is how `safeFetch` stays lazy,
 * and is deliberately not matched here.
 */
const SRC = resolve(dirname(fileURLToPath(import.meta.url)), '../src');
const STATIC_SPECIFIER =
  /^\s*(?:import|export)\s+(?:type\s+)?(?:[^'"()]*?\s+from\s+)?['"]([^'"]+)['"]/gm;

function staticImports(file: string): string[] {
  const source = readFileSync(file, 'utf8')
    // Comments carry example imports (JSDoc snippets) that are not code.
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/^\s*\/\/.*$/gm, '');
  return [...source.matchAll(STATIC_SPECIFIER)].map((match) => match[1]!);
}

function moduleGraph(entry: string): Map<string, string[]> {
  const graph = new Map<string, string[]>();
  const queue = [resolve(SRC, entry)];
  while (queue.length > 0) {
    const file = queue.pop()!;
    if (graph.has(file)) continue;
    const specifiers = staticImports(file);
    graph.set(file, specifiers);
    for (const specifier of specifiers) {
      if (specifier.startsWith('.')) {
        queue.push(resolve(dirname(file), specifier.replace(/\.js$/, '.ts')));
      }
    }
  }
  return graph;
}

function isNodeBuiltin(specifier: string): boolean {
  return specifier.startsWith('node:') || builtinModules.includes(specifier.split('/')[0]!);
}

describe('runtime-neutral module graphs', () => {
  it.each(['index.ts', 'guarded-fetch.ts', 'hono.ts', 'vite.ts'])(
    '%s statically imports no Node built-in',
    (entry) => {
      const graph = moduleGraph(entry);
      // The walk has to have gone somewhere, or the assertion below is vacuous.
      expect(graph.size).toBeGreaterThan(3);
      expect([...graph.keys()].some((file) => file.endsWith('net.ts'))).toBe(true);

      const offenders = [...graph].flatMap(([file, specifiers]) =>
        specifiers.filter(isNodeBuiltin).map((specifier) => `${file} -> ${specifier}`),
      );
      expect(offenders).toEqual([]);
    },
  );

  it('recognises the import forms it is meant to catch', () => {
    const sample = [
      `import { a } from 'node:url';`,
      `import b from "node:fs";`,
      `import * as c from 'dns';`,
      `import 'node:path';`,
      `export { d } from 'node:os';`,
      `import type { E } from 'node:net';`,
      `import {\n  f,\n  g,\n} from 'node:crypto';`,
      `const lazy = import('node:dns/promises');`,
      `import { h } from './local.js';`,
    ].join('\n');
    const found = [...sample.matchAll(STATIC_SPECIFIER)].map((match) => match[1]!);
    expect(found.filter(isNodeBuiltin)).toEqual([
      'node:url',
      'node:fs',
      'dns',
      'node:path',
      'node:os',
      'node:net',
      'node:crypto',
    ]);
  });
});

// The conversion that replaced `url.domainToASCII` must agree with it —
// including on what it rejects, since a rejected host falls back to the
// raw string and is compared against the allowlist as-is.
describe('normalizeHost matches the node:url conversion it replaced', () => {
  const previous = (host: string): string => {
    let value = host.trim();
    if (value.endsWith('.') && value.length > 1) value = value.slice(0, -1);
    return (domainToASCII(value) || value).toLowerCase();
  };

  it.each([
    'example.com',
    'EXAMPLE.com',
    'example.com.',
    'café.example.com',
    'CAFÉ.example.com',
    'xn--caf-dma.example.com',
    'faß.de',
    'ｅｘａｍｐｌｅ．ｃｏｍ', // fullwidth letters and dot
    'example。com', // ideographic full stop
    'example｡com', // halfwidth ideographic full stop
    'example．com', // fullwidth full stop
    'ＬＯＣＡＬＨＯＳＴ',
    '\u00adexample.com', // soft hyphen, removed by the mapping
    '\u200bexample.com',
    '💩.la',
    'a..b',
    '.a',
    '-a.com',
    'a_b.com',
    '*.example.com',
    'localhost',
    'x',
    // Rejected by the conversion: these fall back to the input.
    'a b',
    'a^b',
    'a|b',
    'a<b',
    'a%b',
    'xn--',
    'xn--a',
    'ex%2eample.com',
    '1.2.3.4.5',
    'foo.0x',
    '1.2.3.0x7f',
    'a/b',
    'a?b',
    'a#b',
    'a@b',
    'a\\b',
    `${'a'.repeat(300)}.com`,
  ])('for %j', (host) => {
    expect(normalizeHost(host)).toBe(previous(host));
  });
});

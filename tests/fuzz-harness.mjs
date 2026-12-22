// Seeded mutation fuzzing for the sanitizer. Nothing here touches the disk or the network:
// every input is rebuilt from (seed, iteration), so a failure can be replayed exactly.

import { assert, hexEscape, sanitizeCss, sanitizeInlineStyle } from './helpers.mjs';

const PUBLIC_HOST = 'cdn.example.com';

// These are allowlisted on purpose in one policy: being on the list must never be enough.
const BLOCKED_HOSTS = ['127.0.0.1', 'localhost', '10.0.0.1', '192.168.0.1', '169.254.169.254', '[::1]', '[::ffff:127.0.0.1]'];

const URL_HOSTS = [PUBLIC_HOST, PUBLIC_HOST, 'evil.example', '127.1', '2130706433', '0x7f.1', ...BLOCKED_HOSTS];

const urlPolicy = {
  preset: 'theme',
  allowExternalUrls: true,
  allowedUrlHosts: [PUBLIC_HOST, ...BLOCKED_HOSTS.map((host) => host.replace(/^\[|\]$/g, ''))]
};

// permittedHosts is written out by hand and never derived from the library's own URL checks.
export const FUZZ_POLICIES = [
  { name: 'strict', options: {}, permittedHosts: [] },
  { name: 'theme', options: { preset: 'theme' }, permittedHosts: [] },
  { name: 'email', options: { preset: 'email' }, permittedHosts: [] },
  { name: 'external-urls', options: urlPolicy, permittedHosts: [PUBLIC_HOST] },
  {
    name: 'scoped-variables',
    options: { ...urlPolicy, scopeSelector: '.user-content', allowCustomProperties: true, allowVariables: true },
    permittedHosts: [PUBLIC_HOST]
  }
];

const STYLESHEET_CORPUS = [
  '.card{color:red;margin:0 auto}',
  '.a,.b > .c{font-family:"Open Sans",serif;width:calc(100% - 2px)}',
  '@media screen and (min-width:10px){.a{color:blue}.b{padding:1em !important}}',
  '@supports (display:grid){@media print{.g{display:grid}}}',
  '@keyframes fade{from{opacity:.2}50%{opacity:.5}to{opacity:1}}',
  '.a{background:url("https://cdn.example.com/x.png");filter:url(#blur)}',
  '.a{background:image-set("https://cdn.example.com/a.png" 1x,url(#b) 2x)}',
  '.a{background:image("#local",black)}',
  'a:hover::before{content:"<tag>"}',
  'input[type="text"],[lang|=en]{border:1px solid #abc}',
  ':root{--brand:#123}.a{color:var(--brand)}',
  '#main *{z-index:1;position:relative}'
];

const INLINE_CORPUS = [
  'color:red;margin:0',
  'font-family:"Open Sans",serif;width:calc(100% - 2px)',
  'background:url("https://cdn.example.com/x.png");filter:url(#blur)',
  'background-image:image-set("https://cdn.example.com/a.png" 1x)',
  '--brand:#123;color:var(--brand)',
  'content:"<tag>";padding:1em !important'
];

// Any of these makes the whole input untrustworthy, wherever it lands in the text.
// CSSCAGE_STYLE_BREAKOUT is left out: a decoded one inside a value only strips that declaration.
const FAIL_CLOSED_CODES = [
  'CSSCAGE_INPUT_TOO_LARGE',
  'CSSCAGE_DISALLOWED_CONTROL_CHARACTER',
  'CSSCAGE_DISALLOWED_BIDI_CONTROL',
  'CSSCAGE_UNPAIRED_SURROGATE',
  'CSSCAGE_COMMENT_SPLITTING',
  'CSSCAGE_FINDING_LIMIT_EXCEEDED'
];

// mulberry32: tiny, seedable and identical on every platform and Node.js version.
function createRandom(seed) {
  let state = seed >>> 0;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let value = Math.imul(state ^ (state >>> 15), state | 1);
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
  const below = (limit) => Math.floor(next() * limit);
  return { below, pick: (items) => items[below(items.length)] };
}

function insert(text, random, fragment) {
  const at = random.below(text.length + 1);
  return text.slice(0, at) + fragment + text.slice(at);
}

// Half of the time the fragment goes right after a { or ; so it reaches the value checks
// instead of just breaking the syntax.
function insertDeclaration(text, random, declaration) {
  const spots = [];
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] === '{' || text[index] === ';') spots.push(index + 1);
  }
  if (random.below(2) === 0) return insert(text, random, declaration);
  const at = spots.length ? random.pick(spots) : 0;
  return text.slice(0, at) + declaration + ';' + text.slice(at);
}

function escapeSomething(text, random) {
  if (text.length === 0) return '\\';
  const at = random.below(text.length);
  const escaped = random.pick([
    () => hexEscape(text[at], true),
    () => '\\' + text.charCodeAt(at).toString(16) + random.pick([' ', '\t', '\n', '\r\n', '']),
    () => '\\' + text[at],
    () => random.pick(['\\0 ', '\\d800 ', '\\110000 ', '\\3c /style', '\\', '\\\n'])
  ])();
  return text.slice(0, at) + escaped + text.slice(at + 1);
}

function makeUrlValue(random) {
  const host = random.pick(URL_HOSTS);
  const scheme = random.pick(['https://', 'https://', 'https://', 'http://', '//', 'javascript:', 'data:', 'HTTPS://', 'https:\\\\']);
  const target = scheme + random.pick(['', '', 'user@', PUBLIC_HOST + '@']) + host + random.pick(['/x', '.', ':443/x', ':8080/', '/%2e%2e/', '']);
  const name = random.pick(['url', 'URL', 'u\\72l', '\\75rl', 'u/**/rl']);
  return random.pick([
    () => name + '(' + target + ')',
    () => name + '("' + target + '")',
    () => name + "( '" + target + "' )",
    () => random.pick(['image-set', '-webkit-image-set', 'image']) + '("' + target + '" 1x)',
    () => 'cross-fade(' + name + '("' + target + '"),url(#a),50%)',
    () => name + '(var(--u,"' + target + '"))'
  ])();
}

const MUTATORS = [
  escapeSomething,
  (text, random) => insert(text, random, random.pick(['/**/', '/*x*/', '/*', '*/', '/*</style>*/', '//**//'])),
  (text, random) => insert(text, random, random.pick(['{', '}', '(', ')', '[', ']', ';', ':', ',', '!', '@', '#', '<', '>', '<!--', '-->', ' '])),
  (text, random) => insert(text, random, random.pick(['"', "'", '"x\n', '\\"', '"</style>"', '"a\\\nb"'])),
  (text, random) => insertDeclaration(text, random, random.pick(['background', 'list-style-image', 'cursor', '--u']) + ':' + makeUrlValue(random)),
  (text, random) => insert(text, random, makeUrlValue(random)),
  (text, random) => insert(text, random, random.pick([
    '[value^="a"]', '[data-token]', '[href$=".x"]', ':root ', 'html ', ':host', '::part(a)', ':not(', ':has(a)', '*', '&', '.user-content', '|', '+', '~'
  ])),
  (text, random) => insertDeclaration(text, random, random.pick([
    '--a:1', '--a:{', '--a:', '--A-b:var(--a)', 'width:var(--a,expression(1))', '--u:"https://evil.example/x"', '\\2d\\2d x:url(#a)'
  ])),
  (text, random) => {
    const depth = 1 + random.below(12);
    return random.pick([
      () => '@media screen{'.repeat(depth) + text + '}'.repeat(depth),
      () => insertDeclaration(text, random, 'width:' + 'calc('.repeat(depth) + '1px' + ')'.repeat(depth)),
      () => insert(text, random, random.pick(['(', '[', '{']).repeat(depth))
    ])();
  },
  (text, random) => random.pick([
    () => text.slice(0, random.below(text.length + 1)),
    () => text.slice(0, -1),
    () => text + random.pick(['}', '}}}', '{', '\\', '"', '/*', 'url(', '@media x{'])
  ])(),
  (text, random) => {
    const from = random.below(text.length + 1);
    const piece = text.slice(from, from + 1 + random.below(24));
    return insert(text, random, piece);
  }
];

function mutate(source, random) {
  let text = source;
  const rounds = 1 + random.below(3);
  for (let round = 0; round < rounds; round += 1) text = random.pick(MUTATORS)(text, random);
  return text;
}

// Turns an input into one that the sanitizer is required to reject outright.
function poison(text, random) {
  return random.pick([
    () => ({ input: insert(text, random, '</StYlE'), extra: {} }),
    () => ({ input: insert(text, random, random.pick(['\u0000', '\u0007', '\u007f', '\u0085'])), extra: {} }),
    () => ({ input: insert(text, random, random.pick(['\u202e', '\u2066', '\u200f'])), extra: {} }),
    // At position 0 a lone low surrogate can never pair up with a neighbour.
    () => ({ input: '\udc00' + text, extra: {} }),
    // Also position 0, so no string or comment can swallow the stray brace or the deep nesting.
    () => ({ input: '}' + text, extra: {} }),
    () => ({ input: '('.repeat(9) + text, extra: {} }),
    () => ({ input: 'x' + text, extra: { maxBytes: 1 } })
  ])();
}

// A deliberately small CSS reader, kept separate from src/tokenizer.mjs so that a tokenizer bug
// cannot also blind the check. It reports every string or url() body that a browser could fetch,
// which means declaration values and at-rule preludes. A url() in a selector never loads anything.
function readEscape(text, index) {
  const hex = /^[0-9a-fA-F]{1,6}/.exec(text.slice(index + 1, index + 7));
  if (!hex) return { value: text[index + 1] || '', end: index + 2 };
  let end = index + 1 + hex[0].length;
  if (/[\t\n\f\r ]/.test(text[end] || '')) end += 1;
  const code = Number.parseInt(hex[0], 16);
  return { value: String.fromCodePoint(code > 0x10ffff ? 0xfffd : code), end };
}

export function findResourceTargets(css) {
  const targets = [];
  const functions = [];
  let name = '';
  let index = 0;
  // Where the current selector, prelude or declaration began.
  let segmentStart = 0;
  let segmentTargets = 0;
  while (index < css.length) {
    const char = css[index];
    if (char === '\\') {
      const escaped = readEscape(css, index);
      name += escaped.value;
      index = escaped.end;
      continue;
    }
    if (char === '"' || char === "'") {
      let value = '';
      index += 1;
      while (index < css.length && css[index] !== char) {
        if (css[index] === '\\') {
          const escaped = readEscape(css, index);
          value += escaped.value;
          index = escaped.end;
        } else {
          value += css[index];
          index += 1;
        }
      }
      index += 1;
      const owner = functions.findLast((item) => item !== '');
      if (owner === 'url' || owner === 'image' || owner === 'image-set' || owner === '-webkit-image-set') targets.push(value);
      name = '';
      continue;
    }
    if (functions.length === 0 && (char === '{' || char === '}' || char === ';')) {
      // Text in front of a { is a selector unless it is an at-rule prelude.
      if (char === '{' && css[segmentStart] !== '@') targets.length = segmentTargets;
      segmentStart = index + 1;
      segmentTargets = targets.length;
    }
    if (char === '(') {
      // #url( and @url( are a hash or at-keyword followed by a plain block, not a url() function.
      const prefix = css[index - name.length - 1];
      const lower = prefix === '#' || prefix === '@' ? '' : name.toLowerCase();
      functions.push(lower);
      name = '';
      index += 1;
      if (lower === 'url' && !/^\s*["']/.test(css.slice(index))) {
        const close = css.indexOf(')', index);
        const end = close < 0 ? css.length : close;
        targets.push(css.slice(index, end).trim());
        index = end;
      }
      continue;
    }
    // No image function accepts a [] block: browsers drop such a value, so strings in it are inert.
    if (char === '[') functions.push(char);
    if (char === ')' || char === ']') functions.pop();
    if (/[-\w\u0080-\uffff]/.test(char)) name += char;
    else name = '';
    index += 1;
  }
  return targets;
}

export function assertOutputIsInert(output, permittedHosts) {
  // Stricter than "outside strings": an HTML parser ends <style> even inside a CSS string.
  assert.ok(!output.toLowerCase().includes('</style'), 'output contains </style');
  assert.ok(!/@import\b/i.test(output.replace(/"(?:\\.|[^"\\])*"/g, '""')), 'output contains @import');
  for (const target of findResourceTargets(output)) {
    if (target.startsWith('#')) continue;
    // URL() resolves spellings such as HTTPS:\\host the same way a browser does.
    assert.match(target, /^https:/i, 'output can load a non-HTTPS resource: ' + target);
    const parsed = new URL(target);
    assert.ok(!parsed.username && !parsed.password, 'output URL carries credentials: ' + target);
    // A trailing dot names the same host, and the sanitizer keeps it as written.
    assert.ok(permittedHosts.includes(parsed.hostname.replace(/\.$/, '')), 'output can reach a blocked host: ' + target);
  }
}

function run(sanitize, key, input, options) {
  let result;
  try {
    result = sanitize(input, options);
  } catch (error) {
    assert.fail('uncaught exception: ' + (error && error.stack));
  }
  return { output: result[key], findings: result.findings };
}

function checkInput(sanitize, key, input, policy, random) {
  const first = run(sanitize, key, input, policy.options);
  const rejected = first.findings.find((finding) => FAIL_CLOSED_CODES.includes(finding.code));
  if (rejected) assert.equal(first.output, '', rejected.code + ' must suppress all output');
  if (first.output !== '') {
    const second = run(sanitize, key, first.output, policy.options);
    assert.equal(second.output, first.output, 'output is not idempotent');
    assertOutputIsInert(first.output, policy.permittedHosts);
  }
  const hostile = poison(input, random);
  const refused = run(sanitize, key, hostile.input, { ...policy.options, ...hostile.extra });
  assert.equal(refused.output, '', 'fail-closed input produced output: ' + JSON.stringify(hostile.input));
  return first.output;
}

export function runFuzz({ seed, iterations }) {
  const modes = [
    { name: 'sanitizeCss', sanitize: sanitizeCss, key: 'css', corpus: STYLESHEET_CORPUS },
    { name: 'sanitizeInlineStyle', sanitize: sanitizeInlineStyle, key: 'style', corpus: INLINE_CORPUS }
  ];
  const totals = { nonEmpty: 0, externalUrls: 0 };
  for (let iteration = 0; iteration < iterations; iteration += 1) {
    const random = createRandom(Math.imul(seed, 0x9e3779b1) ^ iteration);
    for (const mode of modes) {
      // The first pass over the policies and corpus is left unmutated as a sanity baseline.
      const source = mode.corpus[iteration % mode.corpus.length];
      const input = iteration < mode.corpus.length ? source : mutate(source, random);
      const policy = FUZZ_POLICIES[random.below(FUZZ_POLICIES.length)];
      try {
        const output = checkInput(mode.sanitize, mode.key, input, policy, random);
        if (output !== '') totals.nonEmpty += 1;
        if (output.includes('https://' + PUBLIC_HOST)) totals.externalUrls += 1;
      } catch (error) {
        error.message = [
          error.message,
          'replay: CSSCAGE_FUZZ_SEED=' + seed + ' CSSCAGE_FUZZ_ITERATIONS=' + (iteration + 1) + ' npm test',
          'iteration ' + iteration + ', ' + mode.name + ', policy ' + policy.name,
          'input: ' + JSON.stringify(input)
        ].join('\n');
        throw error;
      }
    }
  }
  return totals;
}

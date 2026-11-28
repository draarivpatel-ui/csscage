import test from 'node:test';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import {
  assert, assertFinding, cleanupTempDir, cliPath, codes, expectInlineSafe, expectInlineUnsafe,
  expectSafe, expectUnsafe, makeTempDir, repoJson, repoRoot, repoText, runCli, sanitizeCss,
  sanitizeInlineStyle
} from './helpers.mjs';
import csscage, {
  CODE, CSSCAGE_ERROR_CODES, CSSCAGE_FINDING_CODES, CSSCAGE_PRESET_NAMES, CSSCAGE_PRESETS,
  CSSCAGE_VERSION, CssCageError, SEVERITY, assertSafeCss, assertSafeInlineStyle, auditCss,
  auditInlineStyle, createCssPolicy, isSafeCss, isSafeInlineStyle, validateCss, validateInlineStyle
} from '../src/index.mjs';

const require = createRequire(import.meta.url);
const cjs = require('../cjs/index.cjs');

test('ESM public exports are present and frozen', () => {
  assert.equal(CSSCAGE_VERSION, '1.0.0');
  for (const value of [CSSCAGE_ERROR_CODES, CSSCAGE_FINDING_CODES, CODE, SEVERITY, CSSCAGE_PRESETS, CSSCAGE_PRESET_NAMES, csscage]) assert.equal(Object.isFrozen(value), true);
  for (const name of ['createCssPolicy', 'sanitizeCss', 'sanitizeInlineStyle', 'auditCss', 'auditInlineStyle', 'validateCss', 'validateInlineStyle', 'isSafeCss', 'isSafeInlineStyle', 'assertSafeCss', 'assertSafeInlineStyle']) assert.equal(typeof csscage[name], 'function', name);
});

test('all exported error codes use the CSSCAGE prefix', () => {
  assert.ok(Object.keys(CSSCAGE_ERROR_CODES).length >= 35);
  for (const value of Object.values(CSSCAGE_ERROR_CODES)) assert.ok(value.startsWith('CSSCAGE_'));
});

test('severity map exposes stable labels', () => {
  assert.deepEqual({ ...SEVERITY }, { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low' });
});

test('preset names are stable', () => {
  assert.deepEqual(Array.from(CSSCAGE_PRESET_NAMES), ['strict', 'inline', 'theme', 'email']);
});

const invalidOptions = [
  { unknown: true }, { maxBytes: true }, { maxBytes: 0 }, { maxBytes: 1.5 }, { maxOutputBytes: -1 },
  { maxRules: 0 }, { maxDeclarations: 0 }, { maxSelectorLength: 0 }, { maxNestingDepth: 0 },
  { maxFindings: 0 }, { maxNumericMagnitude: 0 }, { maxNumericMagnitude: Number.POSITIVE_INFINITY },
  { allowExternalUrls: 1 }, { allowCustomProperties: 'yes' }, { allowVariables: null },
  { scopeSelector: 4 }, { preset: 'unknown' }, { allowedUrlHosts: 'cdn.example.com' },
  { allowedUrlHosts: ['bad host'] }, { allowedProperties: ['Color'] }, { allowedAtRules: [1] },
  { extraAllowedProperties: [null] }, { maxZIndex: -1 }
];
for (const [index, options] of invalidOptions.entries()) {
  test('invalid policy options are rejected ' + index, () => {
    assert.throws(() => createCssPolicy(options), (error) => error instanceof CssCageError && error.code === 'CSSCAGE_INVALID_OPTIONS');
  });
}

test('array and scalar option objects are rejected', () => {
  assert.throws(() => createCssPolicy([]), (error) => error.code === 'CSSCAGE_INVALID_OPTIONS');
  assert.throws(() => createCssPolicy(1), (error) => error.code === 'CSSCAGE_INVALID_OPTIONS');
});

test('createCssPolicy returns a deeply useful frozen policy', () => {
  const policy = createCssPolicy({ maxBytes: 99, allowedUrlHosts: ['cdn.example.com'], extraAllowedProperties: ['x-safe'] });
  assert.equal(policy.maxBytes, 99);
  assert.equal(policy.allowedUrlHosts[0], 'cdn.example.com');
  assert.equal(policy.allowedPropertySet['x-safe'], true);
  assert.equal(Object.isFrozen(policy), true);
  assert.equal(Object.isFrozen(policy.allowedUrlHosts), true);
  assert.equal(Object.isFrozen(policy.allowedPropertySet), true);
  assert.throws(() => { policy.maxBytes = 1; }, TypeError);
  assert.throws(() => { policy.allowedUrlHosts.push('evil.example'); }, TypeError);
});

test('strict preset defaults are restrictive', () => {
  const policy = createCssPolicy();
  assert.equal(policy.preset, 'strict');
  assert.equal(policy.allowExternalUrls, false);
  assert.equal(policy.allowAnimations, false);
  assert.equal(policy.allowTransforms, false);
  assert.equal(policy.allowContent, false);
  assert.equal(policy.allowImportant, false);
  assert.equal(policy.allowFixedPosition, false);
  assert.equal(policy.maxZIndex, 0);
});

test('theme preset permits controlled visual features', () => {
  const policy = createCssPolicy({ preset: 'theme' });
  assert.equal(policy.allowAnimations, true);
  assert.equal(policy.allowTransforms, true);
  assert.equal(policy.allowContent, true);
  assert.equal(policy.allowImportant, true);
  assert.equal(policy.allowKeyframes, true);
  assert.equal(policy.maxZIndex, 100);
});

test('email preset is narrower than strict', () => {
  const policy = createCssPolicy({ preset: 'email' });
  assert.equal(policy.allowedAtRules.length, 0);
  assert.equal(policy.allowPseudoElements, false);
  assert.equal(policy.allowedPropertySet.position === true, false);
});

test('sanitize result object is frozen', () => {
  const result = sanitizeCss('.a{width:expression(1)}');
  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(result.findings), true);
  assert.equal(Object.isFrozen(result.stats), true);
  assert.equal(Object.isFrozen(result.strippedRules), true);
  assert.equal(Object.isFrozen(result.strippedDeclarations), true);
  assert.equal(Object.isFrozen(result.findings[0]), true);
});

test('audit report object is frozen', () => {
  const report = auditCss('.a{width:expression(1)}');
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.findings), true);
  assert.equal(Object.isFrozen(report.stats), true);
});

test('boolean validators agree with auditors', () => {
  assert.equal(validateCss('.a{color:red}'), true);
  assert.equal(isSafeCss('.a{color:red}'), true);
  assert.equal(validateInlineStyle('color:red'), true);
  assert.equal(isSafeInlineStyle('color:red'), true);
  assert.equal(validateCss('.a{width:expression(1)}'), false);
  assert.equal(validateInlineStyle('width:expression(1)'), false);
});

test('assertSafeCss returns a report for safe input', () => {
  assert.equal(assertSafeCss('.a{color:red}').safe, true);
  assert.equal(assertSafeInlineStyle('color:red').safe, true);
});

test('assertSafeCss throws CssCageError with findings for unsafe input', () => {
  assert.throws(() => assertSafeCss('.a{width:expression(1)}'), (error) => {
    assert.equal(error instanceof CssCageError, true);
    assert.equal(error.code, 'CSSCAGE_LEGACY_SCRIPT_EXECUTION');
    assert.ok(Array.isArray(error.findings));
    assert.ok(error.stats);
    return true;
  });
});

test('non-string input is unsafe rather than a runtime crash', () => {
  for (const value of [null, undefined, 1, {}, []]) {
    assert.equal(auditCss(value).safe, false);
    assert.equal(sanitizeCss(value).css, '');
  }
});

const parityCorpus = [
  '.a{color:red}',
  '.a{width:expression(1);color:red}',
  '@media screen{.a{background:url(#x)}}',
  '@import "https://evil.example/x";.a{color:red}',
  '[value^=a]{color:red}.safe{color:red}',
  '.a{font-family:"A B",serif;margin:calc(1px + 2px)}',
  '@keyframes x{from{opacity:0}to{opacity:1}}',
  '.a\\62 {color:red}'
];
for (const [index, input] of parityCorpus.entries()) {
  test('CJS and ESM sanitize output match ' + index, () => {
    const options = input.includes('@keyframes') ? { preset: 'theme' } : undefined;
    const esm = sanitizeCss(input, options);
    const common = cjs.sanitizeCss(input, options);
    assert.equal(common.css, esm.css);
    assert.deepEqual(common.findings, JSON.parse(JSON.stringify(esm.findings)));
    assert.deepEqual(common.stats, JSON.parse(JSON.stringify(esm.stats)));
  });
}

for (const [index, input] of parityCorpus.entries()) {
  test('CJS and ESM audit verdicts match ' + index, () => {
    assert.deepEqual(cjs.auditCss(input).safe, auditCss(input).safe);
  });
}

test('CJS default export and named exports are consistent', () => {
  assert.equal(cjs.default.sanitizeCss, cjs.sanitizeCss);
  assert.equal(cjs.default.CSSCAGE_VERSION, CSSCAGE_VERSION);
});

test('generated CJS build is current', () => {
  const result = spawnSync(process.execPath, [path.join(repoRoot, 'scripts', 'build-cjs.mjs'), '--check'], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr + result.stdout);
});

const overlayCases = [
  ['position:fixed', 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED'],
  ['position:absolute', 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED'],
  ['position:sticky', 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED'],
  ['z-index:1', 'CSSCAGE_Z_INDEX_TOO_LARGE'],
  ['z-index:999999', 'CSSCAGE_Z_INDEX_TOO_LARGE'],
  ['pointer-events:none', 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED'],
  ['clip-path:inset(0)', 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED'],
  ['opacity:0', 'CSSCAGE_INVISIBLE_TRAP_BLOCKED'],
  ['opacity:0%', 'CSSCAGE_INVISIBLE_TRAP_BLOCKED'],
  ['opacity:calc(0*1)', 'CSSCAGE_INVISIBLE_TRAP_BLOCKED'],
  ['transform:translateX(10px)', 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED'],
  ['filter:blur(2px)', 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED'],
  ['animation:fade 1s', 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED'],
  ['content:"x"', 'CSSCAGE_DANGEROUS_VALUE']
];
for (const [declaration, code] of overlayCases) {
  test('strict overlay policy blocks ' + declaration, () => {
    expectInlineUnsafe(declaration, code);
  });
}

test('strict scope closes the relative-position inset escape', () => {
  const result = expectUnsafe('.card{position:relative;left:-500000px;top:-200px;z-index:auto}', 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED', { scopeSelector: '.user-content' });
  assert.equal(result.css.includes('left:-500000px'), false);
  assert.equal(result.css.includes('top:-200px'), false);
});

test('strict positioning permits zero inset offsets', () => {
  expectInlineSafe('position:relative;left:0;top:0px;inset:auto 0');
});

test('theme preset allows common visual features', () => {
  const result = expectInlineSafe('transform:translateX(1px);filter:blur(1px);animation:fade 1s;content:"x";opacity:0', { preset: 'theme' });
  assert.ok(result.style.includes('transform'));
});

test('theme still blocks fixed positioning by default', () => {
  expectInlineUnsafe('position:fixed', 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED', { preset: 'theme' });
});

test('theme allows bounded z-index', () => {
  const result = expectInlineSafe('z-index:100', { preset: 'theme' });
  assert.ok(result.style.includes('z-index:100'));
});

test('theme blocks z-index above its cap', () => {
  expectInlineUnsafe('z-index:101', 'CSSCAGE_Z_INDEX_TOO_LARGE', { preset: 'theme' });
});

test('important is blocked by default and allowed in theme', () => {
  expectInlineUnsafe('color:red!important', 'CSSCAGE_DANGEROUS_VALUE');
  const result = expectInlineSafe('color:red!important', { preset: 'theme' });
  assert.ok(result.style.includes('!important'));
});

test('custom properties and var() are blocked by default', () => {
  expectInlineUnsafe('--x:red', 'CSSCAGE_CUSTOM_PROPERTY_BLOCKED');
  expectInlineUnsafe('color:var(--x)', 'CSSCAGE_VARIABLE_FUNCTION_BLOCKED');
});

test('custom properties and var() can be explicitly enabled', () => {
  const result = expectInlineSafe('--x:red;color:var(--x)', { allowCustomProperties: true, allowVariables: true, extraAllowedProperties: ['--x'] });
  assert.ok(result.style.includes('--x:red'));
});

const numericCases = ['width:calc(infinity * 1px)', 'width:calc(NaN * 1px)', 'width:1e999px', 'width:1000001px', 'width:-1000001px'];
for (const input of numericCases) {
  test('numeric abuse is blocked ' + input, () => {
    expectInlineUnsafe(input, 'CSSCAGE_NUMERIC_ABUSE_BLOCKED');
  });
}

test('large but bounded numeric value survives', () => {
  const result = expectInlineSafe('width:999999px');
  assert.ok(result.style.includes('999999px'));
});

const resourceCases = [
  ['input too large', 'x'.repeat(30), { maxBytes: 10 }, 'CSSCAGE_INPUT_TOO_LARGE'],
  ['too many rules', '.a{color:red}'.repeat(3), { maxRules: 2 }, 'CSSCAGE_TOO_MANY_RULES'],
  ['too many declarations', '.a{color:red;margin:0;padding:0}', { maxDeclarations: 2 }, 'CSSCAGE_TOO_MANY_DECLARATIONS']
];
for (const [name, input, options, code] of resourceCases) {
  test('resource bound enforced: ' + name, () => {
    const result = expectUnsafe(input, code, options);
    assert.equal(result.css, '');
  });
}

test('output byte bound suppresses output fail-closed', () => {
  const result = expectUnsafe('.a{color:red}', 'CSSCAGE_OUTPUT_TOO_LARGE', { maxOutputBytes: 5 });
  assert.equal(result.css, '');
});

test('finding cap adds a fail-closed sentinel', () => {
  const input = '.a{' + 'unknown-property-'.repeat(0) + 'a:1;b:2;c:3;d:4;e:5}';
  const result = sanitizeCss(input, { maxFindings: 3 });
  assert.equal(result.css, '');
  assert.ok(result.findings.some((finding) => finding.code === 'CSSCAGE_FINDING_LIMIT_EXCEEDED'));
});

const rejectedCharacters = [
  ['NUL', '.a{color:red}\u0000', 'CSSCAGE_DISALLOWED_CONTROL_CHARACTER'],
  ['C0 control', '.a{color:red}\u0007', 'CSSCAGE_DISALLOWED_CONTROL_CHARACTER'],
  ['C1 control', '.a{color:red}\u0085', 'CSSCAGE_DISALLOWED_CONTROL_CHARACTER'],
  ['bidi override', '.a{font-family:"x\u202ey"}', 'CSSCAGE_DISALLOWED_BIDI_CONTROL'],
  ['bidi isolate', '.a{font-family:"x\u2067y"}', 'CSSCAGE_DISALLOWED_BIDI_CONTROL'],
  ['unpaired high surrogate', '.a{font-family:"\ud800"}', 'CSSCAGE_UNPAIRED_SURROGATE'],
  ['unpaired low surrogate', '.a{font-family:"\udc00"}', 'CSSCAGE_UNPAIRED_SURROGATE']
];
for (const [name, input, code] of rejectedCharacters) {
  test('dangerous character rejected: ' + name, () => {
    const result = expectUnsafe(input, code);
    assert.equal(result.css, '');
  });
}

const idempotenceCorpus = [
  '.a{color:red}', '.a{margin:1px 2px 3px 4px}', '.a{font:12px/1.5 "A B",sans-serif}',
  '.a{background:url(#x) no-repeat center/cover}', '@media screen{.a{color:red}}',
  '@media screen{.a{color:red}.b{margin:0}}', '@supports (display:grid){.a{display:grid}}',
  '@layer base{.a{color:red}}', '@container sidebar (min-width: 10px){.a{color:red}}',
  '@keyframes x{from{opacity:0}to{opacity:1}}', '.a:nth-child( 2n + 1 ){color:red}',
  '[type = checkbox i]{color:red}', '.a{border-radius:1px 2px/3px 4px}',
  '.a{grid-template-columns:repeat(2,minmax(0,1fr))}', '.a{font-family:\\41 bc,"x y"}',
  '.a{box-shadow:0 1px 2px rgb(0 0 0 / 20%)}', '.a{width:calc(1px+2px)}',
  '.a{background:image-set(url(#x) 1x type("image/png"))}', '.a{filter:url(#filter)}',
  '.x,.y:hover>.z{color:red}'
];
for (const [index, input] of idempotenceCorpus.entries()) {
  test('canonical output is byte-for-byte idempotent ' + index, () => {
    const options = input.includes('@keyframes') || input.includes('@layer') || input.includes('@container') || input.includes('image-set') ? { preset: 'theme' } : undefined;
    const first = sanitizeCss(input, options);
    const second = sanitizeCss(first.css, options);
    assert.equal(second.css, first.css);
  });
}

test('scoped canonical output is byte-for-byte idempotent', () => {
  const options = { scopeSelector: '.user-content' };
  const first = sanitizeCss('.x,.y{color:red}', options);
  const second = sanitizeCss(first.css, options);
  assert.equal(second.css, first.css);
});

test('inline canonical output is byte-for-byte idempotent', () => {
  const first = sanitizeInlineStyle('margin:1px 2px;color:red;background:url(#x)');
  const second = sanitizeInlineStyle(first.style);
  assert.equal(second.style, first.style);
});

test('CLI help exits zero', () => {
  const result = runCli(['--help']);
  assert.equal(result.status, 0);
  assert.ok(result.stdout.includes('Usage:'));
});

test('CLI version exits zero', () => {
  const result = runCli(['--version']);
  assert.equal(result.status, 0);
  assert.ok(result.stdout.includes('csscage 1.0.0'));
});

test('CLI missing command exits with usage error', () => {
  const result = runCli([]);
  assert.equal(result.status, 2);
  assert.ok(result.stderr.includes('Usage:'));
});

test('CLI unknown command exits with usage error', () => {
  const result = runCli(['bogus']);
  assert.equal(result.status, 2);
  assert.ok(result.stderr.includes('unknown command'));
});

test('CLI audit safe stdin exits zero', () => {
  const result = runCli(['audit', '-'], '.a{color:red}');
  assert.equal(result.status, 0, result.stderr);
  assert.ok(result.stdout.includes('safe'));
});

test('CLI audit unsafe stdin exits one', () => {
  const result = runCli(['audit', '-'], '.a{width:expression(1)}');
  assert.equal(result.status, 1);
  assert.ok(result.stdout.includes('unsafe'));
});

test('CLI audit JSON emits machine readable findings', () => {
  const result = runCli(['audit', '-', '--json'], '.a{width:expression(1)}');
  assert.equal(result.status, 1);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.safe, false);
  assert.equal(parsed.findings[0].code, 'CSSCAGE_LEGACY_SCRIPT_EXECUTION');
});

test('CLI sanitize writes canonical CSS to stdout', () => {
  const result = runCli(['sanitize', '-'], '.a { color: red }');
  assert.equal(result.status, 0);
  assert.equal(result.stdout.trim(), '.a{color:red;}');
});

test('CLI sanitize-style writes canonical inline CSS', () => {
  const result = runCli(['sanitize-style', '-'], ' color: red; margin: 0 ');
  assert.equal(result.status, 0);
  assert.equal(result.stdout.trim(), 'color:red;margin:0;');
});

test('CLI sanitize exits one when findings exist but still emits clean output', () => {
  const result = runCli(['sanitize', '-'], '.a{width:expression(1);color:red}');
  assert.equal(result.status, 1);
  assert.equal(result.stdout.trim(), '.a{color:red;}');
});

test('CLI file input and --out work', () => {
  const dir = makeTempDir('csscage-cli-');
  try {
    const input = path.join(dir, 'input.css');
    const output = path.join(dir, 'output.css');
    fs.writeFileSync(input, '.a{color:red}', 'utf8');
    const result = runCli(['sanitize', input, '--out', output]);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(fs.readFileSync(output, 'utf8'), '.a{color:red;}');
  } finally {
    cleanupTempDir(dir);
  }
});

test('CLI scope option is applied', () => {
  const result = runCli(['sanitize', '-', '--scope', '.scope'], '.a{color:red}');
  assert.equal(result.stdout.trim(), '.scope .a{color:red;}');
});

test('CLI invalid preset exits two', () => {
  const result = runCli(['audit', '-', '--preset', 'bad'], '.a{color:red}');
  assert.equal(result.status, 2);
});

test('CLI invalid max bytes exits two', () => {
  const result = runCli(['audit', '-', '--max-bytes', 'nope'], '.a{color:red}');
  assert.equal(result.status, 2);
});

test('CLI missing file exits two', () => {
  const result = runCli(['audit', path.join('definitely', 'missing', 'file.css')]);
  assert.equal(result.status, 2);
});

test('CLI stderr neutralizes control characters', () => {
  const bad = 'bad\u0007name.css';
  const result = runCli(['audit', bad]);
  assert.equal(result.status, 2);
  assert.ok(!result.stderr.includes('\u0007'));
  assert.ok(result.stderr.includes('<U+0007>'));
});

if (process.platform !== 'win32') {
  test('CLI bin is executable on POSIX', () => {
    const mode = fs.statSync(cliPath).mode;
    assert.ok((mode & 0o111) !== 0);
  });
} else {
  test('CLI executable-mode assertion is skipped on Windows', () => {
    assert.equal(process.platform, 'win32');
  });
}

test('package metadata is correct and zero dependency', () => {
  const pkg = repoJson('package.json');
  assert.equal(pkg.name, 'csscage');
  assert.equal(pkg.version, '1.0.0');
  assert.equal(pkg.license, 'MIT');
  assert.deepEqual(pkg.dependencies, {});
  assert.deepEqual(pkg.devDependencies, {});
  assert.equal(pkg.engines.node, '>=18.0.0');
  assert.equal(pkg.bin.csscage, 'bin/csscage.mjs');
  assert.equal(pkg.exports['.'].import, './src/index.mjs');
  assert.equal(pkg.exports['.'].require, './cjs/index.cjs');
  assert.equal(pkg.exports['.'].types, './types/index.d.ts');
});

test('gitattributes enforces LF for text formats', () => {
  const text = repoText('.gitattributes');
  for (const pattern of ['.gitattributes', '.gitignore', 'LICENSE', '*.mjs', '*.cjs', '*.js', '*.ts', '*.d.ts', '*.json', '*.md', '*.yml', '*.yaml']) {
    assert.ok(text.includes(pattern), pattern);
    assert.ok(text.includes('eol=lf'));
  }
});

test('CI covers Linux and Windows across four Node versions', () => {
  const ci = repoText('.github/workflows/ci.yml');
  assert.ok(ci.includes('ubuntu-24.04'));
  assert.ok(ci.includes('windows-latest'));
  assert.ok(ci.includes('node: [18, 20, 22, 24]'));
  assert.ok(ci.includes('npm test'));
});

test('type declarations expose the public API without any', () => {
  const types = repoText('types/index.d.ts');
  assert.ok(!types.includes(': any'));
  for (const name of ['sanitizeCss', 'sanitizeInlineStyle', 'auditCss', 'auditInlineStyle', 'isSafeCss', 'createCssPolicy', 'CssCageError']) assert.ok(types.includes(name));
});

test('type declaration strict compile passes when TypeScript is available', () => {
  const tsc = spawnSync('tsc', ['--version'], { encoding: 'utf8' });
  if (tsc.status !== 0) {
    assert.ok(true, 'tsc is not installed in this environment');
    return;
  }
  const dir = makeTempDir('csscage-types-');
  try {
    fs.writeFileSync(path.join(dir, 'check.ts'), 'import csscage, { sanitizeCss, auditCss, createCssPolicy } from \'csscage\';\nconst policy = createCssPolicy({ preset: \'strict\' });\nconst result = sanitizeCss(\'.a{color:red}\');\nconst report = auditCss(\'.a{color:red}\');\nconst css: string = result.css;\nconsole.log(csscage, policy, report, css);\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'tsconfig.json'), JSON.stringify({ compilerOptions: { strict: true, noEmit: true, target: 'ES2022', module: 'NodeNext', moduleResolution: 'NodeNext', paths: { csscage: [path.join(repoRoot, 'types', 'index.d.ts')] } }, files: ['check.ts'] }), 'utf8');
    const result = spawnSync('tsc', ['-p', 'tsconfig.json'], { cwd: dir, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr + result.stdout);
  } finally {
    cleanupTempDir(dir);
  }
});

test('repository files contain no em dash or en dash characters', () => {
  const excluded = new Set(['.git']);
  const scan = (directory) => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      if (excluded.has(entry.name)) continue;
      const full = path.join(directory, entry.name);
      if (entry.isDirectory()) scan(full);
      else {
        const text = fs.readFileSync(full, 'utf8');
        assert.ok(!text.includes('\u2014') && !text.includes('\u2013'), 'dash found in ' + full);
      }
    }
  };
  scan(repoRoot);
});

test('repository files contain no local personal paths', () => {
  const marker = 'Users/' + 'aarivpatel';
  const scan = (directory) => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      if (entry.name === '.git') continue;
      const full = path.join(directory, entry.name);
      if (entry.isDirectory()) scan(full);
      else assert.ok(!fs.readFileSync(full, 'utf8').includes(marker), 'local path found in ' + full);
    }
  };
  scan(repoRoot);
});

test('packaged file list does not include tests or scratch', () => {
  const pkg = repoJson('package.json');
  assert.ok(!pkg.files.includes('tests'));
  assert.ok(!pkg.files.includes('scripts'));
  assert.ok(pkg.files.includes('src'));
  assert.ok(pkg.files.includes('cjs'));
  assert.ok(pkg.files.includes('types'));
});

test('unicode-bidi cannot receive a value through var()', () => {
  const options = { allowCustomProperties: true, allowVariables: true };
  const result = expectInlineUnsafe('--x:bidi-override;unicode-bidi:var(--x)', 'CSSCAGE_DANGEROUS_VALUE', options);
  assert.ok(!result.style.includes('unicode-bidi'));
  const fallback = expectInlineUnsafe('unicode-bidi:var(--missing,bidi-override)', 'CSSCAGE_DANGEROUS_VALUE', options);
  assert.equal(fallback.style, '');
});

test('CLI JSON escapes terminal control and bidi format characters', () => {
  const input = '.a{background:url("https://evil.example/x\u200e\u2028\u0085")}' ;
  const result = runCli(['audit', '-', '--json'], input);
  assert.equal(result.status, 1);
  assert.ok(!result.stdout.includes('\u200e'));
  assert.ok(!result.stdout.includes('\u2028'));
  assert.ok(!result.stdout.includes('\u0085'));
  assert.ok(result.stdout.includes('\\u200e'));
  assert.ok(result.stdout.includes('\\u2028'));
  assert.ok(result.stdout.includes('\\u0085'));
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.safe, false);
});

test('CLI stderr neutralizes left-to-right and right-to-left marks', () => {
  const bad = 'bad\u200ename.css';
  const result = runCli(['audit', bad]);
  assert.equal(result.status, 2);
  assert.ok(!result.stderr.includes('\u200e'));
  assert.ok(result.stderr.includes('<U+200E>'));
});

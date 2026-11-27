import test from 'node:test';
import { assert, expectInlineSafe, expectSafe, expectUnsafe, sanitizeCss, sanitizeInlineStyle } from './helpers.mjs';
import { tokenizeCss, tokenListText } from '../src/tokenizer.mjs';
import { computeBlockPairs, parseCssStylesheet, parseDeclarationList } from '../src/parser.mjs';

test('tokenizer emits a canonical token stream for a simple rule', () => {
  const result = tokenizeCss('.a{color:red}');
  assert.deepEqual(result.tokens.map((token) => token.type), ['delim', 'ident', '{', 'ident', ':', 'ident', '}']);
  assert.equal(result.errors.length, 0);
  assert.equal(result.comments.length, 0);
});

test('tokenizer indexes tokens monotonically', () => {
  const result = tokenizeCss('.a{color:red;margin:0}');
  for (const [index, token] of result.tokens.entries()) assert.equal(token.index, index);
});

const whitespaceCases = [
  [' ', 1], ['\t', 1], ['\n', 1], ['\r', 1], ['\f', 1], ['  \t\n', 1],
  ['.a { color : red }', 5], ['@media screen { }', 3]
];
for (const [input, minimum] of whitespaceCases) {
  test('whitespace is tokenized and collapsed later ' + input, () => {
    const result = tokenizeCss(input);
    assert.ok(result.tokens.filter((token) => token.type === 'whitespace').length >= minimum);
  });
}

const commentCases = [
  '/*x*/.a{color:red}',
  '.a/*x*/{color:red}',
  '.a{/*x*/color:red}',
  '.a{color:red/*x*/}',
  '@media/*x*/screen{.a{color:red}}',
  '/* one *//* two */.a{color:red}'
];
for (const input of commentCases) {
  test('comments are stripped by the tokenizer ' + input, () => {
    const result = tokenizeCss(input);
    assert.ok(result.comments.length > 0);
    assert.equal(result.tokens.some((token) => token.type === 'comment'), false);
  });
}

test('unterminated comments are structural errors', () => {
  const result = tokenizeCss('/* unfinished');
  assert.equal(result.errors.some((error) => error.code === 'unterminated-comment'), true);
});

const escapeCases = [
  ['\\65 xpression', 'expression'],
  ['\\000065xpression', 'expression'],
  ['j\\61vascript', 'javascript'],
  ['u\\72l', 'url'],
  ['\\62 ehavior', 'behavior'],
  ['\\2d moz-binding', '-moz-binding'],
  ['\\69 mport', 'import'],
  ['\\66 ont-face', 'font-face'],
  ['\\76 alue', 'value'],
  ['\\64 ata-secret', 'data-secret'],
  ['\\3c x', '<x'],
  ['\\3e x', '>x'],
  ['\\5c x', '\\x'],
  ['\\22 x', '"x'],
  ['\\27 x', "'x"],
  ['\\1f600 ', '😀'],
  ['\\0 ', '�'],
  ['\\d800 ', '�'],
  ['\\110000 ', '�'],
  ['a\\26 b', 'a&b']
];
for (const [input, expected] of escapeCases) {
  test('CSS hex escapes decode before analysis ' + input, () => {
    const result = tokenizeCss(input);
    assert.equal(result.tokens[0].value, expected);
  });
}

const numberCases = [
  ['0', 'number', 0], ['1', 'number', 1], ['-1', 'number', -1], ['+1', 'number', 1],
  ['1.5', 'number', 1.5], ['.5', 'number', 0.5], ['-.5', 'number', -0.5], ['1e2', 'number', 100],
  ['1E2', 'number', 100], ['1e-2', 'number', 0.01], ['1e+2', 'number', 100],
  ['50%', 'percentage', 50], ['-2%', 'percentage', -2], ['1px', 'dimension', 1],
  ['2em', 'dimension', 2], ['1e2px', 'dimension', 100], ['.5rem', 'dimension', 0.5],
  ['-3ms', 'dimension', -3], ['+4s', 'dimension', 4], ['10vh', 'dimension', 10]
];
for (const [input, type, value] of numberCases) {
  test('number token ' + input, () => {
    const result = tokenizeCss(input);
    assert.equal(result.tokens[0].type, type);
    assert.equal(result.tokens[0].numberValue, value);
  });
}

test('dimension units are decoded', () => {
  const result = tokenizeCss('1p\\78');
  assert.equal(result.tokens[0].type, 'dimension');
  assert.equal(result.tokens[0].unit, 'px');
});

test('string tokens decode escapes and preserve interior text', () => {
  const result = tokenizeCss('"a\\62 c"');
  assert.equal(result.tokens[0].type, 'string');
  assert.equal(result.tokens[0].value, 'abc');
});

test('single quoted strings are tokenized', () => {
  const result = tokenizeCss("'single'");
  assert.equal(result.tokens[0].value, 'single');
});

test('escaped line endings in strings are continuations', () => {
  const result = tokenizeCss('"a\\\nb"');
  assert.equal(result.tokens[0].value, 'ab');
});

test('unterminated strings are marked bad', () => {
  const result = tokenizeCss('"unfinished');
  assert.equal(result.tokens[0].type, 'bad-string');
  assert.ok(result.errors.length > 0);
});

test('newline inside a string is marked bad', () => {
  const result = tokenizeCss('"a\nb"');
  assert.equal(result.tokens[0].type, 'bad-string');
});

const urlCases = [
  ['url(#x)', 'url', '#x'],
  ['url( #x )', 'url', '#x'],
  ['url(https://example.com/x)', 'url', 'https://example.com/x'],
  ['u\\72l(#x)', 'url', '#x'],
  ['URL(#x)', 'url', '#x']
];
for (const [input, type, value] of urlCases) {
  test('unquoted URL token ' + input, () => {
    const result = tokenizeCss(input);
    assert.equal(result.tokens[0].type, type);
    assert.equal(result.tokens[0].value, value);
  });
}

test('quoted url() remains a function token', () => {
  const result = tokenizeCss('url("#x")');
  assert.deepEqual(result.tokens.map((token) => token.type), ['function', 'string', ')']);
});

test('whitespace before a quoted url() still forms a function', () => {
  const result = tokenizeCss('url(  "#x"  )');
  assert.equal(result.tokens[0].type, 'function');
});

test('bad unquoted urls are marked bad', () => {
  const result = tokenizeCss('url(foo bar)');
  assert.equal(result.tokens[0].type, 'bad-url');
  assert.ok(result.errors.length > 0);
});

test('unterminated unquoted urls are marked bad', () => {
  const result = tokenizeCss('url(foo');
  assert.equal(result.tokens[0].type, 'bad-url');
});

test('tokenListText exposes decoded lexical text', () => {
  const result = tokenizeCss('u\\72l(#x)');
  assert.equal(tokenListText(result.tokens), '#x');
});

test('tokenListText exposes escaped identifier text', () => {
  const result = tokenizeCss('\\65 xpression');
  assert.equal(tokenListText(result.tokens), 'expression');
});

const validStylesheets = [
  '.a{color:red}',
  '.a,.b{margin:0;padding:0}',
  '#id>.x+y~z{display:block}',
  'a[rel=external]{text-decoration:none}',
  '.a:nth-child(2n+1){color:red}',
  '.a::before{color:red}',
  '@media screen{.a{color:red}}',
  '@media (min-width:10px) and (max-width:20px){.a{color:red}}',
  '@supports (display:grid){.a{display:grid}}',
  '@layer base{.a{color:red}}',
  '@layer one,two;',
  '@container sidebar (min-width: 10px){.a{color:red}}',
  '@keyframes fade{from{opacity:0}to{opacity:1}}',
  '@media print{@media (orientation:landscape){.a{color:red}}}',
  '.a{width:calc(100% - 2px)}',
  '.a{font:12px/1.5 sans-serif}',
  '.a{grid-template-columns:repeat(2,minmax(0,1fr))}',
  '.a{background:linear-gradient(red,blue)}',
  '.a{box-shadow:0 1px 2px rgb(0 0 0 / 20%)}',
  '<!-- .a{color:red} -->'
];
for (const [index, input] of validStylesheets.entries()) {
  test('valid stylesheet parses and sanitizes ' + index, () => {
    const options = input.includes('@keyframes') || input.includes('@container') || input.includes('@layer') ? { preset: 'theme' } : undefined;
    const result = expectSafe(input, options);
    assert.ok(result.css.length > 0);
  });
}

test('parser produces qualified rules and declarations', () => {
  const tokenized = tokenizeCss('.a{color:red;margin:0}');
  const pairs = computeBlockPairs(tokenized.tokens, 8);
  const parsed = parseCssStylesheet(tokenized.tokens, pairs.pairs);
  assert.equal(parsed.errors.length, 0);
  assert.equal(parsed.rules.length, 1);
  assert.equal(parsed.rules[0].type, 'qualified-rule');
  assert.equal(parsed.rules[0].declarations.length, 2);
});

test('parser nests group rules without recursion in public flow', () => {
  const tokenized = tokenizeCss('@media a{@media b{.x{color:red}}}');
  const pairs = computeBlockPairs(tokenized.tokens, 8);
  const parsed = parseCssStylesheet(tokenized.tokens, pairs.pairs);
  assert.equal(parsed.rules[0].children[0].children[0].type, 'qualified-rule');
});

const declarationInputs = [
  'color:red', 'margin:0', 'padding:1px 2px', 'width:calc(100% - 1px)', 'font-family:"A B",sans-serif',
  'background:url(#x)', 'border:1px solid red', 'opacity:.5', 'z-index:2', 'display:grid',
  'color:red!important', 'color:red ! important', '--x:1px'
];
for (const input of declarationInputs) {
  test('declaration list parser accepts ' + input, () => {
    const tokenized = tokenizeCss(input);
    const parsed = parseDeclarationList(tokenized.tokens, 0, tokenized.tokens.length);
    assert.equal(parsed.errors.length, 0);
    assert.equal(parsed.declarations.length, 1);
  });
}

const malformedDeclarationInputs = [
  'color', ':red', 'color red', '1px:solid', 'color:', 'color:red;;width', '{color:red}', 'color:red}'
];
for (const input of malformedDeclarationInputs) {
  test('declaration list parser reports malformed input ' + input, () => {
    const tokenized = tokenizeCss(input);
    const parsed = parseDeclarationList(tokenized.tokens, 0, tokenized.tokens.length);
    assert.ok(parsed.errors.length > 0);
  });
}

const malformedStylesheets = [
  '.a{color:red', '.a{color:red}}', '{{{', '}}}', '@media screen{.a{color:red}', '.a{', '.a{[}',
  '.a{color:red; width:(1px}', '.a{color:red; width:[1px}', '@media screen;'
];
for (const input of malformedStylesheets) {
  test('malformed stylesheet fails closed ' + input, () => {
    const expected = input === '@media screen;' ? 'CSSCAGE_DISALLOWED_AT_RULE' : 'CSSCAGE_MALFORMED_CSS';
    const result = expectUnsafe(input, expected);
    assert.equal(result.css, '');
  });
}

test('semicolon inside an unquoted URL does not split a declaration', () => {
  const result = sanitizeCss('.a{background:url(#a;b);color:red}');
  assert.equal(result.css.includes('color:red'), true);
});

test('inline style accepts trailing semicolon', () => {
  const result = expectInlineSafe('color:red;');
  assert.equal(result.style, 'color:red;');
});

test('inline style rejects rule syntax fail-closed', () => {
  const result = sanitizeInlineStyle('.a{color:red}');
  assert.equal(result.style, '');
  assert.ok(result.findings.length > 0);
});

test('empty stylesheet is safe and stable', () => {
  const result = expectSafe('');
  assert.equal(result.css, '');
});

test('whitespace-only stylesheet is safe and canonicalizes to empty', () => {
  const result = expectSafe(' \n\t ');
  assert.equal(result.css, '');
});

test('empty inline style is safe and stable', () => {
  const result = expectInlineSafe('');
  assert.equal(result.style, '');
});

test('50k nested opening braces are handled iteratively', () => {
  const result = sanitizeCss('{'.repeat(50000));
  assert.equal(result.css, '');
  assert.ok(result.findings.length > 0);
});

test('50k nested opening parentheses are handled iteratively', () => {
  const result = sanitizeCss('('.repeat(50000));
  assert.equal(result.css, '');
  assert.ok(result.findings.length > 0);
});

test('deep balanced nesting is bounded by policy rather than stack depth', () => {
  const input = '.a{width:' + 'calc('.repeat(200) + '1px' + ')'.repeat(200) + '}';
  const result = sanitizeCss(input);
  assert.equal(result.css, '');
  assert.ok(result.findings.some((finding) => finding.code === 'CSSCAGE_NESTING_TOO_DEEP' || finding.code === 'CSSCAGE_MALFORMED_CSS'));
});

test('large flat rule list remains linear enough for bounded input', () => {
  const input = '.x{color:red}'.repeat(2000);
  const started = Date.now();
  const result = sanitizeCss(input, { maxRules: 3000, maxDeclarations: 3000 });
  assert.ok(Date.now() - started < 5000);
  assert.ok(result.css.length > 0);
});

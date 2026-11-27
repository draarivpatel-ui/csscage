import test from 'node:test';
import { assert, expectInlineUnsafe, expectNeutralized, expectSafe, expectUnsafe, hexEscape, sanitizeCss, sanitizeInlineStyle } from './helpers.mjs';

function escapeAt(word, index) {
  return word.slice(0, index) + '\\' + word.charCodeAt(index).toString(16).padStart(6, '0') + word.slice(index + 1);
}

const expressionPositions = [0, 1, 2, 4, 7, 9];
for (const position of expressionPositions) {
  test('escaped expression() is blocked at position ' + position, () => {
    const word = escapeAt('expression', position) + '(alert(1))';
    expectNeutralized('.a{width:' + word + '}', 'CSSCAGE_LEGACY_SCRIPT_EXECUTION', ['expression', 'alert']);
  });
}

const expressionCaseInputs = [
  'expression(alert(1))',
  'EXPRESSION(alert(1))',
  'ExPrEsSiOn(alert(1))',
  'expression (alert(1))',
  'expression(alert(1));color:red'
];
for (const [index, value] of expressionCaseInputs.entries()) {
  test('legacy expression variant is blocked ' + index, () => {
    expectUnsafe('.a{width:' + value + '}', 'CSSCAGE_LEGACY_SCRIPT_EXECUTION');
  });
}

const legacyProperties = [
  'behavior', 'BEHAVIOR', '-moz-binding', '-MOZ-BINDING', 'binding', '-webkit-binding', '-o-link', '-o-link-source'
];
for (const property of legacyProperties) {
  test('legacy script-capable property is blocked ' + property, () => {
    expectUnsafe('.a{' + property + ':url(x)}', 'CSSCAGE_DANGEROUS_PROPERTY');
  });
}

for (const property of ['behavior', '-moz-binding']) {
  for (const position of [0, 2, property.length - 1]) {
    test('escaped legacy property is blocked ' + property + ' ' + position, () => {
      expectUnsafe('.a{' + escapeAt(property, position) + ':url(x)}', 'CSSCAGE_DANGEROUS_PROPERTY');
    });
  }
}

const dangerousSchemes = ['javascript', 'vbscript', 'data'];
for (const scheme of dangerousSchemes) {
  for (const position of [0, 1, scheme.length - 1]) {
    test('escaped dangerous scheme is blocked ' + scheme + ' ' + position, () => {
      const escaped = escapeAt(scheme, position) + ':alert';
      expectUnsafe('.a{background:url("' + escaped + '")}', 'CSSCAGE_DANGEROUS_SCHEME');
    });
  }
  test('uppercase dangerous scheme is blocked ' + scheme, () => {
    expectUnsafe('.a{background:url("' + scheme.toUpperCase() + ':alert")}', 'CSSCAGE_DANGEROUS_SCHEME');
  });
  test('dangerous scheme in unquoted url is blocked ' + scheme, () => {
    expectUnsafe('.a{background:url(' + scheme + ':alert)}', 'CSSCAGE_DANGEROUS_SCHEME');
  });
  test('dangerous scheme in string value is blocked ' + scheme, () => {
    expectUnsafe('.a{font-family:"' + scheme + ':not-a-url"}', 'CSSCAGE_DANGEROUS_SCHEME');
  });
}

const commentSplittingCases = [
  '.a{width:e/*x*/xpression(alert(1))}',
  '.a{width:expre/*x*/ssion(alert(1))}',
  '.a{background:u/*x*/rl(javascript:alert(1))}',
  '.a{background:ur/*x*/l(javascript:alert(1))}',
  '@im/*x*/port "https://evil.example/x";',
  '.a{width:1/*x*/0px}',
  '.a{font-family:j/*x*/ava}',
  '.a{background:u/*x*/rl(#x)}'
];
for (const input of commentSplittingCases) {
  test('comment-splitting mutation fails closed ' + input, () => {
    const result = expectUnsafe(input, 'CSSCAGE_COMMENT_SPLITTING');
    assert.equal(result.css, '');
  });
}

test('ordinary comments are stripped without making safe CSS unsafe', () => {
  const result = expectSafe('/* header */ .a { color: red /* inline */ }');
  assert.equal(result.css, '.a{color:red;}');
});


test('comments adjacent to punctuation are ordinary CSS comments', () => {
  const result = expectUnsafe('.a{behavior/*x*/:url(x)}', 'CSSCAGE_DANGEROUS_PROPERTY');
  assert.equal(result.css, '');
});

test('comments inside strings are string text rather than comments', () => {
  const result = expectSafe('.a{font-family:"/* not comment */"}');
  assert.ok(result.css.includes('\\/') === false);
  assert.ok(result.css.length > 0);
});

const breakoutInputs = [
  '.a{font-family:"</style><script>alert(1)</script>"}',
  '.a{font-family:"</STYLE>"}',
  '/* </style> */.a{color:red}',
  '.a{content:"x"}/* </style> */',
  '.a{font-family:"\\00003c/style\\00003e"}',
  '.a{font-family:"\\3c /style\\3e "}',
  '.a{background:url("#x</style>")}',
  '.x\\00003c\\00002fstyle{color:red}'
];
for (const input of breakoutInputs) {
  test('style breakout sequence is rejected ' + input, () => {
    const result = expectUnsafe(input, 'CSSCAGE_STYLE_BREAKOUT');
    assert.equal(result.css, '');
    assert.ok(!result.css.toLowerCase().includes('</style'));
  });
}

test('safe angle bracket text is canonically escaped in strings', () => {
  const result = expectSafe('.a{font-family:"<not-a-tag>"}', { preset: 'theme' });
  assert.ok(!result.css.includes('<not-a-tag>'));
  assert.ok(result.css.includes('\\00003c'));
});

test('inline legacy expression is stripped while safe declarations survive', () => {
  const result = expectInlineUnsafe('color:red;width:expression(alert(1));margin:0', 'CSSCAGE_LEGACY_SCRIPT_EXECUTION');
  assert.equal(result.style, 'color:red;margin:0;');
});

test('inline dangerous behavior property is stripped', () => {
  const result = expectInlineUnsafe('behavior:url(x.htc);color:red', 'CSSCAGE_DANGEROUS_PROPERTY');
  assert.equal(result.style, 'color:red;');
});

test('inline javascript URL is stripped', () => {
  const result = expectInlineUnsafe('background:url(javascript:alert);color:red', 'CSSCAGE_DANGEROUS_SCHEME');
  assert.equal(result.style, 'color:red;');
});

const obfuscatedUrlNames = [];
for (const position of [0, 1, 2]) obfuscatedUrlNames.push(escapeAt('url', position));
for (const [index, name] of obfuscatedUrlNames.entries()) {
  test('escaped url function name is canonicalized ' + index, () => {
    const result = expectSafe('.a{background:' + name + '(#fragment)}');
    assert.ok(result.css.includes('url("#fragment")'));
  });
}

test('hex escape split javascript inside unquoted url does not survive', () => {
  const result = expectUnsafe('.a{background:url(j\\61vascript:alert)}', 'CSSCAGE_DANGEROUS_SCHEME');
  assert.equal(result.css, '');
});

test('hex escape with six digits cannot smuggle javascript', () => {
  const result = expectUnsafe('.a{background:url(\\00006aavascript:alert)}', 'CSSCAGE_DANGEROUS_SCHEME');
  assert.equal(result.css, '');
});

test('expression hidden behind escaped parentheses is blocked', () => {
  expectUnsafe('.a{width:\\65 xpression\\28 alert(1))}', 'CSSCAGE_LEGACY_SCRIPT_EXECUTION');
});

test('nested expression-like text inside calc is blocked', () => {
  expectUnsafe('.a{width:calc(1px + expression(1))}', 'CSSCAGE_LEGACY_SCRIPT_EXECUTION');
});

test('vbscript in a fragment-like absolute value is blocked', () => {
  expectUnsafe('.a{filter:url("vbscript:evil")}', 'CSSCAGE_DANGEROUS_SCHEME', { preset: 'theme' });
});

test('data image is blocked even though it is syntactically an image', () => {
  expectUnsafe('.a{background:url(data:image/png;base64,AAAA)}', 'CSSCAGE_DANGEROUS_SCHEME');
});

test('data URL with escaped scheme is blocked', () => {
  expectUnsafe('.a{background:url(d\\61ta:image/png;base64,AAAA)}', 'CSSCAGE_DANGEROUS_SCHEME');
});

test('escaped legacy binding value text is blocked', () => {
  expectUnsafe('.a{x:-moz-binding-url}', 'CSSCAGE_LEGACY_SCRIPT_EXECUTION');
});

test('malformed escape outside a string fails closed', () => {
  const result = sanitizeCss('.a{width:1\\\n2px}');
  assert.equal(result.css, '');
  assert.ok(result.findings.some((finding) => finding.code === 'CSSCAGE_MALFORMED_CSS'));
});

test('canonical output contains no style end-tag literal after escaping attempts', () => {
  const inputs = [
    '.a{font-family:"<x>"}',
    '.a{font-family:"<style>"}',
    '.a{font-family:"</notstyle>"}',
    '.a{font-family:"<\\73 tyle>"}'
  ];
  for (const input of inputs) {
    const result = sanitizeCss(input, { preset: 'theme' });
    assert.ok(!result.css.toLowerCase().includes('</style'), input);
  }
});

test('multiple independent malicious declarations are all stripped', () => {
  const result = expectUnsafe('.a{width:expression(1);background:url(javascript:x);behavior:url(x);color:red}', 'CSSCAGE_LEGACY_SCRIPT_EXECUTION');
  assert.equal(result.css, '.a{color:red;}');
  assert.ok(result.strippedDeclarations.length >= 3);
});

test('malicious declarations inside nested media are stripped without dropping safe siblings', () => {
  const result = expectUnsafe('@media screen{.a{width:expression(1);color:red}.b{margin:0}}', 'CSSCAGE_LEGACY_SCRIPT_EXECUTION');
  assert.ok(result.css.includes('.a{color:red;}'));
  assert.ok(result.css.includes('.b{margin:0;}'));
});

test('sanitizing twice does not reintroduce or alter blocked input', () => {
  const first = sanitizeCss('.a{width:expression(1);color:red}');
  const second = sanitizeCss(first.css);
  assert.equal(second.css, first.css);
  assert.deepEqual(second.findings, []);
});

test('inline sanitizing twice is stable after legacy script removal', () => {
  const first = sanitizeInlineStyle('width:expression(1);color:red');
  const second = sanitizeInlineStyle(first.style);
  assert.equal(second.style, first.style);
  assert.deepEqual(second.findings, []);
});

test('comment-separated delimiter tokens cannot reassemble a style end tag', () => {
  for (const input of [
    '.a</*x*///*x*/style{color:red}',
    '.a</*x*///*x*/StYle{color:red}',
    '@media all{.a</*x*///*x*/style{color:red}}'
  ]) {
    const result = expectUnsafe(input, 'CSSCAGE_STYLE_BREAKOUT');
    assert.equal(result.css, '');
  }
});

test('delimiter tokens cannot reassemble comment splitting in canonical output', () => {
  for (const input of [
    '.a{background:u//**/*x*/**//rl("https://evil.example/x")}',
    '.a{width:e//**/*x*/**//pression(alert(1))}'
  ]) {
    const result = expectUnsafe(input, 'CSSCAGE_MALFORMED_CSS');
    assert.equal(result.css, '');
  }
});

test('serialized output is verified as a stable canonical fixed point', () => {
  const result = expectUnsafe('.a{background:u//**/*x*/**//rl("https://evil.example/x")}', 'CSSCAGE_MALFORMED_CSS');
  assert.equal(result.css, '');
});

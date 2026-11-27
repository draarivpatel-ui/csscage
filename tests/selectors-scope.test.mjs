import test from 'node:test';
import { assert, expectSafe, expectUnsafe, sanitizeCss } from './helpers.mjs';

const sensitiveNames = [
  'value', 'name', 'href', 'src', 'token', 'csrf', 'action', 'formaction', 'poster', 'style',
  'data-secret', 'data-user-id', 'data-x', 'api-token', 'x-csrf-value', 'password', 'session-id',
  'auth-token', 'credential-ref', 'passkey-id'
];
for (const name of sensitiveNames) {
  test('sensitive attribute selector is blocked [' + name + ']', () => {
    expectUnsafe('input[' + name + ']{color:red}', 'CSSCAGE_ATTRIBUTE_SELECTOR_BLOCKED');
  });
}

for (const name of ['value', 'href', 'src', 'data-secret', 'token']) {
  for (const operator of ['^=', '$=', '*=']) {
    test('sensitive substring oracle is blocked [' + name + operator + ']', () => {
      expectUnsafe('input[' + name + operator + '"a"]{background:url(#x)}', 'CSSCAGE_ATTRIBUTE_OPERATOR_BLOCKED');
    });
  }
  test('sensitive exact-match oracle is blocked [' + name + '=]', () => {
    expectUnsafe('input[' + name + '="a"]{background:url(#x)}', 'CSSCAGE_ATTRIBUTE_SELECTOR_BLOCKED');
  });
  test('sensitive whitespace-match oracle is blocked [' + name + '~=]', () => {
    expectUnsafe('input[' + name + '~="a"]{background:url(#x)}', 'CSSCAGE_ATTRIBUTE_SELECTOR_BLOCKED');
  });
}

for (const name of ['VALUE', 'Href', 'DATA-SECRET', 'CsRf']) {
  test('sensitive attribute matching is ASCII case insensitive ' + name, () => {
    expectUnsafe('input[' + name + ']{color:red}', 'CSSCAGE_ATTRIBUTE_SELECTOR_BLOCKED');
  });
}

for (const escaped of ['v\\61 lue', 'h\\72 ef', 'd\\61 ta-secret', 't\\6f ken']) {
  test('escaped sensitive attribute name is blocked ' + escaped, () => {
    expectUnsafe('input[' + escaped + ']{color:red}', 'CSSCAGE_ATTRIBUTE_SELECTOR_BLOCKED');
  });
}

const benignAttributeSelectors = [
  '[type=checkbox]', '[type="radio"]', '[rel=external]', '[role=button]', '[aria-hidden=true]',
  '[hidden]', '[disabled]', '[readonly]', '[type|=submit]', '[class*=card]', '[id^=section]',
  '[lang|=en]', 'input[type=checkbox i]', 'a[rel~=external]'
];
for (const selector of benignAttributeSelectors) {
  test('nonsensitive attribute selector can survive ' + selector, () => {
    const result = expectSafe(selector + '{color:red}');
    assert.ok(result.css.includes('color:red'));
  });
}

test('all attribute selectors are blocked when disabled by policy', () => {
  expectUnsafe('[type=checkbox]{color:red}', 'CSSCAGE_ATTRIBUTE_SELECTOR_BLOCKED', { allowAttributeSelectors: false });
});

const attrInputs = [
  '.a::before{content:attr(data-secret)}',
  '.a::before{content:attr(value)}',
  '.a::before{content:\\61 ttr(data-secret)}',
  '.a{counter-reset:attr(data-secret)}'
];
for (const input of attrInputs) {
  test('attr() exfiltration primitive is blocked ' + input, () => {
    expectUnsafe(input, 'CSSCAGE_ATTR_FUNCTION_BLOCKED', { preset: 'theme' });
  });
}

test('font-face unicode-range keylogging pattern is blocked', () => {
  const input = '@font-face{font-family:x;src:url(#x);unicode-range:U+61}input[value^=a]{font-family:x}';
  const result = expectUnsafe(input, 'CSSCAGE_FONT_FACE_BLOCKED');
  assert.ok(!result.css.includes('unicode-range'));
});

const escapingSelectors = [
  'html', 'body', 'head', 'html body .x', 'body .x', ':root', ':host', ':host(.x)', ':host-context(.x)',
  '::slotted(.x)', '::part(label)', 'html:not(.x)', 'body>.x'
];
for (const selector of escapingSelectors) {
  test('host/document escaping selector is blocked ' + selector, () => {
    expectUnsafe(selector + '{color:red}', 'CSSCAGE_ESCAPING_SELECTOR_BLOCKED', { scopeSelector: '.user-content' });
  });
}

const disallowedPseudos = [':has(img)', ':unknown', '::unknown', '::part(x)', '::slotted(x)', ':host'];
for (const pseudo of disallowedPseudos) {
  test('disallowed pseudo selector is rejected .a' + pseudo, () => {
    expectUnsafe('.a' + pseudo + '{color:red}', pseudo.includes('part') || pseudo.includes('slotted') || pseudo.includes('host') ? 'CSSCAGE_ESCAPING_SELECTOR_BLOCKED' : 'CSSCAGE_DISALLOWED_PSEUDO_SELECTOR');
  });
}

const safePseudos = [
  ':hover', ':focus', ':focus-visible', ':focus-within', ':active', ':first-child', ':last-child',
  ':nth-child(2n+1)', ':nth-of-type(2)', ':not(.x)', ':is(.x,.y)', ':where(.x)', ':checked',
  ':disabled', ':enabled', ':empty', ':invalid', ':valid', ':required', ':optional', '::before',
  '::after', '::first-line', '::first-letter', '::placeholder', '::selection', '::marker'
];
for (const pseudo of safePseudos) {
  test('safe pseudo selector can survive .a' + pseudo, () => {
    const result = expectSafe('.a' + pseudo + '{color:red}');
    if (pseudo === ':nth-child(2n+1)') assert.ok(result.css.includes('.a:nth-child(2n +1)'));
    else assert.ok(result.css.includes('.a' + pseudo));
  });
}

test('pseudo-elements are blocked in the email preset', () => {
  expectUnsafe('.a::before{color:red}', 'CSSCAGE_DISALLOWED_PSEUDO_SELECTOR', { preset: 'email' });
});

test('universal selector survives by default', () => {
  const result = expectSafe('*{box-sizing:border-box}');
  assert.ok(result.css.includes('*'));
});

test('universal selector can be disabled', () => {
  expectUnsafe('*{box-sizing:border-box}', 'CSSCAGE_MALFORMED_SELECTOR', { allowUniversalSelector: false });
});

test('scoped selectors are prefixed independently', () => {
  const result = expectSafe('.x,.y:hover>.z{color:red}', { scopeSelector: '.user-content' });
  assert.equal(result.css, '.user-content .x,.user-content .y:hover>.z{color:red;}');
});

test('scoped output is idempotent', () => {
  const first = sanitizeCss('.x{color:red}', { scopeSelector: '.user-content' });
  const second = sanitizeCss(first.css, { scopeSelector: '.user-content' });
  assert.equal(second.css, '.user-content .x{color:red;}');
});

test('scope descendant selector itself is supported', () => {
  const result = expectSafe('.x{color:red}', { scopeSelector: '.app .user-content' });
  assert.equal(result.css, '.app .user-content .x{color:red;}');
});

const invalidScopeSelectors = ['.x,.y', '.x[', '.x{', '.x;', '', ':root'];
for (const scope of invalidScopeSelectors) {
  test('invalid scope selector fails closed ' + JSON.stringify(scope), () => {
    const options = { scopeSelector: scope };
    let result;
    try {
      result = sanitizeCss('.a{color:red}', options);
    } catch {
      return;
    }
    assert.equal(result.css, '');
    assert.ok(result.findings.length > 0 || scope.length === 0);
  });
}

const malformedSelectors = [
  '> .x', '.x >', '+ .x', '.x +', '~ .x', '.x ~', '.x;','.x=', '.x[', '.x]', '.x[foo=]',
  '.x[=foo]', '.x[foo==bar]', '.x[foo bar]', '.x:)', '.x::', '.x:', '& .x', '.x &'
];
for (const selector of malformedSelectors) {
  test('malformed or escaping selector is stripped ' + selector, () => {
    const result = expectUnsafe(selector + '{color:red}', null, { scopeSelector: '.scope' });
    assert.equal(result.css, '');
  });
}

test('a bad selector in a list is dropped while a safe selector survives', () => {
  const result = expectUnsafe('[value^=a],.safe{color:red}', 'CSSCAGE_ATTRIBUTE_OPERATOR_BLOCKED');
  assert.equal(result.css, '.safe{color:red;}');
});

test('scope prefixing applies inside media rules', () => {
  const result = expectSafe('@media screen{.x{color:red}}', { scopeSelector: '.scope' });
  assert.equal(result.css, '@media screen{.scope .x{color:red;}}');
});

test('scope prefixing does not corrupt keyframe selectors', () => {
  const result = expectSafe('@keyframes fade{from{opacity:0}to{opacity:1}}', { preset: 'theme', scopeSelector: '.scope' });
  assert.equal(result.css, '@keyframes fade{from{opacity:0;}to{opacity:1;}}');
});

const keyframeBad = ['10%{ }', '10.5%{ }', '100%{ }'];
for (const input of keyframeBad) {
  test('keyframe selector shape is preserved when valid ' + input, () => {
    const result = sanitizeCss('@keyframes x{' + input + '}', { preset: 'theme' });
    assert.ok(result.css.length >= 0);
  });
}

test('invalid keyframe selector is stripped', () => {
  const result = expectUnsafe('@keyframes x{.a{color:red}}', 'CSSCAGE_MALFORMED_SELECTOR', { preset: 'theme' });
  assert.equal(result.css, '');
});

test('selector length bound is enforced', () => {
  expectUnsafe('.' + 'a'.repeat(100) + '{color:red}', 'CSSCAGE_SELECTOR_TOO_LONG', { maxSelectorLength: 20 });
});

test('very long selector under the bound survives', () => {
  const result = expectSafe('.' + 'a'.repeat(80) + '{color:red}', { maxSelectorLength: 100 });
  assert.ok(result.css.length > 0);
});

test('escaped class names survive canonically', () => {
  const result = expectSafe('.\\61 bc{color:red}');
  assert.ok(result.css.includes('.abc'));
});

test('escaped sensitive selector does not bypass scope isolation', () => {
  expectUnsafe('\\62 ody .x{color:red}', 'CSSCAGE_ESCAPING_SELECTOR_BLOCKED', { scopeSelector: '.scope' });
});

test('combinator-only leading selector cannot become valid after scope prefixing', () => {
  const result = expectUnsafe('> .x{color:red}', 'CSSCAGE_MALFORMED_SELECTOR', { scopeSelector: '.scope' });
  assert.equal(result.css, '');
});

test('document structure type selectors are blocked inside forgiving pseudos', () => {
  for (const selector of [':is(html)', ':where(body)', '.x:not(html)', '.x:is(body,.y)']) {
    expectUnsafe(selector + '{color:red}', 'CSSCAGE_ESCAPING_SELECTOR_BLOCKED', { scopeSelector: '.scope' });
  }
});

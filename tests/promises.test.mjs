import { test } from 'node:test';
import assert from 'node:assert/strict';
import { auditCss, sanitizeCss } from '../src/index.mjs';

const THEME = { preset: 'theme' };

function codes(result) {
  return result.findings.map((finding) => finding.code.slice('CSSCAGE_'.length));
}

function kept(input, output, options) {
  const result = sanitizeCss(input, options);
  assert.deepEqual(codes(result), []);
  assert.equal(result.css, output);
}

function refused(input, code, options) {
  const result = sanitizeCss(input, options);
  assert.ok(codes(result).includes(code), JSON.stringify(input) + ' gave ' + codes(result).join(' '));
  assert.equal(result.css, '');
}

test('a compound selector with an id keeps its meaning', () => {
  kept('div#main,.a#b.c,*#d,div #e{color:red}', 'div#main,.a#b.c,*#d,div #e{color:red;}');
  kept('.a{color:red}', 'div#x .a{color:red;}', { scopeSelector: 'div#x' });
});

test('hexadecimal colors are written as they were given', () => {
  kept('a{color:#123;background:#1A2B3C}', 'a{color:#123;background:#1A2B3C;}');
  kept('#\\31 a{color:red}', '#\\000031a{color:red;}');
});

test('classes and ids named like document elements are kept', () => {
  kept('.card .body,.head,.html,#body{color:red}', '.card .body,.head,.html,#body{color:red;}');
  for (const selector of ['body', '.a body', ':is(body)', '*|body', 'b\\6f dy.x']) refused(selector + '{color:red}', 'ESCAPING_SELECTOR_BLOCKED');
});

test('legacy single colon pseudo elements follow the pseudo element policy', () => {
  kept('a:before,a:AFTER,p:first-line,p:first-letter{color:red}', 'a:before,a:AFTER,p:first-line,p:first-letter{color:red;}');
  refused('a:before{color:red}', 'DISALLOWED_PSEUDO_SELECTOR', { preset: 'email' });
  refused('a:selection{color:red}', 'DISALLOWED_PSEUDO_SELECTOR');
});

test('a byte order mark never hides or changes the first selector', () => {
  kept('\ufeff.a{color:red}', '.a{color:red;}');
  refused('\ufeffbody{color:red}', 'ESCAPING_SELECTOR_BLOCKED');
  assert.equal(sanitizeCss('\\feff body{color:red}').css.includes('\ufeff'), false);
  assert.equal(sanitizeCss('a{font-family:"\ufeffx"}').css.includes('\ufeff'), false);
});

test('scoped selectors cannot reach siblings of the scope element', () => {
  const options = { scopeSelector: '.u' };
  for (const [selector, output] of [['.u~.x', '.u .u~.x'], ['.u + .x', '.u .u + .x'], ['.u ~ .x', '.u .u ~ .x']]) {
    kept(selector + '{color:red}', output + '{color:red;}', options);
    kept(output + '{color:red;}', output + '{color:red;}', options);
  }
  kept('.u>.x,.u .x,.u .a ~ .x{color:red}', '.u>.x,.u .x,.u .a ~ .x{color:red;}', options);
});

test('only known in-flow position values pass', () => {
  for (const value of ['env(x,fixed)', 'if(else:fixed)', '-webkit-sticky', 'sticky', 'absolute', 'fixed', 'relative fixed']) {
    refused('a{position:' + value + '}', 'OVERLAY_PROPERTY_BLOCKED');
  }
  refused('a{position:env(x,fixed)}', 'OVERLAY_PROPERTY_BLOCKED', THEME);
  for (const value of ['static', 'relative', 'inherit', 'initial', 'unset', 'revert', 'revert-layer']) kept('a{position:' + value + '}', 'a{position:' + value + ';}');
  for (const value of ['absolute', 'sticky', '-webkit-sticky']) kept('a{position:' + value + '}', 'a{position:' + value + ';}', THEME);
  kept('a{position:fixed}', 'a{position:fixed;}', { ...THEME, allowFixedPosition: true });
});

test('z-index and opacity limits hold for every value form', () => {
  for (const value of ['max(0,99999)', 'env(x,0)', '0 99999', 'abs(0)']) {
    refused('a{z-index:' + value + '}', 'Z_INDEX_TOO_LARGE');
    refused('a{z-index:' + value + '}', 'Z_INDEX_TOO_LARGE', THEME);
  }
  for (const value of ['0', '0%', '-1', '-5%', 'env(x,0)', 'abs(0)', 'pow(0,1)']) refused('a{opacity:' + value + '}', 'INVISIBLE_TRAP_BLOCKED');
  kept('a{opacity:.5;z-index:0}b{opacity:inherit;z-index:auto}', 'a{opacity:.5;z-index:0;}b{opacity:inherit;z-index:auto;}');
});

test('bidirectional override values are refused inside functions too', () => {
  refused('a{unicode-bidi:env(x,bidi-override)}', 'DANGEROUS_VALUE');
  kept('a{unicode-bidi:isolate}', 'a{unicode-bidi:isolate;}');
});

test('strings nested in an image set are checked as URLs', () => {
  for (const value of ['env(x,"https://evil.example/x") 1x', 'if(else:"https://evil.example/x") 1x', '(env(x,("https://evil.example/x"))) 1x']) {
    refused('a{background-image:image-set(' + value + ')}', 'EXTERNAL_URL_BLOCKED');
    refused('a{background-image:-webkit-image-set(' + value + ')}', 'EXTERNAL_URL_BLOCKED', THEME);
  }
  refused('a{background-image:image-set(env(x,var(--u)) 1x)}', 'VARIABLE_FUNCTION_BLOCKED', { allowVariables: true });
  kept('a{background-image:image-set(url(#a) type("image/png"),linear-gradient(red,blue) 2x)}', 'a{background-image:image-set(url("#a") type("image/png"),linear-gradient(red,blue) 2x);}');
});

test('special purpose addresses stay blocked when allowlisted', () => {
  for (const host of ['192.88.99.1', '[3fff::1]', '[2001:20::1]', '[100::1]', '[fec0::1]', '[::ffff:0:7f00:1]']) {
    const options = { allowExternalUrls: true, allowedUrlHosts: [host.replace(/^\[|\]$/g, '')] };
    refused('a{background:url("https://' + host + '/x")}', 'PRIVATE_URL_BLOCKED', options);
  }
  const options = { allowExternalUrls: true, allowedUrlHosts: ['2606:4700::1111', '8.8.8.8'] };
  kept('a{background:url("https://[2606:4700::1111]/x"),url("https://8.8.8.8/x")}', 'a{background:url("https://[2606:4700::1111]/x"),url("https://8.8.8.8/x");}', options);
});

test('legacy filter image loads are refused', () => {
  refused('a{filter:progid:DXImageTransform.Microsoft.AlphaImageLoader(src="http://e.example/x")}', 'LEGACY_SCRIPT_EXECUTION', THEME);
});

for (const name of ['content', 'nonce', 'srcset', 'srcdoc', 'data', 'ping']) {
  test('attribute selectors on ' + name + ' are refused', () => {
    refused('*[' + name + ']{color:red}', 'ATTRIBUTE_SELECTOR_BLOCKED');
    refused('*[' + name + '^="a"]{color:red}', 'ATTRIBUTE_OPERATOR_BLOCKED');
  });
}

test('very many errors or selectors do not throw or hang', () => {
  const errors = auditCss('a{' + '1;'.repeat(400000) + '}');
  assert.equal(errors.safe, false);
  const started = Date.now();
  sanitizeCss('.aa,'.repeat(60000) + '.b{' + 'top:0;'.repeat(4900) + '}');
  assert.ok(Date.now() - started < 5000);
});

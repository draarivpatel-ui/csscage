import test from 'node:test';
import { assert, expectNeutralized, expectSafe, expectUnsafe, sanitizeCss } from './helpers.mjs';

const theme = { preset: 'theme' };
const allowCdn = { preset: 'theme', allowExternalUrls: true, allowedUrlHosts: ['cdn.example.com'] };

const urlBearingProperties = [
  'background', 'background-image', 'list-style-image', 'border-image-source', 'mask-image',
  'cursor', 'filter', 'content', 'shape-outside', 'offset-path', 'marker-start'
];
for (const property of urlBearingProperties) {
  test('external url() is blocked by default in ' + property, () => {
    expectUnsafe('.a{' + property + ':url("https://evil.example/pixel")}', 'CSSCAGE_EXTERNAL_URL_BLOCKED');
  });
  test('local fragment url() can survive in ' + property, () => {
    const result = expectSafe('.a{' + property + ':url("#local")}', theme);
    assert.ok(result.css.includes('url("#local")'));
  });
}

const externalUrlForms = [
  'url(https://evil.example/x)',
  'url("https://evil.example/x")',
  'url(\'https://evil.example/x\')',
  'URL(https://evil.example/x)',
  'u\\72l(https://evil.example/x)',
  'url( https://evil.example/x )',
  'url(https://evil.example/x#frag)',
  'url(https://evil.example/x?q=1&v=2)',
  'url(https://evil.example/%2e%2e/)',
  'url(https://evil.example:443/x)'
];
for (const form of externalUrlForms) {
  test('external URL form is blocked ' + form, () => {
    expectUnsafe('.a{background:' + form + '}', 'CSSCAGE_EXTERNAL_URL_BLOCKED');
  });
}

const nonHttpsSchemes = ['http', 'ftp', 'file', 'blob', 'filesystem', 'about', 'chrome', 'ws', 'wss', 'gopher', 'ssh', 'telnet'];
for (const scheme of nonHttpsSchemes) {
  test('non-HTTPS scheme is blocked ' + scheme, () => {
    expectUnsafe('.a{background:url("' + scheme + ':example")}', scheme === 'http' ? 'CSSCAGE_EXTERNAL_URL_BLOCKED' : 'CSSCAGE_DANGEROUS_SCHEME');
  });
}

const relativeUrls = [
  '/absolute-path.png', 'image.png', '../up.png', './here.png', '//cdn.example.com/x.png',
  '?query.png', 'a/b.png', 'HTTPS', 'https', '///triple.example/x'
];
for (const value of relativeUrls) {
  test('relative or malformed external reference is blocked ' + value, () => {
    expectUnsafe('.a{background:url("' + value + '")}', 'CSSCAGE_EXTERNAL_URL_BLOCKED');
  });
}

test('allowlisted HTTPS CDN URL is permitted when explicitly enabled', () => {
  const result = expectSafe('.a{background:url("https://cdn.example.com/image.png")}', allowCdn);
  assert.ok(result.css.includes('https://cdn.example.com/image.png'));
});

test('allowlisted host with uppercase input host is normalized and permitted', () => {
  const result = expectSafe('.a{background:url("https://CDN.EXAMPLE.COM/image.png")}', allowCdn);
  assert.ok(result.css.includes('https://cdn.example.com/image.png'));
});

test('allowlisted host with a trailing dot is treated as the same host', () => {
  const result = expectSafe('.a{background:url("https://cdn.example.com./image.png")}', allowCdn);
  assert.ok(result.css.length > 0);
});

const hostLookalikes = [
  'evilcdn.example.com', 'cdn.example.com.evil.test', 'sub.cdn.example.com', 'cdn.example.com:8080',
  'user@cdn.example.com', 'cdn.example.com@evil.test'
];
for (const hostish of hostLookalikes) {
  test('host lookalike or credential form is blocked ' + hostish, () => {
    const expected = hostish.includes('@') || hostish.includes(':') ? 'CSSCAGE_MALFORMED_URL' : 'CSSCAGE_URL_HOST_NOT_ALLOWED';
    expectUnsafe('.a{background:url("https://' + hostish + '/x")}', expected, allowCdn);
  });
}

const privateIpv4 = [
  '0.0.0.0', '0.1.2.3', '10.0.0.1', '10.255.255.255', '100.64.0.1', '127.0.0.1', '127.1',
  '169.254.169.254', '169.254.0.1', '172.16.0.1', '172.31.255.255', '192.0.0.1', '192.0.2.1',
  '192.168.0.1', '192.168.255.255', '198.18.0.1', '198.51.100.1', '203.0.113.1', '224.0.0.1', '255.255.255.255'
];
for (const host of privateIpv4) {
  test('private or non-global IPv4 is blocked even when allowlisted ' + host, () => {
    const options = { preset: 'theme', allowExternalUrls: true, allowedUrlHosts: [host] };
    expectUnsafe('.a{background:url("https://' + host + '/x")}', 'CSSCAGE_PRIVATE_URL_BLOCKED', options);
  });
}

const numericIpv4Forms = [
  ['127.1', '127.0.0.1'],
  ['0x7f.1', '127.0.0.1'],
  ['2130706433', '127.0.0.1'],
  ['0177.0.0.1', '127.0.0.1'],
  ['0x7f000001', '127.0.0.1']
];
for (const [inputHost, canonical] of numericIpv4Forms) {
  test('numeric IPv4 mutation is normalized and blocked ' + inputHost, () => {
    const options = { preset: 'theme', allowExternalUrls: true, allowedUrlHosts: [canonical] };
    expectUnsafe('.a{background:url("https://' + inputHost + '/x")}', 'CSSCAGE_PRIVATE_URL_BLOCKED', options);
  });
}

const privateIpv6 = [
  ['::1', 'loopback'],
  ['::', 'unspecified'],
  ['fc00::1', 'unique local'],
  ['fd00::1', 'unique local'],
  ['fe80::1', 'link local'],
  ['ff02::1', 'multicast'],
  ['2001:db8::1', 'documentation'],
  ['::ffff:127.0.0.1', 'mapped loopback'],
  ['::ffff:169.254.169.254', 'mapped metadata']
];
for (const [host, label] of privateIpv6) {
  test('private or non-global IPv6 is blocked ' + label, () => {
    const options = { preset: 'theme', allowExternalUrls: true, allowedUrlHosts: [host] };
    expectUnsafe('.a{background:url("https://[' + host + ']/x")}', 'CSSCAGE_PRIVATE_URL_BLOCKED', options);
  });
}

test('public IPv6 can be allowlisted', () => {
  const options = { preset: 'theme', allowExternalUrls: true, allowedUrlHosts: ['2001:4860:4860::8888'] };
  const result = expectSafe('.a{background:url("https://[2001:4860:4860::8888]/x")}', options);
  assert.ok(result.css.includes('2001:4860:4860::8888'));
});

test('localhost is blocked even when allowlisted', () => {
  const options = { preset: 'theme', allowExternalUrls: true, allowedUrlHosts: ['localhost'] };
  expectUnsafe('.a{background:url("https://localhost/x")}', 'CSSCAGE_PRIVATE_URL_BLOCKED', options);
});

test('subdomain of localhost is blocked even when allowlisted', () => {
  const options = { preset: 'theme', allowExternalUrls: true, allowedUrlHosts: ['a.localhost'] };
  expectUnsafe('.a{background:url("https://a.localhost/x")}', 'CSSCAGE_PRIVATE_URL_BLOCKED', options);
});

test('cloud metadata endpoint is blocked even when external URLs are enabled', () => {
  const options = { preset: 'theme', allowExternalUrls: true, allowedUrlHosts: ['169.254.169.254'] };
  const result = expectUnsafe('.a{background:url("https://169.254.169.254/latest/meta-data")}', 'CSSCAGE_PRIVATE_URL_BLOCKED', options);
  assert.equal(result.css, '');
});

const fragmentUrls = ['#a', '#abc-def_123', '#%20', '#a:b', '#a/b', '#a?b'];
for (const fragment of fragmentUrls) {
  test('local fragment URL is allowed ' + fragment, () => {
    const result = expectSafe('.a{filter:url("' + fragment + '")}', theme);
    assert.ok(result.css.includes('url('));
  });
}

const badFragments = ['#', '#has space', '#tab\there'];
for (const fragment of badFragments) {
  test('malformed fragment URL is blocked ' + JSON.stringify(fragment), () => {
    expectUnsafe('.a{filter:url("' + fragment + '")}', 'CSSCAGE_MALFORMED_URL', theme);
  });
}

const atRuleCases = [
  ['@import "https://evil.example/x";', 'CSSCAGE_AT_IMPORT_BLOCKED'],
  ['@import url(https://evil.example/x);', 'CSSCAGE_AT_IMPORT_BLOCKED'],
  ['@IMPORT "https://evil.example/x";', 'CSSCAGE_AT_IMPORT_BLOCKED'],
  ['@im\\70 ort "https://evil.example/x";', 'CSSCAGE_AT_IMPORT_BLOCKED'],
  ['@namespace svg url(http://www.w3.org/2000/svg);', 'CSSCAGE_AT_NAMESPACE_BLOCKED'],
  ['@charset "utf-8";', 'CSSCAGE_AT_CHARSET_BLOCKED'],
  ['@font-face{font-family:x;src:url(https://evil.example/x)}', 'CSSCAGE_FONT_FACE_BLOCKED'],
  ['@font-face{font-family:x;src:local(x);unicode-range:U+41}', 'CSSCAGE_FONT_FACE_BLOCKED']
];
for (const [input, code] of atRuleCases) {
  test('mandatory at-rule block ' + input.slice(0, 30), () => {
    const result = expectUnsafe(input + '.a{color:red}', code);
    assert.ok(result.css.includes('.a{color:red;}'));
  });
}

test('unicode-range is blocked as a declaration even outside font-face', () => {
  expectUnsafe('.a{unicode-range:U+41}', 'CSSCAGE_UNICODE_RANGE_BLOCKED');
});

test('src property is blocked as a font resource channel', () => {
  expectUnsafe('.a{src:url(#x)}', 'CSSCAGE_DANGEROUS_PROPERTY');
});

const imageSetCases = [
  ['.a{background:image-set("https://evil.example/x" 1x)}', 'CSSCAGE_EXTERNAL_URL_BLOCKED'],
  ['.a{background:image-set(url("https://evil.example/x") 1x)}', 'CSSCAGE_EXTERNAL_URL_BLOCKED'],
  ['.a{background:-webkit-image-set("https://evil.example/x" 1x)}', 'CSSCAGE_EXTERNAL_URL_BLOCKED'],
  ['.a{background:cross-fade(url("https://evil.example/a"),url("#ok"),50%)}', 'CSSCAGE_EXTERNAL_URL_BLOCKED'],
  ['.a{background:-webkit-cross-fade(url("https://evil.example/a"),url("#ok"),50%)}', 'CSSCAGE_EXTERNAL_URL_BLOCKED']
];
for (const [input, code] of imageSetCases) {
  test('image resource function blocks external input ' + input.slice(0, 45), () => {
    expectUnsafe(input, code);
  });
}

test('image-set local fragment and allowlisted HTTPS forms survive', () => {
  const result = expectSafe('.a{background:image-set("https://cdn.example.com/x.png" 1x,url("#local") 2x)}', allowCdn);
  assert.ok(result.css.includes('image-set('));
});

test('image-set MIME type string is not mistaken for a URL', () => {
  const result = expectSafe('.a{background:image-set(url("#local") 1x type("image/png"))}', theme);
  assert.ok(result.css.includes('type("image/png")'));
});

test('element() capture is always blocked', () => {
  expectUnsafe('.a{background:element(#secret)}', 'CSSCAGE_RESOURCE_FUNCTION_BLOCKED');
});

test('-moz-element() capture is always blocked', () => {
  expectUnsafe('.a{background:-moz-element(#secret)}', 'CSSCAGE_RESOURCE_FUNCTION_BLOCKED');
});

test('paint() worklet resource is blocked', () => {
  expectUnsafe('.a{background:paint(worklet)}', 'CSSCAGE_RESOURCE_FUNCTION_BLOCKED');
});

test('src() resource function is blocked', () => {
  expectUnsafe('.a{background:src(#x)}', 'CSSCAGE_RESOURCE_FUNCTION_BLOCKED');
});

test('unquoted IPv6 URL is parsed as a URL token and blocked as private', () => {
  const options = { preset: 'theme', allowExternalUrls: true, allowedUrlHosts: ['::1'] };
  expectUnsafe('.a{background:url(https://[::1]/x)}', 'CSSCAGE_PRIVATE_URL_BLOCKED', options);
});

test('URL credentials are rejected even on an allowlisted host', () => {
  expectUnsafe('.a{background:url("https://user:pass@cdn.example.com/x")}', 'CSSCAGE_MALFORMED_URL', allowCdn);
});

test('external URL with whitespace around it is malformed rather than silently trusted', () => {
  expectUnsafe('.a{background:url(" https://cdn.example.com/x")}', 'CSSCAGE_MALFORMED_URL', allowCdn);
});

test('empty url is malformed', () => {
  expectUnsafe('.a{background:url()}', 'CSSCAGE_MALFORMED_URL');
});

test('empty quoted url is malformed', () => {
  expectUnsafe('.a{background:url("")}', 'CSSCAGE_MALFORMED_URL');
});

test('bad unquoted url fails closed', () => {
  const result = expectUnsafe('.a{background:url(foo bar);color:red}', 'CSSCAGE_MALFORMED_CSS');
  assert.equal(result.css, '');
});

test('surviving output contains no external host after mixed input', () => {
  const result = expectNeutralized('.a{background:url("https://evil.example/x");color:red}', 'CSSCAGE_EXTERNAL_URL_BLOCKED', ['evil.example'], theme);
  assert.equal(result.css, '.a{color:red;}');
});

test('image() bare string external URL is blocked', () => {
  for (const input of [
    '.a{background:image("https://evil.example/x")}',
    '.a{background:image(ltr "https://evil.example/x",black)}',
    '.a{background:cross-fade(image("https://evil.example/x"),url(#x),50%)}',
    '.a{content:image("https://evil.example/x")}',
    '.a{background:image-set(image("https://evil.example/x") 1x)}'
  ]) {
    expectUnsafe(input, 'CSSCAGE_EXTERNAL_URL_BLOCKED', theme);
  }
});

test('image() local fragment string survives', () => {
  const result = expectSafe('.a{background:image("#local",black)}', theme);
  assert.ok(result.css.includes('image('));
});

test('image() allowlisted HTTPS string survives when explicitly enabled', () => {
  const result = expectSafe('.a{background:image("https://cdn.example.com/x.png",black)}', allowCdn);
  assert.ok(result.css.includes('https://cdn.example.com/x.png'));
});

test('var() cannot substitute a URL string inside image()', () => {
  expectUnsafe('.a{background:image(var(--missing,"https://evil.example/x"))}', 'CSSCAGE_VARIABLE_FUNCTION_BLOCKED', {
    preset: 'theme',
    allowCustomProperties: true,
    allowVariables: true
  });
});

test('IPv4-compatible IPv6 loopback forms are blocked', () => {
  for (const host of ['::127.0.0.1', '::7f00:1']) {
    const options = { preset: 'theme', allowExternalUrls: true, allowedUrlHosts: [host] };
    expectUnsafe('.a{background:url("https://[' + host + ']/x")}', 'CSSCAGE_PRIVATE_URL_BLOCKED', options);
  }
});

test('IPv4-compatible IPv6 cloud metadata form is blocked', () => {
  const host = '::a9fe:a9fe';
  const options = { preset: 'theme', allowExternalUrls: true, allowedUrlHosts: [host] };
  expectUnsafe('.a{background:url("https://[' + host + ']/latest/meta-data")}', 'CSSCAGE_PRIVATE_URL_BLOCKED', options);
});

test('full-form IPv4-mapped IPv6 loopback is blocked', () => {
  const host = '0:0:0:0:0:ffff:7f00:1';
  const options = { preset: 'theme', allowExternalUrls: true, allowedUrlHosts: [host] };
  expectUnsafe('.a{background:url("https://[' + host + ']/x")}', 'CSSCAGE_PRIVATE_URL_BLOCKED', options);
});

test('adjacent strings inside quoted url() are malformed instead of concatenated', () => {
  expectUnsafe('.a{background:url("https://cdn.example.com/x"".png")}', 'CSSCAGE_MALFORMED_URL', allowCdn);
});

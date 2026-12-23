function parseIpv4Parts(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const output = [];
  for (const part of parts) {
    if (!/^\d+$/.test(part) || part.length > 3) return null;
    const value = Number(part);
    if (value < 0 || value > 255) return null;
    output.push(value);
  }
  return output;
}

function isNonGlobalIpv4(parts) {
  const a = parts[0];
  const b = parts[1];
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0) return true;
  if (a === 192 && b === 88 && parts[2] === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19 || b === 51)) return true;
  if (a === 203 && b === 0) return true;
  return false;
}

function parseIpv6Groups(host) {
  let text = host;
  if (text.startsWith('[') && text.endsWith(']')) text = text.slice(1, -1);
  if (text.includes('%')) return null;
  const doubleColon = text.indexOf('::');
  if (doubleColon !== text.lastIndexOf('::')) return null;
  let head = [];
  let tail = [];
  if (doubleColon >= 0) {
    const left = text.slice(0, doubleColon);
    const right = text.slice(doubleColon + 2);
    head = left.length ? left.split(':') : [];
    tail = right.length ? right.split(':') : [];
  } else {
    head = text.split(':');
  }
  function convertPieces(pieces, allowIpv4) {
    const output = [];
    for (let index = 0; index < pieces.length; index += 1) {
      const piece = pieces[index];
      if (piece.length === 0) return null;
      if (piece.includes('.')) {
        if (!allowIpv4 || index !== pieces.length - 1) return null;
        const ipv4 = parseIpv4Parts(piece);
        if (!ipv4) return null;
        output.push(((ipv4[0] << 8) | ipv4[1]).toString(16));
        output.push(((ipv4[2] << 8) | ipv4[3]).toString(16));
        continue;
      }
      if (!/^[0-9a-fA-F]{1,4}$/.test(piece)) return null;
      output.push(piece.toLowerCase());
    }
    return output;
  }
  const headValues = convertPieces(head, doubleColon < 0);
  const tailValues = convertPieces(tail, true);
  if (!headValues || !tailValues) return null;
  let groups;
  if (doubleColon >= 0) {
    const missing = 8 - headValues.length - tailValues.length;
    if (missing < 1) return null;
    groups = headValues.concat(new Array(missing).fill('0'), tailValues);
  } else {
    if (headValues.length !== 8) return null;
    groups = headValues;
  }
  if (groups.length !== 8) return null;
  return groups.map((piece) => Number.parseInt(piece, 16));
}

function isNonGlobalIpv6(groups) {
  const first = groups[0];
  if (groups.every((value) => value === 0)) return true;
  if (groups.slice(0, 7).every((value) => value === 0) && groups[7] === 1) return true;
  if ((first & 0xfe00) === 0xfc00) return true;
  if ((first & 0xffc0) === 0xfe80) return true;
  if ((first & 0xff00) === 0xff00) return true;
  if (first === 0x2001 && groups[1] === 0x0db8) return true;
  if (first === 0x2001 && groups[1] === 0x0000) return true;
  if (first === 0x2002) return true;
  if (first === 0x0064 && groups[1] === 0xff9b) return true;
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0xffff) {
    return isNonGlobalIpv4([(groups[6] >> 8) & 255, groups[6] & 255, (groups[7] >> 8) & 255, groups[7] & 255]);
  }
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) {
    return isNonGlobalIpv4([(groups[6] >> 8) & 255, groups[6] & 255, (groups[7] >> 8) & 255, groups[7] & 255]);
  }
  if (first === 0x2001 && groups[1] < 0x0200) return true;
  if (first === 0x3fff && groups[1] < 0x1000) return true;
  return first < 0x2000 || first >= 0x4000;
}


export function canonicalizeUrlHostInput(value) {
  if (typeof value !== 'string') return null;
  let host = value.toLowerCase();
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (!host.includes(':')) {
    try {
      const parsed = new URL('https://' + host);
      let canonical = parsed.hostname.toLowerCase();
      if (canonical.endsWith('.')) canonical = canonical.slice(0, -1);
      return canonical;
    } catch {
      return host;
    }
  }
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  const groups = parseIpv6Groups(host);
  if (!groups) return null;
  const parts = groups.map((group) => group.toString(16));
  let bestStart = -1;
  let bestLength = 0;
  let currentStart = -1;
  let currentLength = 0;
  for (let index = 0; index < groups.length; index += 1) {
    if (groups[index] === 0) {
      if (currentStart < 0) currentStart = index;
      currentLength += 1;
      if (currentLength > bestLength) {
        bestStart = currentStart;
        bestLength = currentLength;
      }
    } else {
      currentStart = -1;
      currentLength = 0;
    }
  }
  if (bestLength < 2) return '[' + parts.join(':') + ']';
  const left = parts.slice(0, bestStart).join(':');
  const right = parts.slice(bestStart + bestLength).join(':');
  return '[' + left + '::' + right + ']';
}

export function isPrivateOrNonGlobalHost(hostname) {
  let host = String(hostname).toLowerCase();
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (host === 'localhost' || host.endsWith('.localhost') || host === '') return true;
  const ipv4 = parseIpv4Parts(host);
  if (ipv4) return isNonGlobalIpv4(ipv4);
  if (host.includes(':') || (host.startsWith('[') && host.endsWith(']'))) {
    const ipv6 = parseIpv6Groups(host);
    if (!ipv6) return true;
    return isNonGlobalIpv6(ipv6);
  }
  return false;
}

function trimAsciiWhitespace(text) {
  return text.replace(/^[\t\n\f\r ]+/, '').replace(/[\t\n\f\r ]+$/, '');
}

function schemeOf(text) {
  if (text.length === 0) return null;
  const first = text.charCodeAt(0);
  if (!((first >= 65 && first <= 90) || (first >= 97 && first <= 122))) return null;
  for (let index = 1; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code === 58) return text.slice(0, index).toLowerCase();
    const ok = (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || (code >= 48 && code <= 57) || code === 43 || code === 45 || code === 46;
    if (!ok) return null;
  }
  return null;
}

const ALWAYS_BLOCKED_SCHEMES = new Set([
  'javascript', 'vbscript', 'data', 'file', 'filesystem', 'blob', 'about', 'chrome', 'chrome-extension',
  'resource', 'view-source', 'moz-extension', 'ms-browser-extension', 'ws', 'wss', 'ftp', 'gopher', 'ssh', 'telnet'
]);

export function validateCssUrl(rawValue, policy) {
  if (typeof rawValue !== 'string' || rawValue.length === 0) {
    return { ok: false, code: 'CSSCAGE_MALFORMED_URL', reason: 'empty URL' };
  }
  if (rawValue.length > 4096) {
    return { ok: false, code: 'CSSCAGE_MALFORMED_URL', reason: 'URL is too long' };
  }
  const trimmed = trimAsciiWhitespace(rawValue);
  if (trimmed.length === 0 || trimmed !== rawValue) {
    return { ok: false, code: 'CSSCAGE_MALFORMED_URL', reason: 'URL has surrounding or empty whitespace' };
  }
  const lower = trimmed.toLowerCase();
  if (lower.includes('</style')) {
    return { ok: false, code: 'CSSCAGE_STYLE_BREAKOUT', reason: 'URL contains a style breakout sequence' };
  }
  if (trimmed[0] === '#') {
    if (trimmed.length < 2 || /[\t\n\f\r ]/.test(trimmed)) {
      return { ok: false, code: 'CSSCAGE_MALFORMED_URL', reason: 'malformed fragment URL' };
    }
    return { ok: true, normalized: trimmed, external: false };
  }

  const scheme = schemeOf(trimmed);
  if (scheme && ALWAYS_BLOCKED_SCHEMES.has(scheme)) {
    return { ok: false, code: 'CSSCAGE_DANGEROUS_SCHEME', reason: scheme + ' URLs are never allowed', scheme };
  }
  if (!scheme) {
    return { ok: false, code: 'CSSCAGE_EXTERNAL_URL_BLOCKED', reason: 'relative URLs can cause external resource loads' };
  }
  if (scheme !== 'https') {
    return { ok: false, code: 'CSSCAGE_EXTERNAL_URL_BLOCKED', reason: 'only HTTPS URLs can be allowlisted', scheme };
  }
  if (!policy.allowExternalUrls) {
    return { ok: false, code: 'CSSCAGE_EXTERNAL_URL_BLOCKED', reason: 'external URLs are disabled', scheme };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, code: 'CSSCAGE_MALFORMED_URL', reason: 'URL cannot be parsed', scheme };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, code: 'CSSCAGE_MALFORMED_URL', reason: 'URL credentials are not allowed', scheme };
  }
  if (parsed.port && parsed.port !== '443') {
    return { ok: false, code: 'CSSCAGE_MALFORMED_URL', reason: 'non-default HTTPS ports are not allowed', scheme };
  }
  let host = parsed.hostname.toLowerCase();
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (!policy.allowedUrlHostSet[host] === true) {
    return { ok: false, code: 'CSSCAGE_URL_HOST_NOT_ALLOWED', reason: 'URL host is not allowlisted', scheme, host };
  }
  if (isPrivateOrNonGlobalHost(host)) {
    return { ok: false, code: 'CSSCAGE_PRIVATE_URL_BLOCKED', reason: 'private, loopback, link-local, or non-global URLs are blocked', scheme, host };
  }
  return { ok: true, normalized: parsed.href, external: true, scheme, host };
}

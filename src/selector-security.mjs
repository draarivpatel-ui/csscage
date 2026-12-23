import { serializeTokenSequence } from './serialize.mjs';

const SUBSTRING_OPERATORS = new Set(['^=', '$=', '*=']);
const ATTRIBUTE_OPERATORS = new Set(['=', '~=', '|=', '^=', '$=', '*=']);

function isSensitiveAttribute(name) {
  const lower = name.toLowerCase();
  if (lower === 'value' || lower === 'name' || lower === 'href' || lower === 'src' || lower === 'token' || lower === 'csrf') return true;
  if (lower === 'action' || lower === 'formaction' || lower === 'poster' || lower === 'style') return true;
  if (lower === 'content' || lower === 'nonce' || lower === 'srcset' || lower === 'srcdoc' || lower === 'data' || lower === 'ping') return true;
  if (lower.startsWith('data-')) return true;
  return lower.includes('token') || lower.includes('csrf') || lower.includes('secret') || lower.includes('password') ||
    lower.includes('session') || lower.includes('credential') || lower.includes('auth') || lower.includes('passkey');
}

function significant(tokens) {
  return tokens.filter((token) => token.type !== 'whitespace');
}

function parseAttributeSelector(contents) {
  const tokens = significant(contents);
  if (tokens.length === 0) return { malformed: true };
  let cursor = 0;
  if (tokens[cursor].type !== 'ident') return { malformed: true };
  const name = tokens[cursor].value;
  cursor += 1;
  if (cursor === tokens.length) return { malformed: false, name, operator: null, value: null };
  let operator = null;
  if (tokens[cursor].type === 'delim' && tokens[cursor].value === '=') {
    operator = '=';
    cursor += 1;
  } else if (
    cursor + 1 < tokens.length &&
    tokens[cursor].type === 'delim' &&
    (tokens[cursor].value === '~' || tokens[cursor].value === '|' || tokens[cursor].value === '^' || tokens[cursor].value === '$' || tokens[cursor].value === '*') &&
    tokens[cursor + 1].type === 'delim' &&
    tokens[cursor + 1].value === '='
  ) {
    operator = tokens[cursor].value + '=';
    cursor += 2;
  } else {
    return { malformed: true };
  }
  if (!ATTRIBUTE_OPERATORS.has(operator)) return { malformed: true };
  if (cursor >= tokens.length || (tokens[cursor].type !== 'ident' && tokens[cursor].type !== 'string')) return { malformed: true };
  const value = tokens[cursor].value;
  cursor += 1;
  if (cursor < tokens.length && tokens[cursor].type === 'ident' && (tokens[cursor].value.toLowerCase() === 'i' || tokens[cursor].value.toLowerCase() === 's')) cursor += 1;
  if (cursor !== tokens.length) return { malformed: true };
  return { malformed: false, name, operator, value };
}

function bracketRanges(tokens) {
  const ranges = [];
  const stack = [];
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token.type === '[') stack.push(index);
    else if (token.type === ']') {
      const start = stack.pop();
      if (start !== undefined && stack.length === 0) ranges.push([start, index]);
    }
  }
  return ranges;
}

const SAFE_PSEUDO_CLASSES = new Set([
  'active', 'any-link', 'autofill', 'blank', 'checked', 'current', 'default', 'defined', 'dir', 'disabled',
  'empty', 'enabled', 'first', 'first-child', 'first-of-type', 'focus', 'focus-visible', 'focus-within',
  'fullscreen', 'future', 'hover', 'in-range', 'indeterminate', 'invalid', 'lang', 'last-child',
  'last-of-type', 'link', 'local-link', 'modal', 'muted', 'not', 'nth-child', 'nth-col',
  'nth-last-child', 'nth-last-col', 'nth-last-of-type', 'nth-of-type', 'only-child', 'only-of-type',
  'optional', 'out-of-range', 'past', 'paused', 'picture-in-picture', 'placeholder-shown', 'playing',
  'popover-open', 'read-only', 'read-write', 'required', 'seeking', 'stalled', 'target', 'target-within',
  'user-invalid', 'user-valid', 'valid', 'visited', 'volume-locked', 'where', 'is'
]);

const SAFE_PSEUDO_ELEMENTS = new Set([
  'after', 'backdrop', 'before', 'cue', 'cue-region', 'file-selector-button', 'first-letter',
  'first-line', 'grammar-error', 'highlight', 'marker', 'placeholder', 'selection', 'spelling-error',
  'target-text', 'view-transition', 'view-transition-group', 'view-transition-image-pair', 'view-transition-new',
  'view-transition-old'
]);

const SINGLE_COLON_PSEUDO_ELEMENTS = new Set(['after', 'before', 'first-letter', 'first-line']);

const ESCAPING_PSEUDOS = new Set(['host', 'host-context', 'part', 'slotted', 'root', 'scope']);
const RELATIONAL_ORACLE_PSEUDOS = new Set(['has']);

function classifyPseudo(tokens, index) {
  let cursor = index;
  let doubleColon = false;
  if (tokens[cursor] && tokens[cursor].type === ':' && tokens[cursor + 1] && tokens[cursor + 1].type === ':') {
    doubleColon = true;
    cursor += 1;
  }
  const nameToken = tokens[cursor + 1];
  if (!nameToken || (nameToken.type !== 'ident' && nameToken.type !== 'function')) return null;
  return {
    name: String(nameToken.value).toLowerCase(),
    token: nameToken,
    doubleColon,
    functional: nameToken.type === 'function'
  };
}

function selectorHasBadLeaf(tokens) {
  for (const token of tokens) {
    if (token.bad || token.type === 'bad-string' || token.type === ';' || token.type === '{' || token.type === '}') return true;
    if (token.type === 'delim' && token.value === '&') return true;
  }
  return false;
}

function splitSelectorList(tokens) {
  const parts = [];
  let start = 0;
  let depth = 0;
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token.type === 'function' || token.type === '(' || token.type === '[') depth += 1;
    else if (token.type === ')' || token.type === ']') depth -= 1;
    else if (depth === 0 && token.type === ',') {
      parts.push(tokens.slice(start, index));
      start = index + 1;
    }
  }
  parts.push(tokens.slice(start));
  return parts;
}

function isCombinator(token) {
  return token.type === 'delim' && (token.value === '>' || token.value === '+' || token.value === '~');
}

function isClassName(tokens, index) {
  return index > 0 && tokens[index - 1].type === 'delim' && tokens[index - 1].value === '.';
}

function inspectSelectorPart(part, policy, report) {
  if (part.length === 0) {
    report('CSSCAGE_MALFORMED_SELECTOR', 'empty complex selector', null);
    return null;
  }
  if (selectorHasBadLeaf(part)) {
    report('CSSCAGE_MALFORMED_SELECTOR', 'selector contains malformed or unsafe tokens', part[0]);
    return null;
  }
  if (isCombinator(part[0]) || isCombinator(part[part.length - 1])) {
    report('CSSCAGE_MALFORMED_SELECTOR', 'selector cannot start or end with a combinator', part[0]);
    return null;
  }
  let ok = true;
  const ranges = bracketRanges(part);
  const rangeStarts = new Set(ranges.map((range) => range[0]));
  const rangeEnds = new Set(ranges.map((range) => range[1]));
  const attributeInterior = new Set();
  for (const range of ranges) {
    for (let attributeIndex = range[0]; attributeIndex <= range[1]; attributeIndex += 1) attributeInterior.add(attributeIndex);
  }
  for (const range of ranges) {
    const parsed = parseAttributeSelector(part.slice(range[0] + 1, range[1]));
    if (parsed.malformed) {
      report('CSSCAGE_MALFORMED_SELECTOR', 'malformed attribute selector', part[range[0]]);
      ok = false;
      continue;
    }
    if (!policy.allowAttributeSelectors) {
      report('CSSCAGE_ATTRIBUTE_SELECTOR_BLOCKED', 'attribute selectors are disabled', part[range[0]]);
      ok = false;
      continue;
    }
    if (parsed.operator && SUBSTRING_OPERATORS.has(parsed.operator) && isSensitiveAttribute(parsed.name)) {
      report('CSSCAGE_ATTRIBUTE_OPERATOR_BLOCKED', 'substring matching on a sensitive attribute is an exfiltration oracle', part[range[0]]);
      ok = false;
      continue;
    }
    if (isSensitiveAttribute(parsed.name)) {
      report('CSSCAGE_ATTRIBUTE_SELECTOR_BLOCKED', 'selector matches a sensitive attribute', part[range[0]]);
      ok = false;
    }
  }

  let startOfComplex = true;
  for (let index = 0; index < part.length; index += 1) {
    const token = part[index];
    if (token.type === 'whitespace') {
      startOfComplex = true;
      continue;
    }
    if (isCombinator(token)) {
      startOfComplex = true;
      continue;
    }
    if (token.type === 'ident' && !attributeInterior.has(index) && !isClassName(part, index)) {
      const lower = token.value.toLowerCase();
      if (lower === 'html' || lower === 'body' || lower === 'head') {
        report('CSSCAGE_ESCAPING_SELECTOR_BLOCKED', 'selector targets document structure outside the isolated scope', token);
        ok = false;
      }
    }
    if (token.type === 'delim' && token.value === '*' && !policy.allowUniversalSelector) {
      report('CSSCAGE_MALFORMED_SELECTOR', 'universal selectors are disabled', token);
      ok = false;
    }
    if (token.type === 'delim' && token.value === '=' && !attributeInterior.has(index)) {
      report('CSSCAGE_MALFORMED_SELECTOR', 'bare equality operator in a selector', token);
      ok = false;
    }
    if (token.type === ':' && !(index > 0 && part[index - 1].type === ':')) {
      const pseudo = classifyPseudo(part, index);
      if (!pseudo) {
        report('CSSCAGE_MALFORMED_SELECTOR', 'malformed pseudo selector', token);
        ok = false;
      } else {
        if (ESCAPING_PSEUDOS.has(pseudo.name)) {
          report('CSSCAGE_ESCAPING_SELECTOR_BLOCKED', 'pseudo selector can escape or reference the host context', pseudo.token);
          ok = false;
        } else if (RELATIONAL_ORACLE_PSEUDOS.has(pseudo.name)) {
          report('CSSCAGE_DISALLOWED_PSEUDO_SELECTOR', 'relational has() selectors are disabled', pseudo.token);
          ok = false;
        } else if (pseudo.doubleColon || (!pseudo.functional && SINGLE_COLON_PSEUDO_ELEMENTS.has(pseudo.name))) {
          if (!policy.allowPseudoElements || !SAFE_PSEUDO_ELEMENTS.has(pseudo.name)) {
            report('CSSCAGE_DISALLOWED_PSEUDO_SELECTOR', 'pseudo element is not allowed', pseudo.token);
            ok = false;
          }
        } else if (!SAFE_PSEUDO_CLASSES.has(pseudo.name)) {
          report('CSSCAGE_DISALLOWED_PSEUDO_SELECTOR', 'pseudo class is not in the safe allowlist', pseudo.token);
          ok = false;
        }
      }
    }
    if (!rangeStarts.has(index) && !rangeEnds.has(index) && token.type !== 'whitespace') startOfComplex = false;
  }
  if (!ok) return null;
  const serialized = serializeTokenSequence(part);
  if (serialized.length === 0) {
    report('CSSCAGE_MALFORMED_SELECTOR', 'empty complex selector', part[0]);
    return null;
  }
  if (serialized.length > policy.maxSelectorLength) {
    report('CSSCAGE_SELECTOR_TOO_LONG', 'selector exceeds the configured length bound', part[0]);
    return null;
  }
  return serialized;
}

export function sanitizeSelectorList(tokens, policy, report) {
  const parts = splitSelectorList(tokens).map((part) => {
    let start = 0;
    let end = part.length;
    while (start < end && part[start].type === 'whitespace') start += 1;
    while (end > start && part[end - 1].type === 'whitespace') end -= 1;
    return part.slice(start, end);
  });
  const selectors = [];
  for (const part of parts) {
    const serialized = inspectSelectorPart(part, policy, report);
    if (serialized !== null) selectors.push(serialized);
  }
  return selectors;
}

export function validateScopeSelectorText(scopeSelector, tokenize, policy, report) {
  const tokenized = tokenize(scopeSelector);
  if (tokenized.errors.length > 0) {
    report('CSSCAGE_MALFORMED_SELECTOR', 'scope selector is malformed', null);
    return null;
  }
  const balanceStack = [];
  let balanced = true;
  for (const token of tokenized.tokens) {
    if (token.type === 'function' || token.type === '(' || token.type === '[') balanceStack.push(token.type === '[' ? ']' : ')');
    else if (token.type === ')' || token.type === ']') {
      if (balanceStack.pop() !== token.type) {
        balanced = false;
        break;
      }
    } else if (token.type === '{' || token.type === '}' || token.type === ';') {
      balanced = false;
      break;
    }
  }
  if (!balanced || balanceStack.length !== 0) {
    report('CSSCAGE_MALFORMED_SELECTOR', 'scope selector has unbalanced blocks', null);
    return null;
  }
  const parts = splitSelectorList(tokenized.tokens);
  if (parts.length !== 1) {
    report('CSSCAGE_MALFORMED_SELECTOR', 'scope selector must be one complex selector', null);
    return null;
  }
  const result = inspectSelectorPart(parts[0], { ...policy, allowAttributeSelectors: true }, report);
  if (result === null) return null;
  if (result.endsWith('>') || result.endsWith('+') || result.endsWith('~')) {
    report('CSSCAGE_MALFORMED_SELECTOR', 'scope selector cannot end with a combinator', null);
    return null;
  }
  return result;
}

export function sanitizeKeyframeSelectorList(tokens, report) {
  const parts = splitSelectorList(tokens);
  const selectors = [];
  for (const originalPart of parts) {
    const part = originalPart.filter((token, index) => {
      if (token.type !== 'whitespace') return true;
      return index !== 0 && index !== originalPart.length - 1;
    });
    let ok = part.length > 0;
    const output = [];
    for (const token of part) {
      if (token.type === 'percentage' && Number.isFinite(token.numberValue) && token.numberValue >= 0 && token.numberValue <= 100) {
        output.push(String(token.repr).toLowerCase() + '%');
      } else if (token.type === 'ident' && (token.value.toLowerCase() === 'from' || token.value.toLowerCase() === 'to')) {
        output.push(token.value.toLowerCase());
      } else {
        ok = false;
        break;
      }
    }
    if (!ok || output.length !== 1) report('CSSCAGE_MALFORMED_SELECTOR', 'invalid keyframe selector', part[0] || null);
    else selectors.push(output[0]);
  }
  return selectors;
}

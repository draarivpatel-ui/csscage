import { parseDeclarationList } from './parser.mjs';
import { serializeDeclaration, serializeTokenSequence } from './serialize.mjs';
import { sanitizeKeyframeSelectorList, sanitizeSelectorList, validateScopeSelectorText } from './selector-security.mjs';
import { tokenizeCss } from './tokenizer.mjs';
import { validateCssUrl } from './url-security.mjs';

const FINDING_SEVERITY = Object.freeze({
  CSSCAGE_INVALID_INPUT: 'critical',
  CSSCAGE_INPUT_TOO_LARGE: 'high',
  CSSCAGE_OUTPUT_TOO_LARGE: 'high',
  CSSCAGE_TOO_MANY_RULES: 'high',
  CSSCAGE_TOO_MANY_DECLARATIONS: 'high',
  CSSCAGE_SELECTOR_TOO_LONG: 'medium',
  CSSCAGE_NESTING_TOO_DEEP: 'high',
  CSSCAGE_MALFORMED_CSS: 'medium',
  CSSCAGE_MALFORMED_DECLARATION: 'medium',
  CSSCAGE_MALFORMED_SELECTOR: 'medium',
  CSSCAGE_DISALLOWED_CONTROL_CHARACTER: 'critical',
  CSSCAGE_DISALLOWED_BIDI_CONTROL: 'critical',
  CSSCAGE_UNPAIRED_SURROGATE: 'critical',
  CSSCAGE_STYLE_BREAKOUT: 'critical',
  CSSCAGE_COMMENT_SPLITTING: 'high',
  CSSCAGE_LEGACY_SCRIPT_EXECUTION: 'critical',
  CSSCAGE_DANGEROUS_SCHEME: 'critical',
  CSSCAGE_EXTERNAL_URL_BLOCKED: 'high',
  CSSCAGE_URL_HOST_NOT_ALLOWED: 'high',
  CSSCAGE_PRIVATE_URL_BLOCKED: 'critical',
  CSSCAGE_MALFORMED_URL: 'medium',
  CSSCAGE_RESOURCE_FUNCTION_BLOCKED: 'high',
  CSSCAGE_AT_IMPORT_BLOCKED: 'critical',
  CSSCAGE_AT_NAMESPACE_BLOCKED: 'high',
  CSSCAGE_AT_CHARSET_BLOCKED: 'medium',
  CSSCAGE_FONT_FACE_BLOCKED: 'critical',
  CSSCAGE_DISALLOWED_AT_RULE: 'medium',
  CSSCAGE_ATTRIBUTE_SELECTOR_BLOCKED: 'critical',
  CSSCAGE_ATTRIBUTE_OPERATOR_BLOCKED: 'critical',
  CSSCAGE_ATTR_FUNCTION_BLOCKED: 'high',
  CSSCAGE_UNICODE_RANGE_BLOCKED: 'high',
  CSSCAGE_DISALLOWED_PROPERTY: 'low',
  CSSCAGE_DANGEROUS_PROPERTY: 'critical',
  CSSCAGE_DANGEROUS_VALUE: 'high',
  CSSCAGE_OVERLAY_PROPERTY_BLOCKED: 'high',
  CSSCAGE_Z_INDEX_TOO_LARGE: 'medium',
  CSSCAGE_INVISIBLE_TRAP_BLOCKED: 'high',
  CSSCAGE_DISALLOWED_PSEUDO_SELECTOR: 'medium',
  CSSCAGE_ESCAPING_SELECTOR_BLOCKED: 'critical',
  CSSCAGE_CUSTOM_PROPERTY_BLOCKED: 'medium',
  CSSCAGE_VARIABLE_FUNCTION_BLOCKED: 'medium',
  CSSCAGE_NUMERIC_ABUSE_BLOCKED: 'high',
  CSSCAGE_FINDING_LIMIT_EXCEEDED: 'critical'
});

export function createSecurityState(policy, lineIndexer) {
  return {
    policy,
    lineIndexer,
    findings: [],
    keys: new Set(),
    failClosed: false,
    sentinelAdded: false
  };
}

export function addFinding(state, input) {
  if (!input || !input.code || state.sentinelAdded) return false;
  const position = input.position !== undefined ? input.position : (input.token && typeof input.token.start === 'number' ? input.token.start : null);
  const key = input.code + '|' + position + '|' + (input.property || '') + '|' + (input.selector || '') + '|' + (input.atRule || '');
  if (state.keys.has(key)) return false;
  const finding = {
    code: input.code,
    severity: input.severity || FINDING_SEVERITY[input.code] || 'medium',
    message: input.message || input.code
  };
  if (position !== null && position !== undefined) {
    finding.position = position;
    if (state.lineIndexer) {
      const location = state.lineIndexer(position);
      finding.line = location.line;
      finding.column = location.column;
    }
  }
  for (const keyName of ['property', 'selector', 'atRule', 'value', 'host', 'limit']) {
    if (input[keyName] !== undefined) finding[keyName] = input[keyName];
  }
  if (state.findings.length + 1 >= state.policy.maxFindings) {
    state.sentinelAdded = true;
    state.failClosed = true;
    const sentinel = {
      code: 'CSSCAGE_FINDING_LIMIT_EXCEEDED',
      severity: 'critical',
      message: 'finding limit exceeded; output was suppressed fail-closed',
      limit: state.policy.maxFindings
    };
    state.keys.add('CSSCAGE_FINDING_LIMIT_EXCEEDED|');
    state.findings.push(sentinel);
    return false;
  }
  state.keys.add(key);
  state.findings.push(finding);
  return true;
}

function reportSecurityFinding(state, code, message, token, extra) {
  return addFinding(state, { code, message, token, ...(extra || {}) });
}

function isOpening(token) {
  return token.type === 'function' || token.type === '(' || token.type === '[' || token.type === '{';
}

function isClosing(token) {
  return token.type === ')' || token.type === ']' || token.type === '}';
}

function appendCompactText(output, text) {
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code !== 9 && code !== 10 && code !== 12 && code !== 13 && code !== 32) output.value += text[index].toLowerCase();
  }
}

function compactTokenText(token) {
  let value = '';
  if (token.type === 'ident' || token.type === 'at-keyword' || token.type === 'hash') value = token.value || '';
  else if (token.type === 'function') value = (token.value || '') + '(';
  else if (token.type === 'string' || token.type === 'bad-string' || token.type === 'url' || token.type === 'bad-url') value = token.value || '';
  else if (token.type === 'number' || token.type === 'percentage') value = token.repr || '';
  else if (token.type === 'dimension') value = (token.repr || '') + (token.unit || '');
  else if (token.type === 'delim') value = token.value || '';
  else if (token.type.length === 1) value = token.type;
  else if (token.type === 'cdo') value = '<!--';
  else if (token.type === 'cdc') value = '-->';
  const output = { value: '' };
  appendCompactText(output, value);
  return output.value;
}

function makeStringToken(value, reference) {
  return {
    type: 'string',
    value,
    bad: false,
    start: reference.start,
    end: reference.end,
    index: reference.index
  };
}

function closeLocalIndex(token, tokens, localByGlobal, pairs) {
  const globalClose = pairs[token.index];
  if (globalClose < 0) return -1;
  const local = localByGlobal.get(globalClose);
  return local === undefined ? -1 : local;
}

function analyzeUrlFunction(tokens, index, closeIndex, policy, state, meta, urlRewrites) {
  const functionToken = tokens[index];
  let content = '';
  let sawContent = false;
  let malformed = false;
  for (let cursor = index + 1; cursor < closeIndex; cursor += 1) {
    const token = tokens[cursor];
    if (token.type === 'whitespace') continue;
    if (isOpening(token) || token.type !== 'string' || sawContent) {
      malformed = true;
      break;
    }
    sawContent = true;
    content = token.value;
  }
  if (malformed || !sawContent) {
    reportSecurityFinding(state, 'CSSCAGE_MALFORMED_URL', 'malformed url() function', functionToken, meta);
    return false;
  }
  const validation = validateCssUrl(content, policy);
  if (!validation.ok) {
    reportSecurityFinding(state, validation.code, validation.reason, functionToken, {
      ...(meta || {}),
      value: content,
      host: validation.host
    });
    return false;
  }
  urlRewrites.set(functionToken.index, validation.normalized);
  return true;
}

function isOpaqueInImage(token) {
  if (token.type !== 'function') return false;
  const name = token.value.toLowerCase();
  return name === 'url' || name === 'type' || name.endsWith('-gradient');
}

function analyzeValueTokens(tokens, policy, state, pairs, meta) {
  const localByGlobal = new Map();
  for (let index = 0; index < tokens.length; index += 1) localByGlobal.set(tokens[index].index, index);
  let ok = true;
  const compact = { value: '' };
  const stack = [];
  let calcDepth = 0;
  const urlRewrites = new Map();
  const stringUrlRewrites = new Map();

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token.type !== 'whitespace') appendCompactText(compact, compactTokenText(token));

    if (token.type === 'bad-string' || token.bad) {
      reportSecurityFinding(state, 'CSSCAGE_MALFORMED_CSS', 'malformed string or escape in a value', token, meta);
      ok = false;
    }

    if (token.type === 'number' || token.type === 'percentage' || token.type === 'dimension') {
      if (!Number.isFinite(token.numberValue) || Math.abs(token.numberValue) > policy.maxNumericMagnitude) {
        reportSecurityFinding(state, 'CSSCAGE_NUMERIC_ABUSE_BLOCKED', 'numeric value exceeds the configured magnitude bound', token, meta);
        ok = false;
      }
    }

    if (token.type === 'ident' && calcDepth > 0) {
      const lower = token.value.toLowerCase();
      if (lower === 'infinity' || lower === 'nan') {
        reportSecurityFinding(state, 'CSSCAGE_NUMERIC_ABUSE_BLOCKED', 'infinite or NaN math constants are blocked', token, meta);
        ok = false;
      }
    }

    if (token.type === 'url' || token.type === 'bad-url') {
      if (token.type === 'bad-url' || token.bad) {
        reportSecurityFinding(state, 'CSSCAGE_MALFORMED_URL', 'malformed url token', token, meta);
        ok = false;
      } else {
        const validation = validateCssUrl(token.value, policy);
        if (!validation.ok) {
          reportSecurityFinding(state, validation.code, validation.reason, token, { ...(meta || {}), value: token.value, host: validation.host });
          ok = false;
        } else {
          urlRewrites.set(token.index, validation.normalized);
        }
      }
    }

    if (token.type === 'string' && stack.length > 0 && stack[stack.length - 1].imageStrings) {
      const validation = validateCssUrl(token.value, policy);
      if (!validation.ok) {
        reportSecurityFinding(state, validation.code, validation.reason, token, { ...(meta || {}), value: token.value, host: validation.host });
        ok = false;
      } else {
        stringUrlRewrites.set(token.index, validation.normalized);
      }
    }

    if (isOpening(token)) {
      let calc = false;
      let imageStrings = false;
      if (token.type === 'function') {
        const name = token.value.toLowerCase();
        if (name === 'expression') {
          reportSecurityFinding(state, 'CSSCAGE_LEGACY_SCRIPT_EXECUTION', 'legacy IE expression() execution is blocked', token, meta);
          ok = false;
        }
        if (name === 'attr') {
          reportSecurityFinding(state, 'CSSCAGE_ATTR_FUNCTION_BLOCKED', 'attr() can expose element and input state', token, meta);
          ok = false;
        }
        if (name === 'var' && !policy.allowVariables) {
          reportSecurityFinding(state, 'CSSCAGE_VARIABLE_FUNCTION_BLOCKED', 'var() substitution is disabled by policy', token, meta);
          ok = false;
        }
        if (name === 'var' && stack.length > 0 && stack[stack.length - 1].imageStrings) {
          reportSecurityFinding(state, 'CSSCAGE_VARIABLE_FUNCTION_BLOCKED', 'var() is not permitted inside image-set URL positions', token, meta);
          ok = false;
        }
        if (name === 'element' || name === '-moz-element' || name === 'paint' || name === 'src') {
          reportSecurityFinding(state, 'CSSCAGE_RESOURCE_FUNCTION_BLOCKED', name + '() can load or capture external resources', token, meta);
          ok = false;
        }
        if (name === 'url') {
          const closeIndex = closeLocalIndex(token, tokens, localByGlobal, pairs);
          if (closeIndex < 0 || !analyzeUrlFunction(tokens, index, closeIndex, policy, state, meta, urlRewrites)) ok = false;
        }
        calc = name === 'calc' || name === 'min' || name === 'max' || name === 'clamp';
        imageStrings = name === 'image-set' || name === '-webkit-image-set' || name === 'image';
      }
      if (!imageStrings && stack.length > 0 && !isOpaqueInImage(token)) imageStrings = stack[stack.length - 1].imageStrings;
      if (calc) calcDepth += 1;
      stack.push({ closeType: token.type === '[' ? ']' : token.type === '{' ? '}' : ')', calc, imageStrings });
      continue;
    }

    if (isClosing(token)) {
      const entry = stack.pop();
      if (entry) {
        if (entry.calc) calcDepth -= 1;
      }
    }
  }

  const compactValue = compact.value;
  const compactChecks = [
    ['expression(', 'CSSCAGE_LEGACY_SCRIPT_EXECUTION', 'legacy expression() execution is blocked'],
    ['progid:', 'CSSCAGE_LEGACY_SCRIPT_EXECUTION', 'legacy IE filters can load external resources'],
    ['javascript:', 'CSSCAGE_DANGEROUS_SCHEME', 'javascript: URLs are blocked'],
    ['vbscript:', 'CSSCAGE_DANGEROUS_SCHEME', 'vbscript: URLs are blocked'],
    ['data:', 'CSSCAGE_DANGEROUS_SCHEME', 'data: URLs are blocked'],
    ['</style', 'CSSCAGE_STYLE_BREAKOUT', 'style breakout sequence is blocked'],
    ['attr(', 'CSSCAGE_ATTR_FUNCTION_BLOCKED', 'attr() is blocked'],
    ['-moz-binding', 'CSSCAGE_LEGACY_SCRIPT_EXECUTION', 'legacy Mozilla binding execution is blocked']
  ];
  for (const check of compactChecks) {
    if (compactValue.includes(check[0])) {
      reportSecurityFinding(state, check[1], check[2], tokens[0] || null, meta);
      ok = false;
    }
  }

  return { ok, compactValue, urlRewrites, stringUrlRewrites };
}

function rewriteValueTokens(tokens, analysis, pairs, localByGlobal) {
  if (analysis.urlRewrites.size === 0 && analysis.stringUrlRewrites.size === 0) return tokens;
  const output = [];
  let index = 0;
  while (index < tokens.length) {
    const token = tokens[index];
    if ((token.type === 'url' || token.type === 'bad-url') && analysis.urlRewrites.has(token.index)) {
      output.push({ ...token, type: 'url', value: analysis.urlRewrites.get(token.index), bad: false });
      index += 1;
      continue;
    }
    if (token.type === 'function' && token.value.toLowerCase() === 'url' && analysis.urlRewrites.has(token.index)) {
      const closeIndex = closeLocalIndex(token, tokens, localByGlobal, pairs);
      output.push(token);
      output.push(makeStringToken(analysis.urlRewrites.get(token.index), token));
      if (closeIndex >= 0) output.push(tokens[closeIndex]);
      index = closeIndex >= 0 ? closeIndex + 1 : index + 1;
      continue;
    }
    if (token.type === 'string' && analysis.stringUrlRewrites.has(token.index)) {
      output.push(makeStringToken(analysis.stringUrlRewrites.get(token.index), token));
    } else {
      output.push(token);
    }
    index += 1;
  }
  return output;
}

const INSET_PROPERTIES = new Set([
  'top', 'right', 'bottom', 'left', 'inset', 'inset-block', 'inset-block-end', 'inset-block-start',
  'inset-inline', 'inset-inline-end', 'inset-inline-start'
]);

const CSS_WIDE_KEYWORDS = ['inherit', 'initial', 'unset', 'revert', 'revert-layer'];
const IN_FLOW_POSITIONS = new Set(['static', 'relative', ...CSS_WIDE_KEYWORDS]);

function onlyNumericToken(tokens) {
  const visible = tokens.filter((token) => token.type !== 'whitespace');
  return visible.length === 1 && (visible[0].type === 'number' || visible[0].type === 'percentage') ? visible[0] : null;
}

function insetHasMovement(tokens) {
  for (const token of tokens) {
    if (token.type === 'whitespace') continue;
    if (token.type === 'number' || token.type === 'percentage' || token.type === 'dimension') {
      if (token.numberValue !== 0) return true;
      continue;
    }
    if (token.type === 'ident' && token.value.toLowerCase() === 'auto') continue;
    return true;
  }
  return false;
}

function validatePropertySpecific(declaration, compactValue, policy, state, meta) {
  const property = declaration.property.toLowerCase();
  let ok = true;
  const token = declaration.propertyToken;
  if ((property === 'transform' || property === 'transform-box' || property === 'transform-origin' || property === 'transform-style' || property === 'translate' || property === 'rotate' || property === 'scale' || property === 'perspective' || property === 'perspective-origin') && !policy.allowTransforms) {
    reportSecurityFinding(state, 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED', 'transform properties are disabled by this policy', token, meta);
    ok = false;
  }
  if ((property === 'filter' || property === 'backdrop-filter') && !policy.allowFilters) {
    reportSecurityFinding(state, 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED', 'filter properties are disabled by this policy', token, meta);
    ok = false;
  }
  if ((property.startsWith('animation') || property.startsWith('transition')) && !policy.allowAnimations) {
    reportSecurityFinding(state, 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED', 'animation and transition properties are disabled by this policy', token, meta);
    ok = false;
  }
  if (property === 'content' && !policy.allowContent) {
    reportSecurityFinding(state, 'CSSCAGE_DANGEROUS_VALUE', 'generated content is disabled by this policy', token, meta);
    ok = false;
  }
  if (property === 'clip-path' && !policy.allowClipPath) {
    reportSecurityFinding(state, 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED', 'clip-path is disabled by this policy', token, meta);
    ok = false;
  }
  if (property === 'pointer-events' && !policy.allowPointerEvents) {
    reportSecurityFinding(state, 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED', 'pointer-events is disabled by this policy', token, meta);
    ok = false;
  }
  if ((property === 'position' || property === 'z-index' || property === 'opacity' || property === 'pointer-events' || property === 'clip-path') && compactValue.includes('var(') && policy.restrictOverlay) {
    reportSecurityFinding(state, 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED', 'var() cannot supply overlay-sensitive property values', token, meta);
    ok = false;
  }
  if (property === 'position' && policy.restrictOverlay) {
    const outOfFlow = compactValue === 'absolute' || compactValue === 'sticky' || compactValue === '-webkit-sticky';
    if (compactValue !== 'fixed' && !outOfFlow && !IN_FLOW_POSITIONS.has(compactValue)) {
      reportSecurityFinding(state, 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED', 'position must be a single known keyword', token, meta);
      ok = false;
    } else if (compactValue === 'fixed' && !policy.allowFixedPosition) {
      reportSecurityFinding(state, 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED', 'fixed positioning can escape the trusted layout', token, meta);
      ok = false;
    } else if (outOfFlow && !policy.allowPositioning) {
      reportSecurityFinding(state, 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED', 'out-of-flow positioning is disabled by this policy', token, meta);
      ok = false;
    }
  }
  if (INSET_PROPERTIES.has(property) && policy.restrictOverlay && !policy.allowPositioning && insetHasMovement(declaration.valueTokens)) {
    reportSecurityFinding(state, 'CSSCAGE_OVERLAY_PROPERTY_BLOCKED', 'nonzero inset offsets are disabled when out-of-flow positioning is disabled', token, meta);
    ok = false;
  }
  if (property === 'z-index' && policy.restrictOverlay) {
    if (compactValue !== 'auto') {
      const numeric = onlyNumericToken(declaration.valueTokens);
      if (!numeric || numeric.type !== 'number' || !Number.isInteger(numeric.numberValue) || Math.abs(numeric.numberValue) > policy.maxZIndex) {
        reportSecurityFinding(state, 'CSSCAGE_Z_INDEX_TOO_LARGE', 'z-index exceeds the policy bound or is not a simple integer', token, { ...(meta || {}), limit: policy.maxZIndex });
        ok = false;
      }
    }
  }
  if (property === 'opacity' && !policy.allowOpacityZero && policy.restrictOverlay) {
    const numeric = onlyNumericToken(declaration.valueTokens);
    if (numeric ? !(numeric.numberValue > 0) : !CSS_WIDE_KEYWORDS.includes(compactValue)) {
      reportSecurityFinding(state, 'CSSCAGE_INVISIBLE_TRAP_BLOCKED', 'zero-opacity interactive traps are blocked', token, meta);
      ok = false;
    }
  }
  if (property === 'unicode-bidi' && compactValue.includes('var(')) {
    reportSecurityFinding(state, 'CSSCAGE_DANGEROUS_VALUE', 'var() cannot supply unicode-bidi values', token, meta);
    ok = false;
  }
  if (property === 'unicode-bidi' && (compactValue.includes('bidi-override') || compactValue.includes('plaintext') || compactValue.includes('isolate-override'))) {
    reportSecurityFinding(state, 'CSSCAGE_DANGEROUS_VALUE', 'bidirectional text override values are blocked', token, meta);
    ok = false;
  }
  return ok;
}

const EXPLICITLY_DANGEROUS_PROPERTIES = new Set([
  'behavior', '-moz-binding', 'binding', '-webkit-binding', '-o-link', '-o-link-source', 'unicode-range', 'src'
]);

function sanitizeDeclaration(declaration, policy, state, pairs, meta) {
  const originalProperty = declaration.property;
  const property = originalProperty.toLowerCase();
  const isCustom = originalProperty.startsWith('--');
  const declarationMeta = { ...(meta || {}), property: isCustom ? originalProperty : property };
  let ok = true;

  if (EXPLICITLY_DANGEROUS_PROPERTIES.has(property)) {
    reportSecurityFinding(state, property === 'unicode-range' ? 'CSSCAGE_UNICODE_RANGE_BLOCKED' : 'CSSCAGE_DANGEROUS_PROPERTY', property + ' is a dangerous or legacy script-capable property', declaration.propertyToken, declarationMeta);
    ok = false;
  }
  if (isCustom && !policy.allowCustomProperties) {
    reportSecurityFinding(state, 'CSSCAGE_CUSTOM_PROPERTY_BLOCKED', 'custom properties are disabled because substitution can hide attacks', declaration.propertyToken, declarationMeta);
    ok = false;
  }
  if (!isCustom && !policy.allowedPropertySet[property] === true) {
    reportSecurityFinding(state, 'CSSCAGE_DISALLOWED_PROPERTY', 'property is not in the strict allowlist', declaration.propertyToken, declarationMeta);
    ok = false;
  }
  if (declaration.important && !policy.allowImportant) {
    reportSecurityFinding(state, 'CSSCAGE_DANGEROUS_VALUE', 'important priority is disabled by this policy', declaration.propertyToken, declarationMeta);
    ok = false;
  }
  for (const valueToken of declaration.valueTokens) {
    if (valueToken.type === 'delim' && valueToken.value === '!') {
      reportSecurityFinding(state, 'CSSCAGE_MALFORMED_DECLARATION', 'unexpected exclamation mark in declaration value', valueToken, declarationMeta);
      ok = false;
    } else if (valueToken.type === 'ident' && valueToken.value.toLowerCase() === 'important') {
      reportSecurityFinding(state, 'CSSCAGE_MALFORMED_DECLARATION', 'important keyword is not in a valid trailing position', valueToken, declarationMeta);
      ok = false;
    }
  }

  const analysis = analyzeValueTokens(declaration.valueTokens, policy, state, pairs, declarationMeta);
  if (!analysis.ok) ok = false;
  if (!validatePropertySpecific(declaration, analysis.compactValue, policy, state, declarationMeta)) ok = false;
  if (!ok) return null;

  const localByGlobal = new Map();
  for (let index = 0; index < declaration.valueTokens.length; index += 1) localByGlobal.set(declaration.valueTokens[index].index, index);
  const rewritten = rewriteValueTokens(declaration.valueTokens, analysis, pairs, localByGlobal);
  return {
    ...declaration,
    property: isCustom ? originalProperty : property,
    valueTokens: rewritten
  };
}

function stripRule(state, strippedRules, rule, reason) {
  strippedRules.push({
    type: rule.type,
    selector: rule.selectorTokens ? serializeTokenSequence(rule.selectorTokens) : undefined,
    atRule: rule.name,
    reason,
    position: rule.start
  });
}

function stripDeclaration(strippedDeclarations, declaration, meta) {
  strippedDeclarations.push({
    property: declaration.property,
    selector: meta && meta.selector,
    atRule: meta && meta.atRule,
    position: declaration.start
  });
}

function analyzePreludeTokens(rule, policy, state, pairs) {
  if (rule.preludeTokens.length === 0 && (rule.name === 'media' || rule.name === 'supports' || rule.name === 'container')) {
    reportSecurityFinding(state, 'CSSCAGE_MALFORMED_CSS', 'conditional at-rule has an empty prelude', rule.nameToken, { atRule: rule.name });
    return null;
  }
  const analysis = analyzeValueTokens(rule.preludeTokens, policy, state, pairs, { atRule: rule.name });
  if (!analysis.ok) return null;
  return serializeTokenSequence(rule.preludeTokens);
}

function atRuleBlockedCode(name) {
  if (name === 'import') return 'CSSCAGE_AT_IMPORT_BLOCKED';
  if (name === 'namespace') return 'CSSCAGE_AT_NAMESPACE_BLOCKED';
  if (name === 'charset') return 'CSSCAGE_AT_CHARSET_BLOCKED';
  if (name === 'font-face') return 'CSSCAGE_FONT_FACE_BLOCKED';
  return null;
}

function selectorAlreadyScoped(selector, scopeSelector) {
  if (!scopeSelector || !selector.startsWith(scopeSelector)) return false;
  const rest = selector.slice(scopeSelector.length);
  if (rest.length === 0) return true;
  if (/^\s*(?:[+~]|\|\|)/u.test(rest)) return false;
  if (rest[0] === ' ' || rest[0] === '\t' || rest[0] === '\n' || rest[0] === '\f' || rest[0] === '\r') return true;
  return rest[0] === '>';
}

function sanitizeOneRule(rule, policy, state, pairs, sanitizedChildren, strippedRules, strippedDeclarations, scopeSelector, parentMeta) {
  if (rule.type === 'qualified-rule' || rule.type === 'keyframe-rule') {
    const isKeyframe = rule.type === 'keyframe-rule';
    const selectorReport = (code, message, token) => reportSecurityFinding(state, code, message, token || rule.selectorTokens[0] || null, { atRule: parentMeta.atRule });
    const selectors = isKeyframe
      ? sanitizeKeyframeSelectorList(rule.selectorTokens, selectorReport)
      : sanitizeSelectorList(rule.selectorTokens, policy, selectorReport);
    if (selectors.length === 0) {
      stripRule(state, strippedRules, rule, 'all selectors were stripped');
      return null;
    }
    const finalSelectors = isKeyframe || !scopeSelector ? selectors : selectors.map((selector) => selectorAlreadyScoped(selector, scopeSelector) ? selector : scopeSelector + ' ' + selector);
    const declarations = [];
    const meta = { selector: finalSelectors.join(','), atRule: parentMeta.atRule };
    for (const declaration of rule.declarations) {
      const clean = sanitizeDeclaration(declaration, policy, state, pairs, meta);
      if (clean) declarations.push(clean);
      else stripDeclaration(strippedDeclarations, declaration, meta);
    }
    if (declarations.length === 0) {
      stripRule(state, strippedRules, rule, 'all declarations were stripped');
      return null;
    }
    return {
      kind: rule.type,
      selectors: finalSelectors,
      declarations
    };
  }

  const blockedCode = atRuleBlockedCode(rule.name);
  if (blockedCode) {
    reportSecurityFinding(state, blockedCode, '@' + rule.name + ' is blocked because it can load external resources or alter parsing', rule.nameToken, { atRule: rule.name });
    stripRule(state, strippedRules, rule, 'blocked at-rule');
    return null;
  }
  if (!policy.allowedAtRuleSet[rule.name] === true || (rule.name === 'keyframes' && !policy.allowKeyframes)) {
    reportSecurityFinding(state, 'CSSCAGE_DISALLOWED_AT_RULE', '@' + rule.name + ' is not in the at-rule allowlist', rule.nameToken, { atRule: rule.name });
    stripRule(state, strippedRules, rule, 'at-rule is not allowed');
    return null;
  }
  const prelude = analyzePreludeTokens(rule, policy, state, pairs);
  if (prelude === null) {
    stripRule(state, strippedRules, rule, 'at-rule prelude was stripped');
    return null;
  }
  if (rule.block === null) {
    if (rule.name !== 'layer') {
      reportSecurityFinding(state, 'CSSCAGE_DISALLOWED_AT_RULE', 'only @layer statement at-rules are allowed', rule.nameToken, { atRule: rule.name });
      stripRule(state, strippedRules, rule, 'statement at-rule is not allowed');
      return null;
    }
    return { kind: 'at-rule', name: rule.name, prelude, children: [], statement: true };
  }
  const children = [];
  for (const child of rule.children || []) {
    const clean = sanitizedChildren.get(child);
    if (clean) children.push(clean);
  }
  if (children.length === 0 && rule.name !== 'layer') {
    stripRule(state, strippedRules, rule, 'at-rule became empty after sanitization');
    return null;
  }
  return { kind: 'at-rule', name: rule.name, prelude, children, statement: false };
}

function serializeCleanRuleForest(rules) {
  let output = '';
  const stack = [];
  for (let index = rules.length - 1; index >= 0; index -= 1) stack.push(rules[index]);
  while (stack.length > 0) {
    const item = stack.pop();
    if (typeof item === 'string') {
      output += item;
      continue;
    }
    if (item.kind === 'qualified-rule' || item.kind === 'keyframe-rule') {
      output += item.selectors.join(',') + '{' + item.declarations.map((declaration) => serializeDeclaration(declaration)).join('') + '}';
      continue;
    }
    const header = '@' + item.name + (item.prelude ? ' ' + item.prelude : '');
    if (item.statement) {
      output += header + ';';
      continue;
    }
    output += header + '{';
    stack.push('}');
    for (let index = item.children.length - 1; index >= 0; index -= 1) stack.push(item.children[index]);
  }
  return output;
}

function countRulesAndDeclarations(rules, stats) {
  const stack = rules.slice();
  while (stack.length > 0) {
    const rule = stack.pop();
    stats.inputRules += 1;
    stats.inputDeclarations += rule.declarations ? rule.declarations.length : 0;
    if (rule.children) {
      for (let index = rule.children.length - 1; index >= 0; index -= 1) stack.push(rule.children[index]);
    }
  }
}

export function sanitizeParsedStylesheet(root, tokens, pairs, policy, state, stats) {
  const strippedRules = [];
  const strippedDeclarations = [];
  countRulesAndDeclarations(root.rules, stats);
  if (stats.inputRules > policy.maxRules) {
    addFinding(state, { code: 'CSSCAGE_TOO_MANY_RULES', message: 'stylesheet exceeds the rule bound', limit: policy.maxRules, position: 0 });
    state.failClosed = true;
  }
  if (stats.inputDeclarations > policy.maxDeclarations) {
    addFinding(state, { code: 'CSSCAGE_TOO_MANY_DECLARATIONS', message: 'stylesheet exceeds the declaration bound', limit: policy.maxDeclarations, position: 0 });
    state.failClosed = true;
  }

  let scopeSelector = null;
  if (policy.scopeSelector !== null && !state.failClosed) {
    scopeSelector = validateScopeSelectorText(policy.scopeSelector, tokenizeCss, policy, (code, message, token) => {
      reportSecurityFinding(state, code, message, token, {});
    });
    if (scopeSelector === null) state.failClosed = true;
  }

  const preorder = [];
  const parentAtRules = new Map();
  const initialStack = [];
  for (let index = root.rules.length - 1; index >= 0; index -= 1) initialStack.push({ rule: root.rules[index], atRule: null });
  while (initialStack.length > 0) {
    const item = initialStack.pop();
    const rule = item.rule;
    preorder.push(rule);
    if (item.atRule) parentAtRules.set(rule, item.atRule);
    if (rule.children) {
      const childAtRule = rule.type === 'at-rule' ? rule.name : item.atRule;
      for (let index = rule.children.length - 1; index >= 0; index -= 1) initialStack.push({ rule: rule.children[index], atRule: childAtRule });
    }
  }

  const sanitizedChildren = new Map();
  for (let index = preorder.length - 1; index >= 0; index -= 1) {
    const rule = preorder[index];
    const clean = sanitizeOneRule(rule, policy, state, pairs, sanitizedChildren, strippedRules, strippedDeclarations, scopeSelector, { atRule: parentAtRules.get(rule) || null });
    if (clean) sanitizedChildren.set(rule, clean);
  }

  const outputRules = [];
  if (!state.failClosed) {
    for (const rule of root.rules) {
      const clean = sanitizedChildren.get(rule);
      if (clean) outputRules.push(clean);
    }
  }
  const css = state.failClosed ? '' : serializeCleanRuleForest(outputRules);
  stats.outputRules = outputRules.length;
  stats.outputDeclarations = countOutputDeclarations(outputRules);
  return { css, strippedRules, strippedDeclarations };
}

function countOutputDeclarations(rules) {
  let count = 0;
  const stack = rules.slice();
  while (stack.length > 0) {
    const rule = stack.pop();
    if (rule.declarations) count += rule.declarations.length;
    if (rule.children) {
      for (let index = rule.children.length - 1; index >= 0; index -= 1) stack.push(rule.children[index]);
    }
  }
  return count;
}

export function sanitizeParsedInlineStyle(tokens, pairs, policy, state, stats) {
  const strippedDeclarations = [];
  const parsed = parseDeclarationList(tokens, 0, tokens.length);
  for (const error of parsed.errors) {
    addFinding(state, { code: error.code, message: error.reason, position: error.position });
    state.failClosed = true;
  }
  stats.inputDeclarations = parsed.declarations.length;
  if (parsed.declarations.length > policy.maxDeclarations) {
    addFinding(state, { code: 'CSSCAGE_TOO_MANY_DECLARATIONS', message: 'inline style exceeds the declaration bound', limit: policy.maxDeclarations, position: 0 });
    state.failClosed = true;
  }
  const cleanDeclarations = [];
  if (!state.failClosed) {
    for (const declaration of parsed.declarations) {
      const clean = sanitizeDeclaration(declaration, policy, state, pairs, {});
      if (clean) cleanDeclarations.push(clean);
      else stripDeclaration(strippedDeclarations, declaration, {});
    }
  }
  const style = state.failClosed ? '' : cleanDeclarations.map((declaration) => serializeDeclaration(declaration)).join('');
  stats.outputDeclarations = cleanDeclarations.length;
  return { style, strippedRules: [], strippedDeclarations };
}

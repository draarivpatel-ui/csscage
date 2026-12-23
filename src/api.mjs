import { CssCageError, csscageIsError } from './errors.mjs';
import { normalizeCssPolicyOptions } from './policy.mjs';
import { computeBlockPairs, parseCssStylesheet } from './parser.mjs';
import { addFinding, createSecurityState, sanitizeParsedInlineStyle, sanitizeParsedStylesheet } from './sanitizer.mjs';
import { tokenizeCss } from './tokenizer.mjs';

function utf8ByteLength(text) {
  return Buffer.byteLength(text, 'utf8');
}

function createLineIndexer(text) {
  const starts = [0];
  for (let index = 0; index < text.length; index += 1) {
    if (text.charCodeAt(index) === 10) starts.push(index + 1);
  }
  return (position) => {
    let low = 0;
    let high = starts.length - 1;
    while (low < high) {
      const middle = (low + high + 1) >> 1;
      if (starts[middle] <= position) low = middle;
      else high = middle - 1;
    }
    return { line: low + 1, column: position - starts[low] + 1 };
  };
}

function isBidiControl(code) {
  return (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069) || code === 0x061c || code === 0x200e || code === 0x200f;
}

function validateInputText(text, policy, state, stats) {
  if (typeof text !== 'string') {
    addFinding(state, { code: 'CSSCAGE_INVALID_INPUT', message: 'input must be a string', position: null });
    state.failClosed = true;
    return null;
  }
  const bytes = utf8ByteLength(text);
  stats.inputBytes = bytes;
  if (bytes > policy.maxBytes) {
    addFinding(state, { code: 'CSSCAGE_INPUT_TOO_LARGE', message: 'input exceeds the byte bound', position: 0, limit: policy.maxBytes });
    state.failClosed = true;
    return text;
  }

  let invalidReported = false;
  let bidiReported = false;
  let surrogateReported = false;
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (index + 1 >= text.length || text.charCodeAt(index + 1) < 0xdc00 || text.charCodeAt(index + 1) > 0xdfff) {
        if (!surrogateReported) {
          addFinding(state, { code: 'CSSCAGE_UNPAIRED_SURROGATE', message: 'input contains an unpaired surrogate', position: index });
          surrogateReported = true;
          state.failClosed = true;
        }
        continue;
      }
      index += 1;
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      if (!surrogateReported) {
        addFinding(state, { code: 'CSSCAGE_UNPAIRED_SURROGATE', message: 'input contains an unpaired surrogate', position: index });
        surrogateReported = true;
        state.failClosed = true;
      }
      continue;
    }
    const allowedWhitespace = code === 9 || code === 10 || code === 12 || code === 13;
    if ((code < 32 && !allowedWhitespace) || code === 127 || (code >= 128 && code <= 159)) {
      if (!invalidReported) {
        addFinding(state, { code: 'CSSCAGE_DISALLOWED_CONTROL_CHARACTER', message: 'input contains a disallowed control character', position: index });
        invalidReported = true;
        state.failClosed = true;
      }
      continue;
    }
    if (isBidiControl(code)) {
      if (!bidiReported) {
        addFinding(state, { code: 'CSSCAGE_DISALLOWED_BIDI_CONTROL', message: 'input contains a bidirectional override or isolate control', position: index });
        bidiReported = true;
        state.failClosed = true;
      }
    }
  }

  if (text.toLowerCase().includes('</style')) {
    addFinding(state, { code: 'CSSCAGE_STYLE_BREAKOUT', message: 'input contains a literal style end-tag breakout sequence', position: text.toLowerCase().indexOf('</style') });
    state.failClosed = true;
  }
  return text;
}

function isNameLikeCode(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || (code >= 48 && code <= 57) ||
    code === 45 || code === 95 || code === 92 || code === 64 || code === 35 || code >= 128;
}

function detectCommentSplitting(text, comments, state) {
  for (const comment of comments) {
    const before = comment.start > 0 ? text.charCodeAt(comment.start - 1) : -1;
    const after = comment.end < text.length ? text.charCodeAt(comment.end) : -1;
    const beforeName = before >= 0 && isNameLikeCode(before);
    const afterName = after >= 0 && isNameLikeCode(after);
    if ((beforeName && afterName) || (beforeName && after === 40) || (before === 40 && afterName)) {
      addFinding(state, {
        code: 'CSSCAGE_COMMENT_SPLITTING',
        message: 'comment splits a CSS name or function in a way that can mutate after comment removal',
        position: comment.start
      });
      state.failClosed = true;
    }
    if (comment.content.toLowerCase().includes('</style')) {
      addFinding(state, { code: 'CSSCAGE_STYLE_BREAKOUT', message: 'comment contains a style breakout sequence', position: comment.start });
      state.failClosed = true;
    }
  }
}

function inspectDecodedTokenValues(tokens, state) {
  for (const token of tokens) {
    if ((token.type === 'ident' || token.type === 'function' || token.type === 'hash' || token.type === 'at-keyword' || token.type === 'string') && typeof token.value === 'string' && token.value.toLowerCase().includes('</style')) {
      addFinding(state, { code: 'CSSCAGE_STYLE_BREAKOUT', message: 'decoded CSS token contains a style breakout sequence', token });
      state.failClosed = true;
    }
  }
}

function emptyStats() {
  return {
    inputBytes: 0,
    outputBytes: 0,
    inputTokens: 0,
    inputRules: 0,
    inputDeclarations: 0,
    outputRules: 0,
    outputDeclarations: 0,
    strippedRules: 0,
    strippedDeclarations: 0,
    findings: 0
  };
}

function copyStats(stats, findingsCount) {
  return {
    inputBytes: stats.inputBytes,
    outputBytes: stats.outputBytes,
    inputTokens: stats.inputTokens,
    inputRules: stats.inputRules,
    inputDeclarations: stats.inputDeclarations,
    outputRules: stats.outputRules,
    outputDeclarations: stats.outputDeclarations,
    strippedRules: stats.strippedRules,
    strippedDeclarations: stats.strippedDeclarations,
    findings: findingsCount
  };
}

function freezeArrayOfObjects(items) {
  for (const item of items) Object.freeze(item);
  return Object.freeze(items.slice());
}

function cleanStrippedEntries(items) {
  return items.map((item) => {
    const output = {};
    for (const key of Object.keys(item)) {
      if (item[key] !== undefined) output[key] = item[key];
    }
    return output;
  });
}

function parseCommon(text, policy, state, stats) {
  const tokenized = tokenizeCss(text);
  stats.inputTokens = tokenized.tokens.length;
  detectCommentSplitting(text, tokenized.comments, state);
  inspectDecodedTokenValues(tokenized.tokens, state);
  for (const error of tokenized.errors) {
    addFinding(state, { code: 'CSSCAGE_MALFORMED_CSS', message: error.code, position: error.position });
    state.failClosed = true;
  }
  const paired = computeBlockPairs(tokenized.tokens, policy.maxNestingDepth);
  for (const error of paired.errors) {
    addFinding(state, {
      code: error.code,
      message: error.reason || 'maximum nesting depth exceeded',
      position: error.position,
      limit: policy.maxNestingDepth
    });
    state.failClosed = true;
  }
  return { tokens: tokenized.tokens, pairs: paired.pairs, comments: tokenized.comments };
}

function evaluate(input, options, mode, verifyCanonical = true) {
  const policy = normalizeCssPolicyOptions(options);
  const stats = emptyStats();
  const preliminaryText = typeof input === 'string' ? input : '';
  const state = createSecurityState(policy, createLineIndexer(preliminaryText));
  let text = validateInputText(input, policy, state, stats);
  if (text !== null && text.charCodeAt(0) === 0xfeff) text = ' ' + text.slice(1);
  let output = '';
  let strippedRules = [];
  let strippedDeclarations = [];

  if (text !== null) {
    const common = parseCommon(text, policy, state, stats);
    if (mode === 'stylesheet') {
      const parsed = parseCssStylesheet(common.tokens, common.pairs);
      for (const error of parsed.errors) {
        addFinding(state, { code: error.code, message: error.reason, position: error.position });
        state.failClosed = true;
      }
      const result = sanitizeParsedStylesheet(parsed, common.tokens, common.pairs, policy, state, stats);
      output = result.css;
      strippedRules = result.strippedRules;
      strippedDeclarations = result.strippedDeclarations;
    } else {
      const result = sanitizeParsedInlineStyle(common.tokens, common.pairs, policy, state, stats);
      output = result.style;
      strippedRules = result.strippedRules;
      strippedDeclarations = result.strippedDeclarations;
    }
  }

  if (state.failClosed) output = '';
  stats.outputBytes = utf8ByteLength(output);
  if (!state.failClosed && stats.outputBytes > policy.maxOutputBytes) {
    addFinding(state, { code: 'CSSCAGE_OUTPUT_TOO_LARGE', message: 'sanitized output exceeds the byte bound', position: 0, limit: policy.maxOutputBytes });
    state.failClosed = true;
  }
  if (!state.failClosed && output.toLowerCase().includes('</style')) {
    addFinding(state, { code: 'CSSCAGE_STYLE_BREAKOUT', message: 'serialized output contains a style end-tag breakout sequence', position: 0 });
    state.failClosed = true;
  }
  if (!state.failClosed && verifyCanonical && output.length > 0) {
    const verification = evaluate(output, options, mode, false);
    if (verification.output !== output) {
      addFinding(state, { code: 'CSSCAGE_MALFORMED_CSS', message: 'serialized output is not a stable canonical form; output was suppressed fail-closed', position: 0 });
      state.failClosed = true;
    }
  }
  if (state.failClosed) {
    output = '';
    stats.outputBytes = 0;
  }
  stats.strippedRules = strippedRules.length;
  stats.strippedDeclarations = strippedDeclarations.length;
  const finalStats = copyStats(stats, state.findings.length);
  return {
    output,
    changed: typeof input !== 'string' || input !== output,
    strippedRules: cleanStrippedEntries(strippedRules),
    strippedDeclarations: cleanStrippedEntries(strippedDeclarations),
    findings: state.findings.slice(),
    stats: finalStats
  };
}

function freezeSanitizeResult(result, key) {
  return Object.freeze({
    [key]: result.output,
    changed: result.changed,
    strippedRules: freezeArrayOfObjects(result.strippedRules),
    strippedDeclarations: freezeArrayOfObjects(result.strippedDeclarations),
    findings: freezeArrayOfObjects(result.findings),
    stats: Object.freeze({ ...result.stats })
  });
}

function freezeAuditReport(result) {
  return Object.freeze({
    safe: result.findings.length === 0,
    findings: freezeArrayOfObjects(result.findings),
    stats: Object.freeze({ ...result.stats })
  });
}

export function sanitizeCss(input, options) {
  return freezeSanitizeResult(evaluate(input, options, 'stylesheet'), 'css');
}

export function sanitizeInlineStyle(input, options) {
  return freezeSanitizeResult(evaluate(input, options, 'inline'), 'style');
}

export function auditCss(input, options) {
  return freezeAuditReport(evaluate(input, options, 'stylesheet'));
}

export function auditInlineStyle(input, options) {
  return freezeAuditReport(evaluate(input, options, 'inline'));
}

export function validateCss(input, options) {
  return auditCss(input, options).safe;
}

export function isSafeCss(input, options) {
  return validateCss(input, options);
}

export function validateInlineStyle(input, options) {
  return auditInlineStyle(input, options).safe;
}

export function isSafeInlineStyle(input, options) {
  return validateInlineStyle(input, options);
}

function throwForUnsafeReport(report) {
  const first = report.findings[0];
  const details = {};
  for (const key of Object.keys(first)) {
    if (key !== 'code' && key !== 'message' && key !== 'severity') details[key] = first[key];
  }
  const error = new CssCageError(first.code, first.message, details);
  error.findings = report.findings;
  error.stats = report.stats;
  throw error;
}

export function assertSafeCss(input, options) {
  const report = auditCss(input, options);
  if (report.safe) return report;
  throwForUnsafeReport(report);
}

export function assertSafeInlineStyle(input, options) {
  const report = auditInlineStyle(input, options);
  if (report.safe) return report;
  throwForUnsafeReport(report);
}

export { csscageIsError };

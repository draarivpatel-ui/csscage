const TAB = 9;
const LF = 10;
const FF = 12;
const CR = 13;
const SPACE = 32;
const REPLACEMENT = 0xfffd;

export function isCssWhitespaceCode(code) {
  return code === TAB || code === LF || code === FF || code === CR || code === SPACE;
}

export function isDigitCode(code) {
  return code >= 48 && code <= 57;
}

function isHexDigitCode(code) {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}

function isAsciiLetterCode(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isIdentStartCode(code) {
  return isAsciiLetterCode(code) || code === 95 || code >= 128;
}

function isIdentCharCode(code) {
  return isIdentStartCode(code) || isDigitCode(code) || code === 45;
}

function codePointAt(text, index) {
  if (index >= text.length) return -1;
  const first = text.charCodeAt(index);
  if (first >= 0xd800 && first <= 0xdbff && index + 1 < text.length) {
    const second = text.charCodeAt(index + 1);
    if (second >= 0xdc00 && second <= 0xdfff) return ((first - 0xd800) * 0x400) + second - 0xdc00 + 0x10000;
  }
  return first;
}

function codePointWidth(code) {
  return code > 0xffff ? 2 : 1;
}

function isNewlineCode(code) {
  return code === LF || code === CR || code === FF;
}

function validEscapeAt(text, index) {
  if (text.charCodeAt(index) !== 92) return false;
  if (index + 1 >= text.length) return false;
  return !isNewlineCode(text.charCodeAt(index + 1));
}

function consumeEscapedCodePoint(text, index) {
  let cursor = index + 1;
  if (cursor >= text.length) return { value: REPLACEMENT, end: cursor, bad: true };
  let code = text.charCodeAt(cursor);
  if (isHexDigitCode(code)) {
    let hex = '';
    let count = 0;
    while (cursor < text.length && count < 6 && isHexDigitCode(text.charCodeAt(cursor))) {
      hex += text[cursor];
      cursor += 1;
      count += 1;
    }
    if (cursor < text.length && isCssWhitespaceCode(text.charCodeAt(cursor))) {
      if (text.charCodeAt(cursor) === CR && cursor + 1 < text.length && text.charCodeAt(cursor + 1) === LF) cursor += 2;
      else cursor += 1;
    }
    let value = Number.parseInt(hex, 16);
    if (value === 0 || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) value = REPLACEMENT;
    return { value, end: cursor, bad: false };
  }
  if (isNewlineCode(code)) return { value: -1, end: cursor + 1, bad: true };
  if (code >= 0xd800 && code <= 0xdbff && cursor + 1 < text.length) {
    const second = text.charCodeAt(cursor + 1);
    if (second >= 0xdc00 && second <= 0xdfff) {
      code = ((code - 0xd800) * 0x400) + second - 0xdc00 + 0x10000;
      return { value: code, end: cursor + 2, bad: false };
    }
  }
  return { value: code, end: cursor + 1, bad: false };
}

function consumeName(text, index) {
  let cursor = index;
  let value = '';
  let bad = false;
  while (cursor < text.length) {
    const code = codePointAt(text, cursor);
    if (isIdentCharCode(code)) {
      value += String.fromCodePoint(code);
      cursor += codePointWidth(code);
      continue;
    }
    if (validEscapeAt(text, cursor)) {
      const escaped = consumeEscapedCodePoint(text, cursor);
      cursor = escaped.end;
      if (escaped.bad || escaped.value < 0) {
        bad = true;
      } else {
        value += String.fromCodePoint(escaped.value);
      }
      continue;
    }
    break;
  }
  return { value, end: cursor, bad };
}

function startsIdent(text, index) {
  if (index >= text.length) return false;
  const first = codePointAt(text, index);
  if (first === 45) {
    if (index + 1 >= text.length) return false;
    const second = codePointAt(text, index + 1);
    return second === 45 || isIdentStartCode(second) || validEscapeAt(text, index + 1);
  }
  if (isIdentStartCode(first)) return true;
  return validEscapeAt(text, index);
}

function startsNumber(text, index) {
  const first = index < text.length ? text.charCodeAt(index) : -1;
  const second = index + 1 < text.length ? text.charCodeAt(index + 1) : -1;
  const third = index + 2 < text.length ? text.charCodeAt(index + 2) : -1;
  if (first === 43 || first === 45) {
    if (isDigitCode(second)) return true;
    return second === 46 && isDigitCode(third);
  }
  if (first === 46) return isDigitCode(second);
  return isDigitCode(first);
}

function consumeNumber(text, index) {
  let cursor = index;
  if (cursor < text.length && (text.charCodeAt(cursor) === 43 || text.charCodeAt(cursor) === 45)) cursor += 1;
  while (cursor < text.length && isDigitCode(text.charCodeAt(cursor))) cursor += 1;
  if (cursor + 1 < text.length && text.charCodeAt(cursor) === 46 && isDigitCode(text.charCodeAt(cursor + 1))) {
    cursor += 1;
    while (cursor < text.length && isDigitCode(text.charCodeAt(cursor))) cursor += 1;
  }
  if (cursor < text.length && (text.charCodeAt(cursor) === 69 || text.charCodeAt(cursor) === 101)) {
    let exponentEnd = cursor + 1;
    if (exponentEnd < text.length && (text.charCodeAt(exponentEnd) === 43 || text.charCodeAt(exponentEnd) === 45)) exponentEnd += 1;
    if (exponentEnd < text.length && isDigitCode(text.charCodeAt(exponentEnd))) {
      cursor = exponentEnd;
      while (cursor < text.length && isDigitCode(text.charCodeAt(cursor))) cursor += 1;
    }
  }
  const repr = text.slice(index, cursor);
  return { repr, end: cursor, value: Number(repr) };
}

function makeToken(type, start, end, extra) {
  return Object.freeze({ type, start, end, ...(extra || {}) });
}


function consumeBadUrlRemnants(text, index) {
  let cursor = index;
  while (cursor < text.length) {
    if (text.charCodeAt(cursor) === 41) return cursor + 1;
    if (validEscapeAt(text, cursor)) {
      const escaped = consumeEscapedCodePoint(text, cursor);
      cursor = escaped.end;
    } else {
      cursor += 1;
    }
  }
  return cursor;
}

function consumeUrlToken(text, index, errors) {
  let cursor = index;
  let value = '';
  let bad = false;
  while (cursor < text.length && isCssWhitespaceCode(text.charCodeAt(cursor))) cursor += 1;
  while (cursor < text.length) {
    const codeUnit = text.charCodeAt(cursor);
    if (codeUnit === 41) {
      return {
        token: makeToken(bad ? 'bad-url' : 'url', index, cursor + 1, { value, bad }),
        end: cursor + 1
      };
    }
    if (isCssWhitespaceCode(codeUnit)) {
      while (cursor < text.length && isCssWhitespaceCode(text.charCodeAt(cursor))) cursor += 1;
      if (cursor < text.length && text.charCodeAt(cursor) === 41) {
        return {
          token: makeToken(bad ? 'bad-url' : 'url', index, cursor + 1, { value, bad }),
          end: cursor + 1
        };
      }
      errors.push({ code: 'bad-url-whitespace', position: cursor });
      return { token: makeToken('bad-url', index, cursor, { value, bad: true }), end: consumeBadUrlRemnants(text, cursor) };
    }
    if (codeUnit === 34 || codeUnit === 39 || codeUnit === 40 || (codeUnit < 32 && codeUnit !== 9) || codeUnit === 127) {
      errors.push({ code: 'bad-url-character', position: cursor });
      return { token: makeToken('bad-url', index, cursor, { value, bad: true }), end: consumeBadUrlRemnants(text, cursor) };
    }
    if (codeUnit === 92) {
      if (!validEscapeAt(text, cursor)) {
        errors.push({ code: 'bad-url-escape', position: cursor });
        return { token: makeToken('bad-url', index, cursor, { value, bad: true }), end: consumeBadUrlRemnants(text, cursor) };
      }
      const escaped = consumeEscapedCodePoint(text, cursor);
      cursor = escaped.end;
      if (!escaped.bad && escaped.value >= 0) value += String.fromCodePoint(escaped.value);
      continue;
    }
    const code = codePointAt(text, cursor);
    value += String.fromCodePoint(code);
    cursor += codePointWidth(code);
  }
  errors.push({ code: 'unterminated-url', position: index });
  return { token: makeToken('bad-url', index, cursor, { value, bad: true }), end: cursor };
}

function consumeStringToken(text, index, errors) {
  const quote = text.charCodeAt(index);
  let cursor = index + 1;
  let value = '';
  let bad = false;
  while (cursor < text.length) {
    const codeUnit = text.charCodeAt(cursor);
    if (codeUnit === quote) {
      return { token: makeToken('string', index, cursor + 1, { value, bad }), end: cursor + 1 };
    }
    if (isNewlineCode(codeUnit)) {
      errors.push({ code: 'bad-string-newline', position: cursor });
      bad = true;
      return { token: makeToken('bad-string', index, cursor, { value, bad: true }), end: cursor };
    }
    if (codeUnit === 92) {
      if (cursor + 1 >= text.length) {
        cursor += 1;
        continue;
      }
      const next = text.charCodeAt(cursor + 1);
      if (isNewlineCode(next)) {
        if (next === CR && cursor + 2 < text.length && text.charCodeAt(cursor + 2) === LF) cursor += 3;
        else cursor += 2;
        continue;
      }
      const escaped = consumeEscapedCodePoint(text, cursor);
      cursor = escaped.end;
      if (escaped.bad || escaped.value < 0) {
        bad = true;
        errors.push({ code: 'bad-escape', position: cursor });
      } else {
        value += String.fromCodePoint(escaped.value);
      }
      continue;
    }
    const code = codePointAt(text, cursor);
    value += String.fromCodePoint(code);
    cursor += codePointWidth(code);
  }
  errors.push({ code: 'unterminated-string', position: index });
  return { token: makeToken('bad-string', index, cursor, { value, bad: true }), end: cursor };
}

export function tokenizeCss(text) {
  const tokens = [];
  const comments = [];
  const errors = [];
  let cursor = 0;
  while (cursor < text.length) {
    const start = cursor;
    const codeUnit = text.charCodeAt(cursor);
    const code = codePointAt(text, cursor);

    if (isCssWhitespaceCode(codeUnit)) {
      cursor += 1;
      while (cursor < text.length && isCssWhitespaceCode(text.charCodeAt(cursor))) cursor += 1;
      tokens.push(makeToken('whitespace', start, cursor));
      continue;
    }

    if (codeUnit === 47 && cursor + 1 < text.length && text.charCodeAt(cursor + 1) === 42) {
      const commentStart = cursor;
      cursor += 2;
      let terminated = false;
      while (cursor < text.length) {
        if (text.charCodeAt(cursor) === 42 && cursor + 1 < text.length && text.charCodeAt(cursor + 1) === 47) {
          terminated = true;
          comments.push(Object.freeze({ start: commentStart, end: cursor + 2, content: text.slice(commentStart + 2, cursor), terminated }));
          cursor += 2;
          break;
        }
        cursor += 1;
      }
      if (!terminated) {
        comments.push(Object.freeze({ start: commentStart, end: text.length, content: text.slice(commentStart + 2), terminated: false }));
        errors.push({ code: 'unterminated-comment', position: commentStart });
        cursor = text.length;
      }
      continue;
    }

    if (codeUnit === 34 || codeUnit === 39) {
      const result = consumeStringToken(text, cursor, errors);
      tokens.push(result.token);
      cursor = result.end;
      continue;
    }

    if (codeUnit === 35) {
      if (cursor + 1 < text.length && (isIdentCharCode(codePointAt(text, cursor + 1)) || validEscapeAt(text, cursor + 1))) {
        const name = consumeName(text, cursor + 1);
        tokens.push(makeToken('hash', start, name.end, { value: name.value, isId: startsIdent(text, cursor + 1), bad: name.bad }));
        cursor = name.end;
      } else {
        tokens.push(makeToken('delim', start, start + 1, { value: '#' }));
        cursor += 1;
      }
      continue;
    }

    if (codeUnit === 40) {
      tokens.push(makeToken('(', start, start + 1));
      cursor += 1;
      continue;
    }
    if (codeUnit === 41) {
      tokens.push(makeToken(')', start, start + 1));
      cursor += 1;
      continue;
    }
    if (codeUnit === 91) {
      tokens.push(makeToken('[', start, start + 1));
      cursor += 1;
      continue;
    }
    if (codeUnit === 93) {
      tokens.push(makeToken(']', start, start + 1));
      cursor += 1;
      continue;
    }
    if (codeUnit === 123) {
      tokens.push(makeToken('{', start, start + 1));
      cursor += 1;
      continue;
    }
    if (codeUnit === 125) {
      tokens.push(makeToken('}', start, start + 1));
      cursor += 1;
      continue;
    }
    if (codeUnit === 44) {
      tokens.push(makeToken(',', start, start + 1));
      cursor += 1;
      continue;
    }
    if (codeUnit === 58) {
      tokens.push(makeToken(':', start, start + 1));
      cursor += 1;
      continue;
    }
    if (codeUnit === 59) {
      tokens.push(makeToken(';', start, start + 1));
      cursor += 1;
      continue;
    }

    if (codeUnit === 60 && text.slice(cursor, cursor + 4) === '<!--') {
      tokens.push(makeToken('cdo', start, start + 4));
      cursor += 4;
      continue;
    }
    if (codeUnit === 45 && text.slice(cursor, cursor + 3) === '-->') {
      tokens.push(makeToken('cdc', start, start + 3));
      cursor += 3;
      continue;
    }

    if (startsNumber(text, cursor)) {
      const number = consumeNumber(text, cursor);
      cursor = number.end;
      if (startsIdent(text, cursor)) {
        const unit = consumeName(text, cursor);
        tokens.push(makeToken('dimension', start, unit.end, {
          repr: number.repr,
          numberValue: number.value,
          unit: unit.value,
          bad: unit.bad
        }));
        cursor = unit.end;
      } else if (text.charCodeAt(cursor) === 37) {
        tokens.push(makeToken('percentage', start, cursor + 1, {
          repr: number.repr,
          numberValue: number.value
        }));
        cursor += 1;
      } else {
        tokens.push(makeToken('number', start, cursor, {
          repr: number.repr,
          numberValue: number.value
        }));
      }
      continue;
    }

    if (codeUnit === 64) {
      if (startsIdent(text, cursor + 1)) {
        const name = consumeName(text, cursor + 1);
        tokens.push(makeToken('at-keyword', start, name.end, { value: name.value, bad: name.bad }));
        cursor = name.end;
      } else {
        tokens.push(makeToken('delim', start, start + 1, { value: '@' }));
        cursor += 1;
      }
      continue;
    }

    if (startsIdent(text, cursor)) {
      const name = consumeName(text, cursor);
      cursor = name.end;
      if (text.charCodeAt(cursor) === 40) {
        let lookahead = cursor + 1;
        while (lookahead < text.length && isCssWhitespaceCode(text.charCodeAt(lookahead))) lookahead += 1;
        const quotedUrl = lookahead < text.length && (text.charCodeAt(lookahead) === 34 || text.charCodeAt(lookahead) === 39);
        if (name.value.toLowerCase() === 'url' && !quotedUrl) {
          const result = consumeUrlToken(text, cursor + 1, errors);
          tokens.push(result.token);
          cursor = result.end;
        } else {
          tokens.push(makeToken('function', start, cursor + 1, { value: name.value, bad: name.bad }));
          cursor += 1;
        }
      } else {
        tokens.push(makeToken('ident', start, cursor, { value: name.value, bad: name.bad }));
      }
      continue;
    }

    if (codeUnit === 92 && !validEscapeAt(text, cursor)) errors.push({ code: 'bad-escape', position: cursor });
    tokens.push(makeToken('delim', start, start + codePointWidth(code), { value: String.fromCodePoint(code) }));
    cursor += codePointWidth(code);
  }
  const indexedTokens = tokens.map((token, index) => Object.freeze({ ...token, index }));
  return { tokens: Object.freeze(indexedTokens), comments: Object.freeze(comments), errors: Object.freeze(errors) };
}

export function tokenListText(tokens) {
  let output = '';
  for (const token of tokens) {
    if (token.type === 'whitespace') output += ' ';
    else if (token.type === 'function') output += (token.value || '') + '(';
    else if (token.type === 'at-keyword') output += '@' + (token.value || '');
    else if (token.type === 'hash') output += '#' + (token.value || '');
    else if (token.type === 'ident') output += token.value || '';
    else if (token.type === 'url' || token.type === 'bad-url') output += token.value || '';
    else if (token.type === 'string' || token.type === 'bad-string') output += token.value || '';
    else if (token.type === 'number' || token.type === 'percentage') output += token.repr || '';
    else if (token.type === 'dimension') output += (token.repr || '') + (token.unit || '');
    else if (token.type === 'delim') output += token.value || '';
    else if (token.type.length === 1) output += token.type;
    else if (token.type === 'cdo') output += '<!--';
    else if (token.type === 'cdc') output += '-->';
  }
  return output;
}

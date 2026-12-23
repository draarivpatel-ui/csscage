function hexEscape(code) {
  return '\\' + code.toString(16).padStart(6, '0');
}

function isAsciiLetter(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isDigit(code) {
  return code >= 48 && code <= 57;
}

function isIdentStart(code) {
  return isAsciiLetter(code) || code === 95 || code >= 128;
}

function isIdentChar(code) {
  return isIdentStart(code) || isDigit(code) || code === 45;
}

export function serializeIdentifier(value, digitMayStart = false) {
  const text = String(value);
  let output = '';
  let index = 0;
  let logicalIndex = 0;
  while (index < text.length) {
    const code = text.codePointAt(index);
    const width = code > 0xffff ? 2 : 1;
    const firstDigit = logicalIndex === 0 && isDigit(code);
    const secondDigitAfterDash = logicalIndex === 1 && isDigit(code) && text.charCodeAt(0) === 45;
    if (!isIdentChar(code) || (!digitMayStart && (firstDigit || secondDigitAfterDash)) || code === 0xfeff) output += hexEscape(code);
    else output += String.fromCodePoint(code);
    index += width;
    logicalIndex += 1;
  }
  return output;
}

export function serializeString(value) {
  const text = String(value);
  let output = '"';
  let index = 0;
  while (index < text.length) {
    const code = text.codePointAt(index);
    const width = code > 0xffff ? 2 : 1;
    if (code === 34 || code === 92) output += '\\' + String.fromCodePoint(code);
    else if (code < 32 || code === 127 || (code >= 128 && code <= 159) || code === 60 || code === 0x2028 || code === 0x2029 || code === 0xfeff) output += hexEscape(code);
    else output += String.fromCodePoint(code);
    index += width;
  }
  return output + '"';
}

function serializeNumberRepr(repr) {
  return String(repr).toLowerCase();
}

export function serializeToken(token) {
  switch (token.type) {
    case 'ident': return serializeIdentifier(token.value);
    case 'function': return serializeIdentifier(token.value) + '(';
    case 'at-keyword': return '@' + serializeIdentifier(token.value);
    case 'hash': return '#' + serializeIdentifier(token.value, !token.isId);
    case 'string':
    case 'bad-string': return serializeString(token.value);
    case 'url':
    case 'bad-url': return 'url(' + serializeString(token.value) + ')';
    case 'number': return serializeNumberRepr(token.repr);
    case 'percentage': return serializeNumberRepr(token.repr) + '%';
    case 'dimension': return serializeNumberRepr(token.repr) + serializeIdentifier(token.unit);
    case 'delim': return token.value;
    case 'cdo': return '<!--';
    case 'cdc': return '-->';
    case 'whitespace': return ' ';
    case '(':
    case ')':
    case '[':
    case ']':
    case '{':
    case '}':
    case ':':
    case ';':
    case ',': return token.type;
    default: return '';
  }
}

function tokenEndsIdentLike(token) {
  return token.type === 'ident' || token.type === 'dimension' || token.type === 'hash' || token.type === 'at-keyword';
}

function tokenStartsIdentLike(token) {
  return token.type === 'ident' || token.type === 'function' || token.type === 'dimension' || token.type === 'at-keyword';
}

function tokenIsNumeric(token) {
  return token.type === 'number' || token.type === 'percentage' || token.type === 'dimension';
}

function isClosingToken(token) {
  return token.type === ')' || token.type === ']' || token.type === '}' || token.type === ',' || token.type === ';';
}

function isOpeningToken(token) {
  return token.type === '(' || token.type === '[' || token.type === '{';
}

function needsSeparator(previous, current) {
  if (!previous || !current) return false;
  if (previous.type === 'string' || previous.type === 'bad-string' || current.type === 'string' || current.type === 'bad-string') return false;
  if (isOpeningToken(current) || isClosingToken(current)) return false;
  if (previous.type === 'function' || isOpeningToken(previous)) return false;
  if (tokenEndsIdentLike(previous) && tokenStartsIdentLike(current)) return true;
  if (tokenEndsIdentLike(previous) && tokenIsNumeric(current)) return true;
  if (tokenIsNumeric(previous) && (tokenStartsIdentLike(current) || tokenIsNumeric(current))) return true;
  if (tokenIsNumeric(previous) && current.type === 'delim' && (current.value === '.' || current.value === '+' || current.value === '-')) return true;
  if ((previous.type === 'delim' && (previous.value === '+' || previous.value === '-' || previous.value === '.')) && tokenIsNumeric(current)) return true;
  if (previous.type === 'number' && current.type === 'delim' && current.value === '%') return true;
  return false;
}

export function serializeTokenSequence(tokens) {
  let output = '';
  let previous = null;
  let pendingWhitespace = false;
  for (const token of tokens) {
    if (token.type === 'whitespace') {
      pendingWhitespace = output.length > 0;
      continue;
    }
    if (pendingWhitespace && !isClosingToken(token) && previous && previous.type !== 'function' && !isOpeningToken(previous)) output += ' ';
    else if (!pendingWhitespace && needsSeparator(previous, token)) output += ' ';
    output += serializeToken(token);
    previous = token;
    pendingWhitespace = false;
  }
  return output;
}

export function serializeDeclaration(declaration, valueTokens) {
  const tokens = valueTokens || declaration.valueTokens;
  return serializeIdentifier(declaration.property) + ':' + serializeTokenSequence(tokens) + (declaration.important ? ' !important' : '') + ';';
}

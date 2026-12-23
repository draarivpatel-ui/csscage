function isOpening(token) {
  return token.type === 'function' || token.type === '(' || token.type === '[' || token.type === '{';
}

function isClosing(token) {
  return token.type === ')' || token.type === ']' || token.type === '}';
}

function openingKind(token) {
  if (token.type === 'function' || token.type === '(') return ')';
  if (token.type === '[') return ']';
  if (token.type === '{') return '}';
  return null;
}

function trimTokenRange(tokens) {
  let start = 0;
  let end = tokens.length;
  while (start < end && tokens[start].type === 'whitespace') start += 1;
  while (end > start && tokens[end - 1].type === 'whitespace') end -= 1;
  return tokens.slice(start, end);
}

function freezeParsedTree(root, errors, tokens, pairs) {
  const stack = [root, errors, tokens, pairs];
  const seen = new Set();
  while (stack.length > 0) {
    const value = stack.pop();
    if (!value || typeof value !== 'object' || seen.has(value)) continue;
    seen.add(value);
    if (Array.isArray(value)) {
      for (const item of value) stack.push(item);
    } else {
      for (const key of Object.keys(value)) stack.push(value[key]);
    }
    Object.freeze(value);
  }
}

export function computeBlockPairs(tokens, maxNestingDepth) {
  const pairs = new Array(tokens.length).fill(-1);
  const stack = [];
  const errors = [];
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (isOpening(token)) {
      stack.push({ index, closeType: openingKind(token) });
      if (stack.length > maxNestingDepth) {
        errors.push({ code: 'CSSCAGE_NESTING_TOO_DEEP', position: token.start, depth: stack.length });
      }
      continue;
    }
    if (isClosing(token)) {
      const top = stack[stack.length - 1];
      if (!top || top.closeType !== token.type) {
        errors.push({ code: 'CSSCAGE_MALFORMED_CSS', position: token.start, reason: 'mismatched closing block' });
        continue;
      }
      stack.pop();
      pairs[top.index] = index;
      pairs[index] = top.index;
    }
  }
  for (const item of stack) {
    errors.push({ code: 'CSSCAGE_MALFORMED_CSS', position: tokens[item.index].start, reason: 'unclosed block' });
  }
  return { pairs, errors };
}

function skipInsignificant(tokens, index, end) {
  let cursor = index;
  while (cursor < end && (tokens[cursor].type === 'whitespace' || tokens[cursor].type === 'cdo' || tokens[cursor].type === 'cdc')) cursor += 1;
  return cursor;
}

function findPreludeBoundary(tokens, start, end) {
  let depth = 0;
  for (let index = start; index < end; index += 1) {
    const token = tokens[index];
    if (token.type === 'function' || token.type === '(' || token.type === '[') {
      depth += 1;
      continue;
    }
    if (token.type === ')' || token.type === ']') {
      depth -= 1;
      continue;
    }
    if (depth === 0 && token.type === ';') return { index, kind: 'semicolon' };
    if (depth === 0 && token.type === '{') return { index, kind: 'brace' };
  }
  return null;
}

function parseImportant(valueTokens) {
  let end = valueTokens.length;
  while (end > 0 && valueTokens[end - 1].type === 'whitespace') end -= 1;
  if (end === 0) return { tokens: valueTokens, important: false, malformed: false };
  const last = valueTokens[end - 1];
  if (last.type !== 'ident' || String(last.value).toLowerCase() !== 'important') {
    return { tokens: valueTokens, important: false, malformed: false };
  }
  let bangIndex = end - 2;
  while (bangIndex >= 0 && valueTokens[bangIndex].type === 'whitespace') bangIndex -= 1;
  if (bangIndex >= 0 && valueTokens[bangIndex].type === 'delim' && valueTokens[bangIndex].value === '!') {
    return { tokens: valueTokens.slice(0, bangIndex), important: true, malformed: false };
  }
  return { tokens: valueTokens, important: false, malformed: true };
}

export function parseDeclarationList(tokens, start, end) {
  const declarations = [];
  const errors = [];
  let segmentStart = start;
  let depth = 0;
  const segments = [];
  for (let index = start; index < end; index += 1) {
    const token = tokens[index];
    if (isOpening(token)) depth += 1;
    else if (isClosing(token)) depth -= 1;
    if (depth === 0 && token.type === ';') {
      segments.push([segmentStart, index]);
      segmentStart = index + 1;
    }
  }
  segments.push([segmentStart, end]);

  for (const pair of segments) {
    let cursor = pair[0];
    const segmentEnd = pair[1];
    while (cursor < segmentEnd && tokens[cursor].type === 'whitespace') cursor += 1;
    if (cursor >= segmentEnd) continue;
    const propertyToken = tokens[cursor];
    if (propertyToken.type !== 'ident') {
      errors.push({ code: 'CSSCAGE_MALFORMED_DECLARATION', position: propertyToken.start, reason: 'declaration does not start with a property name' });
      continue;
    }
    cursor += 1;
    while (cursor < segmentEnd && tokens[cursor].type === 'whitespace') cursor += 1;
    if (cursor >= segmentEnd || tokens[cursor].type !== ':') {
      errors.push({ code: 'CSSCAGE_MALFORMED_DECLARATION', position: propertyToken.start, reason: 'declaration is missing a colon' });
      continue;
    }
    cursor += 1;
    let valueEnd = segmentEnd;
    while (valueEnd > cursor && tokens[valueEnd - 1].type === 'whitespace') valueEnd -= 1;
    const rawValue = tokens.slice(cursor, valueEnd);
    const importantResult = parseImportant(rawValue);
    const valueTokens = trimTokenRange(importantResult.tokens);
    if (importantResult.malformed) {
      errors.push({ code: 'CSSCAGE_MALFORMED_DECLARATION', position: propertyToken.start, reason: 'malformed important modifier' });
      continue;
    }
    let hasBrace = false;
    for (const token of valueTokens) {
      if (token.type === '{' || token.type === '}') {
        hasBrace = true;
        break;
      }
    }
    if (hasBrace) {
      errors.push({ code: 'CSSCAGE_MALFORMED_DECLARATION', position: propertyToken.start, reason: 'brace block in a declaration value' });
      continue;
    }
    if (valueTokens.length === 0 && !propertyToken.value.startsWith('--')) {
      errors.push({ code: 'CSSCAGE_MALFORMED_DECLARATION', position: propertyToken.start, reason: 'declaration has an empty value' });
      continue;
    }
    declarations.push({
      type: 'declaration',
      property: propertyToken.value,
      propertyToken,
      valueTokens,
      important: importantResult.important,
      start: propertyToken.start,
      end: valueEnd > cursor ? tokens[valueEnd - 1].end : propertyToken.end
    });
  }
  return { declarations, errors };
}

function atRuleBlockKind(name) {
  if (name === 'media' || name === 'supports' || name === 'layer' || name === 'container' || name === 'scope' || name === 'document' || name === '-moz-document') return 'rules';
  if (name === 'keyframes' || name === '-webkit-keyframes' || name === '-moz-keyframes' || name === '-o-keyframes') return 'keyframe-rules';
  return 'declarations';
}

function parseRuleRange(tokens, start, end, pairs) {
  const errors = [];
  const root = { type: 'rule-list', children: [] };
  const worklist = [{ start, end, target: root.children, depth: 0, kind: 'rules' }];
  let workIndex = 0;

  while (workIndex < worklist.length) {
    const item = worklist[workIndex];
    workIndex += 1;
    let cursor = skipInsignificant(tokens, item.start, item.end);
    while (cursor < item.end) {
      const first = tokens[cursor];
      if (first.type === ';') {
        errors.push({ code: 'CSSCAGE_MALFORMED_CSS', position: first.start, reason: 'stray semicolon in a rule list' });
        cursor = skipInsignificant(tokens, cursor + 1, item.end);
        continue;
      }
      if (first.type === '}') {
        errors.push({ code: 'CSSCAGE_MALFORMED_CSS', position: first.start, reason: 'unexpected closing brace' });
        cursor = skipInsignificant(tokens, cursor + 1, item.end);
        continue;
      }

      const boundary = findPreludeBoundary(tokens, cursor, item.end);
      if (!boundary) {
        errors.push({ code: 'CSSCAGE_MALFORMED_CSS', position: first.start, reason: 'rule is missing its block' });
        break;
      }

      if (first.type === 'at-keyword') {
        const name = String(first.value).toLowerCase();
        const prelude = trimTokenRange(tokens.slice(cursor + 1, boundary.index));
        if (boundary.kind === 'semicolon') {
          item.target.push({
            type: 'at-rule',
            name,
            nameToken: first,
            preludeTokens: prelude,
            block: null,
            declarations: [],
            children: [],
            start: first.start,
            end: tokens[boundary.index].end,
            depth: item.depth
          });
          cursor = boundary.index + 1;
        } else {
          const closeIndex = pairs[boundary.index];
          if (closeIndex < 0 || closeIndex >= item.end) {
            errors.push({ code: 'CSSCAGE_MALFORMED_CSS', position: first.start, reason: 'at-rule block is not closed in its container' });
            break;
          }
          const rule = {
            type: 'at-rule',
            name,
            nameToken: first,
            preludeTokens: prelude,
            block: { start: boundary.index, end: closeIndex },
            declarations: [],
            children: [],
            start: first.start,
            end: tokens[closeIndex].end,
            depth: item.depth
          };
          item.target.push(rule);
          const kind = atRuleBlockKind(name);
          if (kind === 'rules' || kind === 'keyframe-rules') {
            worklist.push({ start: boundary.index + 1, end: closeIndex, target: rule.children, depth: item.depth + 1, kind });
          } else {
            const parsed = parseDeclarationList(tokens, boundary.index + 1, closeIndex);
            for (const error of parsed.errors) errors.push(error);
            rule.declarations = parsed.declarations;
          }
          cursor = closeIndex + 1;
        }
      } else {
        if (boundary.kind !== 'brace') {
          errors.push({ code: 'CSSCAGE_MALFORMED_CSS', position: first.start, reason: 'qualified rule is missing a block' });
          cursor = skipInsignificant(tokens, boundary.index + 1, item.end);
          continue;
        }
        const closeIndex = pairs[boundary.index];
        if (closeIndex < 0 || closeIndex >= item.end) {
          errors.push({ code: 'CSSCAGE_MALFORMED_CSS', position: first.start, reason: 'qualified rule block is not closed in its container' });
          break;
        }
        const selectorTokens = trimTokenRange(tokens.slice(cursor, boundary.index));
        const parsed = parseDeclarationList(tokens, boundary.index + 1, closeIndex);
        for (const error of parsed.errors) errors.push(error);
        item.target.push({
          type: item.kind === 'keyframe-rules' ? 'keyframe-rule' : 'qualified-rule',
          selectorTokens,
          declarations: parsed.declarations,
          block: { start: boundary.index, end: closeIndex },
          start: first.start,
          end: tokens[closeIndex].end,
          depth: item.depth
        });
        cursor = closeIndex + 1;
      }
      cursor = skipInsignificant(tokens, cursor, item.end);
    }
  }

  freezeParsedTree(root, errors, tokens, pairs);
  return { rules: root.children, errors };
}

export function parseCssStylesheet(tokens, pairs) {
  return parseRuleRange(tokens, 0, tokens.length, pairs);
}

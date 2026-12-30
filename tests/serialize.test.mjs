import assert from 'node:assert/strict';
import test from 'node:test';
import { serializeTokenSequence } from '../src/serialize.mjs';
import { tokenizeCss } from '../src/tokenizer.mjs';

const ident = { type: 'ident', value: 'auto' };
const number = { type: 'number', repr: '2' };
const dimension = { type: 'dimension', repr: '3', unit: 'px' };
const plus = { type: 'delim', value: '+' };
const minus = { type: 'delim', value: '-' };

const pairs = [
  [ident, ident, 'auto auto'],
  [ident, number, 'auto 2'],
  [ident, dimension, 'auto 3px'],
  [dimension, ident, '3px auto'],
  [number, dimension, '2 3px'],
  [number, { type: 'delim', value: '.' }, '2 .'],
  [number, plus, '2 +'],
  [number, minus, '2 -'],
  [plus, number, '+ 2'],
  [minus, number, '- 2'],
  [{ type: 'hash', value: 'abc', isId: true }, number, '#abc 2'],
  [{ type: 'cdc' }, ident, '-->auto']
];

for (const [left, right, expected] of pairs) {
  test('serializeTokenSequence preserves the token boundary in ' + expected, () => {
    const output = serializeTokenSequence([left, right]);
    assert.equal(output, expected);

    const { tokens, errors } = tokenizeCss(output);
    assert.equal(errors.length, 0);
    const types = tokens.filter((token) => token.type !== 'whitespace').map((token) => token.type);
    assert.deepEqual(types, [left.type, right.type]);
    assert.equal(serializeTokenSequence(tokens), output);
  });
}

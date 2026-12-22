import test from 'node:test';
import { assert } from './helpers.mjs';
import { assertOutputIsInert, findResourceTargets, runFuzz } from './fuzz-harness.mjs';

function readSetting(name, fallback, minimum) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  assert.ok(Number.isInteger(value) && value >= minimum && value <= 0xffffffff, name + ' must be an integer from ' + minimum + ' to 4294967295, got ' + raw);
  return value;
}

test('seeded mutation fuzzing keeps the sanitizer invariants', () => {
  const seed = readSetting('CSSCAGE_FUZZ_SEED', 1, 0);
  const iterations = readSetting('CSSCAGE_FUZZ_ITERATIONS', 1500, 1);
  const totals = runFuzz({ seed, iterations });
  // A fuzzer whose inputs are all rejected would pass without testing anything.
  if (iterations >= 500) {
    assert.ok(totals.nonEmpty > iterations / 8, 'too few inputs survived: ' + totals.nonEmpty);
    assert.ok(totals.externalUrls > 0, 'no allowlisted URL ever survived');
  }
});

test('fuzz oracle sees fetchable targets through escapes and nesting', () => {
  assert.deepEqual(findResourceTargets('.a{b:u\\72l("https://a.test/")}'), ['https://a.test/']);
  assert.deepEqual(findResourceTargets('.a{b:image-set(("https://b.test/") 1x,url(#c) 2x)}'), ['https://b.test/', '#c']);
  assert.deepEqual(findResourceTargets('.a{font-family:"https://c.test/";b:type("image/png")}'), []);
  assert.deepEqual(findResourceTargets('.a{b:image(x[c="d"])}'), []);
  assert.deepEqual(findResourceTargets('url("x").a{b:#url("y")}url("z"){b:url(#c)}'), ['#c']);
  assert.deepEqual(findResourceTargets('.a{b:@url("x") @image-set("y")}'), []);
  assert.deepEqual(findResourceTargets('@supports (b:url("#p")){.a{b:url(#q)}}'), ['#p', '#q']);
});

const unsafeOutputs = [
  '.a{background:url("https://127.0.0.1/x")}',
  '.a{background:url(https://evil.example/x)}',
  '.a{background:image-set("//cdn.example.com/x" 1x)}',
  '.a{background:url("https://cdn.example.com@evil.example/")}',
  '.a{font-family:"</style>"}',
  '@import "x";'
];
for (const output of unsafeOutputs) {
  test('fuzz oracle rejects unsafe output ' + output, () => {
    assert.throws(() => assertOutputIsInert(output, ['cdn.example.com']), { name: 'AssertionError' });
  });
}

# Contributing

## Development rules

- Keep the package free of runtime and development dependencies.
- Run `npm test`, `node scripts/build-cjs.mjs --check`, `node scripts/cli-smoke.mjs` and `npm pack --dry-run` before submitting changes.
- Regenerate `cjs/index.cjs` with `node scripts/build-cjs.mjs` after changing `src/`.
- Add regression tests for every security fix.
- Do not weaken the default policy. Relaxations belong behind explicit options.
- Keep output deterministic across Linux, Windows and supported Node.js versions.

## Fuzzing

`npm test` includes a mutation fuzzer (`tests/fuzz-harness.mjs`). It takes small stylesheets and inline styles, damages them with escapes, comments, stray delimiters, broken strings, odd URLs, hostile selectors, deep nesting and truncated endings, and checks every result:

- neither sanitizer throws
- non-empty output does not change when sanitized again with the same policy
- inputs that must fail closed return nothing
- URLs a browser could load use HTTPS and a host the policy is meant to permit
- output never contains `</style`

It is deterministic, so the normal test run sees the same inputs every time. To look further, choose another seed or run more iterations:

```sh
CSSCAGE_FUZZ_SEED=42 CSSCAGE_FUZZ_ITERATIONS=100000 npm test
```

A failure prints the input, the policy and the seed and iteration count that replay it. Once you have fixed the bug, copy that input into a regression test: editing the fuzzer changes which inputs a seed produces.

## Style

Use plain modern JavaScript compatible with Node.js 18. Avoid recursion in tokenizer and parser logic. Keep scans linear and avoid repeated scanning of nested function contents.

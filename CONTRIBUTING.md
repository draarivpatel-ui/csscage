# Contributing

## Development rules

- Keep the package free of runtime and development dependencies.
- Run `npm test`, `node scripts/build-cjs.mjs --check`, `node scripts/cli-smoke.mjs` and `npm pack --dry-run` before submitting changes.
- Regenerate `cjs/index.cjs` with `node scripts/build-cjs.mjs` after changing `src/`.
- Add regression tests for every security fix.
- Do not weaken the default policy. Relaxations belong behind explicit options.
- Keep output deterministic across Linux, Windows and supported Node.js versions.

## Style

Use plain modern JavaScript compatible with Node.js 18. Avoid recursion in tokenizer and parser logic. Keep scans linear and avoid repeated scanning of nested function contents.

# Changelog

## Unreleased

- Seeded, deterministic mutation fuzzing of `sanitizeCss` and `sanitizeInlineStyle` as part of `npm test`

## 1.0.0

Initial release.

- Iterative CSS tokenizer, parser, sanitizer, auditor and canonical serializer
- Strict property, at-rule, selector and URL allowlists
- Attribute-selector exfiltration-oracle defenses
- UI redressing presets and selector scope isolation
- ESM, CommonJS, TypeScript declarations and CLI
- Resource bounds, immutable results and idempotent output

# Changelog

## Unreleased

- Seeded, deterministic mutation fuzzing of `sanitizeCss` and `sanitizeInlineStyle` as part of `npm test`

### Fixed

- Compound selectors with an id, such as `div#main`, no longer turn into descendant selectors.
- Hexadecimal colors that start with a digit are written as given.
- Classes named `body`, `head` or `html` and the single colon forms of `::before`, `::after`, `::first-line` and `::first-letter` are accepted.
- Scoped selectors cannot reach siblings of the scope element.
- `position`, `z-index`, `opacity` and `unicode-bidi` limits hold for every value form.
- Strings nested in image set functions are checked as URLs, and `progid:` filters are blocked.
- Attribute selectors on `content`, `nonce`, `srcset`, `srcdoc`, `data` and `ping` are blocked.
- A leading byte order mark is ignored.
- Inputs with very many errors return findings instead of throwing, and long selector lists are handled in linear time.
- More special purpose IP ranges count as non-global.

## 1.0.0

Initial release.

- Iterative CSS tokenizer, parser, sanitizer, auditor and canonical serializer
- Strict property, at-rule, selector and URL allowlists
- Attribute-selector exfiltration-oracle defenses
- UI redressing presets and selector scope isolation
- ESM, CommonJS, TypeScript declarations and CLI
- Resource bounds, immutable results and idempotent output

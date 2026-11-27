# Security policy

## Reporting

Do not open a public issue for a suspected vulnerability. Report it privately through GitHub Security Advisories for this repository. Include a minimal stylesheet, the csscage version, the policy used, the expected result and the actual serialized output.

## Scope

Security reports are especially important for:

- sanitizer output that executes script or loads an unintended external resource
- a bypass using CSS escapes, comments, malformed blocks or canonical serialization
- attribute-selector or font-based exfiltration that survives sanitization
- scope escape from `scopeSelector`
- non-idempotent output where the second parse changes meaning
- algorithmic complexity or memory use disproportionate to the configured input bounds

## Expectations

The package is zero-dependency and supports Node.js 18 and later. Fixes should include regression tests and must preserve deterministic output.

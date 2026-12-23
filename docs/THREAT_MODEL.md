# Threat model

csscage assumes the attacker controls all bytes of a CSS stylesheet or inline style. The defender parses, audits and serializes that CSS before placing it in a style element, style attribute, email template or themed user-content container.

## In scope

### CSS injection and legacy script execution

The tokenizer decodes CSS hexadecimal escapes before policy checks. Comments are removed during tokenization. Comment-split names such as expression or url forms are treated as hostile mutation attempts. Legacy execution surfaces including `expression()`, `behavior`, `-moz-binding` and `progid:` filters are blocked. Literal and decoded style end-tag breakout sequences are rejected, and strings are serialized with `<` escaped.

### SSRF and tracking resources

External resource loads are denied by default. `@import`, `@font-face`, external `url()` values, image-set URL strings and resource capture functions are removed. Optional HTTPS host allowlisting never permits private, loopback, link-local, multicast or non-global IP literals.

### Attribute-selector exfiltration oracles

CSS can probe whether an attribute value starts with, ends with or contains a secret and can use a resource load as a network oracle. csscage blocks sensitive attribute names and dangerous substring matching even when external URLs are enabled. `attr()` is blocked because it can expose element state. `@font-face` is blocked because unicode-range font loading has been used as a per-character keylogging oracle.

### UI redressing

The default and email presets block out-of-flow positioning, extreme z-index use, pointer-events manipulation, clipping, opacity zero traps, generated content, transforms and animation. The theme preset intentionally relaxes some visual capabilities for legitimate themes while still blocking fixed positioning unless explicitly enabled. `scopeSelector` confines selectors beneath a defender-controlled subtree.

### Resource exhaustion and mutation

Input and output byte limits, rule and declaration limits, nesting depth, selector length, numeric magnitude and finding count bounds are enforced. Parsing and analysis are iterative. Canonical serialization removes comments and normalize escapes so sanitizer/browser parser differential tricks do not survive. Sanitized output is idempotent.

## Out of scope

- DNS resolution, DNS rebinding and reputation of allowlisted hosts
- JavaScript execution outside CSS
- HTML sanitization outside style elements and style attributes
- Browser implementation vulnerabilities
- Visual phishing that uses only benign layout and text within the intended user-content area
- Timing, rendering and cache side channels that do not require network resource loads

## Integration guidance

1. Use the strict or inline preset unless there is a demonstrated need for theme features.
2. Keep external URLs disabled. If they are unavoidable, allow exact HTTPS hostnames only.
3. Set `scopeSelector` for user-controlled CSS embedded in an application.
4. Treat findings as security diagnostics. Do not expose attacker-controlled finding values in privileged UI without encoding.
5. Audit once at ingress and sanitize again before rendering if CSS passes through transformations.

# API reference

## Types

All result objects, arrays, stats objects and finding objects are frozen. Policies returned by `createCssPolicy` are also frozen.

A finding has this shape:

```ts
{
  code: string,
  severity: 'critical' | 'high' | 'medium' | 'low',
  message: string,
  position?: number,
  line?: number,
  column?: number,
  property?: string,
  selector?: string,
  atRule?: string,
  value?: string,
  host?: string,
  limit?: number
}
```

Positions are zero-based UTF-16 string offsets. Lines and columns are one-based.

## Functions

### sanitizeCss(input, options)

Parses a complete stylesheet. Returns frozen `{ css, changed, strippedRules, strippedDeclarations, findings, stats }`.

### sanitizeInlineStyle(input, options)

Parses a declaration list suitable for an HTML style attribute. Returns frozen `{ style, changed, strippedRules, strippedDeclarations, findings, stats }`.

### auditCss(input, options) and auditInlineStyle(input, options)

Returns frozen `{ safe, findings, stats }`. `safe` is true only when no finding exists.

### validateCss and isSafeCss

Boolean wrappers around `auditCss`.

### validateInlineStyle and isSafeInlineStyle

Boolean wrappers around `auditInlineStyle`.

### assertSafeCss and assertSafeInlineStyle

Returns the audit report if safe. Throws `CssCageError` with `findings` and `stats` if unsafe.

### createCssPolicy(options)

Returns a complete frozen policy. It validates every option type and rejects unknown option names.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `preset` | `strict` | One of `strict`, `inline`, `theme`, `email` |
| `allowExternalUrls` | `false` | Permit exact allowlisted HTTPS hosts |
| `allowedUrlHosts` | `[]` | Exact lowercase hostnames allowed when external URLs are enabled |
| `allowedAtRules` | preset value | At-rule names allowed after mandatory security blocks |
| `allowedProperties` | preset value | Property allowlist |
| `extraAllowedProperties` | `[]` | Additional properties appended to the allowlist |
| `scopeSelector` | `null` | Prefix for every qualified selector |
| `maxBytes` | `1048576` | UTF-8 input byte limit |
| `maxOutputBytes` | `1048576` | UTF-8 serialized output limit |
| `maxRules` | `1000` | Parsed rule limit |
| `maxDeclarations` | `5000` | Parsed declaration limit |
| `maxSelectorLength` | `1000` | Canonical complex selector length limit |
| `maxNestingDepth` | `8` | Block nesting depth limit |
| `maxFindings` | `100` | Finding cap with fail-closed sentinel |
| `maxNumericMagnitude` | `1000000` | Absolute numeric magnitude limit |
| `allowCustomProperties` | `false` | Permit custom property definitions |
| `allowVariables` | `false` | Permit `var()` references |
| `allowAttributeSelectors` | `true` | Permit nonsensitive attribute selectors |
| `allowUniversalSelector` | `true` | Permit universal selectors |
| `restrictOverlay` | `true` | Enforce UI redressing restrictions |

Preset-dependent boolean options include `allowAnimations`, `allowTransforms`, `allowFilters`, `allowContent`, `allowImportant`, `allowPseudoElements`, `allowKeyframes`, `allowPositioning`, `allowFixedPosition`, `allowPointerEvents`, `allowClipPath` and `allowOpacityZero`. `maxZIndex` is also preset-dependent.

## Errors

Invalid policy options throw `CssCageError` with code `CSSCAGE_INVALID_OPTIONS`. Ordinary unsafe CSS does not throw. It is represented in findings.

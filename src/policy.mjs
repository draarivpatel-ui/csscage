import { CssCageError } from './errors.mjs';
import { canonicalizeUrlHostInput } from './url-security.mjs';

export const CSSCAGE_PRESET_NAMES = Object.freeze(['strict', 'inline', 'theme', 'email']);

const CORE_SAFE_PROPERTIES = Object.freeze([
  'accent-color',
  'align-content', 'align-items', 'align-self', 'alignment-baseline',
  'all',
  'appearance',
  'aspect-ratio',
  'backface-visibility',
  'background', 'background-attachment', 'background-blend-mode', 'background-clip',
  'background-color', 'background-image', 'background-origin', 'background-position',
  'background-position-x', 'background-position-y', 'background-repeat', 'background-size',
  'baseline-shift', 'baseline-source',
  'border', 'border-block', 'border-block-color', 'border-block-end', 'border-block-end-color',
  'border-block-end-style', 'border-block-end-width', 'border-block-start', 'border-block-start-color',
  'border-block-start-style', 'border-block-start-width', 'border-block-style', 'border-block-width',
  'border-bottom', 'border-bottom-color', 'border-bottom-left-radius', 'border-bottom-right-radius',
  'border-bottom-style', 'border-bottom-width', 'border-collapse', 'border-color', 'border-end-end-radius',
  'border-end-start-radius', 'border-image', 'border-image-outset', 'border-image-repeat',
  'border-image-slice', 'border-image-source', 'border-image-width', 'border-inline',
  'border-inline-color', 'border-inline-end', 'border-inline-end-color', 'border-inline-end-style',
  'border-inline-end-width', 'border-inline-start', 'border-inline-start-color', 'border-inline-start-style',
  'border-inline-start-width', 'border-inline-style', 'border-inline-width', 'border-left',
  'border-left-color', 'border-left-style', 'border-left-width', 'border-radius', 'border-right',
  'border-right-color', 'border-right-style', 'border-right-width', 'border-spacing',
  'border-start-end-radius', 'border-start-start-radius', 'border-style', 'border-top',
  'border-top-color', 'border-top-left-radius', 'border-top-right-radius', 'border-top-style',
  'border-top-width', 'border-width',
  'bottom', 'box-decoration-break', 'box-shadow', 'box-sizing', 'break-after', 'break-before',
  'break-inside',
  'caption-side', 'caret-color', 'clear', 'clip', 'clip-path', 'clip-rule', 'color',
  'color-interpolation', 'color-interpolation-filters', 'color-rendering', 'color-scheme',
  'column-count', 'column-fill', 'column-gap', 'column-rule', 'column-rule-color',
  'column-rule-style', 'column-rule-width', 'column-span', 'column-width', 'columns',
  'contain', 'contain-intrinsic-block-size', 'contain-intrinsic-height', 'contain-intrinsic-inline-size',
  'contain-intrinsic-size', 'contain-intrinsic-width', 'container', 'container-name', 'container-type',
  'content', 'content-visibility', 'counter-increment', 'counter-reset', 'counter-set', 'cursor',
  'direction', 'display', 'dominant-baseline',
  'empty-cells',
  'fill', 'fill-opacity', 'fill-rule', 'filter', 'flex', 'flex-basis', 'flex-direction',
  'flex-flow', 'flex-grow', 'flex-shrink', 'flex-wrap', 'float', 'flood-color', 'flood-opacity',
  'font', 'font-family', 'font-feature-settings', 'font-kerning', 'font-language-override',
  'font-optical-sizing', 'font-palette', 'font-size', 'font-size-adjust', 'font-stretch',
  'font-style', 'font-synthesis', 'font-variant', 'font-variant-alternates', 'font-variant-caps',
  'font-variant-east-asian', 'font-variant-ligatures', 'font-variant-numeric', 'font-variant-position',
  'font-variation-settings', 'font-weight', 'forced-color-adjust',
  'gap', 'grid', 'grid-area', 'grid-auto-columns', 'grid-auto-flow', 'grid-auto-rows',
  'grid-column', 'grid-column-end', 'grid-column-gap', 'grid-column-start', 'grid-gap',
  'grid-row', 'grid-row-end', 'grid-row-gap', 'grid-row-start', 'grid-template',
  'grid-template-areas', 'grid-template-columns', 'grid-template-rows',
  'hanging-punctuation', 'height', 'hyphenate-character', 'hyphens',
  'image-orientation', 'image-rendering', 'inline-size', 'inset', 'inset-block',
  'inset-block-end', 'inset-block-start', 'inset-inline', 'inset-inline-end', 'inset-inline-start',
  'isolation',
  'justify-content', 'justify-items', 'justify-self',
  'left', 'letter-spacing', 'lighting-color', 'line-break', 'line-height', 'list-style',
  'list-style-image', 'list-style-position', 'list-style-type',
  'margin', 'margin-block', 'margin-block-end', 'margin-block-start', 'margin-bottom',
  'margin-inline', 'margin-inline-end', 'margin-inline-start', 'margin-left', 'margin-right', 'margin-top',
  'marker-end', 'marker-mid', 'marker-start', 'mask', 'mask-border', 'mask-border-mode',
  'mask-border-outset', 'mask-border-repeat', 'mask-border-slice', 'mask-border-source',
  'mask-border-width', 'mask-clip', 'mask-composite', 'mask-image', 'mask-mode', 'mask-origin',
  'mask-position', 'mask-repeat', 'mask-size', 'mask-type', 'max-block-size', 'max-height',
  'max-inline-size', 'max-width', 'min-block-size', 'min-height', 'min-inline-size', 'min-width',
  'mix-blend-mode',
  'object-fit', 'object-position', 'offset', 'offset-anchor', 'offset-distance', 'offset-path',
  'offset-position', 'offset-rotate', 'opacity', 'order', 'orphans', 'outline', 'outline-color',
  'outline-offset', 'outline-style', 'outline-width', 'overflow', 'overflow-anchor', 'overflow-block',
  'overflow-clip-margin', 'overflow-inline', 'overflow-wrap', 'overflow-x', 'overflow-y', 'overscroll-behavior',
  'overscroll-behavior-block', 'overscroll-behavior-inline', 'overscroll-behavior-x', 'overscroll-behavior-y',
  'padding', 'padding-block', 'padding-block-end', 'padding-block-start', 'padding-bottom',
  'padding-inline', 'padding-inline-end', 'padding-inline-start', 'padding-left', 'padding-right', 'padding-top',
  'paint-order', 'perspective', 'perspective-origin', 'place-content', 'place-items', 'place-self',
  'pointer-events', 'position', 'print-color-adjust',
  'quotes',
  'resize', 'right', 'rotate', 'row-gap', 'ruby-align', 'ruby-position',
  'scale', 'scroll-behavior', 'scroll-margin', 'scroll-margin-block', 'scroll-margin-block-end',
  'scroll-margin-block-start', 'scroll-margin-bottom', 'scroll-margin-inline', 'scroll-margin-inline-end',
  'scroll-margin-inline-start', 'scroll-margin-left', 'scroll-margin-right', 'scroll-margin-top',
  'scroll-padding', 'scroll-padding-block', 'scroll-padding-block-end', 'scroll-padding-block-start',
  'scroll-padding-bottom', 'scroll-padding-inline', 'scroll-padding-inline-end', 'scroll-padding-inline-start',
  'scroll-padding-left', 'scroll-padding-right', 'scroll-padding-top', 'scroll-snap-align',
  'scroll-snap-stop', 'scroll-snap-type', 'scrollbar-color', 'scrollbar-gutter', 'scrollbar-width',
  'shape-image-threshold', 'shape-margin', 'shape-outside', 'shape-rendering', 'stop-color',
  'stop-opacity', 'stroke', 'stroke-dasharray', 'stroke-dashoffset', 'stroke-linecap',
  'stroke-linejoin', 'stroke-miterlimit', 'stroke-opacity', 'stroke-width',
  'tab-size', 'table-layout', 'text-align', 'text-align-last', 'text-anchor', 'text-combine-upright',
  'text-decoration', 'text-decoration-color', 'text-decoration-line', 'text-decoration-skip-ink',
  'text-decoration-style', 'text-decoration-thickness', 'text-emphasis', 'text-emphasis-color',
  'text-emphasis-position', 'text-emphasis-style', 'text-indent', 'text-justify', 'text-orientation',
  'text-overflow', 'text-rendering', 'text-shadow', 'text-transform', 'text-underline-offset',
  'text-underline-position', 'text-wrap', 'text-wrap-mode', 'text-wrap-style', 'top', 'touch-action',
  'transform', 'transform-box', 'transform-origin', 'transform-style', 'translate',
  'unicode-bidi', 'user-select',
  'vector-effect', 'vertical-align', 'visibility',
  'white-space', 'widows', 'width', 'will-change', 'word-break', 'word-spacing', 'word-wrap',
  'writing-mode',
  'z-index', 'zoom'
]);

const ANIMATION_PROPERTIES = Object.freeze([
  'animation', 'animation-composition', 'animation-delay', 'animation-direction', 'animation-duration',
  'animation-fill-mode', 'animation-iteration-count', 'animation-name', 'animation-play-state',
  'animation-range', 'animation-range-end', 'animation-range-start', 'animation-timeline',
  'animation-timing-function', 'transition', 'transition-behavior', 'transition-delay',
  'transition-duration', 'transition-property', 'transition-timing-function'
]);

const STRICT_PROPERTIES = Object.freeze(CORE_SAFE_PROPERTIES.filter((name) =>
  !name.startsWith('animation') &&
  !name.startsWith('transition') &&
  !ANIMATION_PROPERTIES.includes(name) &&
  !['clip-path', 'content', 'filter', 'mix-blend-mode', 'pointer-events', 'transform', 'transform-box',
    'transform-origin', 'transform-style', 'translate', 'rotate', 'scale', 'will-change', 'offset',
    'offset-anchor', 'offset-distance', 'offset-path', 'offset-position', 'offset-rotate',
    'shape-outside', 'mask', 'mask-border', 'mask-border-mode', 'mask-border-outset',
    'mask-border-repeat', 'mask-border-slice', 'mask-border-source', 'mask-border-width',
    'mask-clip', 'mask-composite', 'mask-image', 'mask-mode', 'mask-origin', 'mask-position',
    'mask-repeat', 'mask-size', 'mask-type', 'cursor'].includes(name)
));

const EMAIL_PROPERTIES = Object.freeze(STRICT_PROPERTIES.filter((name) =>
  !['position', 'top', 'right', 'bottom', 'left', 'inset', 'inset-block', 'inset-block-end',
    'inset-block-start', 'inset-inline', 'inset-inline-end', 'inset-inline-start', 'float', 'clear',
    'object-position', 'z-index', 'zoom', 'overflow', 'overflow-x', 'overflow-y'].includes(name)
));

function freezeStringList(values) {
  return Object.freeze(values.slice());
}


function lookupFromList(values) {
  const output = Object.create(null);
  for (const value of values) output[value] = true;
  return Object.freeze(output);
}

export const CSSCAGE_PRESETS = Object.freeze({
  strict: Object.freeze({
    allowedAtRules: freezeStringList(['media', 'supports']),
    allowedProperties: STRICT_PROPERTIES,
    allowAnimations: false,
    allowTransforms: false,
    allowFilters: false,
    allowContent: false,
    allowImportant: false,
    allowPseudoElements: true,
    allowKeyframes: false,
    allowPositioning: false,
    allowFixedPosition: false,
    allowPointerEvents: false,
    allowClipPath: false,
    allowOpacityZero: false,
    maxZIndex: 0
  }),
  inline: Object.freeze({
    allowedAtRules: freezeStringList([]),
    allowedProperties: STRICT_PROPERTIES,
    allowAnimations: false,
    allowTransforms: false,
    allowFilters: false,
    allowContent: false,
    allowImportant: false,
    allowPseudoElements: true,
    allowKeyframes: false,
    allowPositioning: false,
    allowFixedPosition: false,
    allowPointerEvents: false,
    allowClipPath: false,
    allowOpacityZero: false,
    maxZIndex: 0
  }),
  theme: Object.freeze({
    allowedAtRules: freezeStringList(['media', 'supports', 'layer', 'container', 'keyframes']),
    allowedProperties: Object.freeze(CORE_SAFE_PROPERTIES.concat(ANIMATION_PROPERTIES)),
    allowAnimations: true,
    allowTransforms: true,
    allowFilters: true,
    allowContent: true,
    allowImportant: true,
    allowPseudoElements: true,
    allowKeyframes: true,
    allowPositioning: true,
    allowFixedPosition: false,
    allowPointerEvents: true,
    allowClipPath: true,
    allowOpacityZero: true,
    maxZIndex: 100
  }),
  email: Object.freeze({
    allowedAtRules: freezeStringList([]),
    allowedProperties: EMAIL_PROPERTIES,
    allowAnimations: false,
    allowTransforms: false,
    allowFilters: false,
    allowContent: false,
    allowImportant: false,
    allowPseudoElements: false,
    allowKeyframes: false,
    allowPositioning: false,
    allowFixedPosition: false,
    allowPointerEvents: false,
    allowClipPath: false,
    allowOpacityZero: false,
    maxZIndex: 0
  })
});

const DEFAULTS = Object.freeze({
  preset: 'strict',
  allowExternalUrls: false,
  allowedUrlHosts: freezeStringList([]),
  allowedAtRules: null,
  allowedProperties: null,
  extraAllowedProperties: freezeStringList([]),
  scopeSelector: null,
  maxBytes: 1048576,
  maxOutputBytes: 1048576,
  maxRules: 1000,
  maxDeclarations: 5000,
  maxSelectorLength: 1000,
  maxNestingDepth: 8,
  maxFindings: 100,
  maxNumericMagnitude: 1000000,
  allowCustomProperties: false,
  allowVariables: false,
  allowAttributeSelectors: true,
  allowUniversalSelector: true,
  restrictOverlay: true
});

const BOOLEAN_KEYS = Object.freeze([
  'allowExternalUrls', 'allowAnimations', 'allowTransforms', 'allowFilters', 'allowContent',
  'allowImportant', 'allowPseudoElements', 'allowKeyframes', 'allowPositioning', 'allowFixedPosition',
  'allowPointerEvents', 'allowClipPath', 'allowOpacityZero', 'allowCustomProperties', 'allowVariables',
  'allowAttributeSelectors', 'allowUniversalSelector', 'restrictOverlay'
]);
const INTEGER_KEYS = Object.freeze([
  'maxBytes', 'maxOutputBytes', 'maxRules', 'maxDeclarations', 'maxSelectorLength', 'maxNestingDepth',
  'maxFindings', 'maxZIndex'
]);
const ARRAY_KEYS = Object.freeze(['allowedUrlHosts', 'allowedAtRules', 'allowedProperties', 'extraAllowedProperties']);
const KNOWN_KEYS = new Set([
  ...Object.keys(DEFAULTS),
  'allowAnimations', 'allowTransforms', 'allowFilters', 'allowContent', 'allowImportant',
  'allowPseudoElements', 'allowKeyframes', 'allowPositioning', 'allowFixedPosition', 'allowPointerEvents',
  'allowClipPath', 'allowOpacityZero', 'maxZIndex'
]);

function invalid(message, details) {
  return new CssCageError('CSSCAGE_INVALID_OPTIONS', message, details);
}

function assertBoolean(key, value) {
  if (typeof value !== 'boolean') throw invalid(key + ' must be a boolean', { option: key });
}

function assertInteger(key, value, minimum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > 4294967295) {
    throw invalid(key + ' must be a safe integer in range', { option: key });
  }
}

function validHostName(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 253) return false;
  if (/[\s\/?#@]/.test(value)) return false;
  if (value.includes(':')) return canonicalizeUrlHostInput(value) !== null;
  return value.split('.').every((part) => part.length > 0 && part.length <= 63);
}

function validPropertyName(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 128) return false;
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    const ok = (code >= 97 && code <= 122) || (code >= 48 && code <= 57) || code === 45 || code === 95;
    if (!ok) return false;
  }
  return true;
}

function validAtRuleName(value) {
  return validPropertyName(value) && !value.startsWith('--');
}

function normalizeStringArray(key, value, validator) {
  if (!Array.isArray(value)) throw invalid(key + ' must be an array of strings', { option: key });
  const output = [];
  const seen = new Set();
  for (const item of value) {
    if (!validator(item)) throw invalid(key + ' contains an invalid entry', { option: key });
    const normalized = key === 'allowedUrlHosts' ? canonicalizeUrlHostInput(item) : item.toLowerCase();
    if (!seen.has(normalized)) {
      seen.add(normalized);
      output.push(normalized);
    }
  }
  return Object.freeze(output);
}

export function createCssPolicy(options) {
  if (options === undefined || options === null) options = {};
  if (typeof options !== 'object' || Array.isArray(options)) throw invalid('options must be an object');
  for (const key of Object.keys(options)) {
    if (!KNOWN_KEYS.has(key)) throw invalid('unknown option ' + key, { option: key });
  }

  const presetName = options.preset === undefined ? DEFAULTS.preset : options.preset;
  if (!CSSCAGE_PRESET_NAMES.includes(presetName)) throw invalid('unknown preset', { option: 'preset' });
  const preset = CSSCAGE_PRESETS[presetName];
  const policy = { ...DEFAULTS };

  for (const key of [
    'allowAnimations', 'allowTransforms', 'allowFilters', 'allowContent', 'allowImportant',
    'allowPseudoElements', 'allowKeyframes', 'allowPositioning', 'allowFixedPosition', 'allowPointerEvents',
    'allowClipPath', 'allowOpacityZero', 'maxZIndex'
  ]) policy[key] = preset[key];

  policy.allowedAtRules = preset.allowedAtRules;
  policy.allowedProperties = preset.allowedProperties;

  for (const key of Object.keys(options)) {
    if (key === 'preset') continue;
    policy[key] = options[key];
  }

  for (const key of BOOLEAN_KEYS) {
    if (policy[key] !== undefined) assertBoolean(key, policy[key]);
  }
  for (const key of INTEGER_KEYS) {
    assertInteger(key, policy[key], key === 'maxZIndex' ? 0 : 1);
  }
  if (!Number.isFinite(policy.maxNumericMagnitude) || policy.maxNumericMagnitude <= 0 || policy.maxNumericMagnitude > 1e308) {
    throw invalid('maxNumericMagnitude must be a finite positive number', { option: 'maxNumericMagnitude' });
  }
  if (policy.scopeSelector !== null) {
    if (typeof policy.scopeSelector !== 'string' || policy.scopeSelector.length === 0 || policy.scopeSelector.length > 256) {
      throw invalid('scopeSelector must be a non-empty string of at most 256 characters', { option: 'scopeSelector' });
    }
  }

  policy.allowedUrlHosts = normalizeStringArray('allowedUrlHosts', policy.allowedUrlHosts, validHostName);
  policy.allowedAtRules = normalizeStringArray('allowedAtRules', policy.allowedAtRules, validAtRuleName);
  policy.allowedProperties = normalizeStringArray('allowedProperties', policy.allowedProperties, validPropertyName);
  policy.extraAllowedProperties = normalizeStringArray('extraAllowedProperties', policy.extraAllowedProperties, validPropertyName);

  const propertySet = new Set(policy.allowedProperties);
  for (const item of policy.extraAllowedProperties) propertySet.add(item);
  policy.allowedProperties = Object.freeze(Array.from(propertySet).sort());
  policy.allowedPropertySet = lookupFromList(policy.allowedProperties);
  policy.allowedAtRuleSet = lookupFromList(policy.allowedAtRules);
  policy.allowedUrlHostSet = lookupFromList(policy.allowedUrlHosts);
  policy.preset = presetName;
  return Object.freeze(policy);
}

export function normalizeCssPolicyOptions(options) {
  return createCssPolicy(options);
}

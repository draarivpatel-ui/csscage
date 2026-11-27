import { CSSCAGE_VERSION, CSSCAGE_ERROR_CODES, CSSCAGE_FINDING_CODES, CODE, SEVERITY } from './constants.mjs';
import { CssCageError } from './errors.mjs';
import { CSSCAGE_PRESETS, CSSCAGE_PRESET_NAMES, createCssPolicy } from './policy.mjs';
import {
  assertSafeCss,
  assertSafeInlineStyle,
  auditCss,
  auditInlineStyle,
  isSafeCss,
  isSafeInlineStyle,
  sanitizeCss,
  sanitizeInlineStyle,
  validateCss,
  validateInlineStyle
} from './api.mjs';

export {
  CSSCAGE_VERSION,
  CSSCAGE_ERROR_CODES,
  CSSCAGE_FINDING_CODES,
  CODE,
  SEVERITY,
  CSSCAGE_PRESETS,
  CSSCAGE_PRESET_NAMES,
  CssCageError,
  createCssPolicy,
  sanitizeCss,
  sanitizeInlineStyle,
  auditCss,
  auditInlineStyle,
  validateCss,
  validateInlineStyle,
  isSafeCss,
  isSafeInlineStyle,
  assertSafeCss,
  assertSafeInlineStyle
};

const csscage = Object.freeze({
  CSSCAGE_VERSION,
  CSSCAGE_ERROR_CODES,
  CSSCAGE_FINDING_CODES,
  CODE,
  SEVERITY,
  CSSCAGE_PRESETS,
  CSSCAGE_PRESET_NAMES,
  CssCageError,
  createCssPolicy,
  sanitizeCss,
  sanitizeInlineStyle,
  auditCss,
  auditInlineStyle,
  validateCss,
  validateInlineStyle,
  isSafeCss,
  isSafeInlineStyle,
  assertSafeCss,
  assertSafeInlineStyle
});

export default csscage;

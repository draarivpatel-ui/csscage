export type CssCageSeverity = 'critical' | 'high' | 'medium' | 'low';
export type CssCagePresetName = 'strict' | 'inline' | 'theme' | 'email';

export interface CssCagePolicyOptions {
  preset?: CssCagePresetName;
  allowExternalUrls?: boolean;
  allowedUrlHosts?: readonly string[];
  allowedAtRules?: readonly string[];
  allowedProperties?: readonly string[];
  extraAllowedProperties?: readonly string[];
  scopeSelector?: string | null;
  maxBytes?: number;
  maxOutputBytes?: number;
  maxRules?: number;
  maxDeclarations?: number;
  maxSelectorLength?: number;
  maxNestingDepth?: number;
  maxFindings?: number;
  maxNumericMagnitude?: number;
  allowCustomProperties?: boolean;
  allowVariables?: boolean;
  allowAttributeSelectors?: boolean;
  allowUniversalSelector?: boolean;
  restrictOverlay?: boolean;
  allowAnimations?: boolean;
  allowTransforms?: boolean;
  allowFilters?: boolean;
  allowContent?: boolean;
  allowImportant?: boolean;
  allowPseudoElements?: boolean;
  allowKeyframes?: boolean;
  allowPositioning?: boolean;
  allowFixedPosition?: boolean;
  allowPointerEvents?: boolean;
  allowClipPath?: boolean;
  allowOpacityZero?: boolean;
  maxZIndex?: number;
}

export interface CssCagePolicy {
  readonly preset: CssCagePresetName;
  readonly allowExternalUrls: boolean;
  readonly allowedUrlHosts: readonly string[];
  readonly allowedAtRules: readonly string[];
  readonly allowedProperties: readonly string[];
  readonly extraAllowedProperties: readonly string[];
  readonly scopeSelector: string | null;
  readonly maxBytes: number;
  readonly maxOutputBytes: number;
  readonly maxRules: number;
  readonly maxDeclarations: number;
  readonly maxSelectorLength: number;
  readonly maxNestingDepth: number;
  readonly maxFindings: number;
  readonly maxNumericMagnitude: number;
  readonly allowCustomProperties: boolean;
  readonly allowVariables: boolean;
  readonly allowAttributeSelectors: boolean;
  readonly allowUniversalSelector: boolean;
  readonly restrictOverlay: boolean;
  readonly allowAnimations: boolean;
  readonly allowTransforms: boolean;
  readonly allowFilters: boolean;
  readonly allowContent: boolean;
  readonly allowImportant: boolean;
  readonly allowPseudoElements: boolean;
  readonly allowKeyframes: boolean;
  readonly allowPositioning: boolean;
  readonly allowFixedPosition: boolean;
  readonly allowPointerEvents: boolean;
  readonly allowClipPath: boolean;
  readonly allowOpacityZero: boolean;
  readonly maxZIndex: number;
  readonly allowedPropertySet: Readonly<Record<string, true>>;
  readonly allowedAtRuleSet: Readonly<Record<string, true>>;
  readonly allowedUrlHostSet: Readonly<Record<string, true>>;
}

export interface CssCageFinding {
  readonly code: string;
  readonly severity: CssCageSeverity;
  readonly message: string;
  readonly position?: number;
  readonly line?: number;
  readonly column?: number;
  readonly property?: string;
  readonly selector?: string;
  readonly atRule?: string;
  readonly value?: string;
  readonly host?: string;
  readonly limit?: number;
}

export interface CssCageStats {
  readonly inputBytes: number;
  readonly outputBytes: number;
  readonly inputTokens: number;
  readonly inputRules: number;
  readonly inputDeclarations: number;
  readonly outputRules: number;
  readonly outputDeclarations: number;
  readonly strippedRules: number;
  readonly strippedDeclarations: number;
  readonly findings: number;
}

export interface CssCageStrippedRule {
  readonly type: string;
  readonly selector?: string;
  readonly atRule?: string;
  readonly reason: string;
  readonly position: number;
}

export interface CssCageStrippedDeclaration {
  readonly property: string;
  readonly selector?: string;
  readonly atRule?: string;
  readonly position: number;
}

export interface CssCageSanitizeResult {
  readonly css: string;
  readonly changed: boolean;
  readonly strippedRules: readonly CssCageStrippedRule[];
  readonly strippedDeclarations: readonly CssCageStrippedDeclaration[];
  readonly findings: readonly CssCageFinding[];
  readonly stats: Readonly<CssCageStats>;
}

export interface CssCageInlineStyleResult {
  readonly style: string;
  readonly changed: boolean;
  readonly strippedRules: readonly CssCageStrippedRule[];
  readonly strippedDeclarations: readonly CssCageStrippedDeclaration[];
  readonly findings: readonly CssCageFinding[];
  readonly stats: Readonly<CssCageStats>;
}

export interface CssCageAuditReport {
  readonly safe: boolean;
  readonly findings: readonly CssCageFinding[];
  readonly stats: Readonly<CssCageStats>;
}

export class CssCageError extends Error {
  readonly name: 'CssCageError';
  readonly code: string;
  findings?: readonly CssCageFinding[];
  stats?: Readonly<CssCageStats>;
}

export const CSSCAGE_VERSION: '1.0.0';
export const CSSCAGE_ERROR_CODES: Readonly<Record<string, string>>;
export const CSSCAGE_FINDING_CODES: Readonly<Record<string, string>>;
export const CODE: Readonly<Record<string, string>>;
export const SEVERITY: Readonly<{
  CRITICAL: 'critical';
  HIGH: 'high';
  MEDIUM: 'medium';
  LOW: 'low';
}>;
export const CSSCAGE_PRESET_NAMES: readonly ['strict', 'inline', 'theme', 'email'];
export const CSSCAGE_PRESETS: Readonly<Record<CssCagePresetName, Readonly<Partial<CssCagePolicy>>>>;

export function createCssPolicy(options?: CssCagePolicyOptions): CssCagePolicy;
export function sanitizeCss(input: string, options?: CssCagePolicyOptions): CssCageSanitizeResult;
export function sanitizeInlineStyle(input: string, options?: CssCagePolicyOptions): CssCageInlineStyleResult;
export function auditCss(input: string, options?: CssCagePolicyOptions): CssCageAuditReport;
export function auditInlineStyle(input: string, options?: CssCagePolicyOptions): CssCageAuditReport;
export function validateCss(input: string, options?: CssCagePolicyOptions): boolean;
export function validateInlineStyle(input: string, options?: CssCagePolicyOptions): boolean;
export function isSafeCss(input: string, options?: CssCagePolicyOptions): boolean;
export function isSafeInlineStyle(input: string, options?: CssCagePolicyOptions): boolean;
export function assertSafeCss(input: string, options?: CssCagePolicyOptions): CssCageAuditReport;
export function assertSafeInlineStyle(input: string, options?: CssCagePolicyOptions): CssCageAuditReport;

declare const csscage: Readonly<{
  CSSCAGE_VERSION: typeof CSSCAGE_VERSION;
  CSSCAGE_ERROR_CODES: typeof CSSCAGE_ERROR_CODES;
  CSSCAGE_FINDING_CODES: typeof CSSCAGE_FINDING_CODES;
  CODE: typeof CODE;
  SEVERITY: typeof SEVERITY;
  CSSCAGE_PRESETS: typeof CSSCAGE_PRESETS;
  CSSCAGE_PRESET_NAMES: typeof CSSCAGE_PRESET_NAMES;
  CssCageError: typeof CssCageError;
  createCssPolicy: typeof createCssPolicy;
  sanitizeCss: typeof sanitizeCss;
  sanitizeInlineStyle: typeof sanitizeInlineStyle;
  auditCss: typeof auditCss;
  auditInlineStyle: typeof auditInlineStyle;
  validateCss: typeof validateCss;
  validateInlineStyle: typeof validateInlineStyle;
  isSafeCss: typeof isSafeCss;
  isSafeInlineStyle: typeof isSafeInlineStyle;
  assertSafeCss: typeof assertSafeCss;
  assertSafeInlineStyle: typeof assertSafeInlineStyle;
}>;

export default csscage;

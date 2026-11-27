import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { auditCss, auditInlineStyle, isSafeCss, sanitizeCss, sanitizeInlineStyle, validateCss } from '../src/index.mjs';

export { assert };
export const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const cliPath = path.join(repoRoot, 'bin', 'csscage.mjs');

export function codes(value) {
  return value.findings.map((finding) => finding.code);
}

export function hasCode(value, code) {
  return codes(value).includes(code);
}

export function assertFinding(value, code) {
  assert.ok(hasCode(value, code), 'expected ' + code + ' in ' + codes(value).join(','));
}

export function assertNoFinding(value, code) {
  assert.ok(!hasCode(value, code), 'unexpected ' + code + ' in ' + codes(value).join(','));
}

export function expectUnsafe(input, code, options) {
  const report = auditCss(input, options);
  assert.equal(report.safe, false, 'audit should be unsafe for ' + input);
  if (code) assertFinding(report, code);
  assert.equal(validateCss(input, options), false);
  assert.equal(isSafeCss(input, options), false);
  const result = sanitizeCss(input, options);
  if (code) assertFinding(result, code);
  const second = sanitizeCss(result.css, options);
  assert.equal(second.css, result.css, 'sanitized output must be idempotent');
  return result;
}

export function expectInlineUnsafe(input, code, options) {
  const report = auditInlineStyle(input, options);
  assert.equal(report.safe, false, 'inline audit should be unsafe for ' + input);
  if (code) assertFinding(report, code);
  const result = sanitizeInlineStyle(input, options);
  if (code) assertFinding(result, code);
  const second = sanitizeInlineStyle(result.style, options);
  assert.equal(second.style, result.style, 'inline output must be idempotent');
  return result;
}

export function expectSafe(input, options) {
  const report = auditCss(input, options);
  assert.deepEqual(report.findings, [], 'expected no audit findings for ' + input);
  assert.equal(report.safe, true);
  assert.equal(validateCss(input, options), true);
  assert.equal(isSafeCss(input, options), true);
  const result = sanitizeCss(input, options);
  assert.deepEqual(result.findings, [], 'expected no sanitize findings for ' + input);
  const second = sanitizeCss(result.css, options);
  assert.equal(second.css, result.css, 'safe output must be idempotent');
  return result;
}

export function expectInlineSafe(input, options) {
  const report = auditInlineStyle(input, options);
  assert.deepEqual(report.findings, [], 'expected no inline audit findings for ' + input);
  assert.equal(report.safe, true);
  const result = sanitizeInlineStyle(input, options);
  assert.deepEqual(result.findings, [], 'expected no inline sanitize findings for ' + input);
  const second = sanitizeInlineStyle(result.style, options);
  assert.equal(second.style, result.style, 'safe inline output must be idempotent');
  return result;
}

export function expectNeutralized(input, code, forbiddenFragments, options) {
  const result = expectUnsafe(input, code, options);
  const lower = result.css.toLowerCase();
  for (const fragment of forbiddenFragments) {
    assert.ok(!lower.includes(fragment.toLowerCase()), 'output still contains ' + fragment + ': ' + result.css);
  }
  return result;
}

export function runCli(args, input, extra) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    input,
    encoding: 'utf8',
    windowsHide: true,
    ...(extra || {})
  });
}

export function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function cleanupTempDir(directory) {
  fs.rmSync(directory, { recursive: true, force: true });
}

export function repoText(relative) {
  return fs.readFileSync(path.join(repoRoot, relative), 'utf8');
}

export function repoJson(relative) {
  return JSON.parse(repoText(relative));
}

export function cssEscapeFirst(text) {
  const first = text.codePointAt(0);
  return '\\' + first.toString(16) + ' ' + text.slice(1);
}

export function hexEscape(char, terminate) {
  return '\\' + char.codePointAt(0).toString(16).padStart(6, '0') + (terminate ? ' ' : '');
}

export { auditCss, auditInlineStyle, isSafeCss, sanitizeCss, sanitizeInlineStyle, validateCss };

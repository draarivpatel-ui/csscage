#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CSSCAGE_VERSION,
  auditCss,
  auditInlineStyle,
  sanitizeCss,
  sanitizeInlineStyle
} from '../src/index.mjs';

const packagePath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'package.json');

function usage() {
  return 'Usage: csscage <audit|sanitize|sanitize-style> <file|-> [--json] [--preset strict|inline|theme|email] [--scope selector] [--out file] [--max-bytes bytes]\n' +
    '       csscage --help\n' +
    '       csscage --version';
}

function neutralizeControls(text) {
  let output = '';
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    const bidi = (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069) || code === 0x061c || (code >= 0x200b && code <= 0x200f);
    if ((code < 32 && code !== 10 && code !== 9) || code === 127 || (code >= 128 && code <= 159) || bidi || code === 0x2028 || code === 0x2029) {
      output += '<U+' + code.toString(16).toUpperCase().padStart(4, '0') + '>';
    } else {
      output += text[index];
    }
  }
  return output;
}

function writeStderr(text) {
  process.stderr.write(neutralizeControls(text) + '\n');
}

function failUsage(message) {
  writeStderr('csscage: ' + message + '\n' + usage());
  return 2;
}

function parseArgs(argv) {
  const result = {
    command: null,
    input: null,
    json: false,
    preset: 'strict',
    scope: null,
    out: null,
    maxBytes: null,
    help: false,
    version: false
  };
  const positional = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--help' || arg === '-h') result.help = true;
    else if (arg === '--version' || arg === '-v') result.version = true;
    else if (arg === '--json') result.json = true;
    else if (arg === '--preset' || arg === '--scope' || arg === '--out' || arg === '--max-bytes') {
      if (index + 1 >= argv.length) return { error: 'missing value for ' + arg };
      const value = argv[index + 1];
      index += 1;
      if (arg === '--preset') result.preset = value;
      else if (arg === '--scope') result.scope = value;
      else if (arg === '--out') result.out = value;
      else result.maxBytes = value;
    } else if (arg.startsWith('--preset=') || arg.startsWith('--scope=') || arg.startsWith('--out=') || arg.startsWith('--max-bytes=')) {
      const equal = arg.indexOf('=');
      const key = arg.slice(2, equal);
      const value = arg.slice(equal + 1);
      if (key === 'preset') result.preset = value;
      else if (key === 'scope') result.scope = value;
      else if (key === 'out') result.out = value;
      else result.maxBytes = value;
    } else if (arg.startsWith('-') && arg !== '-') {
      return { error: 'unknown option ' + arg };
    } else {
      positional.push(arg);
    }
  }
  if (positional.length > 0) result.command = positional[0];
  if (positional.length > 1) result.input = positional[1];
  if (positional.length > 2) return { error: 'too many positional arguments' };
  return result;
}

function readInput(file) {
  try {
    if (file === '-') return fs.readFileSync(0, 'utf8');
    return fs.readFileSync(file, 'utf8');
  } catch (error) {
    throw new Error('cannot read input: ' + error.message);
  }
}

function writeOutput(file, text) {
  try {
    if (file) fs.writeFileSync(file, text, 'utf8');
    else process.stdout.write(text + (text.endsWith('\n') ? '' : '\n'));
  } catch (error) {
    throw new Error('cannot write output: ' + error.message);
  }
}

function policyOptions(args) {
  const options = { preset: args.preset };
  if (args.scope !== null) options.scopeSelector = args.scope;
  if (args.maxBytes !== null) {
    if (!/^\d+$/.test(args.maxBytes)) throw new Error('--max-bytes must be a positive integer');
    const value = Number(args.maxBytes);
    if (!Number.isSafeInteger(value) || value < 1) throw new Error('--max-bytes must be a positive integer');
    options.maxBytes = value;
  }
  return options;
}

function escapeJsonForTerminal(text) {
  return text.replace(/[\u0080-\u009f\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, (char) => '\\u' + char.charCodeAt(0).toString(16).padStart(4, '0'));
}

function printJson(value) {
  process.stdout.write(escapeJsonForTerminal(JSON.stringify(value, null, 2)) + '\n');
}

function main(argv) {
  const args = parseArgs(argv);
  if (args.error) return failUsage(args.error);
  if (args.help) {
    process.stdout.write(usage() + '\n');
    return 0;
  }
  if (args.version) {
    process.stdout.write('csscage ' + CSSCAGE_VERSION + '\n');
    return 0;
  }
  if (!args.command) return failUsage('missing command');
  if (args.command !== 'audit' && args.command !== 'sanitize' && args.command !== 'sanitize-style') return failUsage('unknown command ' + args.command);
  if (!args.input) return failUsage('missing input file');
  if (args.out && args.command === 'audit') return failUsage('--out is only valid with sanitize commands');

  let input;
  let options;
  try {
    input = readInput(args.input);
    options = policyOptions(args);
  } catch (error) {
    writeStderr('csscage: ' + error.message);
    return 2;
  }

  try {
    if (args.command === 'audit') {
      const report = auditCss(input, options);
      if (args.json) printJson(report);
      else process.stdout.write((report.safe ? 'safe' : 'unsafe') + '\n');
      return report.safe ? 0 : 1;
    }
    if (args.command === 'sanitize') {
      const result = sanitizeCss(input, options);
      if (args.json) printJson(result);
      else writeOutput(args.out, result.css);
      return result.findings.length === 0 ? 0 : 1;
    }
    const result = sanitizeInlineStyle(input, options);
    if (args.json) printJson(result);
    else writeOutput(args.out, result.style);
    return result.findings.length === 0 ? 0 : 1;
  } catch (error) {
    writeStderr('csscage: ' + (error && error.message ? error.message : String(error)));
    return 2;
  }
}

process.exitCode = main(process.argv.slice(2));

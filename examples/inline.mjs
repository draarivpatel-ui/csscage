import { sanitizeInlineStyle } from '../src/index.mjs';

const result = sanitizeInlineStyle('color:red;behavior:url(x.htc)', { preset: 'inline' });
console.log(result.style);

import { sanitizeCss, auditCss } from '../src/index.mjs';

const input = '.card{color:#333;width:expression(alert(1))}';
const result = sanitizeCss(input);
console.log(result.css);
console.log(result.findings);
console.log(auditCss(input).safe);

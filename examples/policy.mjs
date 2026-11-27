import { sanitizeCss } from '../src/index.mjs';

const result = sanitizeCss('.card{background:url(#local);color:red}', {
  preset: 'theme',
  scopeSelector: '.user-content',
  allowExternalUrls: true,
  allowedUrlHosts: ['cdn.example.com']
});
console.log(result.css);

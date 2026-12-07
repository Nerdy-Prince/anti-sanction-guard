const fs = require('fs');
try {
  const content = fs.readFileSync('spoof.js', 'utf8');
  new Function(content);
  console.log('PARSE OK');
} catch(e) {
  console.log('PARSE ERROR:', e.message);
}
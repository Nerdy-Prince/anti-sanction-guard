const fs = require('fs');
const content = fs.readFileSync('spoof.js', 'utf8');
// Remove all comments and strings to see just the code structure
let code = content;
// Remove single-line comments
code = code.replace(/\/\/.*/g, '');
// Remove strings (basic)
code = code.replace(/"(?:\\.|[^"\\])*"/g, '""');
code = code.replace(/'(?:\\.|[^'\\])*'/g, "''");
code = code.replace(/`(?:\\.|[^`\\])*`/g, '');

const lines = code.split('\n');
let parenCount = 0;
for (let i = 0; i < lines.length; i++) {
  const line = lines[i];
  if (!line) continue;
  for (let ch of line) {
    if (ch === '(') parenCount++;
    if (ch === ')') parenCount--;
  }
  if (parenCount < 0) {
    console.log('Negative paren at line', i+1, 'paren:', parenCount, ':', line.trim());
    break;
  }
  if (i < 70 || i > 1250) {
    console.log('Line', i+1, 'paren:', parenCount, ':', line.trim().substring(0, 80));
  }
}
console.log('Final paren:', parenCount);
const fs = require('fs');
const content = fs.readFileSync('spoof.js', 'utf8');
const lines = content.split('\n');
for (let i = 1254; i < 1260; i++) {
  const line = lines[i];
  console.log('Line', i+1, ':');
  for (let j = 0; j < line.length; j++) {
    const ch = line[j];
    const code = ch.charCodeAt(0);
    console.log('  ', j, ':', JSON.stringify(ch), 'code:', code);
  }
}
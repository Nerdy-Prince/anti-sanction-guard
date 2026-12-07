import fs from 'fs';
import path from 'path';
import vm from 'vm';

const SRC = path.join(path.dirname(new URL(import.meta.url).pathname), '..', 'background.js');
const code = fs.readFileSync(SRC, 'utf8');

console.log('File loaded, length:', code.length);
console.log('Has __hooks:', code.includes('__hooks'));
console.log('Has applyAll:', code.includes('applyAll'));
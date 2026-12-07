import fs from 'fs';
import path from 'path';
import { spawn } from 'child_process';

const testFile = path.join(path.dirname(new URL(import.meta.url).pathname), 'background-test.js');

const child = spawn('node', [testFile], {
  cwd: path.dirname(testFile),
  stdio: ['ignore', 'pipe', 'pipe']
});

child.stdout.on('data', (data) => {
  console.log('STDOUT:', data.toString());
});

child.stderr.on('data', (data) => {
  console.log('STDERR:', data.toString());
});

child.on('close', (code) => {
  console.log('Exit code:', code);
});
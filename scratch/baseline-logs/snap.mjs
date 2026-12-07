import fs from "node:fs";
import crypto from "node:crypto";
import path from "node:path";

const cwd = process.cwd();
const dir = path.join(cwd, "scratch", "baseline-logs", "snapshot");
fs.mkdirSync(dir, { recursive: true });

const files = ["background.js", "spoof.js", "manifest.json", "inject-loader.js"];
const report = [];
for (const f of files) {
  const buf = fs.readFileSync(path.join(cwd, f));
  fs.writeFileSync(path.join(dir, f), buf);
  const sha = crypto.createHash("sha256").update(buf).digest("hex");
  const st = fs.statSync(path.join(cwd, f));
  report.push(`${f}\t${buf.length}B\t${st.mtime.toISOString()}\tsha256:${sha.slice(0, 16)}`);
}
fs.writeFileSync(path.join(dir, "SNAPSHOT-INFO.txt"), report.join("\n") + "\n");

// line map for background.js
const L = fs.readFileSync(path.join(cwd, "background.js"), "utf8").split(/\r?\n/);
const out = ["TOTAL " + L.length];
const re = /FAIL-CLOSED|async function setBlock|function buildPacScript|isPlainHostName|proxyDirective|proxy\.settings\.set|tunnelState\s*=\s*"down"|setBlock\(true|excludedInitiatorDomains|function probeCycle|async function applyAll/;
L.forEach((l, i) => {
  if (re.test(l)) out.push(`${i + 1}: ${l.trim()}`);
});
fs.writeFileSync(path.join(dir, "background.linemap.txt"), out.join("\n") + "\n");
console.log("snapshot ok ->", dir);
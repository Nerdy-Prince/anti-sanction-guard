// Reads an audit report and prints the numbers the Persian verdict needs.
import fs from "node:fs";

const file = process.argv[2] || "D:\\Mahdi\\dsh-agent\\outputs\\asg-audit\\audit-final.json";
const r = JSON.parse(fs.readFileSync(file, "utf8"));

const rules = (r.consistency && r.consistency.rules) || [];
const bySev = {};
const byStatus = { pass: 0, fail: 0 };
for (const x of rules) {
  bySev[x.severity] = bySev[x.severity] || { pass: 0, fail: 0 };
  bySev[x.severity][x.ok ? "pass" : "fail"]++;
  byStatus[x.ok ? "pass" : "fail"]++;
}
const out = {
  file,
  tag: r.tag,
  startedAt: r.startedAt || r.timestamp || null,
  finishedAt: r.finishedAt || null,
  verdict: r.consistency && r.consistency.verdict,
  blockers: (r.consistency && r.consistency.blockers || []).length,
  harness: r.harnessChecks,
  rules: { total: rules.length, ...byStatus, bySeverity: bySev },
  claims: (r.consistency && r.consistency.claims || []).length,
  gaps: r.gaps,
  environment: r.environment,
  htmlChecks: r.htmlChecks ? r.htmlChecks.length : undefined,
  keys: Object.keys(r)
};
console.log(JSON.stringify(out, null, 2));
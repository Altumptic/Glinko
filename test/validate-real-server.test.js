// Unit tests for scripts/validate-real-server.mjs pure redaction, parsing and report formatting helpers.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { formatReport, parseArgs, redactText, timestampShape } from "../scripts/validate-real-server.mjs";

test("parseArgs parses valid flags and rejects unknown/invalid values", () => {
  const opts = parseArgs(["--host", "203.0.113.10", "--user", "auditor", "--port", "2222", "--compare-fallback", "--out", "r.md"]);
  assert.equal(opts.host, "203.0.113.10");
  assert.equal(opts.user, "auditor");
  assert.equal(opts.port, 2222);
  assert.equal(opts.compareFallback, true);
  assert.equal(opts.out, "r.md");
  assert.throws(() => parseArgs(["--port", "99999"]), /Invalid port/);
  assert.throws(() => parseArgs(["--password", "nope"]), /Unknown option/);
});

test("redactText removes IPv4, IPv6, SHA256 fingerprints, and explicit secrets", () => {
  const raw = "host prod-web-01.example.com user alice ip 203.0.113.42 v6 2001:db8::1 fp SHA256:RFzBCUItH9LZS0cKB5UE6ceAYhBD5C8GeOBip8Z11+4";
  const red = redactText(raw, ["prod-web-01.example.com", "alice"]);
  assert.ok(!red.includes("prod-web-01.example.com"));
  assert.ok(!red.includes("alice"));
  assert.ok(!red.includes("203.0.113.42"));
  assert.ok(!red.includes("2001:db8::1"));
  assert.ok(!red.includes("RFzBCUItH9LZS0cKB5UE6ceAYhBD5C8GeOBip8Z11+4"));
  assert.match(red, /\[IP\]/);
  assert.match(red, /\[IPv6\]/);
  assert.match(red, /SHA256:\[REDACTED\]/);
});

test("timestampShape normalizes digits and month names", () => {
  assert.equal(timestampShape("Dec 21 14:03:59"), "Mon 99 99:99:99");
  assert.equal(timestampShape("2026-12-21T14:03:59+02:00"), "9999-99-99T99:99:99+99:99");
  assert.equal(timestampShape(null), "unknown");
});

test("formatReport emits Markdown without leaking target host, user, IP or fingerprint", () => {
  const md = formatReport({
    date: "2026-12-21",
    env: { osName: "Debian 12", kernel: "6.1.0", coreBackend: "wasm", firstMetricsMs: 812, hostKeyPinned: true },
    threats: { ok: true, source: "journald", total: 14, accepted: 2, attackers: 3, suspects: 0 },
    scans: [{ name: "ssh hygiene", ok: true, ms: 420, summary: "keys=2 fp=SHA256:abcdef1234567890 host=secret.internal ip=198.51.100.5" }],
    atRest: { auditOk: true, filesChecked: 4, allEncrypted: true, leaks: 0 },
    fallback: { wasmFailed: 14, jsFailed: 14, threatsMatch: true, wasmKeys: 2, jsKeys: 2, hygieneKeysMatch: true, wasmFindings: 1, jsFindings: 1, hygieneFindingsMatch: true },
    redactList: ["secret.internal", "opsuser"],
  });
  assert.match(md, /## Validation\.md Row/);
  assert.match(md, /\| 2026-12-21 \| Debian 12 \|/);
  assert.match(md, /14 failed, 2 accepted, 3 unique IPs, 0 suspicious/);
  assert.match(md, /all sealed/);
  assert.ok(!md.includes("secret.internal"));
  assert.ok(!md.includes("198.51.100.5"));
  assert.ok(!md.includes("abcdef1234567890"));
});

test("CLI --help exits 0 and prints usage", () => {
  const res = spawnSync(process.execPath, ["scripts/validate-real-server.mjs", "--help"], { encoding: "utf8" });
  assert.equal(res.status, 0);
  assert.match(res.stdout, /--ssh-config/);
  assert.match(res.stdout, /--compare-fallback/);
});

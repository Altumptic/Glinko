// Read-only validation of LemonSees against a real SSH server; prints a redacted Markdown report for docs/VALIDATION.md.
//
// Usage:
//   node scripts/validate-real-server.mjs --host <addr> --user <name> [--port 22] [--key <path>] [--compare-fallback] [--out report.md]
//   node scripts/validate-real-server.mjs --ssh-config <alias> [--compare-fallback] [--out report.md]
//
// Safety: strictly read-only on the target server (no failed logins, no file writes, no config changes).
// Password auth (if ever needed) is read only from LS_SSH_PASS, never from CLI flags.
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import nodeOs from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const HELP = `Usage:
  node scripts/validate-real-server.mjs --host <addr> --user <name> [options]
  node scripts/validate-real-server.mjs --ssh-config <alias> [options]

Options:
  --host <addr>        Target SSH host or IP (required without --ssh-config)
  --port <num>         SSH port (default: 22)
  --user <name>        SSH username (required without --ssh-config)
  --key <path>         Path to private SSH key
  --ssh-config <alias> Import host/port/user/key read-only from ~/.ssh/config
  --compare-fallback   Re-run login log and SSH hygiene with LEMONSEES_CORE=off
  --timeout <sec>      Per-step wait timeout in seconds (default: 90)
  --out <file.md>      Also write the redacted Markdown report to this file
  --help               Show this message and exit

Password auth (optional): set LS_SSH_PASS in the environment; never pass passwords on argv.
`;

export function parseArgs(argv) {
  const opts = {
    host: null,
    port: 22,
    user: null,
    key: null,
    sshConfig: null,
    compareFallback: false,
    timeoutSec: 90,
    out: null,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${a}`);
      return argv[++i];
    };
    if (a === "--help" || a === "-h") opts.help = true;
    else if (a === "--host") opts.host = next();
    else if (a === "--port") {
      const p = Number(next());
      if (!Number.isInteger(p) || p < 1 || p > 65535) throw new Error(`Invalid port: ${p}`);
      opts.port = p;
    } else if (a === "--user") opts.user = next();
    else if (a === "--key") opts.key = next();
    else if (a === "--ssh-config") opts.sshConfig = next();
    else if (a === "--compare-fallback") opts.compareFallback = true;
    else if (a === "--timeout") {
      const t = Number(next());
      if (!Number.isFinite(t) || t < 5 || t > 600) throw new Error(`Invalid timeout: ${t}`);
      opts.timeoutSec = t;
    } else if (a === "--out") opts.out = next();
    else throw new Error(`Unknown option: ${a}`);
  }
  return opts;
}

/** Replaces IPv4, IPv6, SHA256 fingerprints, and explicit target strings with safe placeholders. */
export function redactText(text, secrets = []) {
  let out = String(text ?? "");
  for (const raw of secrets) {
    if (!raw || String(raw).length < 3) continue;
    const escaped = String(raw).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    out = out.replace(new RegExp(escaped, "gi"), "[REDACTED]");
  }
  // SHA-256 SSH fingerprints
  out = out.replace(/SHA256:[A-Za-z0-9+/=]{12,}/g, "SHA256:[REDACTED]");
  // IPv4 addresses
  out = out.replace(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g, "[IP]");
  // IPv6 addresses (full or compressed, at least 2 colons)
  out = out.replace(/\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b/g, (m) => (m.includes("::") || (m.match(/:/g) || []).length >= 3 ? "[IPv6]" : m));
  return out;
}

/** Turns a log timestamp sample into a structural shape without leaking exact time, host or user. */
export function timestampShape(sample) {
  if (!sample || typeof sample !== "string") return "unknown";
  return sample
    .replace(/\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\b/g, "Mon")
    .replace(/[0-9]/g, "9")
    .slice(0, 64);
}

const sevCounts = (items) => {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const it of items || []) {
    const k = String(it?.severity ?? "").toLowerCase();
    if (k in counts) counts[k]++;
  }
  return `crit:${counts.critical} high:${counts.high} med:${counts.medium} low:${counts.low} info:${counts.info}`;
};

export function formatReport(data) {
  const date = data.date || new Date().toISOString().slice(0, 10);
  const secrets = data.redactList || [];
  const clean = (s) => redactText(s, secrets);
  const lines = [];
  lines.push(`# LemonSees Real-Server Validation Report (${date})`);
  lines.push("");
  lines.push("Redacted read-only report suitable for [`docs/VALIDATION.md`](docs/VALIDATION.md). No raw logs, real IPs, hostnames, usernames, or key fingerprints are included.");
  lines.push("");
  lines.push("## Environment");
  lines.push("");
  lines.push(`- **OS:** ${clean(data.env?.osName || "unknown")}`);
  lines.push(`- **Kernel:** ${clean(data.env?.kernel || "unknown")}`);
  lines.push(`- **LemonSees core:** ${clean(data.env?.coreBackend || "unknown")}`);
  lines.push(`- **First metrics latency:** ${data.env?.firstMetricsMs != null ? `${data.env.firstMetricsMs} ms` : "unknown"}`);
  lines.push(`- **Host key pinned on first connect:** ${data.env?.hostKeyPinned ? "yes" : "no"}`);
  lines.push("");
  lines.push("## Validation.md Row");
  lines.push("");
  lines.push("| Date | Distribution and version | OpenSSH | Log source | Window | Events in logs | Events in LemonSees | Difference and cause |");
  lines.push("|---|---|---|---|---|---|---|---|");
  const th = data.threats;
  const evSummary = th?.ok
    ? `${th.total} failed, ${th.accepted} accepted, ${th.attackers} unique IPs, ${th.suspects} suspicious`
    : `error: ${clean(th?.error || "failed")}`;
  lines.push(
    `| ${date} | ${clean(data.env?.osName || "unknown")} | (fill from \`ssh -V\`) | ${clean(th?.source || "unknown")} | (default) | (compare with host log) | ${evSummary} | (add notes) |`,
  );
  lines.push("");
  lines.push("## Scan Results");
  lines.push("");
  lines.push("| Check | Status | Duration | Summary |");
  lines.push("|---|---|---|---|");
  for (const row of data.scans || []) {
    lines.push(`| ${clean(row.name)} | ${row.ok ? "ok" : "FAIL"} | ${row.ms} ms | ${clean(row.summary)} |`);
  }
  lines.push("");
  lines.push("## Data at Rest");
  lines.push("");
  lines.push(`- **Audit chain verified:** ${data.atRest?.auditOk ? "yes" : "no"}`);
  lines.push(`- **Encrypted files checked (\`LSENC2:\`):** ${data.atRest?.filesChecked ?? 0} (${data.atRest?.allEncrypted ? "all sealed" : "CHECK FAILED"})`);
  lines.push(`- **Plaintext target leaks found:** ${data.atRest?.leaks ?? "unknown"}`);
  if (data.fallback) {
    lines.push("");
    lines.push("## WASM vs JS Fallback Parity (`LEMONSEES_CORE=off`)");
    lines.push("");
    lines.push(`- **Login log total failed:** wasm=${data.fallback.wasmFailed} vs js=${data.fallback.jsFailed} (${data.fallback.threatsMatch ? "match" : "DIFF"})`);
    lines.push(`- **SSH hygiene keys:** wasm=${data.fallback.wasmKeys} vs js=${data.fallback.jsKeys} (${data.fallback.hygieneKeysMatch ? "match" : "DIFF"})`);
    lines.push(`- **SSH hygiene findings:** wasm=${data.fallback.wasmFindings} vs js=${data.fallback.jsFindings} (${data.fallback.hygieneFindingsMatch ? "match" : "DIFF"})`);
  }
  lines.push("");
  return lines.join("\n");
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function until(fn, ms) {
  const end = Date.now() + ms;
  let last;
  while (Date.now() < end) {
    last = await fn().catch(() => null);
    if (last) return last;
    await sleep(400);
  }
  return last;
}

async function resolveFromSshConfig(alias) {
  const { readSshConfig } = await import("../server/sshconfig.js");
  const list = readSshConfig();
  const hit = list.hosts?.find((h) => h.alias === alias || h.name === alias);
  if (!hit) throw new Error(`Alias "${alias}" not found in ~/.ssh/config`);
  return {
    host: hit.host,
    port: hit.port || 22,
    user: hit.user,
    key: hit.keyPath || null,
  };
}

async function startEngine(port, configDir, coreOff = false) {
  const env = {
    ...process.env,
    SHOK_CONFIG_DIR: configDir,
    LEMONSEES_PORT: String(port),
    SHOK_NO_OPEN: "1",
    LS_SSH_PASS: "",
    ...(coreOff ? { LEMONSEES_CORE: "off" } : {}),
  };
  const proc = spawn(process.execPath, ["server/index.js"], { env, stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  proc.stderr.on("data", (d) => (stderr = (stderr + d).slice(-2000)));
  const base = `http://127.0.0.1:${port}`;
  const api = async (method, url, body) => {
    const r = await fetch(base + url, {
      method,
      headers: { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(`${method} ${url}: HTTP ${r.status} ${j.error || ""}`.trim());
    return j;
  };
  const info = await until(() => api("GET", "/api/info"), 30000);
  if (!info) {
    proc.kill();
    throw new Error(`Engine failed to start: ${stderr}`);
  }
  return { proc, api, info, stop: () => new Promise((r) => (proc.once("exit", r), proc.kill(), setTimeout(r, 3000))) };
}

function checkAtRest(configDir, forbidden) {
  const targets = ["incidents.json", "audit.jsonl", "fim-baseline.json", "ssh-hygiene.json"];
  let filesChecked = 0;
  let allEncrypted = true;
  let leaks = 0;
  for (const name of targets) {
    const p = path.join(configDir, name);
    if (!fs.existsSync(p)) continue;
    const raw = fs.readFileSync(p, "utf8");
    filesChecked++;
    if (!raw.startsWith("LSENC2:") && raw.trim().length > 0) allEncrypted = false;
    for (const s of forbidden) {
      if (s && s.length >= 3 && raw.includes(s)) leaks++;
    }
  }
  return { filesChecked, allEncrypted, leaks };
}

async function runValidation(opts) {
  let target = { host: opts.host, port: opts.port, user: opts.user, key: opts.key };
  if (opts.sshConfig) {
    const imported = await resolveFromSshConfig(opts.sshConfig);
    target = {
      host: opts.host || imported.host,
      port: opts.port !== 22 ? opts.port : imported.port,
      user: opts.user || imported.user,
      key: opts.key || imported.key,
    };
  }
  if (!target.host || !target.user) {
    throw new Error("Both --host and --user are required (or specify --ssh-config <alias>).");
  }
  const password = process.env.LS_SSH_PASS || "";
  const auth = target.key ? { authType: "key", keyPath: target.key } : password ? { authType: "password", password } : null;
  if (!auth) throw new Error("Provide --key <path> (preferred) or set LS_SSH_PASS in the environment.");

  const timeoutMs = opts.timeoutSec * 1000;
  const tmpDir = fs.mkdtempSync(path.join(nodeOs.tmpdir(), "ls-validate-"));
  const port = await getFreePort();
  const redactList = [target.host, target.user];
  let eng;
  try {
    eng = await startEngine(port, tmpDir, false);
    const tAdd = Date.now();
    const added = await eng.api("POST", "/api/hosts", { name: "target", host: target.host, port: target.port, user: target.user, interval: 60, ...auth });
    const id = added.id;
    const hostState = await until(async () => {
      const st = await eng.api("GET", "/api/state");
      const h = st.hosts.find((x) => x.id === id);
      return h?.metrics ? h : null;
    }, timeoutMs);
    const firstMetricsMs = Date.now() - tAdd;
    const hostsList = await eng.api("GET", "/api/hosts");
    const hostKeyPinned = /\S{20,}/.test(hostsList.find((x) => x.id === id)?.hostKey || "");
    const m = hostState?.metrics;
    if (m?.hostname) redactList.push(m.hostname, m.hostname.split(".")[0]);

    const scans = [];
    const runScan = async (name, fn) => {
      const t0 = Date.now();
      try {
        const summary = await fn();
        scans.push({ name, ok: true, ms: Date.now() - t0, summary });
      } catch (e) {
        scans.push({ name, ok: false, ms: Date.now() - t0, summary: e?.message || String(e) });
      }
    };

    let threats = { ok: false, error: "not run" };
    await runScan("threats (login log)", async () => {
      const r = await eng.api("POST", `/api/hosts/${id}/threats?geo=0`, {});
      threats = {
        ok: true,
        source: r.source || "unknown",
        total: r.total ?? 0,
        accepted: r.accepted ?? 0,
        attackers: (r.attackers || []).length,
        suspects: (r.suspects || []).length,
      };
      return `source=${threats.source}, failed=${threats.total}, accepted=${threats.accepted}, attackers=${threats.attackers}, suspects=${threats.suspects}`;
    });

    await runScan("security (posture)", async () => {
      const r = await eng.api("POST", `/api/hosts/${id}/security`, {});
      return `risk=${r.risk ?? "unknown"}, fw=${r.firewall ?? "unknown"}, findings=${(r.findings || []).length}, unknown=${r.unknownCount ?? 0}`;
    });

    await runScan("vulns", async () => {
      const r = await eng.api("POST", `/api/hosts/${id}/vulns`, {});
      return `${(r.findings || []).length} findings (${sevCounts(r.findings)})`;
    });

    await runScan("processes", async () => {
      const r = await eng.api("POST", `/api/hosts/${id}/processes`, {});
      return `${r.total ?? (r.processes || []).length} processes`;
    });

    await runScan("persistence", async () => {
      const r = await eng.api("POST", `/api/hosts/${id}/persistence`, {});
      return `${(r.items || []).length} entries`;
    });

    await runScan("connections", async () => {
      const r = await eng.api("POST", `/api/hosts/${id}/connections?geo=0`, {});
      return `${(r.listening || []).length} listening, portsKnown=${r.portsKnown !== false}`;
    });

    await runScan("compliance", async () => {
      const r = await eng.api("POST", `/api/hosts/${id}/compliance`, {});
      const list = r.controls || r.results || [];
      const count = (s) => list.filter((c) => c.status === s).length;
      return `pass=${count("pass")}, fail=${count("fail")}, unknown=${count("unknown")}`;
    });

    await runScan("fim (baseline + check)", async () => {
      await eng.api("POST", `/api/hosts/${id}/fim-baseline`, {});
      const r = await eng.api("POST", `/api/hosts/${id}/fim`, {});
      const files = r.files || [];
      return `monitored=${files.length}, changed=${r.changed ?? 0}, unreadable=${files.filter((f) => f.status === "unknown").length}`;
    });

    let hygieneWasm = { keys: 0, findings: 0 };
    await runScan("ssh hygiene", async () => {
      const r = await eng.api("POST", "/api/hygiene/scan", {});
      hygieneWasm = { keys: (r.keys || []).length, findings: (r.findings || []).length };
      const hostInfo = (r.hosts || [])[0] || {};
      return `sshdSource=${hostInfo.sshdSource || "unknown"}, keys=${hygieneWasm.keys}, findings=${hygieneWasm.findings} (${sevCounts(r.findings)})`;
    });

    const audit = await eng.api("GET", "/api/audit/verify").catch(() => ({ ok: false }));
    const disk = checkAtRest(tmpDir, redactList);

    let fallback = null;
    if (opts.compareFallback) {
      await eng.stop();
      eng = await startEngine(port, tmpDir, true);
      const t2 = await eng.api("POST", `/api/hosts/${id}/threats?geo=0`, {});
      const h2 = await eng.api("POST", "/api/hygiene/scan", {});
      const jsFailed = t2.total ?? 0;
      const jsKeys = (h2.keys || []).length;
      const jsFindings = (h2.findings || []).length;
      fallback = {
        wasmFailed: threats.total ?? -1,
        jsFailed,
        threatsMatch: threats.ok && threats.total === jsFailed,
        wasmKeys: hygieneWasm.keys,
        jsKeys,
        hygieneKeysMatch: hygieneWasm.keys === jsKeys,
        wasmFindings: hygieneWasm.findings,
        jsFindings,
        hygieneFindingsMatch: hygieneWasm.findings === jsFindings,
      };
    }

    const report = formatReport({
      env: {
        osName: m?.osName || m?.os || "unknown",
        kernel: m?.kernel || "unknown",
        coreBackend: eng.info?.core?.backend || "unknown",
        firstMetricsMs,
        hostKeyPinned,
      },
      threats,
      scans,
      atRest: { auditOk: audit.ok === true, ...disk },
      fallback,
      redactList,
    });
    if (opts.out) fs.writeFileSync(opts.out, report, "utf8");
    process.stdout.write(report);
  } finally {
    if (eng) await eng.stop().catch(() => {});
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error(`Error: ${e.message}\n`);
    console.error(HELP);
    process.exit(2);
  }
  if (opts.help) {
    console.log(HELP);
    process.exit(0);
  }
  runValidation(opts).catch((e) => {
    console.error(`Validation failed: ${redactText(e?.message || String(e), [opts.host, opts.user])}`);
    process.exit(1);
  });
}

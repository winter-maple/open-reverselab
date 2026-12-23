"""Runtime contract tests for .claude/workflows/*.js."""

from __future__ import annotations

import shutil
import subprocess

import pytest

from conftest import ROOT

pytestmark = pytest.mark.slow

NODE_BIN = shutil.which("node")


MODIFIED_WORKFLOWS = [
    "ctf-24h-fleet.js",
    "ctf-24h-round.js",
    "ctf-attack-router.js",
    "ctf-attack-api_business.js",
    "ctf-attack-auth.js",
    "ctf-attack-client.js",
    "ctf-attack-cve_cloud_dos.js",
    "ctf-attack-file_ssrf.js",
    "ctf-attack-injection.js",
    "ctf-attack-recon.js",
]


@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_modified_claude_workflows_syntax_and_runtime_contracts() -> None:
    wf_dir = ROOT / ".claude" / "workflows"
    for name in MODIFIED_WORKFLOWS:
        assert (wf_dir / name).is_file(), f"missing workflow: {name}"

    node_script = r"""
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const wfDir = process.argv[1];
const files = process.argv.slice(2);

function compileWorkflow(file) {
  const raw = fs.readFileSync(path.join(wfDir, file), 'utf8');
  const body = raw.replace(/^export\s+(const|let|var|function|async\s+function)\b/gm, '$1');
  const script = new vm.Script('(async function __wf__(args, context) {\n' + body + '\n})', { filename: file });
  return { raw, script };
}

async function runWorkflow(file, args, mocks) {
  const { script } = compileWorkflow(file);
  const sandbox = {
    console,
    phase: mocks.phase || (() => {}),
    agent: mocks.agent || (async () => '{}'),
    parallel: mocks.parallel || (async fns => Promise.all(fns.map(fn => fn()))),
    workflow: mocks.workflow || (async () => ({})),
  };
  const fn = script.runInNewContext(sandbox);
  return await fn(args, {});
}

(async () => {
  // 1) Syntax check all modified workflow scripts
  for (const f of files) {
    compileWorkflow(f);
  }

  // 2) ctf-24h-fleet.js: mixed terminal state (DONE + EXHAUSTED) MUST terminate as DONE,
  //    unauthorized target from LLM drift MUST be rejected, and parallel failure MUST be isolated.
  {
    const launched = [];
    const res = await runWorkflow(
      'ctf-24h-fleet.js',
      { targets: ['http://a.test', 'http://b.test', 'http://c.test'] },
      {
        agent: async (prompt, opts) => {
          if (opts.label === 'fleet-plan') {
            return JSON.stringify({
              fleet: 'test',
              targets: [
                { target: 'http://a.test', caseName: 'c-a', enabled: true },
                { target: 'http://b.test', caseName: 'c-b', enabled: true },
                { target: 'http://c.test', caseName: 'c-c', enabled: true },
                { target: 'http://unauthorized-drift.evil', caseName: 'c-evil', enabled: true },
              ],
            });
          }
          assert.ok(prompt.includes('STATUS: DONE'), 'Phase 3 prompt must enforce STATUS: DONE');
          return 'STATUS: DONE\nFLEET: test\nTARGETS: 3\nREPORT: r.md\nNEXT: none';
        },
        workflow: async (name, wArgs) => {
          launched.push(wArgs.target);
          if (wArgs.target === 'http://a.test') return { final: 'STATUS: DONE\nCASE: c-a' };
          if (wArgs.target === 'http://b.test') return { final: 'STATUS: EXHAUSTED\nCASE: c-b' };
          throw new Error('simulated worker crash');
        },
      },
    );
    assert.deepStrictEqual(launched, ['http://a.test', 'http://b.test', 'http://c.test']);
    assert.strictEqual(res.fleetSummary.status, 'DONE');
    assert.strictEqual(res.fleetSummary.counts.DONE, 1);
    assert.strictEqual(res.fleetSummary.counts.EXHAUSTED, 1);
    assert.strictEqual(res.fleetSummary.counts.ERROR, 1);
    assert.strictEqual(res.batchResults[0].results[2].ok, false);
    assert.ok(res.batchResults[0].results[2].error.includes('simulated worker crash'));
  }

  // 2b) ctf-24h-fleet.js: all EXHAUSTED/ERROR -> EXHAUSTED
  {
    const res = await runWorkflow(
      'ctf-24h-fleet.js',
      { targets: ['http://a.test', 'http://b.test'] },
      {
        agent: async (prompt, opts) => (opts.label === 'fleet-plan' ? '{}' : 'STATUS: EXHAUSTED'),
        workflow: async (name, wArgs) => {
          if (wArgs.target === 'http://a.test') return { final: 'STATUS: EXHAUSTED' };
          throw new Error('boom');
        },
      },
    );
    assert.strictEqual(res.fleetSummary.status, 'EXHAUSTED');
  }

  // 2c) ctf-24h-fleet.js: DONE + CONTINUE -> CONTINUE
  {
    const res = await runWorkflow(
      'ctf-24h-fleet.js',
      { targets: ['http://a.test', 'http://b.test'] },
      {
        agent: async (prompt, opts) => (opts.label === 'fleet-plan' ? '{}' : 'STATUS: CONTINUE'),
        workflow: async (name, wArgs) => {
          if (wArgs.target === 'http://a.test') return { final: 'STATUS: DONE' };
          return { final: 'STATUS: CONTINUE' };
        },
      },
    );
    assert.strictEqual(res.fleetSummary.status, 'CONTINUE');
  }

  // 3) ctf-24h-round.js: no `|| python3` double-run, and shell metacharacters in target are single-quoted
  {
    const prompts = [];
    const hostileTarget = "http://x.test/?a=$(id)&b='quoted'";
    await runWorkflow(
      'ctf-24h-round.js',
      { target: hostileTarget, caseName: 'demo', execute: false },
      {
        agent: async (prompt, opts) => {
          prompts.push({ label: opts.label, prompt });
          if (opts.label === 'checkpoint') {
            return JSON.stringify({ manifest: 'cases/demo/ai_manifest.json', loop_status: 'CONTINUE' });
          }
          return '{}';
        },
        workflow: async () => ({ routes: [], workerResults: [] }),
      },
    );
    const roundRaw = fs.readFileSync(path.join(wfDir, 'ctf-24h-round.js'), 'utf8');
    assert.ok(!roundRaw.includes('|| python3'), 'ctf-24h-round.js must not double-run via || python3');
    assert.ok(roundRaw.includes('PY=$(command -v python 2>/dev/null || command -v python3 2>/dev/null)'));
    const ckptPrompt = prompts.find(p => p.label === 'checkpoint').prompt;
    assert.ok(
      ckptPrompt.includes("--url 'http://x.test/?a=$(id)&b='\\''quoted'\\'''"),
      'target must be safely single-quoted, got: ' + ckptPrompt,
    );
  }

  // 4) ctf-attack-router.js: parallel worker failure isolated via try/catch
  {
    const res = await runWorkflow(
      'ctf-attack-router.js',
      { target: 'http://a.test', caseName: 'demo', manifest: 'cases/demo/ai_manifest.json', execute: false },
      {
        agent: async (prompt, opts) => {
          if (opts.label === 'attack-router') {
            return JSON.stringify({
              routes: [
                { worker: 'recon', trigger: 'init', priority: 1 },
                { worker: 'auth', trigger: 'cookie', priority: 2 },
              ],
            });
          }
          return '{"status":"CONTINUE"}';
        },
        workflow: async (name) => {
          if (name === 'ctf-attack-auth') throw new Error('auth worker blew up');
          return { ok: true, worker: name };
        },
      },
    );
    assert.strictEqual(res.workerResults.length, 2);
    assert.strictEqual(res.workerResults[0].ok, true);
    assert.strictEqual(res.workerResults[1].ok, false);
    assert.ok(res.workerResults[1].error.includes('auth worker blew up'));
  }

  // 5) All 7 ctf-attack-*.js workers honor execute: false without active probing
  const attackWorkers = files.filter(f => f.startsWith('ctf-attack-') && f !== 'ctf-attack-router.js');
  assert.strictEqual(attackWorkers.length, 7);
  for (const wf of attackWorkers) {
    const raw = fs.readFileSync(path.join(wfDir, wf), 'utf8');
    assert.ok(!raw.includes('|| python3'), `${wf} must not use || python3 double-run`);
    assert.ok(raw.includes('不要直接修改 ${manifest}'), `${wf} must keep manifest race guard`);

    const dryPrompts = [];
    const dryRes = await runWorkflow(
      wf,
      { target: 'http://a.test', caseName: 'demo', manifest: 'cases/demo/ai_manifest.json', execute: false },
      {
        agent: async (prompt, opts) => {
          dryPrompts.push({ label: opts.label, prompt });
          return '{}';
        },
      },
    );
    assert.strictEqual(dryRes.execute, false, `${wf} must return execute:false`);
    const runPrompt = dryPrompts[1].prompt;
    assert.ok(runPrompt.includes('execute=false') && runPrompt.includes('严禁向'), `${wf} execute=false prompt missing dry-run guard`);

    const liveRes = await runWorkflow(
      wf,
      { target: 'http://a.test', caseName: 'demo', manifest: 'cases/demo/ai_manifest.json', execute: true },
      { agent: async () => '{}' },
    );
    assert.strictEqual(liveRes.execute, true, `${wf} must return execute:true`);
  }

  console.log('ALL_WORKFLOW_CHECKS_PASSED');
})().catch(err => {
  console.error(err);
  process.exit(1);
});
"""
    proc = subprocess.run(
        [NODE_BIN, "-e", node_script, str(wf_dir), *MODIFIED_WORKFLOWS],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "ALL_WORKFLOW_CHECKS_PASSED" in proc.stdout



@pytest.mark.skipif(NODE_BIN is None, reason="node executable not available")
def test_workflow_scope_guard_and_checkpoint_hardening() -> None:
    wf_dir = ROOT / ".claude" / "workflows"
    node_script = r"""
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const wfDir = process.argv[1];

async function runWorkflow(file, args, mocks) {
  const raw = fs.readFileSync(path.join(wfDir, file), 'utf8');
  const body = raw.replace(/^export\s+(const|let|var|function|async\s+function)\b/gm, '$1');
  const script = new vm.Script('(async function __wf__(args, context) {\n' + body + '\n})', { filename: file });
  const sandbox = {
    console,
    phase: mocks.phase || (() => {}),
    agent: mocks.agent || (async () => '{}'),
    parallel: mocks.parallel || (async fns => Promise.all(fns.map(fn => fn()))),
    workflow: mocks.workflow || (async () => ({})),
  };
  const fn = script.runInNewContext(sandbox);
  return await fn(args, {});
}

(async () => {
  // 1) ctf-full-pipeline.js drops third-party domains outside target scope
  {
    let seenDosTargets = null;
    let seenVulnTargets = null;
    await runWorkflow(
      'ctf-full-pipeline.js',
      { domain: 'https://Target.Example.Test:8443/login', skipVerify: true },
      {
        agent: async (prompt, opts) => {
          if (opts.label === '数据提取') {
            return JSON.stringify({
              subdomains: ['api', 'app.target.example.test', 'cloudflare.com', 'evil.example.test.attacker.net'],
              targets: [
                { host: 'admin.target.example.test', type: 'web' },
                { host: 'github.com', type: 'web' },
                { host: 'bad host;id', type: 'web' },
              ],
              tech_stack: {},
            });
          }
          return 'summary';
        },
        workflow: async (name, wArgs) => {
          if (name === 'ctf-asset-discovery') return { synthesis: 'recon' };
          if (name === 'ctf-dos-assessment') {
            seenDosTargets = wArgs.targets;
            return { synthesis: 'dos' };
          }
          if (name === 'ctf-vuln-discovery') {
            seenVulnTargets = wArgs.subdomains;
            return { synthesis: 'vuln' };
          }
          return {};
        },
      },
    );
    assert.deepStrictEqual(Array.from(seenDosTargets, t => t.host), ['admin.target.example.test']);
    assert.deepStrictEqual(Array.from(seenVulnTargets), ['api.target.example.test', 'app.target.example.test']);
  }

  // 2) ctf-24h-round.js handles object loop_status AND rejects out-of-scope LLM manifest paths
  {
    const resDone = await runWorkflow(
      'ctf-24h-round.js',
      { target: 'http://demo.test', caseName: 'demo', execute: false },
      {
        agent: async (prompt, opts) => {
          if (opts.label === 'checkpoint') {
            return JSON.stringify({
              manifest: '../../.git/config',
              loop_status: { status: 'DONE', reason: 'flag captured' },
            });
          }
          throw new Error('should have short-circuited on DONE object loop_status');
        },
        workflow: async () => {
          throw new Error('should not invoke attack router when DONE');
        },
      },
    );
    assert.strictEqual(resDone.autopilot, null);
    assert.strictEqual(resDone.attackRound, null);
    assert.strictEqual(resDone.manifest, 'cases/demo/ai_manifest.json');
    assert.ok(resDone.final.includes('STATUS: DONE'));
    assert.ok(resDone.final.includes('(short-circuited)'));
  }

  // 3) ctf-24h-fleet.js deduplicates colliding caseName values across targets
  {
    const seenCases = [];
    await runWorkflow(
      'ctf-24h-fleet.js',
      { targets: ['http://same.test/a', 'https://same.test/a'], fleetName: 'dup' },
      {
        agent: async (prompt, opts) => {
          if (opts.label === 'fleet-plan') {
            return JSON.stringify({
              targets: [
                { target: 'http://same.test/a', caseName: 'dup-same', enabled: true },
                { target: 'https://same.test/a', caseName: 'dup-same', enabled: true },
              ],
            });
          }
          return 'STATUS: DONE\nFLEET: dup\nTARGETS: 2\nREPORT: r\nNEXT: none';
        },
        workflow: async (name, wArgs) => {
          seenCases.push(wArgs.caseName);
          return { final: 'STATUS: DONE' };
        },
      },
    );
    assert.deepStrictEqual(seenCases, ['dup-same', 'dup-same-2']);
  }

  // 4) ctf-attack-router.js rejects unknown built-in workerIds
  {
    let threw = false;
    try {
      await runWorkflow(
        'ctf-attack-router.js',
        { target: 'http://demo.test', caseName: 'demo', manifest: 'cases/demo/ai_manifest.json', workerIds: ['../../evil'] },
        {},
      );
    } catch (e) {
      threw = /recognized built-in workerIds/.test(String(e.message || e));
    }
    assert.strictEqual(threw, true);
  }

  console.log('P0_WORKFLOW_CHECKS_PASSED');
})().catch(err => {
  console.error(err);
  process.exit(1);
});
"""
    proc = subprocess.run(
        [NODE_BIN, "-e", node_script, str(wf_dir)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "P0_WORKFLOW_CHECKS_PASSED" in proc.stdout


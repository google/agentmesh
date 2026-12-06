// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

const { test, expect } = require('@playwright/test');
const { execFileSync, spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const stack = require('./lib/agentmesh-one');

const REPO_ROOT = path.resolve(__dirname, '..', '..');

test.use({
  ignoreHTTPSErrors: true,
  viewport: { width: 390, height: 844 },
  hasTouch: true,
  isMobile: true,
});
test.describe.configure({ mode: 'serial' });
test.setTimeout(120_000);

let app;
test.beforeAll(async () => {
  if (!stack.missing().startsWith('bin/')) app = await stack.startWebapp();
});
test.afterAll(() => app?.stop());

async function watchCSP(page) {
  await page.addInitScript(() => {
    window.__cspViolations = [];
    document.addEventListener('securitypolicyviolation', (e) => window.__cspViolations.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
}

async function noViolations(page) {
  expect(await page.evaluate(() => window.__cspViolations)).toEqual([]);
}

/** Deterministic stdio ACP v1 agent used by the real devbox agentmesh-node in this test. */
const FAKE_ACP_AGENT_SCRIPT = `
import readline from "node:readline";

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const waiters = new Map();
let permSeq = 0;

function write(msg) {
  process.stdout.write(JSON.stringify(msg) + "\\n");
}

rl.on("line", (line) => {
  if (!line.trim()) return;
  let env;
  try {
    env = JSON.parse(line);
  } catch {
    return;
  }
  if (!env.method && env.id !== undefined) {
    const resolve = waiters.get(String(env.id));
    if (resolve) {
      waiters.delete(String(env.id));
      resolve(env);
    }
    return;
  }
  switch (env.method) {
    case "initialize":
      write({
        jsonrpc: "2.0",
        id: env.id,
        result: {
          protocolVersion: 1,
          agentInfo: { name: "fake-mobile-acp", version: "1.0.0" },
        },
      });
      break;
    case "session/new":
      write({
        jsonrpc: "2.0",
        id: env.id,
        result: { sessionId: "mobile-child-1" },
      });
      break;
    case "session/prompt": {
      const reqId = env.id;
      write({
        jsonrpc: "2.0",
        method: "session/update",
        params: {
          sessionId: "mobile-child-1",
          update: {
            sessionUpdate: "agent_message_chunk",
            content: { type: "text", text: "preparing deployment" },
          },
        },
      });
      const permId = "perm-" + (++permSeq);
      new Promise((resolve) => waiters.set(permId, resolve)).then(() => {
        write({
          jsonrpc: "2.0",
          method: "session/update",
          params: {
            sessionId: "mobile-child-1",
            update: {
              sessionUpdate: "agent_message_chunk",
              content: { type: "text", text: "deployment verified" },
            },
          },
        });
        write({
          jsonrpc: "2.0",
          id: reqId,
          result: { stopReason: "end_turn" },
        });
      });
      write({
        jsonrpc: "2.0",
        id: permId,
        method: "session/request_permission",
        params: {
          sessionId: "mobile-child-1",
          toolCall: {
            title: "Run deployment checks",
            rawInput: { cmd: "make verify" },
          },
          options: [
            { optionId: "allow_once", kind: "allow_once", name: "Allow once" },
            { optionId: "reject_once", kind: "reject_once", name: "Reject" },
          ],
        },
      });
      break;
    }
  }
});
`;

async function startDevboxNode(samOne, allowedPhonePeerId) {
  const nodeBin = path.join(REPO_ROOT, 'bin', 'agentmesh-node');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentmesh-mobile-devbox-'));
  const repoDir = path.join(dir, 'repo');
  fs.mkdirSync(repoDir, { recursive: true });

  const agentScript = path.join(dir, 'fake-acp-agent.mjs');
  fs.writeFileSync(agentScript, FAKE_ACP_AGENT_SCRIPT, { mode: 0o755 });

  const tokenFile = path.join(dir, 'join-token');
  fs.writeFileSync(tokenFile, samOne.joinToken + '\n', { mode: 0o600 });

  const configPath = path.join(dir, 'agentmesh-node.yaml');
  const configYaml = [
    'gateway:',
    '  mode: mesh',
    'acp:',
    '  enabled: true',
    '  service_name: devbox',
    '  allowed_roots:',
    `    - ${JSON.stringify(repoDir)}`,
    '  allowed_principals:',
    `    - ${JSON.stringify('node:' + allowedPhonePeerId)}`,
    '  require_pair_code: true',
    '  auto_detect_agents: false',
    '  agents:',
    '    - id: fake-agent',
    '      name: Fake ACP Agent',
    '      command:',
    `        - ${JSON.stringify(process.execPath)}`,
    `        - ${JSON.stringify(agentScript)}`,
    '',
  ].join('\n');
  fs.writeFileSync(configPath, configYaml, { mode: 0o600 });

  const apiPort = await stack.freePort();
  const args = [
    'run',
    '--config', configPath,
    '--control-plane', samOne.localUrl,
    '--bootstrap-token-path', tokenFile,
    '--data-dir', dir,
    '--bind-addr', `127.0.0.1:${apiPort}`,
    '--listen', '/ip4/127.0.0.1/tcp/0',
    '--allow-loopback',
    '--discovery-interval', '500ms',
    '--log-level', 'warn',
  ];
  const proc = spawn(nodeBin, args, {
    cwd: REPO_ROOT,
    env: { ...process.env, AGENTMESH_API_TOKEN: 'devbox-test-tok' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  proc.stdout.on('data', (d) => (output += d));
  proc.stderr.on('data', (d) => (output += d));

  // Wait for /healthz on devbox sidecar.
  const healthUrl = `http://127.0.0.1:${apiPort}/healthz`;
  let ready = false;
  for (let i = 0; i < 150; i++) {
    if (proc.exitCode !== null) break;
    try {
      const res = await fetch(healthUrl);
      if (res.ok) {
        ready = true;
        break;
      }
    } catch {
      // still starting
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  if (!ready) {
    proc.kill();
    throw new Error(`devbox agentmesh-node did not become healthy:\n${output}`);
  }

  // Run the real `agentmesh-node pair` CLI command against operator.sock.
  const pairOut = execFileSync(
    nodeBin,
    ['pair', '--data-dir', dir, '--service', 'devbox', '--require-pair-code', '--webapp-url', app.url, '--no-qr'],
    { encoding: 'utf8', cwd: REPO_ROOT },
  );
  const deepLink = /^Deep link:\s+(\S+)/m.exec(pairOut)?.[1];
  const peerId = /\(peer\s+(12D3Koo\w+)\)/.exec(pairOut)?.[1];
  const pairCode = /^Pair code:\s+(\S+)/m.exec(pairOut)?.[1];
  if (!deepLink || !peerId || !pairCode) {
    proc.kill();
    throw new Error(`unexpected agentmesh-node pair output:\n${pairOut}\n--- node output ---\n${output}`);
  }

  return {
    peerId,
    deepLink,
    pairCode,
    get output() {
      return output;
    },
    async stop() {
      const exited = proc.exitCode !== null || proc.signalCode !== null ? Promise.resolve() : new Promise((resolve) => proc.once('exit', resolve));
      proc.kill();
      await exited;
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

test('mobile PWA pairs via QR deep link, survives reload while holding permission, and approves with zero CSP violations', async ({ page }) => {
  const why = stack.missing({ app: true });
  test.skip(why !== '', why);
  const nodeBin = path.join(REPO_ROOT, 'bin', 'agentmesh-node');
  test.skip(!fs.existsSync(nodeBin), 'bin/agentmesh-node is not built (make build)');

  const stops = [];
  try {
    const samOne = await stack.startSamOne();
    stops.push(() => samOne.stop());

    await watchCSP(page);

    // 1. Phone enrolls once in Agent Mesh Connect.
    const enrollLink = `${app.url}#server=${encodeURIComponent(samOne.publicUrl)}&token=${encodeURIComponent(samOne.joinToken)}`;
    await page.goto(enrollLink);
    const dialog = page.locator('#join-dialog');
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', { name: 'Join' }).click();
    await expect(page.locator('#node-title')).toHaveText('Node is Running', { timeout: 30_000 });
    const phonePeerId = (await page.locator('#node-id').textContent()).trim();
    expect(phonePeerId).toMatch(/^12D3Koo/);

    // Start the real devbox node admitting only this phone PeerID + single-use pair code.
    const devbox = await startDevboxNode(samOne, phonePeerId);
    stops.push(() => devbox.stop());

    // 2. Unpaired attempt without pair code MUST be refused (Zero-Trust default).
    await page.locator('#nav button[data-tab="acp"]').click();
    await expect(page.locator('#tab-acp')).toBeVisible();
    await page.locator('#acp-target').fill(`${devbox.peerId}/devbox`);
    await page.locator('#acp-connect-btn').click();
    await expect(page.locator('#acp-auth-badge')).toContainText('Refused (403)', { timeout: 20_000 });

    // 3. Scan the exact QR deep link generated by `agentmesh-node pair`.
    await page.goto('about:blank');
    await page.goto(devbox.deepLink);
    expect(page.url(), 'pair_code stayed in the address bar').toBe(app.url);
    await expect(page.locator('#tab-acp')).toBeVisible({ timeout: 30_000 });
    await expect(page.locator('#acp-auth-badge')).toHaveText('Paired', { timeout: 30_000 });
    await expect(page.locator('#acp-host-service')).toHaveText('acp://devbox');

    // Verify no pair code leaked to browser storage.
    const leaked = await page.evaluate((code) => {
      const dump = JSON.stringify({ local: { ...localStorage }, session: { ...sessionStorage } });
      return dump.includes(code);
    }, devbox.pairCode);
    expect(leaked, 'single-use pair code persisted in Web Storage').toBe(false);

    // 4. Start a remote session and send a prompt that hits a held permission request.
    await page.locator('#acp-new-session').click();
    await expect(page.locator('#acp-prompt-input')).toBeEnabled({ timeout: 15_000 });
    await page.locator('#acp-prompt-input').fill('run deploy check');
    await page.locator('#acp-send-btn').click();

    await expect(page.locator('#acp-timeline')).toContainText('preparing deployment', { timeout: 15_000 });
    await expect(page.locator('#acp-permissions-dock')).toBeVisible({ timeout: 15_000 });
    await expect(page.locator('#acp-permissions-dock')).toContainText('Run deployment checks');
    await expect(page.locator('#nav-acp-dot')).toBeVisible();

    // Verify mobile layout has no horizontal overflow on 390px phone viewport.
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
    expect(overflow, 'mobile viewport overflowed horizontally').toBe(false);

    // 5. Simulate phone lock / browser reload while permission is held on devbox.
    await page.reload();
    await expect(page.locator('#tab-acp')).toBeVisible({ timeout: 30_000 });
    await expect(page.locator('#acp-auth-badge')).toHaveText('Paired', { timeout: 30_000 });
    await expect(page.locator('#acp-timeline')).toContainText('preparing deployment', { timeout: 20_000 });
    await expect(page.locator('#acp-permissions-dock')).toContainText('Run deployment checks', { timeout: 20_000 });

    // 6. Tap Allow once on the replayed permission card and verify turn completion.
    await page.locator('#acp-permissions-dock').getByRole('button', { name: 'Allow once' }).click();
    await expect(page.locator('#acp-timeline')).toContainText('deployment verified', { timeout: 15_000 });
    await expect(page.locator('#acp-timeline')).toContainText('Turn complete (end_turn)', { timeout: 15_000 });
    await expect(page.locator('#acp-permissions-dock')).toBeHidden();
    await expect(page.locator('#nav-acp-dot')).toBeHidden();

    await noViolations(page);
  } finally {
    for (const stop of stops.reverse()) {
      await stop();
    }
  }
});

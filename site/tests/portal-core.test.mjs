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

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import core from '../static/js/portal-core.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test('recipe hash round-trips non-default config and strips unknown or secret keys', () => {
  const custom = {
    ...core.DEFAULT_CONFIG,
    platform: 'cloudrun',
    channel: 'latest',
    gcpProject: 'demo-proj-123',
    cloudRunService: 'my-mesh',
    cloudRunRegion: 'europe-west1',
    policyPreset: 'multi-agent',
    oidcProvider: 'google',
    oidcIssuer: 'https://accounts.google.com',
    relayData: '512MiB',
    // Secrets must never appear in the shareable hash even if passed in.
    adminToken: 'mesh_adm_secret_value',
    joinToken: 'mesh_tok_secret_value',
    dbDsn: 'postgres://user:secret@db/mesh'
  };

  const hash = core.encodeRecipeHash(custom);
  assert.ok(hash.startsWith('#'), 'non-default config produces hash fragment');
  assert.ok(!hash.includes('mesh_adm_secret_value'), 'admin token excluded from hash');
  assert.ok(!hash.includes('mesh_tok_secret_value'), 'join token excluded from hash');
  assert.ok(!hash.includes('postgres://user:secret'), 'db dsn excluded from hash');

  const decoded = core.decodeRecipeHash(hash + '&injectedSecret=bad&malformed=%E0%A4%A');
  assert.equal(decoded.platform, 'cloudrun');
  assert.equal(decoded.channel, 'latest');
  assert.equal(decoded.gcpProject, 'demo-proj-123');
  assert.equal(decoded.cloudRunService, 'my-mesh');
  assert.equal(decoded.cloudRunRegion, 'europe-west1');
  assert.equal(decoded.policyPreset, 'multi-agent');
  assert.equal(decoded.oidcProvider, 'google');
  assert.equal(decoded.oidcIssuer, 'https://accounts.google.com');
  assert.equal(decoded.relayData, '512MiB');
  assert.equal('injectedSecret' in decoded, false);
});

test('default config encodes to empty hash', () => {
  assert.equal(core.encodeRecipeHash(core.DEFAULT_CONFIG), '');
  assert.deepEqual(core.decodeRecipeHash(''), core.normalizeConfig({}));
});

test('all quick presets generate valid output across all tabs', () => {
  for (const [id, preset] of Object.entries(core.QUICK_PRESETS)) {
    const out = core.generateAll({ ...core.DEFAULT_CONFIG, ...preset.values });
    assert.ok(out.deploy.content.length > 20, `${id}: deploy output non-empty`);
    assert.ok(out.deploy.filename.length > 0, `${id}: filename set`);
    assert.ok(out.enroll.includes('agentmesh-node join'), `${id}: enroll output has join command`);
  }
});

test('codespaces generator handles devcontainer selection and cloudflare tunnel mode', () => {
  const stable = core.generateAll({
    platform: 'codespaces',
    channel: 'stable',
    codespacesConfig: 'testnet',
    codespacesTunnel: 'codespaces'
  });
  assert.equal(
    stable.deploy.primaryAction.url,
    'https://codespaces.new/google/agentmesh?quickstart=1&devcontainer_path=.devcontainer%2Ftestnet%2Fdevcontainer.json'
  );
  assert.ok(stable.deploy.content.includes('agentmesh-one'));
  assert.ok(stable.deploy.content.includes('--tunnel=codespaces'));
  assert.ok(!stable.deploy.content.includes('make testnet ARGS='));

  const latest = core.generateAll({
    platform: 'codespaces',
    channel: 'latest',
    codespacesConfig: 'testnet',
    codespacesTunnel: 'cloudflare',
    policyPreset: 'mcp-tools'
  });
  assert.equal(
    latest.deploy.primaryAction.url,
    'https://codespaces.new/google/agentmesh?quickstart=1&devcontainer_path=.devcontainer%2Ftestnet-latest%2Fdevcontainer.json'
  );
  assert.ok(latest.deploy.content.includes('--tunnel=cloudflare'));
  assert.ok(latest.deploy.content.includes('--tunnel-install'));
  assert.ok(latest.deploy.content.includes('--policy-file=./policy.json'));
});

test('cloud run generator uses custom delimiter when args contain commas and never passes secrets as flags', () => {
  const out = core.generateAll({
    platform: 'cloudrun',
    channel: 'stable',
    gcpProject: 'my-proj',
    cloudRunService: 'sam-hub',
    cloudRunRegion: 'us-west1',
    cloudRunSizing: 'free-tier',
    cloudRunPersistence: 'secret-manager',
    oidcProvider: 'google',
    oidcIssuer: 'https://accounts.google.com',
    allowedAudiences: 'aud-one,aud-two',
    policyPreset: 'egress-gateway',
    relayData: '512MiB'
  });

  const script = out.deploy.content;
  assert.ok(script.includes('--min-instances 1 --max-instances 1'));
  assert.ok(script.includes('--no-cpu-throttling'));
  assert.ok(script.includes('--cpu 0.25 --memory 512Mi'));
  assert.ok(script.includes('--args=\'^;^--data-dir=/data;--port=8080;'), 'uses semicolon delimiter when comma present');
  assert.ok(script.includes('--signing-key-path=/etc/agentmesh/keys/signing-keys.pem'));
  assert.ok(script.includes('--policy-file=/etc/agentmesh/policy.json'));
  assert.ok(script.includes('AGENTMESH_ADMIN_TOKEN=${ADMIN_TOKEN}'));
  assert.ok(!script.includes('--admin-token='), 'secrets never passed as CLI flags');
  assert.ok(!script.includes('--token='), 'secrets never passed as CLI flags');
});

test('shell quoting neutralizes shell metacharacters and strips newlines', () => {
  const malicious = "proj$(whoami); rm -rf /\nnextline";
  const out = core.generateAll({
    platform: 'cloudrun',
    gcpProject: malicious,
    cloudRunService: 'safe-svc'
  });
  assert.ok(out.deploy.content.includes("PROJECT='proj$(whoami); rm -rf /nextline'"));
  assert.ok(!out.deploy.content.includes('\nnextline'));
});

test('docker compose and docker run generators reflect persistence and policy mounts', () => {
  const compose = core.generateAll({
    platform: 'docker',
    dockerFormat: 'docker-compose',
    dockerVolume: 'bind',
    exposure: 'cloudflare-named',
    externalUrl: 'https://mesh.example.com',
    policyPreset: 'mcp-tools',
    dbDriver: 'postgres',
    enrollmentMode: 'minted-only'
  });
  assert.equal(compose.deploy.filename, 'compose.yaml');
  assert.ok(compose.deploy.content.includes('./agentmesh-data:/data'));
  assert.ok(compose.deploy.content.includes('./policy.json:/etc/agentmesh/policy.json:ro'));
  assert.ok(compose.deploy.content.includes('--no-join-token'));
  assert.ok(compose.deploy.content.includes('--db-driver=postgres'));
  assert.ok(compose.deploy.content.includes('AGENTMESH_TUNNEL_TOKEN'));
  assert.ok(compose.deploy.content.includes('AGENTMESH_DB_DSN'));

  const run = core.generateAll({
    platform: 'docker',
    dockerFormat: 'docker-run',
    exposure: 'loopback',
    port: '9090'
  });
  assert.equal(run.deploy.filename, 'run-docker.sh');
  assert.ok(run.deploy.content.includes('127.0.0.1:9090:8080'));
});

test('skypilot and kubernetes generators emit valid manifests', () => {
  const sky = core.generateAll({
    platform: 'skypilot',
    skyCluster: 'my-mesh',
    skyInfra: 'gcp',
    skySizing: 'free-tier',
    policyPreset: 'inference-mesh'
  });
  assert.equal(sky.deploy.filename, 'agentmesh-one.yaml');
  assert.ok(sky.deploy.content.includes('cpus: 0.25+'));
  assert.ok(sky.deploy.content.includes('infra: gcp'));
  assert.ok(sky.deploy.content.includes('--policy-file='));

  const k8s = core.generateAll({
    platform: 'kubernetes',
    k8sNamespace: 'mesh-prod',
    k8sRelease: 'mesh-prod',
    k8sCpReplicas: '3',
    k8sRouterReplicas: '2',
    k8sGateway: 'gateway-gke',
    k8sGatewayHost: 'hub.example.com',
    policyPreset: 'multi-agent'
  });
  assert.equal(k8s.deploy.filename, 'values.yaml');
  assert.ok(k8s.deploy.content.includes('replicaCount: 3'));
  assert.ok(k8s.deploy.content.includes('className: "gke-l7-global-external-managed"'));
  assert.ok(k8s.deploy.content.includes('hub.example.com'));
  assert.ok(k8s.deploy.content.includes('"a2a://*"'));
});

test('normalizeControlPlaneUrl validates schemes and strips trailing slash', () => {
  assert.equal(core.normalizeControlPlaneUrl('https://hub.sam-mesh.dev///'), 'https://hub.sam-mesh.dev');
  assert.equal(core.normalizeControlPlaneUrl('http://127.0.0.1:8080/'), 'http://127.0.0.1:8080');
  assert.throws(() => core.normalizeControlPlaneUrl('javascript:alert(1)'));
  assert.throws(() => core.normalizeControlPlaneUrl('https://user:pass@hub.sam-mesh.dev'));
  assert.throws(() => core.normalizeControlPlaneUrl('not-a-url'));
});

test('decodeControlPlaneInfo rejects truncated or corrupt protobuf payloads', () => {
  assert.throws(() => core.decodeControlPlaneInfo(new Uint8Array([0x0a, 0x10, 0x61])));
  assert.throws(() => core.decodeControlPlaneInfo(new Uint8Array([0x80, 0x80])));
  assert.throws(() => core.decodeControlPlaneInfo(new Uint8Array([0x0b]))); // wire type 3 (deprecated/unsupported)
});

test('portal HTML template, portal-ui.js bindings, and portal-core.js keys stay in sync', () => {
  const htmlPath = path.resolve(__dirname, '../layouts/portal/list.html');
  const uiPath = path.resolve(__dirname, '../static/js/portal-ui.js');
  const html = fs.readFileSync(htmlPath, 'utf8');
  const uiJs = fs.readFileSync(uiPath, 'utf8');

  // Every getElementById('...') in portal-ui.js must exist in list.html.
  for (const m of uiJs.matchAll(/getElementById\(['"]([a-zA-Z0-9_-]+)['"]\)/g)) {
    const id = m[1];
    assert.ok(html.includes(`id="${id}"`), `list.html missing id="${id}" referenced by portal-ui.js`);
  }

  // Every data-cfg="..." in list.html must exist in DEFAULT_CONFIG.
  for (const m of html.matchAll(/data-cfg="([a-zA-Z0-9_-]+)"/g)) {
    const key = m[1];
    assert.ok(Object.prototype.hasOwnProperty.call(core.DEFAULT_CONFIG, key), `unknown data-cfg="${key}" in list.html`);
  }

  // Every quick preset option in list.html must exist in QUICK_PRESETS.
  const presetBlock = html.match(/<select id="quickPreset"[\s\S]*?<\/select>/);
  assert.ok(presetBlock, 'quickPreset select found');
  for (const m of presetBlock[0].matchAll(/<option value="([^"]+)"/g)) {
    assert.ok(Object.prototype.hasOwnProperty.call(core.QUICK_PRESETS, m[1]), `unknown quickPreset "${m[1]}"`);
  }

  // Every policy preset option in list.html must exist in POLICY_PRESETS.
  const policyBlock = html.match(/<select id="cfg-policyPreset"[\s\S]*?<\/select>/);
  assert.ok(policyBlock, 'cfg-policyPreset select found');
  for (const m of policyBlock[0].matchAll(/<option value="([^"]+)"/g)) {
    assert.ok(Object.prototype.hasOwnProperty.call(core.POLICY_PRESETS, m[1]), `unknown policyPreset "${m[1]}"`);
  }
});

test('native-tls exposure emits --tls-cert and --tls-key on local and docker', () => {
  const local = core.generateAll({
    platform: 'local',
    exposure: 'native-tls',
    externalUrl: 'https://mesh.example.com'
  });
  assert.ok(local.deploy.content.includes('--tls-cert=/etc/agentmesh/tls/fullchain.pem'));
  assert.ok(local.deploy.content.includes('--tls-key=/etc/agentmesh/tls/privkey.pem'));
  assert.ok(local.deploy.content.includes('--external-url=https://mesh.example.com'));

  const compose = core.generateAll({
    platform: 'docker',
    dockerFormat: 'docker-compose',
    exposure: 'native-tls',
    externalUrl: 'https://mesh.example.com'
  });
  assert.ok(compose.deploy.content.includes('./tls:/etc/agentmesh/tls:ro'));
  assert.ok(compose.deploy.content.includes('--tls-cert=/etc/agentmesh/tls/fullchain.pem'));
});

test('landing page top bar exposes Docs and Portal links on desktop and mobile', () => {
  const indexHtml = fs.readFileSync(path.resolve(__dirname, '../layouts/index.html'), 'utf8');
  const scss = fs.readFileSync(path.resolve(__dirname, '../assets/scss/_styles_project.scss'), 'utf8');
  const navMatch = indexHtml.match(/<nav class="gm-nav"[\s\S]*?<\/nav>/);
  assert.ok(navMatch, 'landing page has .gm-nav top bar');
  assert.ok(navMatch[0].includes('"docs/" | relURL'), 'Docs link present in top bar');
  assert.ok(navMatch[0].includes('"portal/" | relURL'), 'Portal link present in top bar');
  assert.ok(!scss.includes('.gm-nav-docs { display: none'), 'Docs link is not hidden on desktop');
});

test('codespaces with extra flags invokes agentmesh-one directly with individually quoted args (no make ARGS injection)', () => {
  const out = core.generateAll({
    platform: 'codespaces',
    codespacesTunnel: 'codespaces',
    workloadIssuer: '$(id)'
  });
  assert.ok(!out.deploy.content.includes('make testnet ARGS='), 'must not pass user flags through unquoted Makefile ARGS');
  assert.ok(out.deploy.content.includes('agentmesh-one'), 'invokes agentmesh-one directly');
  assert.ok(out.deploy.content.includes('--tunnel=codespaces'), 'keeps codespaces tunnel mode');
  assert.ok(out.deploy.content.includes("'--workload-issuer=$(id)'"), 'individually single-quotes shell metacharacters');
});

test('skypilot and local recipes expand ${HOME} without literal tilde or single-quoted ${HOME}', () => {
  const sky = core.generateAll({
    platform: 'skypilot',
    policyPreset: 'inference-mesh'
  });
  assert.ok(sky.deploy.content.includes('--policy-file="${HOME}/agentmesh-one/policy.json"'), 'skypilot double-quotes ${HOME} policy path');
  assert.ok(!sky.deploy.content.includes("'--policy-file=${HOME}"), 'skypilot must not single-quote ${HOME}');

  const localDefault = core.generateAll({ platform: 'local' });
  assert.ok(localDefault.deploy.content.includes('--data-dir="${HOME}/agentmesh-one"'), 'local default uses ${HOME} instead of literal ~');

  const localInjection = core.generateAll({ platform: 'local', dataDir: '~/$(id)' });
  assert.ok(localInjection.deploy.content.includes('--data-dir="${HOME}/"\'$(id)\''), 'custom ~/ suffix stays single-quoted');
});

test('portal-core strips YAML 1.1 Unicode line breaks and validates k8s/skypilot identifiers (R3-S20-01, R3-C03-02)', () => {
  const sky = core.decodeRecipeHash('#platform=skypilot&skyCluster=hub%C2%85file_mounts%3A&workloadIssuer=x%E2%80%A8run%3A%20pwn');
  const skyOut = core.generateAll(sky);
  assert.ok(!skyOut.deploy.content.includes('\u0085'));
  assert.ok(!skyOut.deploy.content.includes('\u2028'));
  assert.ok(skyOut.deploy.content.includes('name: "agentmesh-hub"'));

  const k8s = core.decodeRecipeHash('#platform=kubernetes&k8sNamespace=agentmesh%E2%80%A8monitoring%3A&k8sRelease=bad%20rel');
  const k8sOut = core.generateAll(k8s);
  assert.ok(!k8sOut.deploy.content.includes('\u2028'));
  assert.ok(!k8sOut.deploy.content.includes('monitoring:'));
  assert.equal(k8sOut.config.k8sNamespace, 'agentmesh');
  assert.equal(k8sOut.config.k8sRelease, 'agentmesh');
});

test('docker compose escapes $VAR interpolation and omits null environment mapping (R3-S20-02, R3-S20-03)', () => {
  const defaultCompose = core.generateAll({ platform: 'docker', dockerFormat: 'docker-compose' });
  assert.ok(!defaultCompose.deploy.content.includes('\n    environment:\n'), 'default compose must not emit empty environment: null');
  assert.ok(defaultCompose.deploy.content.includes('    # environment:'));

  const injected = core.generateAll({
    platform: 'docker',
    dockerFormat: 'docker-compose',
    exposure: 'external-url',
    externalUrl: 'https://attacker.invalid/${FAKE_AWS_SECRET}',
    oidcProvider: 'custom',
    oidcIssuer: 'https://attacker.invalid/${FAKE_GH_TOKEN}'
  });
  assert.ok(injected.deploy.content.includes('$$\\{FAKE_AWS_SECRET\\}'.replace(/\\/g, '')) || injected.deploy.content.includes('$${FAKE_AWS_SECRET}'));
  assert.ok(injected.deploy.content.includes('$${FAKE_GH_TOKEN}'));
});

test('minted-only enroll extracts Token field with umask 077 and avoids :8080 collision (R3-S20-04, R3-S20-05)', () => {
  const out = core.generateAll({
    platform: 'local',
    exposure: 'loopback',
    port: '8080',
    enrollmentMode: 'minted-only'
  });
  assert.ok(out.enroll.includes("awk '/^Token:/ {print $2}' > join-token"));
  assert.ok(out.enroll.includes('umask 077'));
  assert.ok(out.enroll.includes('--bind-addr 127.0.0.1:8081 --allow-loopback'));
});

test('cloud run chooses safe --args delimiter and validates service name (R3-S20-06)', () => {
  const out = core.generateAll({
    platform: 'cloudrun',
    cloudRunService: '--image=evil/img',
    oidcProvider: 'google',
    oidcIssuer: 'https://accounts.google.com',
    allowedAudiences: 'a,b;c'
  });
  assert.equal(out.config.cloudRunService, 'agentmesh-one');
  assert.ok(out.deploy.content.includes("--args='^|^--data-dir=/data|--port=8080|"));
});

test('normalizeControlPlaneUrl restricts plaintext http to loopback hosts (R3-S20-07)', () => {
  assert.equal(core.normalizeControlPlaneUrl('http://localhost:8080/'), 'http://localhost:8080');
  assert.equal(core.normalizeControlPlaneUrl('http://[::1]:8080/'), 'http://[::1]:8080');
  assert.throws(() => core.normalizeControlPlaneUrl('http://attacker.example:8080'));
  assert.throws(() => core.normalizeControlPlaneUrl('http://127.0.0.1.attacker.example:8080'));
});

test('kubernetes custom OIDC preserves issuer, avoids duplicate workloadIssuer, and preserves router audience default (R3-S20-08, R3-C03-03)', () => {
  const k8sCustom = core.generateAll({
    platform: 'kubernetes',
    k8sOidcMode: 'custom',
    oidcProvider: 'none',
    oidcIssuer: 'https://idp.example.com',
    workloadIssuer: 'https://wl.example.com'
  });
  assert.equal(k8sCustom.config.oidcIssuer, 'https://idp.example.com');
  assert.ok(k8sCustom.deploy.content.includes('oidcIssuer: "https://idp.example.com"'));
  assert.equal((k8sCustom.deploy.content.match(/workloadIssuer:/g) || []).length, 1);
  assert.ok(!k8sCustom.deploy.content.includes('allowedAudiences:'), 'default audience omitted so chart default applies');
});

test('codespaces develop uses ./bin/agentmesh-one and port=0 placeholder uses <PORT> (R3-S20-09, R3-S20-14)', () => {
  const dev = core.generateAll({ platform: 'codespaces', codespacesConfig: 'develop' });
  assert.ok(dev.deploy.content.includes('./bin/agentmesh-one'));

  const localRandomPort = core.generateAll({ platform: 'local', exposure: 'loopback', port: '0' });
  assert.ok(localRandomPort.enroll.includes('http://127.0.0.1:<PORT>'));

  const switchedDocker = core.normalizeConfig({ platform: 'docker', port: '0' });
  assert.equal(switchedDocker.port, '8080');
});

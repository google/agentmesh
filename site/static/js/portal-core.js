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

// Pure client-side engine for the Agent Mesh static Control Plane Portal.
// Runs in both browsers (window.AgentMeshPortalCore) and Node.js tests.
// Contains zero network I/O, zero DOM access, and never serializes secrets
// into shareable URLs.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.AgentMeshPortalCore = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var GITHUB_REPO = 'https://github.com/google/agentmesh';
  var IMAGE_BASE = 'ghcr.io/google';

  var DEFAULT_CONFIG = Object.freeze({
    // Deployment target
    platform: 'codespaces',
    channel: 'stable',

    // Codespaces options
    codespacesConfig: 'testnet',
    codespacesTunnel: 'codespaces',

    // Cloud Run options
    gcpProject: 'my-gcp-project',
    cloudRunService: 'agentmesh-one',
    cloudRunRegion: 'us-central1',
    cloudRunSizing: 'free-tier',
    cloudRunTimeout: '3600',
    cloudRunPersistence: 'ephemeral',

    // Local & Docker options
    exposure: 'cloudflare-quick',
    externalUrl: '',
    port: '8080',
    dataDir: '~/agentmesh-one',
    dockerFormat: 'docker-run',
    dockerVolume: 'named',
    enrollQr: 'default',

    // SkyPilot options
    skyCluster: 'agentmesh-hub',
    skyInfra: 'any',
    skySizing: 'free-tier',

    // Kubernetes (Helm) options
    k8sNamespace: 'agentmesh',
    k8sRelease: 'agentmesh',
    k8sOidcMode: 'k8s-cluster',
    k8sCpReplicas: '2',
    k8sRouterReplicas: '1',
    k8sDatabase: 'internal-postgres',
    k8sGateway: 'cluster-only',
    k8sGatewayHost: 'mesh.example.com',
    k8sGatewayClass: 'gke-l7-global-external-managed',

    // Identity & Access
    enrollmentMode: 'bootstrap',
    oidcProvider: 'none',
    oidcIssuer: '',
    workloadIssuer: '',
    allowedAudiences: 'agentmesh-audience',
    oidcClientId: '',

    // Initial Mesh Policy
    policyPreset: 'dev-default',

    // Storage & Security Tunables
    dbDriver: 'sqlite',
    biscuitTtl: '',
    keyRotation: '',
    workloadSessionTtl: '',
    nodeRetention: '',
    relayDuration: '',
    relayData: '',
    routerHighWatermark: '',
    routerAuthDeadline: '',
    routerAllowLoopback: 'auto',
    dhtReplication: '',
    logLevel: 'info',
    logFormat: 'text'
  });

  // Explicitly whitelisted non-secret keys allowed in shareable #fragment URLs.
  var SHAREABLE_KEYS = Object.freeze(Object.keys(DEFAULT_CONFIG));

  var QUICK_PRESETS = Object.freeze({
    'codespaces-free': {
      label: 'Try Free in GitHub Codespaces (No Card)',
      description: '120 free core-hours/month on GitHub Free. Starts agentmesh-one in seconds.',
      values: {
        platform: 'codespaces',
        channel: 'stable',
        codespacesConfig: 'testnet',
        codespacesTunnel: 'codespaces',
        enrollmentMode: 'bootstrap',
        oidcProvider: 'none',
        policyPreset: 'dev-default'
      }
    },
    'codespaces-cloudflare': {
      label: 'GitHub Codespaces + Auto Public URL',
      description: 'Uses a free Cloudflare quick tunnel so devices enroll without flipping port visibility.',
      values: {
        platform: 'codespaces',
        channel: 'stable',
        codespacesConfig: 'testnet',
        codespacesTunnel: 'cloudflare',
        enrollmentMode: 'bootstrap',
        oidcProvider: 'none',
        policyPreset: 'mcp-tools'
      }
    },
    'laptop-tunnel': {
      label: 'Laptop Quick Mesh (Cloudflare Tunnel)',
      description: 'Run agentmesh-one locally behind NAT with an automatic HTTPS URL.',
      values: {
        platform: 'local',
        channel: 'stable',
        exposure: 'cloudflare-quick',
        port: '8080',
        dataDir: '~/agentmesh-one',
        enrollmentMode: 'bootstrap',
        policyPreset: 'mcp-tools'
      }
    },
    'cloudrun-free': {
      label: 'Google Cloud Run (Always-On Standalone)',
      description: 'Single container on Cloud Run with deterministic PeerID and 0.25 vCPU sizing.',
      values: {
        platform: 'cloudrun',
        channel: 'stable',
        cloudRunRegion: 'us-central1',
        cloudRunSizing: 'free-tier',
        cloudRunTimeout: '3600',
        cloudRunPersistence: 'ephemeral',
        enrollmentMode: 'bootstrap',
        policyPreset: 'mcp-tools',
        relayData: '512MiB',
        routerAllowLoopback: 'false'
      }
    },
    'docker-compose': {
      label: 'Docker Compose (Self-Hosted Container)',
      description: 'Portable compose.yaml with persistent named volume and strict policy.',
      values: {
        platform: 'docker',
        channel: 'stable',
        dockerFormat: 'docker-compose',
        dockerVolume: 'named',
        exposure: 'cloudflare-quick',
        port: '8080',
        enrollmentMode: 'minted-only',
        policyPreset: 'multi-agent'
      }
    },
    'skypilot-free': {
      label: 'SkyPilot Multi-Cloud VM (Free-Tier Friendly)',
      description: 'Provision on GCP, AWS, Azure, or OCI using your existing cloud credentials.',
      values: {
        platform: 'skypilot',
        channel: 'stable',
        skyInfra: 'any',
        skySizing: 'free-tier',
        exposure: 'cloudflare-quick',
        policyPreset: 'inference-mesh'
      }
    },
    'kubernetes-ha': {
      label: 'Kubernetes HA Mesh (Helm Chart)',
      description: 'Multi-replica control plane, PostgreSQL, router StatefulSet, and Gateway API.',
      values: {
        platform: 'kubernetes',
        channel: 'stable',
        k8sOidcMode: 'k8s-cluster',
        k8sCpReplicas: '2',
        k8sRouterReplicas: '1',
        k8sDatabase: 'internal-postgres',
        k8sGateway: 'gateway-gke',
        policyPreset: 'multi-agent'
      }
    }
  });

  var POLICY_PRESETS = Object.freeze({
    'dev-default': {
      label: 'Development Default (Open — Built-in)',
      summary: 'No --policy-file passed. First boot seeds open wildcard roles for fast local testing.',
      policy: null
    },
    'strict-deny': {
      label: 'Zero-Trust Minimal (Deny-All Services)',
      summary: 'Nodes can only read system://mesh.catalog until an operator adds grants in /console.',
      policy: {
        roles: [
          {
            name: 'mesh-admin',
            allowed_services: ['*'],
            allowed_targets: ['*'],
            allowed_ingress: [{ services: ['*'], allowed_auth_modes: ['INGRESS_AUTH_MODE_EDGE'] }]
          },
          {
            name: 'mesh:role:router',
            allowed_services: ['*'],
            allowed_targets: ['*']
          },
          {
            name: 'mesh:role:node',
            allowed_services: ['system://mesh.catalog'],
            allowed_targets: ['*']
          }
        ]
      }
    },
    'mcp-tools': {
      label: 'MCP Tools Mesh (mcp:// Only)',
      summary: 'Nodes publish and call MCP servers (mcp://*) plus discovery; inference and egress stay denied.',
      policy: {
        roles: [
          {
            name: 'mesh-admin',
            allowed_services: ['*'],
            allowed_targets: ['*'],
            allowed_ingress: [{ services: ['*'], allowed_auth_modes: ['INGRESS_AUTH_MODE_EDGE'] }]
          },
          {
            name: 'mesh:role:router',
            allowed_services: ['*'],
            allowed_targets: ['*']
          },
          {
            name: 'mesh:role:node',
            allowed_services: ['system://mesh.catalog', 'mcp://*'],
            allowed_publish: ['mcp://*'],
            allowed_targets: ['*'],
            allowed_labels: ['env=*', 'team=*']
          }
        ]
      }
    },
    'inference-mesh': {
      label: 'Private Inference Mesh (inference:// Only)',
      summary: 'Share local or cluster LLMs (inference://*) across enrolled nodes with no tool or egress access.',
      policy: {
        roles: [
          {
            name: 'mesh-admin',
            allowed_services: ['*'],
            allowed_targets: ['*'],
            allowed_ingress: [{ services: ['*'], allowed_auth_modes: ['INGRESS_AUTH_MODE_EDGE'] }]
          },
          {
            name: 'mesh:role:router',
            allowed_services: ['*'],
            allowed_targets: ['*']
          },
          {
            name: 'mesh:role:node',
            allowed_services: ['system://mesh.catalog', 'inference://*'],
            allowed_publish: ['inference://*'],
            allowed_targets: ['*'],
            allowed_labels: ['region=*', 'gpu=*']
          }
        ]
      }
    },
    'multi-agent': {
      label: 'Agent Swarm (mcp:// + a2a:// + inference://)',
      summary: 'Full agent-to-agent, tool, and model routing with region/team labels and edge-authenticated ingress.',
      policy: {
        roles: [
          {
            name: 'mesh-admin',
            allowed_services: ['*'],
            allowed_targets: ['*'],
            allowed_ingress: [{ services: ['*'], allowed_auth_modes: ['INGRESS_AUTH_MODE_EDGE'] }]
          },
          {
            name: 'mesh:role:router',
            allowed_services: ['*'],
            allowed_targets: ['*']
          },
          {
            name: 'mesh:role:node',
            allowed_services: ['system://mesh.catalog', 'mcp://*', 'a2a://*', 'inference://*'],
            allowed_publish: ['mcp://*', 'a2a://*', 'inference://*'],
            allowed_targets: ['*'],
            allowed_labels: ['region=*', 'team=*', 'role=*'],
            allowed_ingress: [{ services: ['a2a://*'], allowed_auth_modes: ['INGRESS_AUTH_MODE_EDGE'] }]
          }
        ]
      }
    },
    'egress-gateway': {
      label: 'Sandboxed Agents + Egress Broker',
      summary: 'Allows MCP, inference, and mediated egress://api.github.com served by nodes labeled role=egress.',
      policy: {
        roles: [
          {
            name: 'mesh-admin',
            allowed_services: ['*'],
            allowed_targets: ['*'],
            allowed_ingress: [{ services: ['*'], allowed_auth_modes: ['INGRESS_AUTH_MODE_EDGE'] }]
          },
          {
            name: 'mesh:role:router',
            allowed_services: ['*'],
            allowed_targets: ['*']
          },
          {
            name: 'mesh:role:node',
            allowed_services: ['system://mesh.catalog', 'mcp://*', 'inference://*', 'egress://api.github.com'],
            allowed_publish: ['mcp://*', 'inference://*'],
            allowed_targets: ['*'],
            allowed_labels: ['role=*', 'sandbox=*']
          }
        ],
        egress: [
          {
            name: 'api.github.com',
            served_by: ['role=egress']
          }
        ]
      }
    }
  });

  var OIDC_DEFAULTS = Object.freeze({
    none: '',
    google: 'https://accounts.google.com',
    keycloak: 'https://auth.example.com/realms/agentmesh',
    custom: ''
  });

  var PUBLIC_TESTNETS = Object.freeze([
    {
      name: 'Public Testnet (Stable)',
      url: 'https://hub.sam-mesh.dev',
      provider: 'testnet'
    },
    {
      name: 'Public Testnet (Main / Bananas)',
      url: 'https://bananas.sam-mesh.dev',
      provider: 'testnet'
    }
  ]);

  function sanitizeLine(value) {
    if (typeof value !== 'string') {
      return '';
    }
    return value
      .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, '')
      .trim();
  }

  function isLoopbackHost(hostname) {
    return hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '::1' || hostname === '[::1]';
  }

  function isLoopbackHttpUrl(rawUrl) {
    try {
      var parsed = new URL(rawUrl);
      return parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname);
    } catch (_err) {
      return false;
    }
  }

  // POSIX single-quote escaping; safe against command substitution and expansion.
  function shellQuote(value) {
    var clean = sanitizeLine(String(value));
    if (clean === '') {
      return "''";
    }
    if (/^[a-zA-Z0-9_./:@=,+~-]+$/.test(clean)) {
      return clean;
    }
    return "'" + clean.replace(/'/g, "'\\''") + "'";
  }

  function yamlQuote(value) {
    var clean = sanitizeLine(String(value));
    return '"' + clean.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  }

  // Docker Compose interpolates $VAR / ${VAR} even inside double-quoted YAML strings.
  function composeYamlQuote(value) {
    return yamlQuote(value).replace(/\$/g, '$$$$');
  }

  function normalizeConfig(input) {
    var cfg = {};
    var src = input && typeof input === 'object' ? input : {};
    for (var i = 0; i < SHAREABLE_KEYS.length; i++) {
      var key = SHAREABLE_KEYS[i];
      var val = src[key];
      cfg[key] = typeof val === 'string' ? sanitizeLine(val) : DEFAULT_CONFIG[key];
    }

    if (!POLICY_PRESETS[cfg.policyPreset]) {
      cfg.policyPreset = DEFAULT_CONFIG.policyPreset;
    }
    if (!/^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/.test(cfg.k8sNamespace)) {
      cfg.k8sNamespace = DEFAULT_CONFIG.k8sNamespace;
    }
    if (!/^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/.test(cfg.k8sRelease)) {
      cfg.k8sRelease = DEFAULT_CONFIG.k8sRelease;
    }
    if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/.test(cfg.skyCluster)) {
      cfg.skyCluster = DEFAULT_CONFIG.skyCluster;
    }
    if (!/^[a-zA-Z0-9._/-]{1,64}$/.test(cfg.skyInfra)) {
      cfg.skyInfra = DEFAULT_CONFIG.skyInfra;
    }
    if (!/^[a-z]([a-z0-9-]{0,48}[a-z0-9])?$/.test(cfg.cloudRunService)) {
      cfg.cloudRunService = DEFAULT_CONFIG.cloudRunService;
    }
    if (!/^[a-z]+-[a-z0-9-]+$/.test(cfg.cloudRunRegion)) {
      cfg.cloudRunRegion = DEFAULT_CONFIG.cloudRunRegion;
    }
    if (!/^\d+$/.test(cfg.cloudRunTimeout)) {
      cfg.cloudRunTimeout = DEFAULT_CONFIG.cloudRunTimeout;
    }
    if (cfg.platform === 'docker' && ['8080', '8443', '9090'].indexOf(cfg.port) === -1) {
      cfg.port = '8080';
    }
    if (cfg.platform === 'skypilot' && ['cloudflare-quick', 'cloudflare-named'].indexOf(cfg.exposure) === -1) {
      cfg.exposure = 'cloudflare-quick';
    }
    if (cfg.oidcProvider !== 'none' && !cfg.oidcIssuer && OIDC_DEFAULTS[cfg.oidcProvider]) {
      cfg.oidcIssuer = OIDC_DEFAULTS[cfg.oidcProvider];
    }
    if (cfg.oidcProvider === 'none' && !(cfg.platform === 'kubernetes' && cfg.k8sOidcMode === 'custom')) {
      cfg.oidcIssuer = '';
    }
    if (!cfg.allowedAudiences) {
      cfg.allowedAudiences = DEFAULT_CONFIG.allowedAudiences;
    }
    return cfg;
  }

  function resolveImageTag(channel) {
    return channel === 'latest' ? 'latest' : 'stable';
  }

  function resolveLoopbackFlag(cfg) {
    if (cfg.routerAllowLoopback === 'true') {
      return true;
    }
    if (cfg.routerAllowLoopback === 'false') {
      return false;
    }
    // Auto: public deployments disable loopback advertisement; localhost keeps default true.
    if (cfg.platform === 'cloudrun' || cfg.platform === 'skypilot' || cfg.platform === 'codespaces') {
      return false;
    }
    if ((cfg.platform === 'local' || cfg.platform === 'docker') && cfg.exposure !== 'loopback') {
      return false;
    }
    return true;
  }

  function getPolicyJson(presetKey) {
    var entry = POLICY_PRESETS[presetKey];
    if (!entry || !entry.policy) {
      return '';
    }
    return JSON.stringify(entry.policy, null, 2);
  }

  function validateConfig(rawCfg) {
    var cfg = normalizeConfig(rawCfg);
    var warnings = [];

    if (cfg.policyPreset === 'dev-default' && cfg.platform !== 'local') {
      warnings.push('Development default policy grants wildcard access (*). Pick a scoped policy preset before sharing your mesh URL.');
    }
    if (cfg.policyPreset === 'dev-default' && cfg.platform === 'local' && cfg.exposure !== 'loopback') {
      warnings.push('Exposing a mesh publicly with the open development policy allows any enrolled node to call or publish any service.');
    }
    if (cfg.oidcProvider !== 'none' && !cfg.oidcIssuer) {
      warnings.push('Enter an OIDC issuer URL (https://...) or switch OIDC Login Provider to None.');
    }
    if (cfg.oidcIssuer && !/^https:\/\//i.test(cfg.oidcIssuer)) {
      warnings.push('OIDC issuer should use https:// in production deployments.');
    }
    if (cfg.enrollmentMode === 'minted-only' && cfg.platform === 'cloudrun' && cfg.cloudRunPersistence === 'ephemeral') {
      warnings.push('With --no-join-token on ephemeral Cloud Run, mint tokens via `agentmesh-one token create` after each restart or attach PostgreSQL.');
    }
    if ((cfg.platform === 'local' || cfg.platform === 'docker' || cfg.platform === 'skypilot') &&
        (cfg.exposure === 'cloudflare-named' || cfg.exposure === 'external-url' || cfg.exposure === 'native-tls') &&
        !cfg.externalUrl) {
      warnings.push('Set External URL (https://mesh.example.com) when using a named tunnel, reverse proxy, or direct HTTPS.');
    }
    if (cfg.externalUrl && !/^https?:\/\//i.test(cfg.externalUrl)) {
      warnings.push('External URL must start with https:// (or http:// for local testing).');
    }
    if (cfg.platform === 'cloudrun') {
      if (!/^[a-z][a-z0-9-]{0,62}$/.test(cfg.cloudRunService)) {
        warnings.push('Cloud Run service name should be lowercase letters, digits, and hyphens (e.g. agentmesh-one).');
      }
      if (resolveLoopbackFlag(cfg)) {
        warnings.push('Loopback advertisement should be disabled (--router-allow-loopback=false) on Cloud Run.');
      }
    }
    if (cfg.platform === 'codespaces' && cfg.codespacesTunnel === 'codespaces') {
      warnings.push('GitHub Codespaces forwards port 8080 as private by default. Flip port 8080 to Public in the PORTS tab, or switch Tunnel to Cloudflare Quick Tunnel.');
    }
    if (cfg.platform === 'kubernetes' && cfg.k8sOidcMode === 'custom' && !cfg.oidcIssuer) {
      warnings.push('The Helm chart requires an OIDC issuer. Enter an OIDC Issuer URL or choose cluster OIDC auto-detection.');
    }
    return warnings;
  }

  // Builds the shared agentmesh-one flag list (excluding platform-specific
  // bind/port/data-dir/tunnel flags, which each platform builder controls).
  function buildCommonOneFlags(cfg, opts) {
    var options = opts || {};
    var flags = [];

    if (cfg.dbDriver === 'postgres' || (cfg.platform === 'cloudrun' && cfg.cloudRunPersistence === 'postgres')) {
      flags.push('--db-driver=postgres');
    }

    if (cfg.enrollmentMode === 'minted-only') {
      flags.push('--no-join-token');
    } else if (cfg.enrollmentMode === 'manual-approval') {
      flags.push('--control-plane-manual-enrollment');
    }

    if (cfg.oidcProvider !== 'none' && cfg.oidcIssuer) {
      flags.push('--issuer=' + cfg.oidcIssuer);
      if (cfg.allowedAudiences && cfg.allowedAudiences !== DEFAULT_CONFIG.allowedAudiences) {
        flags.push('--allowed-audiences=' + cfg.allowedAudiences);
      }
      if (cfg.oidcClientId) {
        flags.push('--oidc-client-id=' + cfg.oidcClientId);
      }
    }
    if (cfg.workloadIssuer) {
      flags.push('--workload-issuer=' + cfg.workloadIssuer);
    }

    if (cfg.policyPreset !== 'dev-default' && options.policyPath) {
      flags.push('--policy-file=' + options.policyPath);
    }

    if (options.includeQrFlag) {
      if (cfg.enrollQr === 'off') {
        flags.push('--enroll-qr=false');
      } else if (cfg.enrollQr === 'single') {
        flags.push('--enroll-qr=true');
      } else if (cfg.enrollQr === 'room') {
        flags.push('--enroll-qr=true');
        flags.push('--enroll-qr-max-usages=25');
      }
    }

    if (cfg.biscuitTtl) {
      flags.push('--control-plane-biscuit-ttl=' + cfg.biscuitTtl);
    }
    if (cfg.keyRotation) {
      flags.push('--control-plane-key-rotation-interval=' + cfg.keyRotation);
    }
    if (cfg.workloadSessionTtl) {
      flags.push('--control-plane-workload-session-ttl=' + cfg.workloadSessionTtl);
    }
    if (cfg.nodeRetention) {
      flags.push('--control-plane-node-retention=' + cfg.nodeRetention);
    }
    if (cfg.relayDuration) {
      flags.push('--router-relay-limit-duration=' + cfg.relayDuration);
    }
    if (cfg.relayData) {
      flags.push('--router-relay-limit-data=' + cfg.relayData);
    }
    if (cfg.routerHighWatermark) {
      flags.push('--router-high-watermark=' + cfg.routerHighWatermark);
    }
    if (cfg.routerAuthDeadline) {
      flags.push('--router-auth-deadline=' + cfg.routerAuthDeadline);
    }
    if (!resolveLoopbackFlag(cfg)) {
      flags.push('--router-allow-loopback=false');
    }
    if (cfg.dhtReplication) {
      flags.push('--dht-replication=' + cfg.dhtReplication);
    }
    if (cfg.logLevel && cfg.logLevel !== 'info') {
      flags.push('--log-level=' + cfg.logLevel);
    }
    if (cfg.logFormat && cfg.logFormat !== 'text') {
      flags.push('--log-format=' + cfg.logFormat);
    }

    return flags;
  }

  function buildCodespacesLaunchUrl(cfg) {
    var pathMap = {
      testnet: '.devcontainer/testnet/devcontainer.json',
      'testnet-latest': '.devcontainer/testnet-latest/devcontainer.json',
      develop: '.devcontainer/devcontainer.json'
    };
    var devPath = pathMap[cfg.codespacesConfig] || pathMap.testnet;
    if (cfg.codespacesConfig === 'testnet' && cfg.channel === 'latest') {
      devPath = pathMap['testnet-latest'];
    }
    return 'https://codespaces.new/google/agentmesh?quickstart=1&devcontainer_path=' + encodeURIComponent(devPath);
  }

  function renderPolicyHeredoc(policyJson, filename) {
    if (!policyJson) {
      return '';
    }
    return 'cat > ' + filename + " <<'EOF'\n" + policyJson + '\nEOF\n\n';
  }

  function generateCodespaces(cfg) {
    var launchUrl = buildCodespacesLaunchUrl(cfg);
    var policyJson = getPolicyJson(cfg.policyPreset);
    var extraFlags = [];

    if (cfg.codespacesTunnel === 'cloudflare') {
      extraFlags.push('--tunnel=cloudflare', '--tunnel-install');
    }
    extraFlags = extraFlags.concat(buildCommonOneFlags(cfg, {
      policyPath: policyJson ? './policy.json' : '',
      includeQrFlag: true
    }));

    var lines = [];
    lines.push('# 1. Open the Codespace using the Launch button above.');
    lines.push('# 2. In the Codespace terminal, run:');
    if (policyJson) {
      lines.push('');
      lines.push(renderPolicyHeredoc(policyJson, 'policy.json').trimEnd());
    }
    if (cfg.dbDriver === 'postgres') {
      lines.push('');
      lines.push('export AGENTMESH_DB_DSN="postgres://user:pass@host:5432/agentmesh?sslmode=require"');
    }
    lines.push('');
    if (cfg.codespacesTunnel === 'codespaces' && extraFlags.length === 0) {
      lines.push('make testnet');
    } else {
      var bin = cfg.codespacesConfig === 'develop' ? './bin/agentmesh-one' : 'agentmesh-one';
      var cmdParts = [bin, '--data-dir=/workspaces/agentmesh/.agentmesh-one', '--port=8080'];
      if (cfg.codespacesTunnel === 'codespaces') {
        cmdParts.push('--tunnel=codespaces');
      }
      for (var i = 0; i < extraFlags.length; i++) {
        cmdParts.push(shellQuote(extraFlags[i]));
      }
      lines.push(cmdParts.join(' \\\n  '));
    }

    if (cfg.codespacesTunnel === 'codespaces') {
      lines.push('');
      lines.push('# 3. Make port 8080 public so remote nodes and phones can enroll:');
      lines.push('#    PORTS tab -> right-click 8080 -> Port Visibility -> Public');
      lines.push('#    (or from your laptop: gh codespace ports visibility 8080:public -c "$CODESPACE_NAME")');
    }

    return {
      title: 'GitHub Codespaces (Free 120 core-hrs/mo)',
      filename: 'start-codespaces.sh',
      language: 'bash',
      primaryAction: {
        label: 'Open in GitHub Codespaces',
        url: launchUrl
      },
      content: lines.join('\n')
    };
  }

  function generateCloudRun(cfg, ephemeralSecrets) {
    var tag = resolveImageTag(cfg.channel);
    var image = IMAGE_BASE + '/agentmesh-one:' + tag;
    var project = cfg.gcpProject || 'my-gcp-project';
    var service = cfg.cloudRunService || 'agentmesh-one';
    var region = cfg.cloudRunRegion || 'us-central1';
    var timeout = cfg.cloudRunTimeout || '3600';

    var sizingMap = {
      'free-tier': { cpu: '0.25', memory: '512Mi' },
      standard: { cpu: '1', memory: '512Mi' },
      busy: { cpu: '2', memory: '1Gi' }
    };
    var sizing = sizingMap[cfg.cloudRunSizing] || sizingMap['free-tier'];

    var policyJson = getPolicyJson(cfg.policyPreset);
    var useSecrets = cfg.cloudRunPersistence === 'secret-manager';
    var usePostgres = cfg.cloudRunPersistence === 'postgres' || cfg.dbDriver === 'postgres';

    var args = ['--data-dir=/data', '--port=8080'];
    if (useSecrets) {
      args.push('--signing-key-path=/etc/agentmesh/keys/signing-keys.pem');
    }
    args = args.concat(buildCommonOneFlags(cfg, {
      policyPath: policyJson ? '/etc/agentmesh/policy.json' : '',
      includeQrFlag: false
    }));

    var delims = [',', ';', '|', ':', '@', '!', '^', '~'];
    var chosenDelim = '';
    for (var d = 0; d < delims.length; d++) {
      var candidate = delims[d];
      if (!args.some(function (a) { return a.indexOf(candidate) !== -1; })) {
        chosenDelim = candidate;
        break;
      }
    }
    if (!chosenDelim) {
      chosenDelim = ';';
      args = args.map(function (a) { return a.replace(/;/g, ''); });
    }
    var argsFlag = chosenDelim === ',' ? args.join(',') : '^' + chosenDelim + '^' + args.join(chosenDelim);

    var lines = [];
    lines.push('#!/usr/bin/env bash');
    lines.push('set -euo pipefail');
    lines.push('');
    lines.push('PROJECT=' + shellQuote(project));
    lines.push('SERVICE=' + shellQuote(service));
    lines.push('REGION=' + shellQuote(region));
    if (ephemeralSecrets && ephemeralSecrets.adminToken) {
      lines.push('# Tokens generated locally in your browser (never sent anywhere or stored in URLs)');
      lines.push('ADMIN_TOKEN=' + shellQuote(ephemeralSecrets.adminToken));
    } else {
      lines.push('ADMIN_TOKEN="mesh_adm_$(openssl rand -hex 16)"');
    }
    if (cfg.enrollmentMode !== 'minted-only') {
      if (ephemeralSecrets && ephemeralSecrets.joinToken) {
        lines.push('JOIN_TOKEN=' + shellQuote(ephemeralSecrets.joinToken));
      } else {
        lines.push('JOIN_TOKEN="mesh_tok_$(openssl rand -hex 16)"');
      }
    }
    if (usePostgres) {
      lines.push('# Export your PostgreSQL connection string before running:');
      lines.push(': "${AGENTMESH_DB_DSN:?Set AGENTMESH_DB_DSN=postgres://user:pass@host:5432/agentmesh?sslmode=require}"');
    }
    lines.push('');
    lines.push('PROJECT_NUMBER=$(gcloud projects describe "$PROJECT" --format=\'value(projectNumber)\')');
    lines.push('EXTERNAL_URL="https://${SERVICE}-${PROJECT_NUMBER}.${REGION}.run.app"');

    var secretMounts = [];
    if (useSecrets || policyJson) {
      lines.push('');
      lines.push('SA="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"');
    }
    if (useSecrets) {
      lines.push('# Create operator-owned signing keys (Ed25519 for Biscuits, P-256 for ES256 JWTs)');
      lines.push('openssl genpkey -algorithm ed25519 -out ed25519-v1.pem');
      lines.push('openssl genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-256 -out p256-v1.pem');
      lines.push('cat ed25519-v1.pem p256-v1.pem | gcloud secrets create "${SERVICE}-signing-keys" --project "$PROJECT" --data-file=-');
      lines.push('rm -f ed25519-v1.pem p256-v1.pem');
      lines.push('gcloud secrets add-iam-policy-binding "${SERVICE}-signing-keys" --project "$PROJECT" \\');
      lines.push('  --member="serviceAccount:${SA}" --role="roles/secretmanager.secretAccessor"');
      secretMounts.push('/etc/agentmesh/keys/signing-keys.pem=${SERVICE}-signing-keys:latest');
    }
    if (policyJson) {
      lines.push('');
      lines.push(renderPolicyHeredoc(policyJson, 'policy.json').trimEnd());
      lines.push('gcloud secrets create "${SERVICE}-policy" --project "$PROJECT" --data-file=policy.json');
      lines.push('gcloud secrets add-iam-policy-binding "${SERVICE}-policy" --project "$PROJECT" \\');
      lines.push('  --member="serviceAccount:${SA}" --role="roles/secretmanager.secretAccessor"');
      secretMounts.push('/etc/agentmesh/policy.json=${SERVICE}-policy:latest');
    }

    var envParts = [
      'AGENTMESH_ADMIN_TOKEN=${ADMIN_TOKEN}',
      'AGENTMESH_EXTERNAL_URL=${EXTERNAL_URL}'
    ];
    if (cfg.enrollmentMode !== 'minted-only') {
      envParts.unshift('AGENTMESH_TOKEN=${JOIN_TOKEN}');
    }
    if (usePostgres) {
      envParts.push('AGENTMESH_DB_DSN=${AGENTMESH_DB_DSN}');
    }

    lines.push('');
    lines.push('gcloud run deploy "$SERVICE" \\');
    lines.push('  --project "$PROJECT" \\');
    lines.push('  --region "$REGION" \\');
    lines.push('  --image ' + image + ' \\');
    lines.push('  --allow-unauthenticated \\');
    lines.push('  --min-instances 1 --max-instances 1 \\');
    lines.push('  --cpu ' + sizing.cpu + ' --memory ' + sizing.memory + ' \\');
    lines.push('  --port 8080 \\');
    lines.push('  --no-cpu-throttling \\');
    lines.push('  --timeout ' + shellQuote(timeout) + ' \\');
    if (secretMounts.length > 0) {
      lines.push('  --set-secrets="' + secretMounts.join(',') + '" \\');
    }
    lines.push('  --set-env-vars="' + envParts.join(',') + '" \\');
    lines.push('  --args=' + shellQuote(argsFlag));
    lines.push('');
    lines.push('echo "Control Plane: ${EXTERNAL_URL}"');
    lines.push('echo "Web Console:   ${EXTERNAL_URL}/console"');

    return {
      title: 'Google Cloud Run (gcloud CLI / Cloud Shell)',
      filename: 'deploy-cloud-run.sh',
      language: 'bash',
      primaryAction: {
        label: 'Open Google Cloud Shell',
        url: 'https://shell.cloud.google.com/?show=terminal'
      },
      content: lines.join('\n')
    };
  }

  function generateLocal(cfg) {
    var policyJson = getPolicyJson(cfg.policyPreset);
    var port = cfg.port || '8080';
    var dataDir = cfg.dataDir || '~/agentmesh-one';

    var flags = ['--port=' + port];
    if (cfg.exposure === 'loopback') {
      flags.push('--bind-address=127.0.0.1');
    } else if (cfg.exposure === 'cloudflare-quick') {
      flags.push('--tunnel=cloudflare', '--tunnel-install');
    } else if (cfg.exposure === 'cloudflare-named') {
      flags.push('--tunnel=cloudflare', '--tunnel-install');
      if (cfg.externalUrl) {
        flags.push('--external-url=' + cfg.externalUrl);
      }
    } else if (cfg.exposure === 'external-url' && cfg.externalUrl) {
      flags.push('--external-url=' + cfg.externalUrl);
    } else if (cfg.exposure === 'native-tls') {
      flags.push('--tls-cert=/etc/agentmesh/tls/fullchain.pem', '--tls-key=/etc/agentmesh/tls/privkey.pem');
      if (cfg.externalUrl) {
        flags.push('--external-url=' + cfg.externalUrl);
      }
    }

    flags = flags.concat(buildCommonOneFlags(cfg, {
      policyPath: policyJson ? './policy.json' : '',
      includeQrFlag: true
    }));

    var lines = [];
    lines.push('# 1. Download and run the installer (skip if already installed)');
    lines.push('curl -sSLO https://google.github.io/agentmesh/install.sh');
    lines.push('bash install.sh');
    lines.push('');
    if (policyJson) {
      lines.push(renderPolicyHeredoc(policyJson, 'policy.json').trimEnd());
      lines.push('');
    }
    if (cfg.exposure === 'cloudflare-named') {
      lines.push('export AGENTMESH_TUNNEL_TOKEN="<your-cloudflare-tunnel-token>"');
    }
    if (cfg.dbDriver === 'postgres') {
      lines.push('export AGENTMESH_DB_DSN="postgres://user:pass@host:5432/agentmesh?sslmode=require"');
    }
    lines.push('# 2. Start your control plane, router, and web console');
    var dataDirArg;
    if (dataDir === '~') {
      dataDirArg = '--data-dir="${HOME}"';
    } else if (dataDir.indexOf('~/') === 0) {
      var relDir = dataDir.slice(2);
      dataDirArg = relDir === 'agentmesh-one'
        ? '--data-dir="${HOME}/agentmesh-one"'
        : '--data-dir="${HOME}/"' + shellQuote(relDir);
    } else {
      dataDirArg = shellQuote('--data-dir=' + dataDir);
    }
    var cmd = ['agentmesh-one', dataDirArg];
    for (var i = 0; i < flags.length; i++) {
      cmd.push(shellQuote(flags[i]));
    }
    lines.push(cmd.join(' \\\n  '));

    return {
      title: 'Local Binary (agentmesh-one)',
      filename: 'start-agentmesh-one.sh',
      language: 'bash',
      primaryAction: null,
      content: lines.join('\n')
    };
  }

  function generateDocker(cfg, ephemeralSecrets) {
    var tag = resolveImageTag(cfg.channel);
    var image = IMAGE_BASE + '/agentmesh-one:' + tag;
    var port = cfg.port || '8080';
    var policyJson = getPolicyJson(cfg.policyPreset);

    var args = ['--data-dir=/data', '--port=8080'];
    if (cfg.exposure === 'cloudflare-quick') {
      args.push('--tunnel=cloudflare', '--tunnel-install');
    } else if (cfg.exposure === 'cloudflare-named') {
      args.push('--tunnel=cloudflare', '--tunnel-install');
      if (cfg.externalUrl) {
        args.push('--external-url=' + cfg.externalUrl);
      }
    } else if (cfg.exposure === 'external-url' && cfg.externalUrl) {
      args.push('--external-url=' + cfg.externalUrl);
    } else if (cfg.exposure === 'native-tls') {
      args.push('--tls-cert=/etc/agentmesh/tls/fullchain.pem', '--tls-key=/etc/agentmesh/tls/privkey.pem');
      if (cfg.externalUrl) {
        args.push('--external-url=' + cfg.externalUrl);
      }
    }

    args = args.concat(buildCommonOneFlags(cfg, {
      policyPath: policyJson ? '/etc/agentmesh/policy.json' : '',
      includeQrFlag: false
    }));

    var portBinding = cfg.exposure === 'loopback'
      ? '127.0.0.1:' + port + ':8080'
      : port + ':8080';
    var volumeMount = cfg.dockerVolume === 'bind'
      ? './agentmesh-data:/data'
      : 'agentmesh-data:/data';

    if (cfg.dockerFormat === 'docker-compose') {
      var yaml = [];
      yaml.push('# Save as compose.yaml and run: docker compose up -d');
      if (policyJson) {
        yaml.push('# Download policy.json from the Policy tab into the same directory.');
      }
      yaml.push('services:');
      yaml.push('  agentmesh-one:');
      yaml.push('    image: ' + image);
      yaml.push('    restart: unless-stopped');
      yaml.push('    ports:');
      yaml.push('      - ' + composeYamlQuote(portBinding));
      yaml.push('    volumes:');
      yaml.push('      - ' + volumeMount);
      if (policyJson) {
        yaml.push('      - ./policy.json:/etc/agentmesh/policy.json:ro');
      }
      if (cfg.exposure === 'native-tls') {
        yaml.push('      - ./tls:/etc/agentmesh/tls:ro');
      }

      var envEntries = [];
      if (ephemeralSecrets && ephemeralSecrets.adminToken) {
        envEntries.push('      AGENTMESH_ADMIN_TOKEN: ' + composeYamlQuote(ephemeralSecrets.adminToken));
      }
      if (cfg.enrollmentMode !== 'minted-only' && ephemeralSecrets && ephemeralSecrets.joinToken) {
        envEntries.push('      AGENTMESH_TOKEN: ' + composeYamlQuote(ephemeralSecrets.joinToken));
      }
      if (cfg.exposure === 'cloudflare-named') {
        envEntries.push('      AGENTMESH_TUNNEL_TOKEN: ${AGENTMESH_TUNNEL_TOKEN:?set in .env}');
      }
      if (cfg.dbDriver === 'postgres') {
        envEntries.push('      AGENTMESH_DB_DSN: ${AGENTMESH_DB_DSN:?set in .env}');
      }
      if (envEntries.length > 0) {
        yaml.push('    environment:');
        if (!(ephemeralSecrets && ephemeralSecrets.adminToken)) {
          yaml.push('      # Optional: pin tokens via .env or let agentmesh-one generate them in /data');
          yaml.push('      # AGENTMESH_ADMIN_TOKEN: ${AGENTMESH_ADMIN_TOKEN}');
        }
        yaml = yaml.concat(envEntries);
      } else {
        yaml.push('    # environment:');
        yaml.push('      # Optional: pin tokens via .env or let agentmesh-one generate them in /data');
        yaml.push('      # AGENTMESH_ADMIN_TOKEN: ${AGENTMESH_ADMIN_TOKEN}');
      }

      yaml.push('    command:');
      for (var j = 0; j < args.length; j++) {
        yaml.push('      - ' + composeYamlQuote(args[j]));
      }
      if (cfg.dockerVolume !== 'bind') {
        yaml.push('');
        yaml.push('volumes:');
        yaml.push('  agentmesh-data:');
      }

      return {
        title: 'Docker Compose (compose.yaml)',
        filename: 'compose.yaml',
        language: 'yaml',
        primaryAction: null,
        content: yaml.join('\n')
      };
    }

    // docker run
    var lines = [];
    if (policyJson) {
      lines.push(renderPolicyHeredoc(policyJson, 'policy.json').trimEnd());
      lines.push('');
    }
    lines.push('docker run --rm -it \\');
    lines.push('  --name agentmesh-one \\');
    lines.push('  -p ' + shellQuote(portBinding) + ' \\');
    lines.push('  -v ' + shellQuote(volumeMount) + ' \\');
    if (policyJson) {
      lines.push('  -v "$(pwd)/policy.json:/etc/agentmesh/policy.json:ro" \\');
    }
    if (cfg.exposure === 'native-tls') {
      lines.push('  -v "$(pwd)/tls:/etc/agentmesh/tls:ro" \\');
    }
    if (ephemeralSecrets && ephemeralSecrets.adminToken) {
      lines.push('  -e AGENTMESH_ADMIN_TOKEN=' + shellQuote(ephemeralSecrets.adminToken) + ' \\');
    }
    if (cfg.enrollmentMode !== 'minted-only' && ephemeralSecrets && ephemeralSecrets.joinToken) {
      lines.push('  -e AGENTMESH_TOKEN=' + shellQuote(ephemeralSecrets.joinToken) + ' \\');
    }
    if (cfg.exposure === 'cloudflare-named') {
      lines.push('  -e AGENTMESH_TUNNEL_TOKEN \\');
    }
    if (cfg.dbDriver === 'postgres') {
      lines.push('  -e AGENTMESH_DB_DSN \\');
    }
    lines.push('  ' + image + ' \\');
    for (var k = 0; k < args.length; k++) {
      var suffix = k < args.length - 1 ? ' \\' : '';
      lines.push('  ' + shellQuote(args[k]) + suffix);
    }

    return {
      title: 'Docker Container (docker run)',
      filename: 'run-docker.sh',
      language: 'bash',
      primaryAction: null,
      content: lines.join('\n')
    };
  }

  function generateSkyPilot(cfg) {
    var cluster = cfg.skyCluster || 'agentmesh-hub';
    var policyJson = getPolicyJson(cfg.policyPreset);
    var extraFlags = buildCommonOneFlags(cfg, {
      policyPath: '',
      includeQrFlag: false
    });

    var yaml = [];
    yaml.push('# Launch with:');
    var launchCmd = 'sky launch -y -c ' + shellQuote(cluster) + ' agentmesh-one.yaml --detach-run';
    if (cfg.skyInfra && cfg.skyInfra !== 'any') {
      launchCmd += ' --infra ' + shellQuote(cfg.skyInfra);
    }
    if (cfg.exposure === 'cloudflare-named') {
      launchCmd += ' --secret AGENTMESH_TUNNEL_TOKEN';
    }
    if (cfg.dbDriver === 'postgres') {
      launchCmd += ' --secret AGENTMESH_DB_DSN';
    }
    yaml.push('#   ' + launchCmd);
    yaml.push('# Read startup banner & URL:');
    yaml.push('#   sky logs ' + shellQuote(cluster) + ' 1 --no-follow');
    yaml.push('');
    yaml.push('name: ' + yamlQuote(cluster));
    yaml.push('');
    yaml.push('resources:');
    yaml.push('  disk_size: 20');
    yaml.push('  use_spot: false');
    if (cfg.skySizing === 'free-tier') {
      yaml.push('  cpus: 0.25+');
      yaml.push('  memory: 1+');
    } else {
      yaml.push('  cpus: 2+');
      yaml.push('  memory: 4+');
    }
    if (cfg.skyInfra && cfg.skyInfra !== 'any') {
      yaml.push('  infra: ' + cfg.skyInfra);
    }
    yaml.push('');
    yaml.push('envs:');
    yaml.push('  AGENTMESH_EXTERNAL_URL: ' + yamlQuote(cfg.exposure === 'cloudflare-named' ? cfg.externalUrl : ''));
    yaml.push('');
    yaml.push('secrets:');
    yaml.push('  AGENTMESH_TUNNEL_TOKEN: ""');
    if (cfg.dbDriver === 'postgres') {
      yaml.push('  AGENTMESH_DB_DSN: ""');
    }
    yaml.push('');
    yaml.push('setup: |');
    yaml.push('  set -euo pipefail');
    yaml.push('  if ! command -v agentmesh-one >/dev/null 2>&1; then');
    yaml.push('    curl -fsSL https://google.github.io/agentmesh/install.sh | bash');
    yaml.push('  fi');
    yaml.push('');
    yaml.push('run: |');
    yaml.push('  set -euo pipefail');
    yaml.push('  mkdir -p "${HOME}/agentmesh-one"');
    if (policyJson) {
      yaml.push('  cat > "${HOME}/agentmesh-one/policy.json" <<\'EOF\'');
      policyJson.split('\n').forEach(function (line) {
        yaml.push('  ' + line);
      });
      yaml.push('  EOF');
    }
    yaml.push('  ARGS=(');
    yaml.push('    --data-dir "${HOME}/agentmesh-one"');
    yaml.push('    --port 8080');
    yaml.push('    --tunnel cloudflare');
    yaml.push('    --tunnel-install');
    if (policyJson) {
      yaml.push('    --policy-file="${HOME}/agentmesh-one/policy.json"');
    }
    for (var i = 0; i < extraFlags.length; i++) {
      yaml.push('    ' + shellQuote(extraFlags[i]));
    }
    yaml.push('  )');
    yaml.push('  if [[ -n "${AGENTMESH_EXTERNAL_URL:-}" ]]; then');
    yaml.push('    ARGS+=(--external-url "${AGENTMESH_EXTERNAL_URL}")');
    yaml.push('  fi');
    yaml.push('  exec agentmesh-one "${ARGS[@]}"');

    return {
      title: 'SkyPilot Multi-Cloud Recipe (agentmesh-one.yaml)',
      filename: 'agentmesh-one.yaml',
      language: 'yaml',
      primaryAction: null,
      content: yaml.join('\n')
    };
  }

  function generateKubernetes(cfg) {
    var ns = cfg.k8sNamespace || 'agentmesh';
    var release = cfg.k8sRelease || 'agentmesh';
    var tag = resolveImageTag(cfg.channel);
    var policyEntry = POLICY_PRESETS[cfg.policyPreset];

    var nodeServices = ['system://mesh.catalog'];
    var nodePublish = [];
    var nodeLabels = [];
    if (cfg.policyPreset === 'dev-default') {
      nodeServices = ['*'];
      nodePublish = ['*'];
      nodeLabels = ['*'];
    } else if (policyEntry && policyEntry.policy) {
      for (var i = 0; i < policyEntry.policy.roles.length; i++) {
        var r = policyEntry.policy.roles[i];
        if (r.name === 'mesh:role:node') {
          nodeServices = r.allowed_services || ['system://mesh.catalog'];
          nodePublish = r.allowed_publish || [];
          nodeLabels = r.allowed_labels || [];
        }
      }
    }

    var values = [];
    values.push('# Save as values.yaml and install from the agentmesh repository:');
    values.push('#   helm upgrade --install ' + shellQuote(release) + ' ./charts/agentmesh \\');
    values.push('#     --namespace ' + shellQuote(ns) + ' --create-namespace -f values.yaml');
    if (cfg.k8sOidcMode === 'k8s-cluster') {
      values.push('# Tip: pass your cluster issuer dynamically:');
      values.push('#   ISSUER=$(kubectl get --raw /.well-known/openid-configuration | jq -r .issuer)');
      values.push('#   helm upgrade --install ' + shellQuote(release) + ' ./charts/agentmesh -n ' + shellQuote(ns) + ' --create-namespace \\');
      values.push('#     -f values.yaml --set controlPlane.oidcIssuer="$ISSUER" --set controlPlane.workloadIssuer="$ISSUER"');
    }
    values.push('');
    values.push('global:');
    values.push('  imageTag: ' + yamlQuote(tag));
    values.push('  imagePullPolicy: IfNotPresent');
    values.push('');
    values.push('controlPlane:');
    values.push('  replicaCount: ' + (parseInt(cfg.k8sCpReplicas, 10) || 2));
    values.push('  image:');
    values.push('    repository: ' + IMAGE_BASE + '/agentmesh-control-plane');
    values.push('  logLevel: ' + yamlQuote(cfg.logLevel || 'info'));
    values.push('  autoApproveEnrollment: ' + (cfg.enrollmentMode === 'manual-approval' ? 'false' : 'true'));
    if (cfg.k8sOidcMode === 'k8s-cluster') {
      values.push('  insecureSkipTlsVerify: true');
      values.push('  oidcIssuer: "" # Set via --set controlPlane.oidcIssuer="$ISSUER"');
      values.push(cfg.workloadIssuer
        ? '  workloadIssuer: ' + yamlQuote(cfg.workloadIssuer)
        : '  workloadIssuer: "" # Set via --set controlPlane.workloadIssuer="$ISSUER"');
    } else if (cfg.k8sOidcMode === 'gke-public') {
      values.push('  insecureSkipTlsVerify: false');
      values.push('  oidcIssuer: "https://container.googleapis.com/v1/projects/<PROJECT>/locations/<REGION>/clusters/<CLUSTER>"');
      values.push(cfg.workloadIssuer
        ? '  workloadIssuer: ' + yamlQuote(cfg.workloadIssuer)
        : '  workloadIssuer: "https://container.googleapis.com/v1/projects/<PROJECT>/locations/<REGION>/clusters/<CLUSTER>"');
    } else if (cfg.k8sOidcMode === 'google') {
      values.push('  insecureSkipTlsVerify: false');
      values.push('  oidcIssuer: "https://accounts.google.com"');
      if (cfg.workloadIssuer) {
        values.push('  workloadIssuer: ' + yamlQuote(cfg.workloadIssuer));
      }
    } else {
      values.push('  insecureSkipTlsVerify: false');
      values.push('  oidcIssuer: ' + yamlQuote(cfg.oidcIssuer || 'https://auth.example.com'));
      if (cfg.workloadIssuer) {
        values.push('  workloadIssuer: ' + yamlQuote(cfg.workloadIssuer));
      }
    }
    if (cfg.workloadSessionTtl) {
      values.push('  workloadSessionTtl: ' + yamlQuote(cfg.workloadSessionTtl));
    }
    if (cfg.allowedAudiences && cfg.allowedAudiences !== DEFAULT_CONFIG.allowedAudiences) {
      values.push('  allowedAudiences: ' + yamlQuote(cfg.allowedAudiences));
    }
    values.push('');
    values.push('database:');
    values.push('  type: postgres');
    values.push('  postgres:');
    values.push('    deployInternal: ' + (cfg.k8sDatabase === 'external-postgres' ? 'false' : 'true'));
    values.push('');
    values.push('router:');
    values.push('  enabled: true');
    values.push('  replicaCount: ' + (parseInt(cfg.k8sRouterReplicas, 10) || 1));
    values.push('  image:');
    values.push('    repository: ' + IMAGE_BASE + '/agentmesh-router');
    values.push('  logLevel: ' + yamlQuote(cfg.logLevel || 'info'));
    values.push('  allowLoopback: false');
    values.push('');
    values.push('console:');
    values.push('  enabled: true');
    values.push('  image:');
    values.push('    repository: ' + IMAGE_BASE + '/agentmesh-console');
    if (cfg.k8sGateway !== 'cluster-only' && cfg.k8sGatewayHost) {
      values.push('  externalUrl: ' + yamlQuote('https://' + cfg.k8sGatewayHost));
    }
    values.push('');
    values.push('gateway:');
    if (cfg.k8sGateway === 'cluster-only') {
      values.push('  enabled: false');
    } else {
      var gwClass = cfg.k8sGateway === 'gateway-kind'
        ? 'cloud-provider-kind'
        : (cfg.k8sGateway === 'gateway-gke' ? 'gke-l7-global-external-managed' : (cfg.k8sGatewayClass || 'gateway-class'));
      values.push('  enabled: true');
      values.push('  className: ' + yamlQuote(gwClass));
      values.push('  consolePath: /console');
      values.push('  ingressRoute: true');
      if (cfg.k8sGatewayHost) {
        values.push('  hostnames:');
        values.push('    - ' + yamlQuote(cfg.k8sGatewayHost));
      }
    }
    values.push('');
    values.push('bootstrap:');
    values.push('  nodeMembers:');
    values.push('    - "mesh:system:authenticated" # Narrow to specific user:/group: entries for production');
    values.push('  nodeServices: ' + JSON.stringify(nodeServices));
    values.push('  nodePublish: ' + JSON.stringify(nodePublish));
    values.push('  nodeLabels: ' + JSON.stringify(nodeLabels));

    return {
      title: 'Kubernetes Helm Values (values.yaml)',
      filename: 'values.yaml',
      language: 'yaml',
      primaryAction: null,
      content: values.join('\n')
    };
  }

  function inferControlPlaneUrlPlaceholder(cfg) {
    if (cfg.platform === 'cloudrun') {
      return 'https://' + (cfg.cloudRunService || 'agentmesh-one') + '-<PROJECT_NUMBER>.' + (cfg.cloudRunRegion || 'us-central1') + '.run.app';
    }
    if (cfg.platform === 'codespaces') {
      return cfg.codespacesTunnel === 'cloudflare'
        ? 'https://<quick-tunnel>.trycloudflare.com'
        : 'https://<CODESPACE_NAME>-8080.app.github.dev';
    }
    if (cfg.platform === 'kubernetes') {
      if (cfg.k8sGateway !== 'cluster-only' && cfg.k8sGatewayHost) {
        return 'https://' + cfg.k8sGatewayHost;
      }
      return 'http://agentmesh-control-plane.' + (cfg.k8sNamespace || 'agentmesh') + '.svc:8080';
    }
    if ((cfg.exposure === 'cloudflare-named' || cfg.exposure === 'external-url' || cfg.exposure === 'native-tls') && cfg.externalUrl) {
      return cfg.externalUrl;
    }
    if (cfg.exposure === 'cloudflare-quick') {
      return 'https://<quick-tunnel>.trycloudflare.com';
    }
    var port = cfg.port === '0' ? '<PORT>' : (cfg.port || '8080');
    return 'http://127.0.0.1:' + port;
  }

  function generateNodeEnrollCommands(rawCfg, overrideUrl) {
    var cfg = normalizeConfig(rawCfg);
    var url = sanitizeLine(overrideUrl || '') || inferControlPlaneUrlPlaceholder(cfg);
    var isLocal = isLoopbackHttpUrl(url);
    var collidesDefaultNodePort = false;
    if (isLocal) {
      try {
        var parsedLocal = new URL(url);
        collidesDefaultNodePort = parsedLocal.port === '8080';
      } catch (_err) {
        collidesDefaultNodePort = false;
      }
    }
    var lines = [];

    lines.push('# 1. Install agentmesh-node on any laptop, VM, or sandbox');
    lines.push('curl -sSLO https://google.github.io/agentmesh/install.sh');
    lines.push('bash install.sh');
    lines.push('');
    lines.push('URL=' + shellQuote(url));
    lines.push('');

    if (cfg.oidcProvider !== 'none' && cfg.oidcIssuer) {
      lines.push('# 2. Enroll via OIDC browser login');
      lines.push('agentmesh-node join "$URL"' + (isLocal ? ' --allow-loopback' : ''));
    } else if (cfg.enrollmentMode === 'minted-only') {
      lines.push('# 2. Mint a one-time bootstrap token from your admin workstation');
      lines.push('(umask 077 && agentmesh-one token create --server "$URL" --role mesh:role:node --max-usages 1 | awk \'/^Token:/ {print $2}\' > join-token)');
      lines.push('agentmesh-node join "$URL" --bootstrap-token-path join-token' + (isLocal ? ' --allow-loopback' : ''));
    } else {
      lines.push('# 2. Save the Join Token printed in the startup banner');
      lines.push('(umask 077 && printf \'%s\' "<JOIN_TOKEN>" > join-token)');
      lines.push('agentmesh-node join "$URL" --bootstrap-token-path join-token' + (isLocal ? ' --allow-loopback' : ''));
    }

    lines.push('');
    lines.push('# 3. Run the node daemon and install the agent skill');
    lines.push('agentmesh-node run --daemonize' + (collidesDefaultNodePort ? ' --bind-addr 127.0.0.1:8081' : '') + (isLocal ? ' --allow-loopback' : ''));
    lines.push('agentmesh-node skill install');
    return lines.join('\n');
  }

  function generateAll(rawCfg, ephemeralSecrets) {
    var cfg = normalizeConfig(rawCfg);
    var deploy;
    switch (cfg.platform) {
      case 'cloudrun':
        deploy = generateCloudRun(cfg, ephemeralSecrets);
        break;
      case 'local':
        deploy = generateLocal(cfg);
        break;
      case 'docker':
        deploy = generateDocker(cfg, ephemeralSecrets);
        break;
      case 'skypilot':
        deploy = generateSkyPilot(cfg);
        break;
      case 'kubernetes':
        deploy = generateKubernetes(cfg);
        break;
      case 'codespaces':
      default:
        deploy = generateCodespaces(cfg);
        break;
    }

    return {
      config: cfg,
      deploy: deploy,
      enroll: generateNodeEnrollCommands(cfg),
      policyJson: getPolicyJson(cfg.policyPreset),
      warnings: validateConfig(cfg),
      hash: encodeRecipeHash(cfg)
    };
  }

  // Magnet-link style URL #fragment codec: encodes only non-default, non-secret keys.
  function encodeRecipeHash(rawCfg) {
    var cfg = normalizeConfig(rawCfg);
    var params = [];
    for (var i = 0; i < SHAREABLE_KEYS.length; i++) {
      var key = SHAREABLE_KEYS[i];
      if (cfg[key] !== DEFAULT_CONFIG[key]) {
        params.push(encodeURIComponent(key) + '=' + encodeURIComponent(cfg[key]));
      }
    }
    return params.length > 0 ? '#' + params.join('&') : '';
  }

  function decodeRecipeHash(hashStr) {
    var raw = typeof hashStr === 'string' ? hashStr.replace(/^#/, '') : '';
    var partial = {};
    if (raw) {
      var pairs = raw.split('&');
      for (var i = 0; i < pairs.length; i++) {
        if (!pairs[i]) {
          continue;
        }
        var eq = pairs[i].indexOf('=');
        var k = eq === -1 ? pairs[i] : pairs[i].slice(0, eq);
        var v = eq === -1 ? '' : pairs[i].slice(eq + 1);
        try {
          var key = decodeURIComponent(k);
          var val = decodeURIComponent(v);
          if (Object.prototype.hasOwnProperty.call(DEFAULT_CONFIG, key)) {
            partial[key] = val;
          }
        } catch (_err) {
          // Ignore malformed percent-encoding segments safely.
        }
      }
    }
    return normalizeConfig(partial);
  }

  // Validates a control-plane URL before saving to local bookmarks or probing /info.
  function normalizeControlPlaneUrl(rawUrl) {
    var trimmed = sanitizeLine(rawUrl).replace(/\/+$/, '');
    if (!trimmed) {
      throw new Error('Control plane URL is required.');
    }
    var parsed;
    try {
      parsed = new URL(trimmed);
    } catch (_err) {
      throw new Error('Enter a valid http:// or https:// URL.');
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new Error('Only https:// and http:// control plane URLs are supported.');
    }
    if (parsed.protocol === 'http:' && !isLoopbackHost(parsed.hostname)) {
      throw new Error('Plaintext http:// is only allowed for loopback addresses (127.0.0.1, localhost, [::1]). Use https:// for remote control planes.');
    }
    if (parsed.username || parsed.password) {
      throw new Error('Do not include credentials in the control plane URL.');
    }
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  }

  // Zero-dependency protobuf wire reader for api.ControlPlaneInfoResponse.
  // Matches api/agentmesh.proto field numbers exactly.
  function readVarint(buf, pos) {
    var result = 0;
    var factor = 1;
    var start = pos;
    while (pos < buf.length) {
      var b = buf[pos++];
      result += (b & 0x7f) * factor;
      if ((b & 0x80) === 0) {
        return { value: result, next: pos };
      }
      factor *= 128;
      if (pos - start > 10) {
        throw new Error('Protobuf varint overflow');
      }
    }
    throw new Error('Truncated protobuf varint');
  }

  function skipField(buf, pos, wireType) {
    switch (wireType) {
      case 0:
        return readVarint(buf, pos).next;
      case 1:
        if (pos + 8 > buf.length) throw new Error('Truncated 64-bit field');
        return pos + 8;
      case 2: {
        var len = readVarint(buf, pos);
        var end = len.next + len.value;
        if (end > buf.length) throw new Error('Truncated length-delimited field');
        return end;
      }
      case 5:
        if (pos + 4 > buf.length) throw new Error('Truncated 32-bit field');
        return pos + 4;
      default:
        throw new Error('Unsupported protobuf wire type: ' + wireType);
    }
  }

  function readBytes(buf, pos) {
    var len = readVarint(buf, pos);
    var end = len.next + len.value;
    if (end > buf.length) {
      throw new Error('Truncated protobuf bytes');
    }
    return { bytes: buf.subarray(len.next, end), next: end };
  }

  function decodeUtf8(bytes) {
    if (typeof TextDecoder !== 'undefined') {
      return new TextDecoder('utf-8').decode(bytes);
    }
    return Buffer.from(bytes).toString('utf8');
  }

  function decodeStringMapEntry(buf) {
    var key = '';
    var value = '';
    var pos = 0;
    while (pos < buf.length) {
      var tag = readVarint(buf, pos);
      pos = tag.next;
      var field = Math.floor(tag.value / 8);
      var wire = tag.value & 7;
      if (field === 1 && wire === 2) {
        var kb = readBytes(buf, pos);
        key = decodeUtf8(kb.bytes);
        pos = kb.next;
      } else if (field === 2 && wire === 2) {
        var vb = readBytes(buf, pos);
        value = decodeUtf8(vb.bytes);
        pos = vb.next;
      } else {
        pos = skipField(buf, pos, wire);
      }
    }
    return { key: key, value: value };
  }

  function decodeDurationSeconds(buf) {
    var seconds = 0;
    var pos = 0;
    while (pos < buf.length) {
      var tag = readVarint(buf, pos);
      pos = tag.next;
      var field = Math.floor(tag.value / 8);
      var wire = tag.value & 7;
      if (field === 1 && wire === 0) {
        var v = readVarint(buf, pos);
        seconds = v.value;
        pos = v.next;
      } else {
        pos = skipField(buf, pos, wire);
      }
    }
    return seconds;
  }

  function decodeRouterInfo(buf) {
    var info = {
      peerId: '',
      addresses: [],
      labels: {},
      connections: 0,
      connectionLimit: 0,
      ingressUrl: ''
    };
    var pos = 0;
    while (pos < buf.length) {
      var tag = readVarint(buf, pos);
      pos = tag.next;
      var field = Math.floor(tag.value / 8);
      var wire = tag.value & 7;
      if (field === 1 && wire === 2) {
        var pid = readBytes(buf, pos);
        info.peerId = decodeUtf8(pid.bytes);
        pos = pid.next;
      } else if (field === 2 && wire === 2) {
        var addr = readBytes(buf, pos);
        info.addresses.push(decodeUtf8(addr.bytes));
        pos = addr.next;
      } else if (field === 3 && wire === 2) {
        var entryBytes = readBytes(buf, pos);
        var entry = decodeStringMapEntry(entryBytes.bytes);
        if (entry.key) {
          info.labels[entry.key] = entry.value;
        }
        pos = entryBytes.next;
      } else if (field === 4 && wire === 0) {
        var conns = readVarint(buf, pos);
        info.connections = conns.value;
        pos = conns.next;
      } else if (field === 5 && wire === 0) {
        var limit = readVarint(buf, pos);
        info.connectionLimit = limit.value;
        pos = limit.next;
      } else if (field === 6 && wire === 2) {
        var ingress = readBytes(buf, pos);
        info.ingressUrl = decodeUtf8(ingress.bytes);
        pos = ingress.next;
      } else {
        pos = skipField(buf, pos, wire);
      }
    }
    return info;
  }

  function decodeDirectoryParameters(buf) {
    var dir = {
      replication: 0,
      reprovideIntervalSeconds: 0,
      recordTtlSeconds: 0
    };
    var pos = 0;
    while (pos < buf.length) {
      var tag = readVarint(buf, pos);
      pos = tag.next;
      var field = Math.floor(tag.value / 8);
      var wire = tag.value & 7;
      if (field === 1 && wire === 0) {
        var rep = readVarint(buf, pos);
        dir.replication = rep.value;
        pos = rep.next;
      } else if (field === 2 && wire === 2) {
        var ri = readBytes(buf, pos);
        dir.reprovideIntervalSeconds = decodeDurationSeconds(ri.bytes);
        pos = ri.next;
      } else if (field === 3 && wire === 2) {
        var ttl = readBytes(buf, pos);
        dir.recordTtlSeconds = decodeDurationSeconds(ttl.bytes);
        pos = ttl.next;
      } else {
        pos = skipField(buf, pos, wire);
      }
    }
    return dir;
  }

  function decodeControlPlaneInfo(input) {
    var buf = input instanceof Uint8Array ? input : new Uint8Array(input);
    var out = {
      oidcIssuer: '',
      clientId: '',
      audience: '',
      routerAddresses: [],
      bannedPeerIds: [],
      routers: [],
      directory: null
    };
    var pos = 0;
    while (pos < buf.length) {
      var tag = readVarint(buf, pos);
      pos = tag.next;
      var field = Math.floor(tag.value / 8);
      var wire = tag.value & 7;
      if (field === 1 && wire === 2) {
        var iss = readBytes(buf, pos);
        out.oidcIssuer = decodeUtf8(iss.bytes);
        pos = iss.next;
      } else if (field === 2 && wire === 2) {
        var cid = readBytes(buf, pos);
        out.clientId = decodeUtf8(cid.bytes);
        pos = cid.next;
      } else if (field === 3 && wire === 2) {
        var aud = readBytes(buf, pos);
        out.audience = decodeUtf8(aud.bytes);
        pos = aud.next;
      } else if (field === 4 && wire === 2) {
        var ra = readBytes(buf, pos);
        out.routerAddresses.push(decodeUtf8(ra.bytes));
        pos = ra.next;
      } else if (field === 5 && wire === 2) {
        var ban = readBytes(buf, pos);
        out.bannedPeerIds.push(decodeUtf8(ban.bytes));
        pos = ban.next;
      } else if (field === 6 && wire === 2) {
        var rBytes = readBytes(buf, pos);
        out.routers.push(decodeRouterInfo(rBytes.bytes));
        pos = rBytes.next;
      } else if (field === 7 && wire === 2) {
        var dBytes = readBytes(buf, pos);
        out.directory = decodeDirectoryParameters(dBytes.bytes);
        pos = dBytes.next;
      } else {
        pos = skipField(buf, pos, wire);
      }
    }
    return out;
  }

  return {
    GITHUB_REPO: GITHUB_REPO,
    DEFAULT_CONFIG: DEFAULT_CONFIG,
    SHAREABLE_KEYS: SHAREABLE_KEYS,
    QUICK_PRESETS: QUICK_PRESETS,
    POLICY_PRESETS: POLICY_PRESETS,
    OIDC_DEFAULTS: OIDC_DEFAULTS,
    PUBLIC_TESTNETS: PUBLIC_TESTNETS,
    shellQuote: shellQuote,
    normalizeConfig: normalizeConfig,
    validateConfig: validateConfig,
    getPolicyJson: getPolicyJson,
    buildCodespacesLaunchUrl: buildCodespacesLaunchUrl,
    generateNodeEnrollCommands: generateNodeEnrollCommands,
    generateAll: generateAll,
    encodeRecipeHash: encodeRecipeHash,
    decodeRecipeHash: decodeRecipeHash,
    normalizeControlPlaneUrl: normalizeControlPlaneUrl,
    decodeControlPlaneInfo: decodeControlPlaneInfo
  };
}));

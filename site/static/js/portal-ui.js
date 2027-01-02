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

// Browser controller for the Agent Mesh static Control Plane Portal.
// All state is kept locally in the browser: URL #fragment for non-secret
// recipes, in-memory RAM for optional generated tokens, and localStorage
// for user-bookmarked control plane URLs (never tokens).
(function () {
  'use strict';

  var core = window.AgentMeshPortalCore;
  if (!core) {
    return;
  }

  var STORAGE_KEY = 'agentmesh.portal.meshes.v1';
  var PROBE_TIMEOUT_MS = 6000;

  var state = core.decodeRecipeHash(window.location.hash);
  var activeOutputTab = 'deploy';
  var ephemeralSecrets = null; // Strictly in-memory; never persisted or hashed.
  var probeResults = {};       // Map<meshUrl, { status, latencyMs, info, error }>
  var lastRendered = null;

  function randomHex(byteLen) {
    var bytes = new Uint8Array(byteLen);
    window.crypto.getRandomValues(bytes);
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, '0');
    }
    return out;
  }

  function flashButtonLabel(btn, temporaryText) {
    if (!btn) {
      return;
    }
    var target = btn.querySelector('span') || btn;
    var orig = target.getAttribute('data-orig-label') || target.textContent;
    target.setAttribute('data-orig-label', orig);
    target.textContent = temporaryText;
    window.setTimeout(function () {
      target.textContent = orig;
    }, 1500);
  }

  function copyText(text, btn) {
    if (!text) {
      return;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        flashButtonLabel(btn, 'Copied!');
      }).catch(function () {
        fallbackCopy(text, btn);
      });
    } else {
      fallbackCopy(text, btn);
    }
  }

  function fallbackCopy(text, btn) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      flashButtonLabel(btn, 'Copied!');
    } catch (_err) {
      flashButtonLabel(btn, 'Copy failed');
    }
    document.body.removeChild(ta);
  }

  function downloadFile(filename, content, mimeType) {
    var blob = new Blob([content], { type: mimeType || 'text/plain;charset=utf-8' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
  }

  function syncControlsFromState() {
    var inputs = document.querySelectorAll('[data-cfg]');
    inputs.forEach(function (el) {
      var key = el.getAttribute('data-cfg');
      if (Object.prototype.hasOwnProperty.call(state, key)) {
        // renderAll replaces a name that is not valid yet with its default, so
        // leave the text alone while it is typed. Blur puts the value in use back.
        var typing = el === document.activeElement && el.tagName !== 'SELECT';
        if (!typing && el.value !== state[key]) {
          el.value = state[key];
        }
      }
    });

    // Show only the selected platform's option group.
    document.querySelectorAll('[data-show-platform]').forEach(function (el) {
      el.hidden = el.getAttribute('data-show-platform') !== state.platform;
    });

    // Show external URL input when named tunnel, reverse proxy, or native TLS is selected.
    var needsExternalUrl = state.exposure === 'cloudflare-named' ||
      state.exposure === 'external-url' ||
      state.exposure === 'native-tls';
    document.querySelectorAll('[data-show-external-url]').forEach(function (el) {
      el.hidden = !needsExternalUrl;
    });

    // Show OIDC detail fields when OIDC login is enabled or K8s uses custom issuer.
    var showOidc = state.oidcProvider !== 'none' || (state.platform === 'kubernetes' && state.k8sOidcMode === 'custom');
    document.querySelectorAll('[data-show-oidc]').forEach(function (el) {
      el.hidden = !showOidc;
    });

    // Show Kubernetes Gateway inputs conditionally.
    var showK8sGw = state.k8sGateway !== 'cluster-only';
    document.querySelectorAll('[data-show-k8s-gateway]').forEach(function (el) {
      el.hidden = !showK8sGw;
    });
    document.querySelectorAll('[data-show-k8s-gateway-custom]').forEach(function (el) {
      el.hidden = state.k8sGateway !== 'gateway-custom';
    });

    // Show policy summary.
    var policySummaryEl = document.getElementById('policySummary');
    var presetInfo = core.POLICY_PRESETS[state.policyPreset];
    if (policySummaryEl && presetInfo) {
      policySummaryEl.textContent = presetInfo.summary;
    }
  }

  function getActiveOutputView(rendered) {
    if (activeOutputTab === 'enroll') {
      return {
        filename: 'enroll-node.sh',
        content: rendered.enroll,
        downloadable: true,
        showTokenHelper: false
      };
    }
    if (activeOutputTab === 'policy') {
      if (!rendered.policyJson) {
        return {
          filename: 'built-in development policy (no --policy-file)',
          content: '# Development Default is selected.\n' +
            '# First boot seeds open wildcard roles (mesh-admin, mesh:role:router, mesh:role:node).\n' +
            '# Pick any scoped template under "03 · Initial Mesh Policy" to generate policy.json.',
          downloadable: false,
          showTokenHelper: false
        };
      }
      return {
        filename: 'policy.json',
        content: rendered.policyJson,
        downloadable: true,
        showTokenHelper: false
      };
    }
    return {
      filename: rendered.deploy.filename,
      content: rendered.deploy.content,
      downloadable: true,
      showTokenHelper: state.platform === 'cloudrun' || state.platform === 'docker'
    };
  }

  function renderAll(updateHistory) {
    state = core.normalizeConfig(state);
    syncControlsFromState();

    var rendered = core.generateAll(state, ephemeralSecrets);
    lastRendered = rendered;

    // Update URL #fragment (strictly non-secret config) and share input.
    var baseUrl = window.location.origin + window.location.pathname;
    var shareUrl = baseUrl + rendered.hash;
    if (updateHistory !== false && window.history && window.history.replaceState) {
      window.history.replaceState(null, '', window.location.pathname + rendered.hash);
    }
    var recipeInput = document.getElementById('recipeUrlInput');
    if (recipeInput) {
      recipeInput.value = shareUrl;
    }

    // Primary 1-click launch banner (Codespaces / Cloud Shell).
    var actionBox = document.getElementById('primaryActionBox');
    var actionTitle = document.getElementById('primaryActionTitle');
    var actionLink = document.getElementById('primaryActionLink');
    if (actionBox && actionTitle && actionLink) {
      if (rendered.deploy.primaryAction) {
        actionBox.hidden = false;
        actionTitle.textContent = rendered.deploy.title;
        actionLink.textContent = rendered.deploy.primaryAction.label + ' ↗';
        actionLink.href = rendered.deploy.primaryAction.url;
      } else {
        actionBox.hidden = true;
      }
    }

    // Warnings callout.
    var warningsBox = document.getElementById('warningsBox');
    var warningsList = document.getElementById('warningsList');
    if (warningsBox && warningsList) {
      warningsList.textContent = '';
      if (rendered.warnings.length > 0) {
        warningsBox.hidden = false;
        rendered.warnings.forEach(function (msg) {
          var li = document.createElement('li');
          li.textContent = msg;
          warningsList.appendChild(li);
        });
      } else {
        warningsBox.hidden = true;
      }
    }

    // Active output tab content.
    var view = getActiveOutputView(rendered);
    var filenameEl = document.getElementById('outputFilename');
    var codeEl = document.getElementById('outputCode');
    var downloadBtn = document.getElementById('downloadOutputBtn');
    var tokenControls = document.getElementById('localTokenControls');
    var clearTokensBtn = document.getElementById('clearLocalTokensBtn');

    if (filenameEl) {
      filenameEl.textContent = view.filename;
    }
    if (codeEl) {
      codeEl.textContent = view.content;
    }
    if (downloadBtn) {
      downloadBtn.hidden = !view.downloadable;
    }
    if (tokenControls) {
      tokenControls.hidden = !view.showTokenHelper;
    }
    if (clearTokensBtn) {
      clearTokensBtn.hidden = !ephemeralSecrets;
    }
  }

  function bindConfigControls() {
    document.querySelectorAll('[data-cfg]').forEach(function (el) {
      var eventName = el.tagName === 'SELECT' ? 'change' : 'input';
      el.addEventListener(eventName, function () {
        var key = el.getAttribute('data-cfg');
        state[key] = el.value;

        if (key === 'oidcProvider') {
          state.oidcIssuer = core.OIDC_DEFAULTS[el.value] || '';
        }
        if (key === 'codespacesConfig' && el.value === 'testnet-latest') {
          state.channel = 'latest';
        }

        // Clear quick preset dropdown selection once user customizes options.
        var presetSelect = document.getElementById('quickPreset');
        if (presetSelect) {
          presetSelect.value = '';
        }
        renderAll(true);
      });
      el.addEventListener('blur', syncControlsFromState);
    });

    var quickPreset = document.getElementById('quickPreset');
    var presetDesc = document.getElementById('presetDescription');
    if (quickPreset) {
      quickPreset.addEventListener('change', function () {
        var preset = core.QUICK_PRESETS[quickPreset.value];
        if (!preset) {
          if (presetDesc) presetDesc.textContent = '';
          return;
        }
        state = core.normalizeConfig(Object.assign({}, core.DEFAULT_CONFIG, preset.values));
        if (presetDesc) {
          presetDesc.textContent = preset.description;
        }
        renderAll(true);
      });
    }

    var resetBtn = document.getElementById('resetConfigBtn');
    if (resetBtn) {
      resetBtn.addEventListener('click', function () {
        state = core.normalizeConfig(core.DEFAULT_CONFIG);
        ephemeralSecrets = null;
        if (quickPreset) quickPreset.value = '';
        if (presetDesc) presetDesc.textContent = '';
        renderAll(true);
      });
    }

    document.querySelectorAll('.portal-out-tab').forEach(function (btn) {
      btn.addEventListener('click', function () {
        activeOutputTab = btn.getAttribute('data-out-tab') || 'deploy';
        document.querySelectorAll('.portal-out-tab').forEach(function (b) {
          var isActive = b === btn;
          b.classList.toggle('active', isActive);
          b.setAttribute('aria-selected', isActive ? 'true' : 'false');
        });
        renderAll(false);
      });
    });

    var copyOutputBtn = document.getElementById('copyOutputBtn');
    if (copyOutputBtn) {
      copyOutputBtn.addEventListener('click', function () {
        if (!lastRendered) return;
        copyText(getActiveOutputView(lastRendered).content, copyOutputBtn);
      });
    }

    var downloadOutputBtn = document.getElementById('downloadOutputBtn');
    if (downloadOutputBtn) {
      downloadOutputBtn.addEventListener('click', function () {
        if (!lastRendered) return;
        var view = getActiveOutputView(lastRendered);
        if (!view.downloadable) return;
        var mime = view.filename.endsWith('.json') ? 'application/json;charset=utf-8' : 'text/plain;charset=utf-8';
        downloadFile(view.filename, view.content, mime);
      });
    }

    var genTokensBtn = document.getElementById('genLocalTokensBtn');
    if (genTokensBtn) {
      genTokensBtn.addEventListener('click', function () {
        if (!window.crypto || !window.crypto.getRandomValues) {
          return;
        }
        ephemeralSecrets = {
          adminToken: 'mesh_adm_' + randomHex(16),
          joinToken: 'mesh_tok_' + randomHex(16)
        };
        flashButtonLabel(genTokensBtn, 'Generated!');
        renderAll(false);
      });
    }

    var clearTokensBtn = document.getElementById('clearLocalTokensBtn');
    if (clearTokensBtn) {
      clearTokensBtn.addEventListener('click', function () {
        ephemeralSecrets = null;
        renderAll(false);
      });
    }

    var copyLinkBtns = [
      document.getElementById('copyRecipeLinkBtn'),
      document.getElementById('copyRecipeInputBtn')
    ];
    copyLinkBtns.forEach(function (btn) {
      if (!btn) return;
      btn.addEventListener('click', function () {
        var input = document.getElementById('recipeUrlInput');
        if (input) {
          copyText(input.value, btn);
        }
      });
    });

    window.addEventListener('hashchange', function () {
      state = core.decodeRecipeHash(window.location.hash);
      renderAll(false);
    });
  }

  // --- Local Browser-Only Control Plane Directory (localStorage + CORS /info) ---

  function loadMeshes() {
    try {
      var raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) return [];
      var parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      var out = [];
      for (var i = 0; i < parsed.length; i++) {
        var item = parsed[i];
        if (!item || typeof item.url !== 'string' || typeof item.name !== 'string') {
          continue;
        }
        try {
          var safeUrl = core.normalizeControlPlaneUrl(item.url);
          var safeProvider = typeof item.provider === 'string' && item.provider.trim() ? item.provider.trim() : 'custom';
          out.push(Object.assign({}, item, { url: safeUrl, provider: safeProvider }));
        } catch (_badUrl) {
          // Drop untrusted or malformed URLs (e.g. javascript: on a shared origin).
        }
      }
      return out;
    } catch (_err) {
      return [];
    }
  }

  function saveMeshes(meshes) {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(meshes));
    } catch (_err) {
      // Ignore storage quota errors gracefully.
    }
  }

  function shortenPeerId(peerId) {
    if (!peerId || peerId.length <= 18) return peerId || '—';
    return peerId.slice(0, 10) + '…' + peerId.slice(-6);
  }

  function setMeshFormError(msg) {
    var el = document.getElementById('meshFormError');
    if (!el) return;
    if (msg) {
      el.textContent = msg;
      el.hidden = false;
    } else {
      el.textContent = '';
      el.hidden = true;
    }
  }

  function probeMesh(mesh) {
    probeResults[mesh.url] = { status: 'checking' };
    renderMeshList();

    var started = Date.now();
    var controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = controller ? window.setTimeout(function () { controller.abort(); }, PROBE_TIMEOUT_MS) : null;

    var fetchOpts = { method: 'GET', cache: 'no-store' };
    if (controller) {
      fetchOpts.signal = controller.signal;
    }

    fetch(mesh.url + '/info', fetchOpts)
      .then(function (resp) {
        if (!resp.ok) {
          throw new Error('HTTP ' + resp.status);
        }
        return resp.arrayBuffer();
      })
      .then(function (buf) {
        if (timer) window.clearTimeout(timer);
        var info = core.decodeControlPlaneInfo(new Uint8Array(buf));
        probeResults[mesh.url] = {
          status: 'online',
          latencyMs: Date.now() - started,
          info: info
        };
        renderMeshList();
      })
      .catch(function (err) {
        if (timer) window.clearTimeout(timer);
        var reason = err && err.name === 'AbortError' ? 'Timed out' : (err && err.message ? err.message : 'Unreachable');
        probeResults[mesh.url] = {
          status: 'offline',
          error: reason
        };
        renderMeshList();
      });
  }

  function addMetaItem(container, label, value, isCode) {
    var div = document.createElement('div');
    var strong = document.createElement('strong');
    strong.textContent = label + ': ';
    div.appendChild(strong);
    if (isCode) {
      var code = document.createElement('code');
      code.textContent = value;
      div.appendChild(code);
    } else {
      div.appendChild(document.createTextNode(value));
    }
    container.appendChild(div);
  }

  function renderMeshList() {
    var listEl = document.getElementById('meshList');
    if (!listEl) return;
    listEl.textContent = '';

    var meshes = loadMeshes();
    if (meshes.length === 0) {
      var empty = document.createElement('div');
      empty.className = 'portal-mesh-empty';
      empty.textContent = 'No control planes bookmarked in this browser yet. Launch one above and paste its URL here, or click a public testnet chip to try live protobuf /info probing.';
      listEl.appendChild(empty);
      return;
    }

    meshes.forEach(function (mesh) {
      var card = document.createElement('article');
      card.className = 'gm-card portal-card portal-mesh-card';

      var top = document.createElement('div');
      top.className = 'portal-mesh-top';

      var headLeft = document.createElement('div');
      var badge = document.createElement('span');
      badge.className = 'portal-mesh-provider';
      badge.textContent = (mesh.provider || 'mesh').toUpperCase();
      headLeft.appendChild(badge);

      var title = document.createElement('h3');
      title.className = 'portal-mesh-title';
      title.textContent = mesh.name;
      headLeft.appendChild(title);

      var safeMeshUrl;
      try {
        safeMeshUrl = core.normalizeControlPlaneUrl(mesh.url);
      } catch (_badUrl) {
        return;
      }

      var urlLink = document.createElement('a');
      urlLink.className = 'portal-mesh-url';
      urlLink.href = safeMeshUrl;
      urlLink.target = '_blank';
      urlLink.rel = 'noopener noreferrer';
      urlLink.textContent = safeMeshUrl;
      headLeft.appendChild(urlLink);
      top.appendChild(headLeft);

      var probe = probeResults[mesh.url];
      var statusPill = document.createElement('span');
      statusPill.className = 'portal-status-pill';
      if (!probe) {
        statusPill.textContent = 'Not checked';
      } else if (probe.status === 'checking') {
        statusPill.className += ' status-checking';
        statusPill.textContent = 'Checking /info…';
      } else if (probe.status === 'online') {
        statusPill.className += ' status-online';
        statusPill.textContent = 'Online · ' + probe.latencyMs + 'ms';
      } else {
        statusPill.className += ' status-offline';
        statusPill.textContent = 'Unreachable';
      }
      top.appendChild(statusPill);
      card.appendChild(top);

      var meta = document.createElement('div');
      meta.className = 'portal-mesh-meta';
      if (probe && probe.status === 'online' && probe.info) {
        var info = probe.info;
        var routerCount = info.routers.length || info.routerAddresses.length;
        addMetaItem(meta, 'Routers', String(routerCount), false);
        var peerId = info.routers.length > 0 ? shortenPeerId(info.routers[0].peerId) : '—';
        addMetaItem(meta, 'Router Peer', peerId, true);
        addMetaItem(meta, 'Auth', info.oidcIssuer || 'Bootstrap tokens', false);
        var dirLabel = info.directory && info.directory.replication ? 'k=' + info.directory.replication : 'default';
        addMetaItem(meta, 'DHT', dirLabel, true);
        if (info.routers.length > 0 && info.routers[0].ingressUrl) {
          addMetaItem(meta, 'Ingress', info.routers[0].ingressUrl, false);
        }
      } else if (probe && probe.status === 'offline') {
        addMetaItem(meta, 'Probe', probe.error + ' (verify URL is running and public)', false);
      } else {
        addMetaItem(meta, 'Status', 'Click "Check /info" to probe CORS protobuf status', false);
      }
      card.appendChild(meta);

      var actions = document.createElement('div');
      actions.className = 'portal-mesh-actions';

      var consoleLink = document.createElement('a');
      consoleLink.className = 'gm-btn gm-btn-filled portal-btn-sm';
      consoleLink.href = safeMeshUrl + '/console';
      consoleLink.target = '_blank';
      consoleLink.rel = 'noopener noreferrer';
      consoleLink.textContent = 'Open /console ↗';
      actions.appendChild(consoleLink);

      var copyJoinBtn = document.createElement('button');
      copyJoinBtn.type = 'button';
      copyJoinBtn.className = 'portal-mini-btn';
      copyJoinBtn.textContent = 'Copy Join Cmd';
      copyJoinBtn.addEventListener('click', function () {
        var hasOidc = probe && probe.info && probe.info.oidcIssuer;
        var joinCfg = Object.assign({}, core.DEFAULT_CONFIG, {
          oidcProvider: hasOidc ? 'custom' : 'none',
          oidcIssuer: hasOidc ? probe.info.oidcIssuer : ''
        });
        copyText(core.generateNodeEnrollCommands(joinCfg, safeMeshUrl), copyJoinBtn);
      });
      actions.appendChild(copyJoinBtn);

      var refreshBtn = document.createElement('button');
      refreshBtn.type = 'button';
      refreshBtn.className = 'portal-mini-btn';
      refreshBtn.textContent = 'Check /info';
      refreshBtn.addEventListener('click', function () {
        probeMesh(mesh);
      });
      actions.appendChild(refreshBtn);

      var removeBtn = document.createElement('button');
      removeBtn.type = 'button';
      removeBtn.className = 'portal-mini-btn';
      removeBtn.textContent = 'Remove';
      removeBtn.addEventListener('click', function () {
        var remaining = loadMeshes().filter(function (m) { return m.url !== mesh.url; });
        saveMeshes(remaining);
        delete probeResults[mesh.url];
        renderMeshList();
      });
      actions.appendChild(removeBtn);

      card.appendChild(actions);
      listEl.appendChild(card);
    });
  }

  function addMeshEntry(name, rawUrl, provider, autoProbe) {
    setMeshFormError('');
    var normalizedUrl;
    try {
      normalizedUrl = core.normalizeControlPlaneUrl(rawUrl);
    } catch (err) {
      setMeshFormError(err.message);
      return false;
    }
    var cleanName = String(name || '').replace(/[\r\n\0]/g, '').trim();
    if (!cleanName) {
      setMeshFormError('Enter a name for this control plane.');
      return false;
    }

    var meshes = loadMeshes();
    var existing = meshes.find(function (m) { return m.url === normalizedUrl; });
    var cleanProvider = typeof provider === 'string' && provider.trim() ? provider.trim() : 'custom';
    var entry = {
      name: cleanName,
      url: normalizedUrl,
      provider: cleanProvider,
      addedAt: new Date().toISOString()
    };
    if (existing) {
      existing.name = entry.name;
      existing.provider = entry.provider;
    } else {
      meshes.unshift(entry);
    }
    saveMeshes(meshes);
    renderMeshList();
    if (autoProbe) {
      probeMesh(entry);
    }
    return true;
  }

  function bindDirectoryControls() {
    var form = document.getElementById('addMeshForm');
    if (form) {
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        var nameInput = document.getElementById('meshNameInput');
        var urlInput = document.getElementById('meshUrlInput');
        var providerInput = document.getElementById('meshProviderInput');
        if (addMeshEntry(nameInput.value, urlInput.value, providerInput.value, true)) {
          nameInput.value = '';
          urlInput.value = '';
        }
      });
    }

    document.querySelectorAll('[data-add-testnet]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var idx = parseInt(btn.getAttribute('data-add-testnet'), 10);
        var testnet = core.PUBLIC_TESTNETS[idx];
        if (testnet) {
          addMeshEntry(testnet.name, testnet.url, testnet.provider, true);
        }
      });
    });

    var probeAllBtn = document.getElementById('probeAllMeshesBtn');
    if (probeAllBtn) {
      probeAllBtn.addEventListener('click', function () {
        loadMeshes().forEach(probeMesh);
      });
    }

    var exportBtn = document.getElementById('exportMeshesBtn');
    if (exportBtn) {
      exportBtn.addEventListener('click', function () {
        var meshes = loadMeshes();
        downloadFile('agentmesh-control-planes.json', JSON.stringify(meshes, null, 2), 'application/json;charset=utf-8');
      });
    }

    var importInput = document.getElementById('importMeshesInput');
    if (importInput) {
      importInput.addEventListener('change', function () {
        var file = importInput.files && importInput.files[0];
        if (!file) return;
        var reader = new FileReader();
        reader.onload = function () {
          try {
            var list = JSON.parse(String(reader.result || '[]'));
            if (!Array.isArray(list)) {
              throw new Error('JSON must be an array of control plane entries.');
            }
            var added = 0;
            list.forEach(function (item) {
              if (item && item.name && item.url) {
                if (addMeshEntry(item.name, item.url, item.provider || 'custom', false)) {
                  added++;
                }
              }
            });
            if (added === 0) {
              setMeshFormError('No valid control plane entries found in file.');
            }
          } catch (err) {
            setMeshFormError('Import failed: ' + err.message);
          }
          importInput.value = '';
        };
        reader.readAsText(file);
      });
    }
  }

  function bindChromeControls() {
    var root = document.documentElement;
    var themeBtn = document.querySelector('[data-gm-theme]');
    function syncThemeLabel() {
      if (!themeBtn) return;
      var dark = root.getAttribute('data-bs-theme') === 'dark';
      themeBtn.setAttribute('aria-label', dark ? 'Switch to light theme' : 'Switch to dark theme');
    }
    if (themeBtn) {
      syncThemeLabel();
      themeBtn.addEventListener('click', function () {
        var next = root.getAttribute('data-bs-theme') === 'dark' ? 'light' : 'dark';
        root.setAttribute('data-bs-theme', next);
        try { window.localStorage.setItem('td-color-theme', next); } catch (_err) {}
        syncThemeLabel();
      });
    }

    var bar = document.querySelector('[data-gm-bar]');
    var menuBtn = document.querySelector('[data-gm-menu]');
    function setMenu(open) {
      if (!bar || !menuBtn) return;
      bar.classList.toggle('is-open', open);
      menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      menuBtn.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
      document.body.classList.toggle('gm-locked', open);
    }
    if (menuBtn && bar) {
      menuBtn.addEventListener('click', function () { setMenu(!bar.classList.contains('is-open')); });
      bar.querySelectorAll('.gm-nav a').forEach(function (a) {
        a.addEventListener('click', function () { setMenu(false); });
      });
      document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && bar.classList.contains('is-open')) {
          setMenu(false);
          menuBtn.focus();
        }
      });
    }
    if (bar) {
      var onScroll = function () { bar.classList.toggle('is-raised', window.scrollY > 8); };
      window.addEventListener('scroll', onScroll, { passive: true });
      onScroll();
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    bindChromeControls();
    bindConfigControls();
    bindDirectoryControls();
    renderAll(false);
    renderMeshList();
  });
})();

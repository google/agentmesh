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
import vm from 'node:vm';
import core from '../static/js/portal-core.js';

const script = fs.readFileSync(new URL('../static/js/portal-ui.js', import.meta.url), 'utf8');

/** Runs portal-ui.js on a page that has only the given config field. */
function loadPortal(tagName, key) {
  const field = Object.assign(new EventTarget(), {
    tagName,
    value: '',
    getAttribute: (name) => (name === 'data-cfg' ? key : null),
  });
  const document = Object.assign(new EventTarget(), {
    activeElement: null,
    documentElement: {},
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: (selector) => (selector === '[data-cfg]' ? [field] : []),
  });
  const window = Object.assign(new EventTarget(), {
    AgentMeshPortalCore: core,
    location: { hash: '', origin: 'http://localhost', pathname: '/portal/' },
    history: { replaceState: (_state, _title, url) => { window.location.hash = url.slice(url.indexOf('#')); } },
  });
  vm.runInNewContext(script, { window, document });
  document.dispatchEvent(new Event('DOMContentLoaded'));

  return {
    field,
    config: () => core.decodeRecipeHash(window.location.hash),
    enter(value) {
      document.activeElement = field;
      field.value = value;
      field.dispatchEvent(new Event(tagName === 'SELECT' ? 'change' : 'input'));
    },
    leave() {
      document.activeElement = null;
      field.dispatchEvent(new Event('blur'));
    },
  };
}

test('a name can be typed through states that are not valid yet', () => {
  const portal = loadPortal('INPUT', 'k8sNamespace');
  portal.enter('');
  for (const char of 'team-mesh') {
    portal.enter(portal.field.value + char);
  }
  assert.equal(portal.field.value, 'team-mesh');
  assert.equal(portal.config().k8sNamespace, 'team-mesh');
  portal.leave();
  assert.equal(portal.field.value, 'team-mesh');
});

test('a name left invalid goes back to the value in use', () => {
  const portal = loadPortal('INPUT', 'k8sNamespace');
  portal.enter('team-');
  assert.equal(portal.config().k8sNamespace, core.DEFAULT_CONFIG.k8sNamespace);
  portal.leave();
  assert.equal(portal.field.value, core.DEFAULT_CONFIG.k8sNamespace);
});

test('a dropdown shows the value in use while it has focus', () => {
  const portal = loadPortal('SELECT', 'policyPreset');
  portal.enter('no-such-preset');
  assert.equal(portal.field.value, core.DEFAULT_CONFIG.policyPreset);
});

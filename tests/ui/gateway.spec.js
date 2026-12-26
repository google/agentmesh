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
const fs = require('node:fs');
const path = require('node:path');

const PAGE = path.resolve(__dirname, '..', '..', 'internal', 'node', 'gateway_ui', 'index.html');
const URL = 'http://gateway.test/';

let pin;
let posts;
let polls;

/** Serves the page with a stub API that holds one provider pin, as the node does. */
test.beforeEach(async ({ page }) => {
  pin = { active_provider: 'openai', active_model: 'gpt-large' };
  posts = [];
  polls = 0;
  await page.clock.install();
  await page.route(`${URL}**`, async (route) => {
    const { pathname } = new globalThis.URL(route.request().url());
    if (pathname === '/') {
      const html = fs.readFileSync(PAGE, 'utf8').replaceAll('__NONCE__', 'test');
      return route.fulfill({ contentType: 'text/html', body: html });
    }
    if (pathname === '/ui/api/route') {
      const body = route.request().postDataJSON();
      posts.push(body);
      if (body.clear_override) pin = {};
      else if (body.active_provider) pin = body;
      return route.fulfill({ json: {} });
    }
    if (pathname === '/ui/api/status') {
      const providers = ['openai', 'vllm'].map((name) => ({ name, healthy: true }));
      return route.fulfill({ json: { ...pin, providers, last_served_backend: `poll ${++polls}` } });
    }
    return route.fulfill({ json: {} });
  });
  await page.goto(URL);
  await expectForm(page, 'openai', 'gpt-large');
});

async function expectForm(page, provider, model) {
  await expect(page.locator('#providerSelect')).toHaveValue(provider);
  await expect(page.locator('#modelOverride')).toHaveValue(model);
}

/** Runs action, then waits until the page shows a status it asked for afterwards. */
async function rendered(page, action) {
  const before = polls;
  await action();
  await expect
    .poll(async () => Number((await page.locator('#kpiLast').textContent()).replace('poll ', '')))
    .toBeGreaterThan(before);
}

const refresh = (page) => rendered(page, () => page.clock.runFor(2500));
const apply = (page) => rendered(page, () => page.locator('#applyPin').click());

test('a refresh keeps a provider and model that are not applied yet', async ({ page }) => {
  await page.locator('#providerSelect').selectOption('');
  await refresh(page);
  await expectForm(page, '', '');
  await apply(page);
  expect(posts).toEqual([{ clear_override: true }]);

  await page.locator('#modelOverride').fill('qwen3-coder');
  await page.locator('#providerSelect').selectOption('vllm');
  await refresh(page);
  await expectForm(page, 'vllm', 'qwen3-coder');
  await apply(page);
  expect(posts[1]).toEqual({ active_provider: 'vllm', active_model: 'qwen3-coder' });
});

test('the form follows the pin when nothing is being edited', async ({ page }) => {
  await page.locator('#clearPin').click();
  await expectForm(page, '', '');

  pin = { active_provider: 'vllm', active_model: 'qwen3-coder' };
  await refresh(page);
  await expectForm(page, 'vllm', 'qwen3-coder');
});

test('applying keeps the pinned model, but not for another provider', async ({ page }) => {
  await apply(page);
  expect(posts).toEqual([{ active_provider: 'openai', active_model: 'gpt-large' }]);

  await page.locator('#providerSelect').selectOption('vllm');
  await apply(page);
  expect(posts[1]).toEqual({ active_provider: 'vllm', active_model: '' });
});

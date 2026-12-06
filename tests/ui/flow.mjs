// Flow tests of the interface: the built pages (dist/, from `npm run build:ui`) in headless Chromium, with
// the core replaced by a script that answers its commands. They check what a person can do on the screens,
// not the core.
//
//   npm run build:ui && node tests/ui/flow.mjs
//
// Needs Playwright with Chromium (`npm i -g playwright`, or set NODE_PATH to where it is installed).
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { dirname, join, extname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '../../dist');
const require = createRequire(import.meta.url);
let chromium;
try {
  ({ chromium } = require('playwright'));
} catch {
  const { execSync } = await import('node:child_process');
  ({ chromium } = require(join(execSync('npm root -g').toString().trim(), 'playwright')));
}

const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };
const server = createServer(async (req, res) => {
  try {
    const path = join(dist, new URL(req.url, 'http://x').pathname.replace(/^\/$/, '/index.html'));
    res.writeHead(200, { 'Content-Type': types[extname(path)] ?? 'application/octet-stream' });
    res.end(await readFile(path));
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;

const H4T = 55000;
const addr = (c) => 'tb1z' + c.repeat(58);
const chain = {
  tip: H4T + 20, tip_time: 1760000000, mldsa44_height: 8600, mldsa44_allowed: true, tripwire_height: 30000, tripwire_tip: H4T + 20,
  ec_disabled: false, tripwires: [], mixed_allowed: true, lattice_height: H4T, lattice_tip: H4T + 20, mldsa_disabled: false,
  lattice_tripwires: [], pq2_allowed: true, pq2_spendable: true,
  m4_listed: true, source_not_upgraded: false, m5_listed: true, standing_height: 73000,
  standing_tip: null, standing_ec_disabled: false, standing_mldsa_disabled: false,
  standing_ec_tripwires: [], standing_mldsa_tripwires: [], standing_active: false,
  e4_allowed: false, e4_spendable: false, c0_pq2_allowed: true, m5_not_upgraded: false, one_source: false,
};
const account = (kind) => ({ kind, address: addr(kind[0]), shown: true, path: kind === 'schnorr' ? 'schnorr' : 'mldsa44', spendable: 0, pending: 0, incoming: 0, coins: 0, complete: true });
const pq2Address = addr('q');
const overview = {
  chain, problem: null, accounts: [account('mldsa44'), account('schnorr'), account('mixed')], fetched: 1760000000,
  v2: {
    template: 'c0-pq2', current_address: null, blocked: null, e4_blocked: 'waiting', e2pq2: false,
    templates: {}, complete: true,
  },
  pq2: {
    blocked: null, allowed: true, spend_allowed: true, opens_at: H4T + 6, mldsa44_allowed: true, mldsa_disabled: false,
    spendable: 210000, pending: 0, incoming: 0, complete: true, change_blocked: false, scanned: [0, 0], issued: [1, 0],
    addresses: [{ chain: 0, index: 0, address: pq2Address, mldsa44_fits: true, spendable: 210000, pending: 0, incoming: 0, complete: true,
      coins: [{ txid: 'd'.repeat(64), vout: 0, sats: 210000, height: H4T + 7, status: 'protected', spending: false }] }],
  },
};
const info = { version: '0', api: '', explorer: '', faucet: '', target: '', fee_rate: 2, costs: [], v2_costs: [] };
const plan = (id, signature, extra = {}) => ({
  id, from: 'pq2', signature, to: addr('t'), send: 100000, fee: signature === 'mldsa44' ? 4000 : 8400, change: 0, inputs: 1, vsize: 2000, size: 8000,
  fee_rate: 2, left: 0, truncated: false, to_self: false, replaces: 0, went_out: false, went_out_mined: false, unclear_elsewhere: false, elsewhere_mined: false, unrecorded: false,
  one_source: false, sources_disagree: false,
  pq2: { address: pq2Address, mldsa44_allowed: true, mldsa44_reason: null, witness_bytes: 3795, several_coins: false, staying_coins: 0,
    staying_sats: 0, change_address: null, change_blocked: false, rebuilt_from: null, ...extra },
});

/** Opens the app with these answers; returns the page and the log of commands it sent. */
async function open(browser, answers) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 1600 } });
  await page.exposeFunction('__answer', (cmd, args) => answers(cmd, args));
  await page.addInitScript(() => {
    let n = 0;
    window.__calls = [];
    window.__TAURI_INTERNALS__ = {
      invoke: async (cmd, args) => {
        if (cmd.startsWith('plugin:')) return 0;
        window.__calls.push([cmd, args]);
        const a = await window.__answer(cmd, args ?? {});
        if (a && a.__reject) throw a.__reject;
        return a;
      },
      transformCallback: () => ++n, unregisterCallback: () => {},
      metadata: { currentWindow: { label: 'main' }, currentWebview: { windowLabel: 'main', label: 'main' } },
    };
    window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} };
  });
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await page.goto(`${base}/index.html`);
  await page.waitForSelector('text=Overview');
  return { page, errors, calls: () => page.evaluate(() => window.__calls.map((c) => c[0])) };
}

const common = (cmd) => ({
  app_info: info, wallet_status: { exists: true, unlocked: true, legacy: false }, overview,
  settings_get: { language: 'en', auto_lock_minutes: 15 }, activity: [], qr_svg: '<svg/>',
})[cmd];

let failed = 0;
async function test(name, body) {
  const browser = await chromium.launch();
  try {
    await body(browser);
    console.log(`ok: ${name}`);
  } catch (e) {
    failed = 1;
    console.log(`FAILED: ${name}\n  ${e.message}`);
  } finally {
    await browser.close();
  }
}
function assert(ok, what) {
  if (!ok) throw new Error(what);
}

async function reviewFromPq2(page) {
  await page.locator('nav button, .nav button, [role=tab]').filter({ hasText: /^Send$/ }).first().click();
  await page.locator('.source', { hasText: 'pq2' }).first().click();
  await page.locator('.source', { hasText: 'ML-DSA-44' }).last().click();
  await page.fill('#to', addr('t'));
  await page.fill('#amount', '0.001');
  await page.locator('button[type=submit]').click();
  await page.waitForSelector('.modal');
}

await test('after a rebuild the review can be confirmed again', async (browser) => {
  let confirms = 0;
  const { page, errors, calls } = await open(browser, (cmd) => {
    if (cmd === 'plan_send') return plan('first', 'mldsa44');
    if (cmd === 'confirm_send') {
      confirms += 1;
      if (confirms === 1) return { result: { kind: 'unknown' }, txid: '', sign_ms: 0, rebuilt: plan('second', 'slhdsa128s', { rebuilt_from: '', witness_bytes: 7972 }) };
      return { result: { kind: 'sent', txid: 'a'.repeat(64) }, txid: 'a'.repeat(64), sign_ms: 900, rebuilt: null };
    }
    return common(cmd);
  });
  await reviewFromPq2(page);
  await page.locator('.modal button', { hasText: 'Confirm' }).click();
  await page.waitForSelector('text=Here it is again through SLH-DSA');
  const confirm = page.locator('.modal button', { hasText: 'Confirm' });
  assert(await confirm.isEnabled(), 'the Confirm button of the rebuilt plan is enabled');
  await confirm.click();
  await page.waitForSelector('text=Sent', { timeout: 3000 });
  const sent = (await calls()).filter((c) => c === 'confirm_send').length;
  assert(sent === 2, `confirm_send called twice, got ${sent}`);
  assert(errors.length === 0, errors.join('; '));
});

await test('after a rebuild the review can be cancelled', async (browser) => {
  const { page } = await open(browser, (cmd) => {
    if (cmd === 'plan_send') return plan('first', 'mldsa44');
    if (cmd === 'confirm_send') return { result: { kind: 'unknown' }, txid: '', sign_ms: 0, rebuilt: plan('second', 'slhdsa128s', { rebuilt_from: '' }) };
    return common(cmd);
  });
  await reviewFromPq2(page);
  await page.locator('.modal button', { hasText: 'Confirm' }).click();
  await page.waitForSelector('text=Here it is again through SLH-DSA');
  await page.locator('.modal button', { hasText: 'Cancel' }).click();
  await page.waitForSelector('.modal', { state: 'detached', timeout: 2000 });
});

await test('a refusal whose rebuild could not be planned says so', async (browser) => {
  const reason = 'mempool-script-verify-flag-failed (ML-DSA-44 signature checks are disabled in this leaf)';
  const { page, errors } = await open(browser, (cmd) => {
    if (cmd === 'plan_send') return plan('first', 'mldsa44');
    if (cmd === 'confirm_send') return { result: { kind: 'rejected', reason }, txid: 'b'.repeat(64), sign_ms: 900, rebuilt: null, rebuild_error: 'limit' };
    return common(cmd);
  });
  await reviewFromPq2(page);
  await page.locator('.modal button', { hasText: 'Confirm' }).click();
  await page.waitForSelector('text=could not be prepared again with SLH-DSA just now', { timeout: 3000 });
  await page.waitForSelector(`text=${reason}`);
  assert(errors.length === 0, errors.join('; '));
});

await test('a failed confirmation leaves the review usable', async (browser) => {
  const { page } = await open(browser, (cmd) => {
    if (cmd === 'plan_send') return plan('first', 'slhdsa128s');
    if (cmd === 'confirm_send') return { __reject: { code: 'coins_changed' } };
    return common(cmd);
  });
  await reviewFromPq2(page);
  await page.locator('.modal button', { hasText: 'Confirm' }).click();
  await page.waitForSelector('text=The coins changed');
  assert(await page.locator('.modal button', { hasText: 'Confirm' }).isEnabled(), 'Confirm enabled after an error');
});

await test('the ML-DSA-44 leaf is shown disabled for an address whose coins do not fit', async (browser) => {
  const many = structuredClone(overview);
  many.pq2.addresses[0].mldsa44_fits = false;
  const { page } = await open(browser, (cmd) => (cmd === 'overview' ? many : common(cmd)));
  await page.locator('nav button, .nav button, [role=tab]').filter({ hasText: /^Send$/ }).first().click();
  await page.locator('.source', { hasText: 'pq2' }).first().click();
  const mldsa = page.locator('.source', { hasText: 'ML-DSA-44' }).last();
  assert(await mldsa.isDisabled(), 'the ML-DSA-44 choice is disabled');
  await page.waitForSelector('text=all of its coins must go together');
});

function v2Template(extra = {}) {
  return { addresses: [], spendable: 0, pending: 0, incoming: 0, scanned: [0, 0], issued: [0, 0], scanned_height: [0, 0], ...extra };
}

function v2Payment(id, extra = {}) {
  return {
    ...plan(id, 'slhdsa128s'), from: 'v2', pq2: null,
    v2: {
      inputs: [{ template: 'c0-pq2', signature: 'slhdsa128s', address: addr('v'), chain: 0, index: 0,
        coin: { txid: 'c'.repeat(64), vout: 0, sats: 200000, height: 55020 } }],
      leaves: { 'c0-pq2': 'slhdsa128s' }, only_slh: true, fallback_size: 8000,
      change_address: null, change_template: null, change_blocked: null,
    },
    ...extra,
  };
}

function sentResult() {
  const txid = 'a'.repeat(64);
  return { result: { kind: 'sent', txid }, txid, sign_ms: 9, rebuilt: null, rebuild_error: null };
}

function navigate(page, screen) {
  return page.locator(`[data-screen="${screen}"]`).click();
}

async function readReceiving(page, card, address) {
  const receiving = page.locator(`#${card} [data-receiving-address="${address}"]`);
  await receiving.waitFor();
  assert((await receiving.textContent()).replace(/\s/g, '') === address, 'renders the complete core address');
}

await test('the faucet and receiving explorer open with the current version 2 address', async (browser) => {
  const view = structuredClone(overview);
  const address = addr('c');
  view.v2.current_address = address;
  const { page } = await open(browser, (cmd) => cmd === 'overview' ? view : common(cmd));

  await page.getByRole('button', { name: 'Get test coins', exact: true }).click();
  await navigate(page, 'receive');
  await readReceiving(page, 'current-receiving', address);
  await page.locator('#current-receiving').getByRole('button', { name: 'View in the explorer', exact: true }).click();

  const calls = await page.evaluate(() => window.__calls.filter(([cmd]) => cmd === 'open_page').map(([, args]) => [args.page, args.value]));
  assert(JSON.stringify(calls) === JSON.stringify([['faucet', address], ['address', address]]), 'opens both pages with the current version 2 address');
});

await test('Receive uses the latest address answer, including a template switch and an e2 address', async (browser) => {
  const view = structuredClone(overview);
  const calls = [];
  view.v2.current_address = addr('c');
  view.v2.e2pq2 = true;
  const { page } = await open(browser, (cmd, args) => {
    if (cmd === 'overview') return view;
    if (cmd === 'v2_new_address') {
      calls.push(args.e2pq2);
      if (!args.e2pq2) view.v2.current_address = addr('n');
      return { index: 3, address: addr(args.e2pq2 ? 'u' : 'n'), template: args.e2pq2 ? 'e2-pq2' : 'c0-pq2' };
    }
    return common(cmd);
  });
  await page.addInitScript(() => {
    const setInterval = window.setInterval.bind(window);
    window.setInterval = (callback, delay, ...args) => {
      if (delay === 30_000 && typeof callback === 'function') window.__pollOverview = () => callback(...args);
      return setInterval(callback, delay, ...args);
    };
  });
  await page.reload();
  await navigate(page, 'receive');
  await readReceiving(page, 'current-receiving', addr('c'));
  await page.locator('#new-receiving').click();
  await readReceiving(page, 'current-receiving', addr('n'));
  await page.locator('#new-e2').click();
  await readReceiving(page, 'e2-receiving', addr('u'));
  assert(JSON.stringify(calls) === '[false,true]', 'passes the address option to the core');

  view.v2.template = 'e4-hybrid3';
  view.v2.e4_blocked = null;
  view.v2.current_address = addr('h');
  await page.evaluate(() => window.__pollOverview());
  await page.locator('#current-receiving [data-template="e4-hybrid3"]').waitFor();
  await readReceiving(page, 'current-receiving', addr('h'));
  assert(await page.locator(`[data-receiving-address="${addr('n')}"]`).count() === 0, 'older answer disappears');
  await readReceiving(page, 'e2-receiving', addr('u'));

  view.v2.blocked = 'gap_limit';
  view.v2.current_address = null;
  await page.locator('#refresh-overview').click();
  await page.locator('[data-message="v2.blocked_gap_limit"]').waitFor();
  assert(await page.locator('#current-receiving [data-receiving-address]').count() === 0, 'no address while the core has none');
  assert(await page.locator('#new-receiving').count() === 0, 'no issue action while blocked');
  await navigate(page, 'overview');
  await navigate(page, 'receive');
  await page.locator('#new-e2').waitFor();
  assert(await page.locator('#e2-receiving [data-receiving-address]').count() === 0, 'e2 address is local to the Receive screen');
});

await test('a late receiving answer refreshes an overview that switched templates', async (browser) => {
  const view = structuredClone(overview);
  view.v2.template = 'e4-hybrid3';
  view.v2.e4_blocked = null;
  view.v2.current_address = addr('h');
  const lateAddress = addr('n');
  let finishIssue;
  const issue = new Promise((resolve) => {
    finishIssue = resolve;
  });
  let finishOverview;
  const freshOverview = new Promise((resolve) => {
    finishOverview = resolve;
  });
  let overviewAnswer = view;
  const { page, calls } = await open(browser, (cmd) => {
    if (cmd === 'overview') return overviewAnswer;
    if (cmd === 'v2_new_address') return issue;
    return common(cmd);
  });

  const card = page.locator('#current-receiving');
  await navigate(page, 'receive');
  await readReceiving(page, 'current-receiving', addr('h'));
  await card.locator('[data-template="e4-hybrid3"]').waitFor();
  await page.locator('#new-receiving').click();
  await page.waitForFunction(() => window.__calls.some(([cmd, args]) => cmd === 'v2_new_address' && args.e2pq2 === false));

  view.v2.template = 'c0-pq2';
  view.v2.e4_blocked = 'one_source';
  view.v2.current_address = addr('c');
  await page.locator('#refresh-overview').click();
  await readReceiving(page, 'current-receiving', addr('c'));
  await card.locator('[data-template="c0-pq2"]').waitFor();

  await page.evaluate((address) => {
    const selector = '[data-receiving-address="' + address + '"]';
    const matches = (element) => element.matches(selector) || !!element.querySelector(selector);
    window.__lateAddressSeen = !!document.querySelector(selector);
    const observer = new MutationObserver((records) => {
      for (const record of records) {
        if (record.type === 'attributes' && (record.oldValue === address || matches(record.target))) {
          window.__lateAddressSeen = true;
        }
        for (const node of record.addedNodes) {
          if (node instanceof Element && matches(node)) window.__lateAddressSeen = true;
        }
      }
    });
    observer.observe(document.body, {
      subtree: true, childList: true, attributes: true, attributeOldValue: true,
      attributeFilter: ['data-receiving-address'],
    });
  }, lateAddress);
  const beforeRelease = (await calls()).length;
  view.v2.current_address = addr('r');
  overviewAnswer = freshOverview;
  finishIssue({ index: 3, address: lateAddress, template: 'e4-hybrid3' });

  await card.locator('[data-receiving-address]').waitFor({ state: 'detached' });
  assert(await page.locator('#new-receiving[aria-busy="true"]').count() === 1, 'keeps issuing while the fresh overview is pending');
  finishOverview(view);
  await readReceiving(page, 'current-receiving', addr('r'));
  assert((await calls()).slice(beforeRelease).includes('overview'), 'requests a fresh overview after the issuance answer');
  assert(await card.locator('[data-template="c0-pq2"]').count() === 1, 'shows the refreshed overview template');
  assert(!(await page.evaluate(() => window.__lateAddressSeen)), 'never renders the late address');
});

await test('an overview requested before issuance cannot restore the old receiving address', async (browser) => {
  const view = structuredClone(overview);
  const oldAddress = addr('a');
  const newAddress = addr('n');
  view.v2.current_address = oldAddress;
  const oldView = structuredClone(view);
  oldView.v2.e2pq2 = true;
  let finishOldOverview;
  const oldOverview = new Promise((resolve) => {
    finishOldOverview = resolve;
  });
  let finishFreshOverview;
  const freshOverview = new Promise((resolve) => {
    finishFreshOverview = resolve;
  });
  let overviewAnswer = view;
  const { page, calls } = await open(browser, (cmd) => {
    if (cmd === 'overview') return overviewAnswer;
    if (cmd === 'v2_new_address') {
      overviewAnswer = freshOverview;
      view.v2.current_address = newAddress;
      return { index: 3, address: newAddress, template: 'c0-pq2' };
    }
    return common(cmd);
  });

  await navigate(page, 'receive');
  await readReceiving(page, 'current-receiving', oldAddress);
  const beforeRefresh = (await calls()).filter((cmd) => cmd === 'overview').length;
  overviewAnswer = oldOverview;
  await page.locator('#refresh-overview').click();
  await page.waitForFunction((count) => window.__calls.filter(([cmd]) => cmd === 'overview').length > count, beforeRefresh);
  await page.locator('#new-receiving').click();

  const card = page.locator('#current-receiving');
  await card.locator('[data-receiving-address]').waitFor({ state: 'detached' });
  await page.evaluate((address) => {
    const attr = 'data-receiving-address';
    const selector = '[' + attr + '="' + address + '"]';
    const matches = (node) => node instanceof Element && (node.matches(selector) || !!node.querySelector(selector));
    window.__oldAddressSeen = !!document.querySelector(selector);
    const observer = new MutationObserver((records) => {
      for (const record of records) {
        if (record.oldValue === address || matches(record.target) || Array.from(record.addedNodes).some(matches)) {
          window.__oldAddressSeen = true;
        }
      }
    });
    observer.observe(document.body, {
      subtree: true, childList: true, attributes: true, attributeOldValue: true, attributeFilter: [attr],
    });
  }, oldAddress);
  finishOldOverview(oldView);
  await page.locator('#new-e2').waitFor();
  assert(await card.locator('[data-receiving-address]').count() === 0, 'applies the old overview without showing its address');

  finishFreshOverview(view);
  await readReceiving(page, 'current-receiving', newAddress);
  assert(!(await page.evaluate(() => window.__oldAddressSeen)), 'never restores the old address after issuance');
});

await test('a failed follow-up overview leaves the receiving address hidden until refresh succeeds', async (browser) => {
  const view = structuredClone(overview);
  view.v2.current_address = addr('a');
  const newAddress = addr('n');
  let finishOverview;
  const failedOverview = new Promise((resolve) => {
    finishOverview = resolve;
  });
  let overviewAnswer = view;
  const { page } = await open(browser, (cmd) => {
    if (cmd === 'overview') return overviewAnswer;
    if (cmd === 'v2_new_address') {
      overviewAnswer = failedOverview;
      view.v2.current_address = newAddress;
      return { index: 3, address: newAddress, template: 'c0-pq2' };
    }
    return common(cmd);
  });

  await navigate(page, 'receive');
  await readReceiving(page, 'current-receiving', addr('a'));
  await page.locator('#new-receiving').click();
  await page.locator('#refresh-overview[aria-busy="true"]').waitFor();
  finishOverview({ __reject: { code: 'unreachable' } });
  await page.locator('#new-receiving:enabled').waitFor();
  assert(await page.locator('#current-receiving [data-receiving-address]').count() === 0, 'no address after the failed follow-up');

  overviewAnswer = view;
  await page.locator('#refresh-overview').click();
  await readReceiving(page, 'current-receiving', newAddress);
});

await test('a refused new address hides the old address until a fresh overview and keeps the error', async (browser) => {
  const view = structuredClone(overview);
  const oldAddress = addr('h');
  const newAddress = addr('c');
  view.v2.template = 'e4-hybrid3';
  view.v2.e4_blocked = null;
  view.v2.current_address = oldAddress;
  const oldView = structuredClone(view);
  oldView.v2.e2pq2 = true;
  const nextView = {
    ...view, v2: { ...view.v2, template: 'c0-pq2', e4_blocked: 'one_source', blocked: 'gap_limit', current_address: newAddress },
  };
  let finishOldOverview;
  const oldOverview = new Promise((resolve) => {
    finishOldOverview = resolve;
  });
  let finishFreshOverview;
  const freshOverview = new Promise((resolve) => {
    finishFreshOverview = resolve;
  });
  let overviewAnswer = view;
  const { page, calls } = await open(browser, (cmd, args) => {
    if (cmd === 'overview') return overviewAnswer;
    if (cmd === 'v2_new_address' && args.e2pq2 === false) {
      overviewAnswer = freshOverview;
      return { __reject: { code: 'v2_gap_limit' } };
    }
    return common(cmd);
  });
  // Disable polling so only the refusal can trigger the follow-up overview.
  await page.addInitScript(() => {
    const setInterval = window.setInterval.bind(window);
    window.setInterval = (callback, delay, ...args) => {
      if (delay === 30_000 && typeof callback === 'function') return 0;
      return setInterval(callback, delay, ...args);
    };
  });
  await page.reload();

  const card = page.locator('#current-receiving');
  const address = card.locator('[data-receiving-address]');
  const alert = page.locator('[role="alert"][data-error="v2_gap_limit"]');
  await navigate(page, 'receive');
  await readReceiving(page, 'current-receiving', oldAddress);
  await card.locator('[data-template="e4-hybrid3"]').waitFor();
  const beforeRefresh = (await calls()).filter((cmd) => cmd === 'overview').length;
  overviewAnswer = oldOverview;
  await page.locator('#refresh-overview').click();
  await page.waitForFunction((count) => window.__calls.filter(([cmd]) => cmd === 'overview').length > count, beforeRefresh);
  const beforeRefusal = (await calls()).length;
  await page.locator('#new-receiving').click();

  await alert.waitFor();
  assert(await address.count() === 0, 'hides the e4 address as soon as issuance is refused');
  await page.evaluate((oldAddress) => {
    const attr = 'data-receiving-address';
    const selector = '[' + attr + '="' + oldAddress + '"]';
    const matches = (node) => node instanceof Element && (node.matches(selector) || !!node.querySelector(selector));
    window.__oldAddressSeen = !!document.querySelector(selector);
    const observer = new MutationObserver((records) => {
      for (const record of records) {
        if (record.oldValue === oldAddress || matches(record.target) || Array.from(record.addedNodes).some(matches)) {
          window.__oldAddressSeen = true;
        }
      }
    });
    observer.observe(document.body, {
      subtree: true, childList: true, attributes: true, attributeOldValue: true, attributeFilter: [attr],
    });
  }, oldAddress);
  finishOldOverview(oldView);
  await page.locator('#new-e2').waitFor();
  await page.waitForFunction((count) => window.__calls.slice(count).some(([cmd]) => cmd === 'overview'), beforeRefusal);
  await page.locator('#refresh-overview[aria-busy="true"]').waitFor();
  assert(await address.count() === 0, 'applies the old overview without showing its address');
  assert(await alert.isVisible(), 'shows the refusal while the fresh overview is pending');

  finishFreshOverview(nextView);
  await readReceiving(page, 'current-receiving', newAddress);
  assert(await card.locator('[data-template="c0-pq2"]').count() === 1, 'shows the refreshed overview template');
  assert(await alert.isVisible(), 'keeps the refusal after the fresh overview');
  assert(!(await page.evaluate(() => window.__oldAddressSeen)), 'never restores the old e4 address after the refusal');
});

await test('after a refused new address, a failed follow-up overview leaves the receiving address hidden until refresh succeeds', async (browser) => {
  const view = structuredClone(overview);
  const oldAddress = addr('h');
  const newAddress = addr('c');
  view.v2.template = 'e4-hybrid3';
  view.v2.e4_blocked = null;
  view.v2.current_address = oldAddress;
  const nextView = {
    ...view, v2: { ...view.v2, template: 'c0-pq2', e4_blocked: 'one_source', blocked: 'gap_limit', current_address: newAddress },
  };
  let finishOverview;
  const failedOverview = new Promise((resolve) => {
    finishOverview = resolve;
  });
  let overviewAnswer = view;
  const { page } = await open(browser, (cmd, args) => {
    if (cmd === 'overview') return overviewAnswer;
    if (cmd === 'v2_new_address' && args.e2pq2 === false) {
      overviewAnswer = failedOverview;
      return { __reject: { code: 'v2_gap_limit' } };
    }
    return common(cmd);
  });
  // Disable polling so only the refusal can trigger the follow-up overview.
  await page.addInitScript(() => {
    const setInterval = window.setInterval.bind(window);
    window.setInterval = (callback, delay, ...args) => {
      if (delay === 30_000 && typeof callback === 'function') return 0;
      return setInterval(callback, delay, ...args);
    };
  });
  await page.reload();

  const card = page.locator('#current-receiving');
  const alert = page.locator('[role="alert"][data-error="v2_gap_limit"]');
  const refreshing = page.locator('#refresh-overview[aria-busy="true"]');
  await navigate(page, 'receive');
  await readReceiving(page, 'current-receiving', oldAddress);
  await card.locator('[data-template="e4-hybrid3"]').waitFor();
  await page.locator('#new-receiving').click();
  await alert.waitFor();
  assert(await card.locator('[data-receiving-address]').count() === 0, 'hides the e4 address as soon as issuance is refused');
  await refreshing.waitFor();
  finishOverview({ __reject: { code: 'unreachable' } });
  await refreshing.waitFor({ state: 'detached' });
  assert(await card.locator('[data-receiving-address]').count() === 0, 'no address after the failed follow-up');
  assert(await alert.isVisible(), 'keeps the refusal after the failed follow-up');

  overviewAnswer = nextView;
  await page.locator('#refresh-overview').click();
  await readReceiving(page, 'current-receiving', newAddress);
});

await test('old addresses keep copy and review a move before confirming it', async (browser) => {
  const view = structuredClone(overview);
  const old = view.accounts[1];
  old.spendable = 500000;
  const destination = addr('h');
  const commands = [];
  const { page } = await open(browser, (cmd, args) => {
    if (cmd === 'overview') return view;
    if (cmd === 'v2_plan_move') {
      commands.push([cmd, args]);
      return { ...plan('move', 'schnorr'), from: 'schnorr', pq2: null, to: destination, send: 495000, fee: 5000,
        move_to: { template: 'e4-hybrid3', index: 15 } };
    }
    if (cmd === 'confirm_send') {
      commands.push([cmd, args]);
      return sentResult();
    }
    return common(cmd);
  });
  await page.evaluate(() => {
    document.execCommand = () => {
      window.__copied = document.activeElement.value;
      return true;
    };
  });
  await page.locator('#old-addresses #copy-old-schnorr').click();
  assert(await page.evaluate(() => window.__copied) === old.address, 'copies the old address');
  await page.locator('#move-old-schnorr').click();
  const dialog = page.getByRole('dialog');
  await dialog.locator('[data-move-template="e4-hybrid3"][data-move-index="15"]').waitFor();
  assert((await dialog.locator('[data-plan-to]').textContent()).includes(destination), 'shows the destination from the move plan');
  assert((await dialog.locator('[data-plan-amount="495000"]').textContent()).includes('0.00495'), 'shows the plan amount');
  assert((await dialog.locator('[data-plan-fee="5000"]').textContent()).includes('0.00005'), 'shows the plan fee');
  assert((await dialog.textContent()).includes(old.address), 'shows the source address');
  assert(commands.length === 1 && commands[0][1].from === 'schnorr', 'plans one source before confirmation');
  await dialog.locator('#confirm-plan').click();
  await page.locator('[data-payment-result="sent"]').waitFor();
  assert(commands[1][0] === 'confirm_send' && commands[1][1].id === 'move', 'confirms only the reviewed move');
});

await test('skipping the move prompt persists for this wallet', async (browser) => {
  const { page, calls } = await open(browser, common);
  await page.locator('#show-old-addresses').click();
  assert(await page.evaluate(() => document.activeElement.id) === 'old-addresses', 'the prompt leads to the old addresses');
  await page.locator('#skip-move-prompt').click();
  await page.locator('#move-prompt').waitFor({ state: 'detached' });
  assert(await page.evaluate((address) => localStorage.getItem('ark0-wallet.move-prompt.' + address), overview.accounts[1].address) === 'skip',
    'skip is stored under the public wallet address');
  await page.reload();
  await page.locator('#old-pq2').waitFor();
  assert(await page.locator('#move-prompt').count() === 0, 'skip survives a reload');
  assert(!(await calls()).includes('v2_plan_move'), 'the prompt never plans on its own');
});

await test('a version 2 payment uses only SLH, quotes the maximum, and reviews a rebuild', async (browser) => {
  const view = structuredClone(overview);
  view.v2.templates['c0-pq2'] = v2Template({ spendable: 200000 });
  const requests = [];
  const confirmations = [];
  const { page } = await open(browser, (cmd, args) => {
    if (cmd === 'overview') return view;
    if (cmd === 'v2_plan_send') {
      requests.push(args);
      if (args.amount === '0.002') return { __reject: { code: 'too_large' } };
      if (args.amount === 'all') return v2Payment('maximum', { send: 174000 });
      return v2Payment('payment');
    }
    if (cmd === 'confirm_send') {
      confirmations.push(args.id);
      if (args.id === 'payment') return { ...sentResult(), txid: '', rebuilt: v2Payment('rebuild', { send: 95000 }) };
      return sentResult();
    }
    return common(cmd);
  });
  await navigate(page, 'send');
  await page.locator('[data-source="v2"][aria-checked="true"]').waitFor();
  await page.locator('#only-slh').check();
  await page.locator('#to').fill(addr('t'));
  await page.locator('#amount').fill('0.002');
  await page.locator('#plan-payment').click();
  await page.locator('#plan-payment:not([disabled])').waitFor();
  assert((await page.locator('#send-error').textContent()).includes('0.00174'), 'quotes the all plan amount');
  assert(requests.length === 2 && requests[1].amount === 'all' && requests.every((p) => p.onlySlh && p.to === addr('t')),
    'plans the maximum once with the same options');
  assert(await page.getByRole('dialog').count() === 0, 'maximum is a quote without a review');

  await page.locator('#amount').fill('0.001');
  await page.locator('#plan-payment').click();
  const dialog = page.getByRole('dialog');
  await dialog.locator('[data-plan-amount="100000"]').waitFor();
  assert(confirmations.length === 0, 'planning does not confirm');
  await dialog.locator('#confirm-plan').click();
  await dialog.locator('[data-rebuilt="unsent"]').waitFor();
  assert((await dialog.locator('[data-rebuilt]').textContent()).includes('SLH-DSA'), 'names the rebuilt leaf');
  await dialog.locator('[data-plan-amount="95000"]').waitFor();
  assert(confirmations.length === 1, 'rebuilt plan waits for confirmation');
  await dialog.locator('#confirm-plan').click();
  await page.locator('[data-payment-result="sent"]').waitFor();
  assert(confirmations.join(',') === 'payment,rebuild', 'confirms each reviewed plan by its own id');
});

await test('leaving Send skips the maximum quote for a pending refusal', async (browser) => {
  const view = structuredClone(overview);
  view.v2.templates['c0-pq2'] = v2Template({ spendable: 200000 });
  let finishPlan;
  const pendingPlan = new Promise((resolve) => {
    finishPlan = resolve;
  });
  const { page } = await open(browser, (cmd, args) => {
    if (cmd === 'overview') return view;
    if (cmd === 'v2_plan_send') return args.amount === 'all' ? v2Payment('maximum') : pendingPlan;
    return common(cmd);
  });

  await page.evaluate(() => {
    const invoke = window.__TAURI_INTERNALS__.invoke;
    window.__TAURI_INTERNALS__.invoke = async (cmd, args) => {
      if (cmd !== 'v2_plan_send' || args.amount !== '0.002') return invoke(cmd, args);
      try {
        return await invoke(cmd, args);
      } finally {
        // Check on the next frame, after Send has had a chance to handle the refusal.
        requestAnimationFrame(() => {
          window.__refusalDelivered = true;
        });
      }
    };
  });

  await navigate(page, 'send');
  await page.locator('[data-source="v2"][aria-checked="true"]').waitFor();
  await page.locator('#to').fill(addr('t'));
  await page.locator('#amount').fill('0.002');
  await page.locator('#plan-payment').click();
  await page.waitForFunction(() => window.__calls.some(([cmd, args]) => cmd === 'v2_plan_send' && args.amount === '0.002'));
  await navigate(page, 'overview');
  await page.locator('#plan-payment').waitFor({ state: 'detached' });
  finishPlan({ __reject: { code: 'too_large' } });

  await page.waitForFunction(() => window.__refusalDelivered);
  const quoted = await page.evaluate(() => window.__calls.some(([cmd, args]) => cmd === 'v2_plan_send' && args.amount === 'all'));
  assert(!quoted, 'does not ask for an all plan after leaving Send');
});

await test('typing all with Max off shows the original refusal without a maximum quote', async (browser) => {
  const view = structuredClone(overview);
  view.v2.templates['c0-pq2'] = v2Template({ spendable: 200000 });
  const requests = [];
  const { page } = await open(browser, (cmd, args) => {
    if (cmd === 'overview') return view;
    if (cmd === 'v2_plan_send') {
      requests.push(args.amount);
      if (requests.length === 1) return { __reject: { code: 'too_large' } };
      return v2Payment('maximum');
    }
    return common(cmd);
  });

  await navigate(page, 'send');
  await page.locator('[data-source="v2"][aria-checked="true"]').waitFor();
  await page.locator('#to').fill(addr('t'));
  await page.locator('#amount').fill('all');
  await page.locator('#plan-payment').click();
  await page.locator('#plan-payment:enabled').waitFor();

  assert(requests.length === 1 && requests[0] === 'all', 'submits all exactly once');
  const error = await page.locator('#send-error').textContent();
  assert(error.trim() === 'The coins needed do not fit in one transaction', 'shows the too_large refusal text');
});

await test('turning Max off during planning keeps the warning for the submitted all amount', async (browser) => {
  const view = structuredClone(overview);
  view.v2.templates['c0-pq2'] = v2Template({ spendable: 200000 });
  let finishPlan;
  const pendingPlan = new Promise((resolve) => {
    finishPlan = resolve;
  });
  const { page } = await open(browser, (cmd) => {
    if (cmd === 'overview') return view;
    if (cmd === 'v2_plan_send') return pendingPlan;
    if (cmd === 'confirm_send') {
      return { ...sentResult(), txid: '', rebuilt: v2Payment('rebuilt-all', { truncated: true }) };
    }
    return common(cmd);
  });

  await navigate(page, 'send');
  await page.locator('[data-source="v2"][aria-checked="true"]').waitFor();
  await page.locator('#to').fill(addr('t'));
  const max = page.getByRole('button', { name: 'All', exact: true });
  await max.click();
  await page.locator('#plan-payment').click();
  await page.waitForFunction(() => window.__calls.some(([cmd, args]) => cmd === 'v2_plan_send' && args.amount === 'all'));
  await max.click();
  await page.locator('#amount:enabled').waitFor();
  finishPlan(v2Payment('all', { truncated: true }));

  const dialog = page.getByRole('dialog');
  const warning = dialog.locator('[data-message="send.truncatedAll"]');
  await warning.waitFor();
  await dialog.locator('#confirm-plan').click();
  await dialog.locator('[data-rebuilt="unsent"]').waitFor();
  await warning.waitFor();
});

await test('scan queue shows live overview progress and retries on its own after backoff', async (browser) => {
  const view = structuredClone(overview);
  view.v2.templates['c0-pq2'] = v2Template();
  view.v2.blocked = 'scan_needed';
  view.pq2.blocked = 'scan_needed';
  const scans = [];
  let finishV2;
  const firstScan = new Promise((resolve) => { finishV2 = resolve; });
  let finishPq2;
  const pq2Scan = new Promise((resolve) => { finishPq2 = resolve; });
  const { page } = await open(browser, (cmd, args) => {
    if (cmd === 'overview') return view;
    if (cmd === 'v2_scan') {
      scans.push([cmd, args.wider]);
      if (scans.length === 1) return firstScan;
      view.v2.blocked = null;
      return { found: 2, templates: {} };
    }
    if (cmd === 'pq2_scan') {
      scans.push([cmd, args.wider]);
      return pq2Scan;
    }
    return common(cmd);
  });
  const v2 = page.locator('[data-scan="v2"]');
  const pq2 = page.locator('[data-scan="pq2"]');
  await v2.getByRole('status').waitFor();
  await pq2.getByRole('status').waitFor();
  assert(scans.length === 1 && scans[0].join(',') === 'v2_scan,false', 'starts with version 2, one scan at a time');

  view.v2.templates['c0-pq2'].scanned = [31, 21];
  view.v2.templates['c0-pq2'].scanned_height = [55019, 55018];
  await page.locator('#refresh-overview').click();
  await page.waitForFunction(() => {
    const text = document.querySelector('[data-scan-template="c0-pq2"]')?.textContent;
    return text?.endsWith(' 55,018') && !text.includes('55,019');
  });
  assert((await v2.locator('[data-scan-template="c0-pq2"]').textContent()).includes('#30'), 'uses the last scanned index from the latest overview');

  view.v2.templates['c0-pq2'].scanned_height = [55019, 0];
  await page.locator('#refresh-overview').click();
  await page.waitForFunction(() => {
    const text = document.querySelector('[data-scan-template="c0-pq2"]')?.textContent;
    return text?.endsWith(' -') && !text.includes('55,019');
  });

  await page.evaluate(() => {
    const setTimer = window.setTimeout.bind(window);
    const clearTimer = window.clearTimeout.bind(window);
    const retryTimers = new Map();
    let time = Date.now();
    let nextId = 0;
    Date.now = () => time;
    window.setTimeout = (handler, delay, ...args) => {
      if (delay < 29_000 || typeof handler !== 'function') return setTimer(handler, delay, ...args);
      const id = --nextId;
      retryTimers.set(id, { due: time + delay, run: () => handler(...args) });
      return id;
    };
    window.clearTimeout = (id) => {
      if (id < 0) retryTimers.delete(id);
      else clearTimer(id);
    };
    window.__advanceScanClock = (elapsed) => {
      time += elapsed;
      for (const [id, timer] of retryTimers) {
        if (timer.due > time) continue;
        retryTimers.delete(id);
        timer.run();
      }
    };
  });
  finishV2({ __reject: { code: 'history_unavailable' } });
  await v2.locator('[data-scan-retry]').waitFor();
  await pq2.locator('[data-scan-state="running"]').waitFor();
  assert(scans.length === 2 && scans[1].join(',') === 'pq2_scan,false', 'pq2 runs after the first attempt finishes');
  view.pq2.blocked = null;
  finishPq2({ found: 1, scanned: [20, 20], issued: [20, 20] });
  await page.locator('#scan-more-pq2').waitFor();
  await page.evaluate(() => window.__advanceScanClock(29_000));
  assert(scans.length === 2, 'no version 2 retry before 30 seconds');
  await page.evaluate(() => window.__advanceScanClock(1000));
  await page.locator('#scan-more-v2').waitFor();
  assert(scans.length === 3 && scans[2].join(',') === 'v2_scan,false', 'retries once when the backoff expires');
  await page.locator('#scan-more-v2').click();
  await page.waitForFunction(() => window.__calls.some(([cmd, args]) => cmd === 'v2_scan' && args.wider === true));
});

await test('Try now retries a failed wider version 2 scan without widening', async (browser) => {
  const view = structuredClone(overview);
  const scans = [];
  let finishScan;
  const pendingScan = new Promise((resolve) => {
    finishScan = resolve;
  });
  const { page } = await open(browser, (cmd, args) => {
    if (cmd === 'overview') return view;
    if (cmd === 'v2_scan') {
      scans.push(args.wider);
      if (scans.length === 1) return pendingScan;
      view.v2.blocked = null;
      return { found: 0, templates: {} };
    }
    return common(cmd);
  });

  await page.locator('#scan-more-v2').click();
  await page.waitForFunction(() => window.__calls.some(([cmd, args]) => cmd === 'v2_scan' && args.wider === true));
  view.v2.blocked = 'scan_needed';
  await navigate(page, 'receive');
  await page.locator('#refresh-overview').click();
  await page.locator('[data-message="v2.blocked_scan_needed"]').waitFor();
  await navigate(page, 'overview');
  finishScan({ __reject: { code: 'history_unavailable' } });

  await page.locator('#retry-scan-v2').click();
  await page.locator('#scan-more-v2').waitFor();
  assert(JSON.stringify(scans) === '[true,false]', 'the manual scan widens and its retry does not');
});

await test('the M5 row only reports standing leaf state at or after its activation height', async (browser) => {
  const view = structuredClone(overview);
  const { page } = await open(browser, (cmd) => cmd === 'overview' ? view : common(cmd));
  await page.locator('[data-m5="waiting"]').waitFor();
  assert(await page.locator('[data-m5="active"]').count() === 0, 'no active state below H5');
  view.chain.tip = view.chain.standing_height;
  view.chain.standing_tip = view.chain.tip;
  view.chain.standing_ec_disabled = true;
  view.chain.standing_active = true;
  await page.locator('#refresh-overview').click();
  await page.locator('[data-m5="active"]').waitFor();
  assert(await page.locator('[data-m5="waiting"]').count() === 0, 'standing reports at H5');
});

await test('Settings updates the e2 option and starts recovery after refresh', async (browser) => {
  const view = structuredClone(overview);
  const settingsCalls = [];
  const { page } = await open(browser, (cmd, args) => {
    if (cmd === 'overview') return view;
    if (cmd === 'v2_set_e2pq2') {
      settingsCalls.push(args.enabled);
      view.v2.e2pq2 = args.enabled;
      if (args.enabled) view.v2.blocked = 'scan_needed';
    }
    if (cmd === 'v2_scan') {
      view.v2.blocked = null;
      return { found: 0, templates: {} };
    }
    return common(cmd);
  });
  await navigate(page, 'settings');
  await page.locator('#e2-option[aria-checked="false"]').click();
  await page.locator('#e2-option[aria-checked="true"]').waitFor();
  await page.waitForFunction(() => window.__calls.some(([cmd, args]) => cmd === 'v2_scan' && args.wider === false));
  await page.locator('#e2-option[aria-checked="true"]').click();
  await page.locator('#e2-option[aria-checked="false"]:enabled').waitFor();
  // Let the scan queue process the refreshed overview.
  await page.evaluate(() => new Promise((resolve) => {
    requestAnimationFrame(() => {
      requestAnimationFrame(resolve);
    });
  }));
  const callsAfterDisable = await page.evaluate(() => {
    const disabled = window.__calls.findIndex(([cmd, args]) => cmd === 'v2_set_e2pq2' && args.enabled === false);
    return window.__calls.slice(disabled + 1).map(([cmd]) => cmd);
  });
  assert(settingsCalls.join(',') === 'true,false', 'sets both option states through the core');
  assert(callsAfterDisable.includes('overview'), 'refreshes after disabling');
  assert(!callsAfterDisable.includes('v2_scan'), 'does not scan after disabling');
});

await test('a backup-code wallet has SLH1 and a login note, with rescue addresses and moves gated', async (browser) => {
  const view = structuredClone(overview);
  view.pq2 = { ...view.pq2, blocked: 'legacy', addresses: [], spend_allowed: false, spendable: 0, scanned: [0, 0], issued: [0, 0] };
  view.accounts.push({ ...account('slh1'), address: addr('l'), spendable: 200000, path: 'slhdsa128s' });
  const rescuePayment = v2Payment('rescue');
  rescuePayment.v2.change_blocked = 'rescue_seed';
  const { page } = await open(browser, (cmd) => {
    if (cmd === 'overview') return view;
    if (cmd === 'wallet_status') return { exists: true, unlocked: true, legacy: true };
    if (cmd === 'v2_plan_send') return rescuePayment;
    return common(cmd);
  });
  await page.locator('#old-addresses [data-old-kind="slh1"]').waitFor();
  assert(await page.locator('#old-pq2').count() === 0, 'no legacy pq2 card');
  await page.locator('#move-old-slh1').waitFor();
  await page.locator('[data-message="old.slh1LoginNote"]').waitFor();
  await navigate(page, 'send');
  await page.locator('[role="radio"][data-source="slh1"]').click();
  assert(await page.getByRole('radiogroup').count() === 1, 'SLH1 has no leaf choice');
  await navigate(page, 'receive');
  await page.locator('[data-message="v2.loginNote"]').waitFor();

  view.v2.blocked = 'rescue_seed';
  await page.locator('#refresh-overview').click();
  await page.locator('[data-message="v2.blocked_rescue_seed"]').waitFor();
  assert(await page.locator('#new-receiving').count() === 0, 'rescue seed cannot request a receiving address');
  await navigate(page, 'overview');
  await page.locator('[data-old-kind="slh1"]').waitFor();
  assert(await page.locator('#move-old-slh1, #move-prompt').count() === 0, 'rescue seed has no move action or prompt');
  view.accounts[3].shown = false;
  await page.locator('#refresh-overview').click();
  await page.locator('#copy-old-slh1').waitFor({ state: 'detached' });
  assert(!(await page.locator('[data-old-kind="slh1"]').textContent()).includes(addr('l')), 'a hidden account does not reveal the address');
  view.v2.templates['c0-pq2'] = v2Template({ spendable: 200000 });
  await page.locator('#refresh-overview').click();
  await navigate(page, 'send');
  await page.locator('[data-source="v2"][aria-checked="true"]').waitFor();
  await page.locator('#to').fill(addr('t'));
  await page.locator('#amount').fill('0.001');
  await page.locator('#plan-payment').click();
  await page.getByRole('dialog').locator('[data-change-blocked="rescue_seed"]').waitFor();
});

server.close();
process.exit(failed);

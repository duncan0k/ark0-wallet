import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { open } from './web-adapter.mjs';

test('adapter maps every method and waits for the wallet view', async () => {
  const root = await mkdtemp(join(tmpdir(), 'privnet-adapter-'));
  const previous = process.env.PRIVNET_DIR;
  process.env.PRIVNET_DIR = root;
  try {
    const tree = join(root, 'site');
    await mkdir(join(tree, 'ark0web/static'), { recursive: true });
    await writeFile(join(tree, 'ark0web/static/wallet.js'), 'bundle');
    const network = { m5: true, challenge: '51', h5: 300, v2_first_height: 160, sites: { A: '/another' } };
    await writeFile(join(root, 'network.json'), JSON.stringify(network));
    await writeFile(join(tree, '.privnet-prepared.json'), JSON.stringify({
      network: { signet_challenge: '51', h5: 300, v2_first_height: 160 },
      bundles: { 'wallet.js': createHash('sha256').update('bundle').digest('hex') },
    }));
    let height = 290, tx = 0, fail = false, stale = 0, requests = 0;
    const calls = [];
    const pendingStates = [];
    let stateBudget = Infinity;
    const run = async (args, wallet) => {
      calls.push([args, wallet]);
      if (args[0] === 'site-restart') { assert.equal(args[1], 'A'); stale = 1; return; }
      if (args[0] === 'mine') { height += args[1]; if (args[1] > 0) stale = 1; return height; }
      if (args[0] === 'invalidate') { height = args[1] - 1; stale = 1; return {}; }
      if (args[0] === 'pay') return 'tx' + ++tx;
      if (args[0] === 'tripwire') { height++; stale = 1; return { txid: 'spend', height }; }
      if (args[0] === 'gate') {
        if (args[1] === 'fail-state') { fail = true; stale = 1; }
        if (args[1] === 'unfail-state') { fail = false; stale = 1; }
        return {};
      }
      assert.deepEqual(args.slice(0, 2), ['cli', 'n1']);
      if (args[2] === 'getblockchaininfo') return { blocks: height, bestblockhash: 'hash' + height };
      if (args[2] === 'validateaddress') return { scriptPubKey: 'script' };
      if (args[2] === 'getrawtransaction') return { vout: [
        { n: 0, scriptPubKey: { hex: 'wrong', address: 'address' } },
        { n: 2, scriptPubKey: { hex: 'script' } },
      ] };
      if (args[2] === 'getmempoolentry') return {};
      throw new Error('Unexpected command ' + args);
    };
    const request = async url => {
      assert.equal(url, 'http://127.0.0.1:18501/api/state');
      requests++;
      assert.ok(stateBudget-- > 0, 'Adapter kept waiting after a matching real-shaped state');
      if (pendingStates.length) {
        const body = pendingStates.shift();
        return { status: 200, json: async () => body };
      }
      if (stale-- > 0) return { status: 200, json: async () => ({
        blocks: height - 1, tripwire: { tip_height: height - 1, tip_hash: 'stale' },
      }) };
      if (fail) return { status: 503, json: async () => ({ error: 'unavailable' }) };
      return { status: 200, json: async () => ({
        blocks: height, tripwire: { tip_height: height, tip_hash: 'hash' + height },
      }) };
    };
    const options = { tree, run, request };
    network.sites.A = root;
    await writeFile(join(root, 'network.json'), JSON.stringify(network));
    await assert.rejects(open({ ...options, tree: root }), /Unprepared/);
    network.sites.A = '/another';
    await writeFile(join(root, 'network.json'), JSON.stringify(network));
    const adapter = await open(options);
    assert.equal(adapter.walletUrl, 'http://127.0.0.1:18501');
    assert.equal(adapter.h5, 300);
    assert.equal(adapter.v2FirstHeight, 160);
    assert.equal(adapter.deployedLimits, false);
    assert.equal('restoreTripwire' in adapter, false);
    assert.deepEqual(calls.find(([args]) => args[0] === 'site-restart')[0], ['site-restart', 'A', tree]);
    assert.deepEqual(await adapter.tip(), { height: 290, hash: 'hash290' });
    // A matching height alone must not settle, including on a same-height reorganisation.
    const tripwire = { tip_height: height, tip_hash: 'hash' + height };
    pendingStates.push(
      { blocks: height },
      { blocks: height, tripwire: null },
      { blocks: height, tripwire: { tip_hash: tripwire.tip_hash } },
      { blocks: height, tripwire: { tip_height: height } },
      { blocks: height, tripwire: { ...tripwire, tip_height: height - 1 } },
      { blocks: height, tripwire: { ...tripwire, tip_hash: 'another-branch' } },
      { blocks: height - 1, tripwire },
      { tripwire },
    );
    const incompleteStates = pendingStates.length;
    let before = requests;
    stateBudget = incompleteStates + 1;
    assert.equal(await adapter.mine(0), height);
    assert.equal(pendingStates.length, 0);
    assert.equal(requests - before, incompleteStates + 1);
    stateBudget = Infinity;
    before = requests;
    assert.equal(await adapter.mine(2), 292);
    assert.ok(requests >= before + 2);
    assert.deepEqual(await adapter.pay('address', 100001n, false), { txid: 'tx1', vout: 2 });
    assert.ok(calls.some(([args]) => JSON.stringify(args) === JSON.stringify(['pay', 'address', '0.00100001'])));
    assert.equal(height, 292);
    assert.deepEqual(await adapter.pay('address', 100000n, true), { txid: 'tx2', vout: 2 });
    assert.equal(height, 293);
    assert.ok(calls.some(([args]) => JSON.stringify(args) === JSON.stringify(['cli', 'n1', 'getmempoolentry', 'tx1'])));
    assert.deepEqual(await adapter.payInBlocks('address', 50000n, 2), { txids: ['tx3', 'tx4'], tip: 295 });
    before = calls.length;
    assert.equal(await adapter.setTip(292), 292);
    assert.deepEqual(calls[before + 1][0], ['invalidate', 293]);
    before = calls.length;
    assert.equal(await adapter.setTip(294), 294);
    assert.deepEqual(calls[before + 1][0], ['mine', 2]);
    assert.equal(calls.some(([args]) => args[0] === 'reconsider'), false);
    before = requests;
    assert.deepEqual(await adapter.spendTripwire('standing-0'), { txid: 'spend', height: 295 });
    assert.ok(requests >= before + 2);
    assert.ok(calls.some(([args]) => JSON.stringify(args) === JSON.stringify(['tripwire', 'standing-0'])));
    for (const [method, command] of [['delayNextBroadcast', 'delay-next-broadcast'], ['loseNextBroadcast', 'lose-next-broadcast'],
                                    ['failState', 'fail-state'], ['unfailState', 'unfail-state']]) {
      before = requests;
      await adapter[method]();
      assert.ok(calls.some(([args]) => JSON.stringify(args) === JSON.stringify(['gate', command])));
      if (method === 'failState' || method === 'unfailState') assert.ok(requests >= before + 2);
    }
    before = requests;
    await adapter.restartServer(tree);
    assert.ok(requests >= before + 2);
    before = calls.length;
    await assert.rejects(adapter.restartServer(root), /Unprepared/);
    assert.equal(calls.length, before);
    await adapter.close();
    assert.equal(calls.length, before);
  } finally {
    if (previous === undefined) delete process.env.PRIVNET_DIR;
    else process.env.PRIVNET_DIR = previous;
    await rm(root, { recursive: true, force: true });
  }
});

test('deployedLimits follows network.json', async () => {
  const root = await mkdtemp(join(tmpdir(), 'privnet-adapter-limits-'));
  const previous = process.env.PRIVNET_DIR;
  process.env.PRIVNET_DIR = root;
  try {
    const tree = join(root, 'site');
    await mkdir(join(tree, 'ark0web/static'), { recursive: true });
    await writeFile(join(tree, 'ark0web/static/wallet.js'), 'bundle');
    await writeFile(join(tree, '.privnet-prepared.json'), JSON.stringify({
      network: { signet_challenge: '51', h5: 300, v2_first_height: 160 },
      bundles: { 'wallet.js': createHash('sha256').update('bundle').digest('hex') },
    }));
    const net = { m5: true, challenge: '51', h5: 300, v2_first_height: 160, sites: { A: tree } };
    const options = {
      tree,
      run: async args => {
        assert.deepEqual(args, ['cli', 'n1', 'getblockchaininfo']);
        return { blocks: 290, bestblockhash: 'tip' };
      },
      request: async () => ({ status: 200, json: async () => ({
        blocks: 290, tripwire: { tip_height: 290, tip_hash: 'tip' },
      }) }),
    };
    for (const deployed_limits of [undefined, false, true]) {
      await writeFile(join(root, 'network.json'), JSON.stringify({ ...net, deployed_limits }));
      assert.equal((await open(options)).deployedLimits, deployed_limits ?? false);
    }
  } finally {
    if (previous === undefined) delete process.env.PRIVNET_DIR;
    else process.env.PRIVNET_DIR = previous;
    await rm(root, { recursive: true, force: true });
  }
});

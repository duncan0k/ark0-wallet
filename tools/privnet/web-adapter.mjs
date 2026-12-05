// Adapter contract: decision 4. Attach to an already running M5 private network.
import { readFile } from 'node:fs/promises';
import { resolve, join, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execute = promisify(execFile);
const harness = fileURLToPath(new URL('./privnet.py', import.meta.url));
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

export async function open(options) {
  const directory = process.env.PRIVNET_DIR;
  if (!directory) throw new Error('PRIVNET_DIR is required');
  const readNetwork = async () => JSON.parse(await readFile(join(directory, 'network.json'), 'utf8'));
  let net = await readNetwork();
  if (!net.m5) throw new Error('Adapter requires M5');
  const walletUrl = 'http://127.0.0.1:18501';
  const run = options.run ?? (async (args, wallet) => {
    const { stdout } = await execute(process.env.PRIVNET_PYTHON || 'python3', [harness, ...args.map(String)], {
      env: { ...process.env, PRIVNET_WALLET: wallet || '' }, maxBuffer: 16 * 1024 * 1024,
    });
    try { return JSON.parse(stdout); } catch { return stdout.trim(); }
  });
  const request = options.request ?? fetch;
  async function prepared(tree) {
    if (typeof tree !== 'string') throw new Error('A prepared tree is required');
    tree = resolve(tree);
    try {
      const marker = JSON.parse(await readFile(join(tree, '.privnet-prepared.json'), 'utf8'));
      const expected = { signet_challenge: net.challenge, h5: net.h5, v2_first_height: net.v2_first_height };
      if (Object.keys(expected).some(key => marker.network[key] !== expected[key])) throw new Error('network mismatch');
      try {
        await readFile(join(tree, '.privnet-incomplete'));
        throw new Error('incomplete');
      } catch (error) { if (error.code !== 'ENOENT') throw error; }
      if (!Object.keys(marker.bundles).length) throw new Error('no bundles');
      for (const [name, digest] of Object.entries(marker.bundles)) {
        if (basename(name) !== name) throw new Error('bundle name');
        const bytes = await readFile(join(tree, 'ark0web', 'static', name));
        if (createHash('sha256').update(bytes).digest('hex') !== digest) throw new Error('bundle mismatch');
      }
    } catch (error) { throw new Error('Unprepared web tree: ' + error.message); }
    return tree;
  }
  async function poll(check) {
    const end = Date.now() + 30000;
    while (Date.now() < end) {
      if (await check()) return;
      await sleep(100);
    }
    throw new Error('Wallet server did not reach the requested state');
  }
  const cli = (...args) => run(['cli', 'n1', ...args]);
  const funds = (...args) => run(['cli', 'n1', ...args], 'funds');
  async function tip() {
    const info = await cli('getblockchaininfo');
    return { height: info.blocks, hash: info.bestblockhash };
  }
  async function state() {
    return request(walletUrl + '/api/state', { signal: AbortSignal.timeout(5000) });
  }
  async function settled() {
    const target = await tip();
    await poll(async () => {
      const response = await state();
      if (response.status !== 200) return false;
      const body = await response.json();
      return body.blocks === target.height && body.tripwire?.tip_height === target.height
        && body.tripwire?.tip_hash === target.hash;
    });
    return target.height;
  }
  function count(value) {
    if (!Number.isSafeInteger(value) || value < 0) throw new Error('Expected a non-negative integer');
  }
  async function mine(blocks) {
    count(blocks);
    await run(['mine', blocks]);
    return settled();
  }
  async function restartServer(tree) {
    tree = await prepared(tree);
    await run(['site-restart', 'A', tree]);
    await settled();
  }
  const tree = await prepared(options.tree);
  if (resolve(net.sites?.A || '') !== tree) await restartServer(tree);
  else await settled();
  return {
    walletUrl, h5: net.h5, v2FirstHeight: net.v2_first_height, deployedLimits: net.deployed_limits ?? false,
    tip,
    async pay(address, sats, confirm) {
      if (typeof sats !== 'bigint' || sats <= 0n || sats > 2100000000000000n) throw new Error('Invalid amount');
      const amount = (sats / 100000000n).toString() + '.' + (sats % 100000000n).toString().padStart(8, '0');
      const txid = await run(['pay', address, amount]);
      const script = (await cli('validateaddress', address)).scriptPubKey;
      const transaction = await cli('getrawtransaction', txid, 1);
      const output = transaction.vout.find(output => output.scriptPubKey.hex === script);
      if (!output) throw new Error('Payment output missing');
      await cli('getmempoolentry', txid);
      if (confirm) await mine(1);
      else await settled();
      return { txid, vout: output.n };
    },
    async payInBlocks(address, sats, blocks) {
      count(blocks);
      const txids = [];
      for (let i = 0; i < blocks; i++) txids.push((await this.pay(address, sats, true)).txid);
      return { txids, tip: await settled() };
    },
    mine,
    async setTip(height) {
      count(height);
      const current = (await tip()).height;
      if (height < current) await run(['invalidate', height + 1]);
      if (height > current) await mine(height - current);
      const result = await settled();
      if (result !== height) throw new Error('Chain did not stop at requested height');
      return result;
    },
    async spendTripwire(name) {
      const result = await run(['tripwire', name]);
      if (await settled() !== result.height) throw new Error('Tripwire spend is not at the tip');
      return result;
    },
    async delayNextBroadcast() { await run(['gate', 'delay-next-broadcast']); },
    async loseNextBroadcast() { await run(['gate', 'lose-next-broadcast']); },
    async failState() {
      await run(['gate', 'fail-state']);
      await poll(async () => (await state()).status === 503);
    },
    async unfailState() {
      await run(['gate', 'unfail-state']);
      await settled();
    },
    restartServer,
    async close() {},
  };
}

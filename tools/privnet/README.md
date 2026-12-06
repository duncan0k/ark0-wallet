# A private network for the privnet build

The desktop wallet's `privnet` build (`src-tauri/src/net.rs`) reads its network from a file. This directory
makes such a network on one Linux machine and runs the end-to-end checks against it, through the wallet's
command layer:

- three nodes of the `ark0-node-m4tb` release, on a custom signet whose challenge is a 1-of-1 multisig of a key
  the harness holds: `n1` and `n2` with the M4 rules, `n3` without `-signetlatticetripwire` (a source that has
  not upgraded);
- a copy of the site's wallet API (`web/ark0web/wallet.py`) in front of each: A on `n1`, B on `n2`, C on `n3`;
- blocks made by `contrib/signet/miner` of the release's source tree, signed by `n1`'s `signer` wallet.

The heights are small: OP_CHECKMLDSA44 from 120, the 0xe0 tripwire rules from 130, OP_CHECKSLHDSA128S from 140,
H4T (`p2mr_lattice_tripwire`) from 160, so pq2 opens at 166. P2MR is buried at height 1 on every custom signet.
The network has no ML-DSA-44 block signature (`-signetpqblock`): the wallet's file gives it a height above the
test range, so no confirmation here is ever proven by block signatures.

## What it needs

- The release binaries, downloaded and verified as `ark0/JOIN.md` of bitcoin-p2mr-patches (tag
  `ark0-node-m4tb`) says: the signature of `SHA256SUMS` by `025D 989B 68FF 923F 8EF6 9D4B 28F6 5A19 58A2 361A`,
  then `sha256sum -c` before and after unpacking. On Ubuntu 24.04 they need `libevent-extra-2.1-7t64` and
  `libevent-pthreads-2.1-7t64`.
- Bitcoin Core `v31.1` (commit 9be056a) with the release's ten patch series applied in `apply.sh`'s order
  (`git am`, no build): `contrib/signet/miner` and `test/functional/test_framework` (for the key) come from it.
  No patch set changes the miner.
- The site's `web/` directory. It runs with the standard library only.
- The wallet's `src-tauri/`, with Rust (the checks build its tests with `--features privnet`).

## Running it

The M4 checks follow how versions 0.2.x hand out addresses, and the M5 checks cover address issuance from 0.3.0.

```bash
export PRIVNET_BIN=/path/to/ark0-node-m4tb/bin PRIVNET_SRC=/path/to/bitcoin PRIVNET_SITE=/path/to/web
export PRIVNET_DIR=/tmp/<a new directory> PRIVNET_WALLET_SRC=/path/to/wallet/src-tauri
python3 privnet.py setup          # about 3 minutes: 111 blocks, the tripwires, the rules, the sites
python3 checks.py all             # the eight checks; answers in $PRIVNET_DIR/evidence/
python3 privnet.py stop
```

`setup` mines 110 blocks with the challenge alone, makes the tripwire outputs in one transaction of the `drill`
wallet (two for M3, three lattice tripwires, the third the drill output), mines it, and restarts the nodes with
the rules. It writes `network.json` (the challenge, its key, the outpoints) and the wallet's two network files:
`wallet-ab.json` (sources A and B) and `wallet-ac.json` (A and the source that has not upgraded).

A wallet step alone:

```bash
cd "$PRIVNET_WALLET_SRC"
ARK0_PRIVNET_CONFIG=$PRIVNET_DIR/wallet-ab.json ARK0_PRIVNET_WALLET_DIR=$PRIVNET_DIR/wallet-created \
ARK0_PRIVNET_STEP=overview ARK0_PRIVNET_OUT=/tmp/<dir>/overview.json \
  cargo test --features privnet --lib -- --exact app::privnet_e2e::privnet_e2e
```

Without `ARK0_PRIVNET_STEP` that test does nothing, so `cargo test --features privnet` passes without a network.
With it, run the one test alone, as above: the network file is read once per process, and the other tests
expect Ark-0's.

The steps (`src-tauri/src/privnet_e2e.rs`): `overview`, `activity`, `scan`, `address` (scanning first when the
wallet needs it), `plan` and `send` (`from`, `to`, `amount`, `path`: `mldsa44` or `slhdsa128s`), and `held` (a
spend that waits, signed, right before it is recorded and sent, until `held-go` appears in
`ARK0_PRIVNET_SIGNAL`; then it goes as the wallet sends it, and the plan the wallet offers after it is confirmed).
The version 2 steps are `v2_scan` (`wider`, default false, timed), `v2_address` (`e2pq2`, default false,
scanning first when needed), and `v2_e2pq2` (`enabled`, a boolean). The `move` step takes `from`
(`schnorr`, `mldsa44`, `mixed`, `slh1` or `pq2`), `address` for pq2, and optional `confirm`.
The `plan`, `send`, `held` and `timed_send` steps take `v2: true` for a version 2 payment, with
`to`, `amount` (which can be `all`) and optional `only_slh`. The `plan_account` step also accepts
`kind: "slh1"` and can confirm a plan with `confirm: true`.

A step uses only a wallet directory that is new or empty, or that carries the marker `privnet-network` (the
network's challenge) the harness wrote when it made it; any other directory, a release wallet's above all, is
refused before anything in it is opened. The first step on a data directory makes the wallet as the create flow does, from fixed words (with `restore`
in the arguments, restored from them; with `legacy`, from a web-wallet backup code); later steps unlock it.

## The site's limits

The sites run with the limits of the deployed site, except those it reads from its settings for browsers
(`RATE_*`, `FRESH_STATE_*`, raised here). Two that it does not read apply as on Ark-0, and every step here
comes from one visitor, 127.0.0.1: `/api/utxos` takes 20 lookups from a visitor at once and one a second after
that, and the node's UTXO scans 10 at once and two a second for all visitors. On this network a refresh of the
wallet looks up 7 addresses on each site, a plan 7 and its confirmation 13 more, so `checks.py` waits
`PRIVNET_PACE` seconds (25) before each step and between a plan and its confirmation, as a person would; with
no wait, a confirmation right after a plan is refused (`limit`). A recovery scan cannot be paced from outside:
it makes one lookup per index, and stops at the eleventh.

## Building the app itself

```bash
ARK0_PRIVNET_CONFIG=$PRIVNET_DIR/wallet-ab.json \
  cargo tauri dev --features privnet --config src-tauri/tauri.privnet.conf.json
```

The privnet build refuses to start without its file, with Ark-0's challenge in it, or under the release's app
identifier: it keeps its files under `si.ark0.wallet.privnet`, never a release wallet's.

## M5 network and page adapter

On M5, checks.py runs the version 2 checks. To create the network, use the package's bin directory and a web tree
with wallet dependencies already installed. No package name or package-specific patch is assumed.

    export PRIVNET_M5=1 PRIVNET_H5=300 PRIVNET_DEPLOYED_LIMITS=1
    export PRIVNET_BIN=/path/to/m5/bin PRIVNET_SRC=/path/to/source
    export PRIVNET_WEB_TREE=/path/to/web PRIVNET_DIR=/tmp/new-m5-network
    export PRIVNET_WALLET_SRC=/path/to/wallet/src-tauri
    python3 tools/privnet/privnet.py setup
    python3 tools/privnet/checks.py all
    python3 tools/privnet/privnet.py stop

Run the checks in order on a fresh setup with both drills spent. Use `checks.py mN` to run one check on the
network the preceding checks have left. `all` selects the network mode's check list. Answers and the
summary go to `$PRIVNET_DIR/evidence/`.

- `m1` issues c0-pq2 and confirms payments through ML-DSA-44 and SLH-DSA below the standing gate.
- `m2` issues c0-pq2 at H5 + 5 and e4-hybrid3 at H5 + 6, then funds the e4-hybrid3 address.
- `m3` reorganizes below the gate and mines back above it, where the e4-hybrid3 coin is confirmed again.
- `m4` spends the e4-hybrid3 coin through Schnorr with e4-hybrid3 change and nLockTime H5.
- `m5` checks issuance and spending with site A stopped, its node state unavailable, and site C as the second source.
- `m6` moves confirmed coins from the three fixed accounts and an old pq2 address to e4-hybrid3.
- `m7` restores the words, compares coin inventories (recording the restored wallet's completeness for reference), and times recovery and a version 2 payment.
- `m8` pulls standing-0 while a signed payment is held, checks refusal on both nodes, confirms the ML-DSA-44 rebuild, and requires the next version 2 plan to return `coins_changed`.
- `m9` restores and scans a new copy of the wallet, pulls standing-1 during its held payment, and confirms the largest SLH-DSA rebuild, then uses m7's restored wallet to issue a c0-pq2 address and spend its coin through ML-DSA-44.
- `m10` uses m7's restored wallet to enable e2-pq2, scan, issue an address, spend through SLH-DSA, and disable e2-pq2.
- `m11` restores a backup code, issues a version 2 address, and pays and moves from its fixed SLH1 address.

After m8, the checks that spend from the same words use other copies of the wallet because each held refusal stays in its own copy's payment records and the private network cannot prove the rebuild that spent its coins.

For the held payments, both nodes check a separately signed copy of the same transaction before and after the
tripwire. The wallet must report an actual broadcast refusal with the same txid before its rebuild can pass.

`PRIVNET_DEPLOYED_LIMITS=1` is available on M5 and records `deployed_limits: true` in `network.json`.
Every site then uses its defaults, including `RATE_PER_SECOND` 5, `RATE_BURST` 40, `FRESH_STATE_PER_SECOND`
0.2 and `FRESH_STATE_BURST` 20. Start and restart keep the recorded setting. Wallet and harness requests
to each site share the same visitor, 127.0.0.1. The desktop harness polls a site at most once a second for
up to 60 seconds in this mode. With the option omitted the sites use the raised rates.

PRIVNET_H5 is restricted to 180 through 2000, inclusive. PRIVNET_UTIL optionally names the bitcoin-util executable
in M5 mode only; its default is PRIVNET_BIN/bitcoin-util. M4 always uses PRIVNET_BIN/bitcoin-util. The package
supplies bitcoind and bitcoin-cli. The source supplies contrib/signet/miner and test/functional/test_framework.
A different package can be substituted through the environment; repeat setup on a new directory and the smoke
run before using the release candidate.

network.json records m5, mode, h5, v2_first_height (160), binary_sha256, the four named outputs and spend heights,
and each site's prepared tree in sites. It also contains the block-signing private key: do not publish this file.
Record the package name alongside its three recorded executable hashes in the external run evidence. The harness
does not infer an archive name from bin/.

Only n1 and n2 receive -signetstanding=H5@standing-0@standing-1, with exactly one outpoint per group. standing-0 is
the first M3 output; standing-1 is the first lattice output. n3 has neither standing nor lattice rules. Block-key
and post-quantum block-signature options are not used.

Setup spends m3-drill after height 130 and lattice-drill after height 160, unless PRIVNET_LATTICE_DRILL=keep. Both
standing outputs remain unspent. Setup stops at H5 - 10. M5 mining obtains a fresh funds address for each block,
including blocks mined after invalidation; M4 keeps its fixed address. The heights, fixed five-second block-time
steps, and signing/mining mechanism otherwise remain the same.

Both M5 wallet files carry `heights.p2mr_standing` and `v2_first_height` from `network.json`, and exactly the
node's two standing outpoints in `standing_tripwires` (`standing-0` under `ec`, `standing-1` under `mldsa`).
A recovery scan misses a version 2 address handed out below `v2_first_height`. Setup ends at H5 - 10,
above that height, so no wallet in the checks runs below it. A network made another way must also keep
all wallet runs at or above that height.

    python3 tools/privnet/privnet.py tripwire standing-0

This M5-only command spends a named output to funds, mines one block, waits for every node to share that tip, and
prints JSON containing txid and height. It refuses unknown or already spent outputs. The node's UTXO view is
authoritative after a reorganisation. Recorded harness spends are refreshed after mining and invalidation,
including their new confirmation heights. The names are standing-0, standing-1, m3-drill, and lattice-drill. The
old drill command retains its M4 behavior.

### RPC gate

Site A reads n1 through 127.0.0.1:18941. Sites B and C read their nodes directly. The separate control listener is
127.0.0.1:18942. Both listeners are threaded and loopback-only. The gate forwards RPC request and response bytes,
including authorization, and logs only a timestamp and method. It allows up to 30 seconds for the upstream
exchange, including scanblocks.

    python3 tools/privnet/privnet.py gate delay-next-broadcast
    python3 tools/privnet/privnet.py gate lose-next-broadcast
    python3 tools/privnet/privnet.py gate fail-state
    python3 tools/privnet/privnet.py gate unfail-state
    python3 tools/privnet/privnet.py gate status

Delay forwards the next sendrawtransaction immediately and holds its answer until 15 seconds after receipt:
RPC_TIMEOUT (10 seconds in the web server) plus five. Loss holds without forwarding and then closes. Each consumes
exactly one broadcast. State failure returns HTTP 500 with a JSON-RPC error for getblockchaininfo until cleared.
Commands on the RPC path remain ordinary forwarded requests. start and stop manage the gate together with the
sites.

### Preparing and restarting a site

    python3 tools/privnet/privnet.py site-stop A
    python3 tools/privnet/privnet.py site-start A

These commands act on just the chosen site (A, B or C) in either mode. `site-start` waits for the site to
answer before returning.

    python3 tools/privnet/privnet.py web-prepare TREE OUT
    python3 tools/privnet/privnet.py site-restart A OUT

TREE must support node build.mjs --test-network FILE --outdir DIR and have npm ci already done in wallet/. OUT must
be new or empty and outside TREE. The command builds in a temporary directory, verifies the printed challenge
SHA-256 and heights, copies TREE without wallet/node_modules, then replaces only static bundles emitted by that
build, by name. Build output is printed. A failed preparation leaves .privnet-incomplete; discard that output or
use a new empty output directory before trying again.

Successful outputs contain .privnet-prepared.json with the network settings and bundle hashes. Restart validates
those hashes before stopping the old server. It keeps the same origin, resets the server's per-visitor broadcast
limit, and records the tree for subsequent start commands. Omitting OUT restarts the currently recorded tree. A
fallback tree without the test-network build cannot be prepared or served through the M5 adapter.

### Adapter and verification

Set CHAIN_ADAPTER to the absolute path of tools/privnet/web-adapter.mjs in the web page run. open({tree}) attaches
to the already running network in PRIVNET_DIR and accepts a prepared tree for this network only. It returns site
A's origin, the recorded heights, and `deployedLimits` from `network.json` (false when absent).
The adapter reports that setting and keeps polling every 100 ms for up to 30 seconds, so a page run with
deployed limits can ask site A more often than a visitor may, while the desktop checks run outside the adapter.

The module implements tip, pay, payInBlocks, mine, setTip, spendTripwire, delayNextBroadcast, loseNextBroadcast,
failState, unfailState, restartServer, and close. pay accepts bigint satoshis. payInBlocks returns txids and a
numeric tip height. Chain-changing methods wait for site A's cached state to match both the new height and hash.
setTip invalidates height + 1 on every node when moving down and mines exactly the difference when moving up; it
never reconsiders the invalidated branch. restoreTripwire is absent. close leaves the network running.
Reorganizing below a tripwire spend restores its confirmed output, but the spend can return to the mempool and
be mined again when the chain grows.
PRIVNET_PYTHON optionally selects the Python executable (default python3). The optional run and request hooks are
for fake-only tests.

The tests require only Python's standard library and Node 22, with no node, miner, build, website, or external
network:

    python3 -B -m unittest discover -s tools/privnet -p 'test_*.py'
    node --test tools/privnet/test_web_adapter.mjs

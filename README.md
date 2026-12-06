# ark0-wallet

A wallet for the Ark-0 test network, for Windows, macOS, Linux and Android.

Ark-0 is a test network for trying things out. It may be reset at any time.

## What it does

- **New addresses (derivation 2)** come from a second key derivation, and the wallet receives at them. They are
  P2MR outputs (witness version 2) as Ark-0 defines them, and every new address has keys of its own. "Receive"
  shows the current receiving address, and "New address" hands out the next one. Each address is handed out once;
  at most 20 are handed out and unpaid at a time. There are three kinds:
  - c0-pq2 has two post-quantum leaves, ML-DSA-44 and SLH-DSA, and spends through the ML-DSA-44 leaf;
  - e4-hybrid3 has a Schnorr leaf and the same two post-quantum leaves, with tripwires. It spends through the
    first leaf the tripwire state allows, in the order Schnorr, ML-DSA-44, SLH-DSA, and through SLH-DSA alone
    while that state is unknown or only one of the two servers answers;
  - e2-pq2, available once turned on in Settings, has two post-quantum leaves at leaf version 0xe2: an ML-DSA-44
    leaf behind the lattice tripwire, and an SLH-DSA leaf. It spends through SLH-DSA.

  The option "Only through SLH-DSA" spends every coin of a payment through its SLH-DSA leaf, so only SLH-DSA public
  keys appear on the chain; the payment is much larger, and signing takes longer.
- **Which kind a new address is.** The network's M5 rules (leaf version 0xe4 and the standing tripwires) start at
  block 73,000. Before block 73,006 a new address is c0-pq2. From block 73,006 it is e4-hybrid3, once the state of
  the e4-hybrid3 tripwires has been read at that height or above; the next "New address" then gives the new kind.
  While only one server answers, or a node does not run those rules, or that state cannot be read, new addresses
  stay c0-pq2 and the page says why. Addresses handed out before keep their coins and stay spendable. Change goes
  to a new change address of the current kind. A transaction that creates an e4-hybrid3 output (change included)
  sets its lock time to a height of at least 73,000. An e4-hybrid3 or e2-pq2 coin shows as "Protected" when
  confirmed in a block where its rules run, "Pending" until it is in a block, and "Unprotected" when confirmed
  before its rules ran. The Overview shows from which block the e4-hybrid3 tripwires take effect, and whether each
  leaf is on.
- **Address scan.** Before it hands out a new address, a restored wallet checks its new addresses by their history
  on the site, so that it does not hand out one that another copy of the wallet already handed out. A wallet made
  by an earlier version does the same the first time it is unlocked. The scan follows each kind's receiving and
  change chains until 20 addresses in a row were never paid; e2-pq2 is checked only while its setting is on, and
  turning that setting on runs a scan first. "Scan more addresses" looks at least 100 addresses further on each
  chain. A scan can take several minutes. A restored 24-word wallet also checks its old pq2 addresses.

  Addresses the wallet holds in reserve are checked from six blocks below their last check; Ark-0 has one block
  producer, so a reorganisation deeper than six blocks is not watched for. Two copies of one wallet in use at the
  same time, on two devices or in this app and the web wallet, may each hand out the same address to different
  payers, which ties the payments to it together; each copy still sees every payment to the addresses it handed
  out or holds in reserve, and a further scan finds the rest.
- **Old addresses (derivation 1)**, the addresses below, are listed on the Overview. Their coins still count, and
  can be sent, or moved to a new address.
  - the ML-DSA-44 address spends with an ML-DSA-44 signature (FIPS 204; 2,420 bytes);
  - the Schnorr address spends with a BIP-340 signature (64 bytes);
  - the mixed address, once the network's M3 rules are active, has a Schnorr leaf and an ML-DSA-44 leaf.
    After the network's drill tripwire is pulled, only the ML-DSA-44 leaf can spend.
  - the pq2 addresses that earlier versions handed out to a 24-word wallet, once the network ran its M4 rules
    (leaf version 0xe2, from block 55,000) and six blocks more, have an ML-DSA-44 leaf beside an SLH-DSA-SHA2-128s
    leaf (FIPS 205; 7,856 bytes), with fresh keys for every address. Payments go through the SLH-DSA leaf unless
    the ML-DSA-44 leaf is chosen, and that is offered only while the node reports ML-DSA-44 checks in these leaves
    on. If the node starts reporting them off before such a payment is broadcast, or refuses it, or drops it, the
    wallet rebuilds it through the SLH-DSA leaf for review; a rebuild always spends the first coin of the payment
    it replaces, and is made only while that coin is free. Through SLH-DSA a payment takes only the coins it
    needs; through ML-DSA-44 it takes every coin of the address. Change from these payments goes to a new change
    address of the current kind.
  - the web wallet's SLH1 address, in a wallet restored from its backup code, spends only with an
    SLH-DSA-SHA2-128s signature.
- **"Move to a new address"** moves one old address at a time, so that the old addresses are not linked to each
  other on the chain. Everything that address's usable coins can pay, less the fee, goes in one output to the
  wallet's own next change address of the current kind. A pq2 address moves only through SLH-DSA. A prompt on the
  Overview offers the move, and a move is confirmed in the system dialog like a payment. When some coins do not fit
  in one move, the page says how many, and another move takes them.
- **Keys stay on the device.** They come from 24 recovery words or from a backup code of the Ark-0 web wallet, and
  the wallet file is encrypted with a password (Argon2id, AES-256-GCM). Signing happens in the Rust core, not in
  the web view. A wallet restored from a backup code has the web wallet's Schnorr, ML-DSA-44, mixed and SLH1
  addresses with their coins, and its address scan finds the web wallet's new addresses. It receives, takes
  change, pays and moves at derivation 2 as a 24-word wallet does. The Overview of such a wallet says that a
  wallet first made in the web wallet by signing in with an EVM wallet has no post-quantum protection, and
  suggests a new wallet.
- **Two confirmations for every payment.** A payment is reviewed in the window, then confirmed in a dialog of
  the operating system, which the page cannot answer. Removing a wallet without its password asks the same way.
- **No payment is made twice without warning.** Every payment is recorded before it is sent. If a payment's
  outcome is unclear, sending again from the same address, or from the new addresses, spends one of its coins,
  so at most one of the two can confirm. The review warns when an earlier payment may have gone out after all,
  or when coins are being spent by a payment this device has no record of.
- **A drill page** shows the state of the network's tripwire and lets you check a transfer from the mixed
  address against the node without broadcasting it.

The interface is in Simplified Chinese, Traditional Chinese, English, Japanese, Korean, Russian and Spanish.

## Where its view of the chain comes from

The wallet asks two independently hosted copies of the same API, on different machines with different nodes:
`https://wallet.ark0.si` and `https://wallet2.ark0.si`.

- Spendable coins are those both list; coins being spent are those either lists. A payment is sent to both.
  When only one answers, or the two disagree, the review and the system dialog say so.
- A payment counts as settled only when six confirmations are proven by the network's block
  signatures. From height 20000 every Ark-0 block carries an ML-DSA-44 signature. The wallet pins two
  keys and accepts a block signed with either: the key in use from height 20000 (SHA-256 of the key:
  `eee8548f51f25492de3ae430b7ce7ec549edfaa663b8f577f026ce0498fdd6ad`) and the key the network's
  planned change of block keys moves to (SHA-256 of the key: `149064210fb9a5d18886d49c9924b05a1c00bd4dba9d773aa8539d00c683e6e9`). The wallet checks the
  headers, the merkle branches and the signatures itself.
- The deployment heights of the network's rules are pinned too. An API that reports others is not describing
  Ark-0, and the wallet does not use it.

What the wallet cannot check by itself: whether both APIs hide the same coin or transaction, or hold a
transaction back. Both are run by the network's operators.

## Releases

Desktop builds are not code-signed. Android release APKs are signed with the certificate whose SHA-256 is
`d849cf62533956e0e682ac0047a55eca9c8f5e8d885320ff78f87829842f644f`; compare it with
`apksigner verify --print-certs` before installing.

## Building

Requirements: Rust (the version in `rust-toolchain.toml`), Node 24 and npm; for Linux the WebKitGTK 4.1
development packages; for Android the SDK and NDK.

```sh
npm ci
npm run build:ui
(cd src-tauri && cargo test --locked)
npx tauri build                                   # desktop
npx tauri android build --apk --target aarch64    # Android
```

`scripts/check-vendor.sh` downloads the mldsa-native release that `src-tauri/csrc/mldsa-native` vendors,
checks its SHA-256 and compares every vendored file with it, and does the same for slhdsa-c at the commit
`src-tauri/csrc/slhdsa-c` vendors. `node scripts/e2e.mjs` runs the end-to-end test
against a running build (see the comment at its top).

## Layout

- `src-tauri/`: the Rust core: keys and signing (ML-DSA-44 from the vendored mldsa-native v2.0.0,
  SLH-DSA-SHA2-128s from the vendored slhdsa-c at a0fc1ff2, BIP-340 from libsecp256k1), the encrypted wallet file, payment records, the two API clients, and the proof checks.
- `ui/`: the interface (Preact).
- `src-tauri/tests/vectors/derivation-v2.json` and `web-wallet-v2-vectors.json`: vectors of derivation 2, which gives every new address; derivation 1 opens the old addresses.
- `src-tauri/tests/vectors/m5/`: p2mr-ts tree and spend vectors for the three v2 templates.
- `tools/derivation/`: an independent implementation of the key derivation, which produces the test vectors.
- `tools/vectors/`: the pq2 vectors made with p2mr-ts, and its check of spends the core signed
  (`node tools/vectors/run.mjs --pq2 <p2mr-ts checkout>`).
- `tools/privnet/`: makes a private network on one Linux machine and runs the end-to-end checks of the `privnet`
  build against it, through the wallet's command layer.

## License

MIT, see `LICENSE`. Vendored code keeps its own license (`src-tauri/csrc/mldsa-native/LICENSE`,
`src-tauri/csrc/slhdsa-c/LICENSE`).

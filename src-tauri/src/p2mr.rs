//! P2MR (BIP-360) as the Ark-0 test signet runs it, the parts this wallet needs: tagged hashes, the
//! output templates, their leaves and control blocks, addresses, and the destinations it pays.
//!
//! A port of p2mr-ts, the library the Ark-0 web wallet vendors. `tests/vectors/p2mr.json` was made by that
//! code (tools/vectors), and the tests here and in `tx.rs` check every byte against it.
//!
//! The fixed templates are trees of two leaves at depth one:
//! - Schnorr: `<x-only key> OP_CHECKSIG` beside `OP_RETURN`, both leaf version 0xc0;
//! - ML-DSA-44 (M1): the S1 template of OP_CHECKMLDSA44 beside `OP_RETURN`, both 0xc0;
//! - mixed (M3, "S3"): the Schnorr leaf beside the S1 leaf, both 0xe0. Once the network's drill tripwire is
//!   pulled, elliptic-curve checks in 0xe0 leaves fail, and only the ML-DSA-44 leaf can spend.
//! - SLH1 (M4-S, web backup codes): the SLH1 leaf beside OP_RETURN, both 0xc0.
//!
//! And the pq2 template (M4), one output per pair of fresh keys: the S1 leaf beside the SLH1 leaf
//! (`<SLH-DSA-SHA2-128s key> OP_CHECKSLHDSA128S`), both leaf version 0xe2. Once any of the network's lattice
//! tripwires is spent, ML-DSA-44 checks in 0xe2 leaves fail; the SLH-DSA leaf is never disabled. p2mr-ts's
//! pq2 module is the reference, and `tests/vectors/pq2.json` holds its vectors.
//!
//! Derivation version 2 has three templates with fresh keys at each output position. c0-pq2 and
//! e2-pq2 put S1 and SLH1 at depth one, at leaf versions 0xc0 and 0xe2 respectively. e4-hybrid3
//! uses leaf version 0xe4, with Schnorr at depth one and S1 and SLH1 paired at depth two. The app
//! does not use these trees yet.
use crate::keys_v2;
use bech32::{Fe32, Hrp};
use sha2::{Digest, Sha256};

pub const LEAF_VERSION: u8 = 0xc0;
pub const TRIPWIRED_LEAF_VERSION: u8 = 0xe0;
/// The leaf version of the pq2 template: its control blocks start with 0xe3.
pub const LATTICE_TRIPWIRED_LEAF_VERSION: u8 = 0xe2;
/// The leaf version of e4-hybrid3: its control blocks start with 0xe5.
pub const STANDING_LEAF_VERSION: u8 = 0xe4;
/// The sibling of a template leaf: `OP_RETURN`, which can only fail.
pub const FAIL_LEAF: [u8; 1] = [0x6a];
pub const OP_CHECKMLDSA44: u8 = 0xf0;
pub const OP_CHECKSLHDSA128S: u8 = 0xf1;
pub const MLDSA44_PUBLIC_KEY_LEN: usize = 1312;
pub const SLHDSA128S_PUBLIC_KEY_LEN: usize = 32;
/// The signature message's key_version: 0 for BIP-340 signatures, 1 for OP_CHECKMLDSA44, 2 for
/// OP_CHECKSLHDSA128S.
pub const SCHNORR_KEY_VERSION: u8 = 0x00;
pub const MLDSA44_KEY_VERSION: u8 = 0x01;
pub const SLHDSA128S_KEY_VERSION: u8 = 0x02;
/// The context string of every ML-DSA-44 signature OP_CHECKMLDSA44 checks.
pub const MLDSA44_CONTEXT: &[u8] = b"P2MR/MLDSA44/EXP0";
/// An ML-DSA-44 signature goes on the witness stack in these pieces (no element may exceed 520 bytes).
pub const MLDSA44_SIGNATURE_CHUNKS: [usize; 5] = [520, 520, 520, 520, 340];
/// The context string of every SLH-DSA signature OP_CHECKSLHDSA128S checks.
pub const SLHDSA128S_CONTEXT: &[u8] = b"P2MR/SLHDSA128S/EXP0";
/// An SLH-DSA-SHA2-128s signature (7,856 bytes) goes on the witness stack as fifteen pieces of 520 bytes
/// and one of 56.
pub const SLHDSA128S_SIGNATURE_CHUNKS: [usize; 16] = [520, 520, 520, 520, 520, 520, 520, 520, 520, 520, 520, 520, 520, 520, 520, 56];
/// The address prefix of every test network, Ark-0 included.
pub const HRP: &str = "tb";
#[cfg(test)]
const P2MR_WITNESS_VERSION: u8 = 2;

pub fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut h = Sha256::new();
    h.update(tag_hash);
    h.update(tag_hash);
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// Bitcoin's CompactSize length prefix.
pub fn compact_size(n: usize, out: &mut Vec<u8>) {
    let n = n as u64;
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

/// TapLeaf(leaf version || compact_size(len) || script), as BIP-341 defines it.
pub fn leaf_hash(script: &[u8], leaf_version: u8) -> [u8; 32] {
    debug_assert_eq!(leaf_version & 1, 0, "a leaf version is even");
    let mut data = Vec::with_capacity(script.len() + 4);
    data.push(leaf_version);
    compact_size(script.len(), &mut data);
    data.extend_from_slice(script);
    tagged_hash("TapLeaf", &[&data])
}

/// TapBranch of the two child hashes in lexicographic order.
pub fn branch_hash(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    if a <= b {
        tagged_hash("TapBranch", &[a, b])
    } else {
        tagged_hash("TapBranch", &[b, a])
    }
}

/// `<x-only key> OP_CHECKSIG`.
pub fn schnorr_leaf_script(xonly: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::with_capacity(34);
    s.push(0x20);
    s.extend_from_slice(xonly);
    s.push(0xac);
    s
}

/// S1: the public key pushed in pieces of 520, 520 and 272 bytes (OP_PUSHDATA2), then OP_CHECKMLDSA44.
pub fn mldsa44_leaf_script(public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN]) -> Vec<u8> {
    let mut s = Vec::with_capacity(3 + 520 + 3 + 520 + 3 + 272 + 1);
    s.extend_from_slice(&[0x4d, 0x08, 0x02]);
    s.extend_from_slice(&public_key[..520]);
    s.extend_from_slice(&[0x4d, 0x08, 0x02]);
    s.extend_from_slice(&public_key[520..1040]);
    s.extend_from_slice(&[0x4d, 0x10, 0x01]);
    s.extend_from_slice(&public_key[1040..]);
    s.push(OP_CHECKMLDSA44);
    s
}

/// SLH1: `<32-byte SLH-DSA-SHA2-128s key> OP_CHECKSLHDSA128S`.
pub fn slhdsa128s_leaf_script(public_key: &[u8; SLHDSA128S_PUBLIC_KEY_LEN]) -> Vec<u8> {
    let mut s = Vec::with_capacity(34);
    s.push(0x20);
    s.extend_from_slice(public_key);
    s.push(OP_CHECKSLHDSA128S);
    s
}

/// A leaf a spend runs, with the control block that proves it is in the tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub script: Vec<u8>,
    pub version: u8,
    pub hash: [u8; 32],
    /// Leaf version | 1, followed by sibling hashes from the leaf toward the root.
    pub control_block: Vec<u8>,
}

fn control_block(version: u8, siblings: &[[u8; 32]]) -> Vec<u8> {
    let mut block = Vec::with_capacity(1 + 32 * siblings.len());
    block.push(version | 1);
    for sibling in siblings {
        block.extend_from_slice(sibling);
    }
    block
}

/// The root of two leaves at depth one, and each leaf with its control block.
fn pair(a: Vec<u8>, b: Vec<u8>, version: u8) -> ([u8; 32], Leaf, Leaf) {
    let (ha, hb) = (leaf_hash(&a, version), leaf_hash(&b, version));
    let root = branch_hash(&ha, &hb);
    let la = Leaf { control_block: control_block(version, &[hb]), script: a, version, hash: ha };
    let lb = Leaf { control_block: control_block(version, &[ha]), script: b, version, hash: hb };
    (root, la, lb)
}

/// `OP_2 <32-byte merkle root>`.
pub fn script_pubkey(root: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::with_capacity(34);
    s.push(0x52);
    s.push(0x20);
    s.extend_from_slice(root);
    s
}

pub fn is_p2mr(script_pubkey: &[u8]) -> bool {
    script_pubkey.len() == 34 && script_pubkey[0] == 0x52 && script_pubkey[1] == 0x20
}

/// The bech32m address of a merkle root starts with `tb1z`.
pub fn address(root: &[u8; 32]) -> String {
    let hrp = Hrp::parse(HRP).expect("a valid prefix");
    bech32::segwit::encode(hrp, Fe32::Z, root).expect("a 32-byte witness v2 program encodes")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Schnorr,
    Mldsa44,
    Mixed,
    Slh1,
    /// The pq2 template: one output per index, never the same keys twice.
    Pq2,
}

/// Which leaf, and so which signature, a spend uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Path {
    Schnorr,
    Mldsa44,
    Slhdsa128s,
}

/// The public tree of a version 1 output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pub kind: Kind,
    #[cfg_attr(not(test), allow(dead_code))]
    pub root: [u8; 32],
    pub script_pubkey: Vec<u8>,
    pub address: String,
    /// The Schnorr leaf: the spending leaf of the Schnorr template, and the 0xe0 Schnorr leaf of the mixed one.
    pub schnorr_leaf: Option<Leaf>,
    /// The S1 leaf: the spending leaf of the ML-DSA-44 template, the 0xe0 S1 leaf of the mixed one and the
    /// 0xe2 S1 leaf of pq2.
    pub mldsa44_leaf: Option<Leaf>,
    /// The spending leaf of SLH1, or the 0xe2 SLH1 leaf of pq2.
    pub slhdsa128s_leaf: Option<Leaf>,
}

impl Template {
    fn new(kind: Kind, root: [u8; 32], schnorr_leaf: Option<Leaf>, mldsa44_leaf: Option<Leaf>) -> Self {
        Template { kind, script_pubkey: script_pubkey(&root), address: address(&root), root, schnorr_leaf, mldsa44_leaf, slhdsa128s_leaf: None }
    }

    pub fn schnorr(xonly: &[u8; 32]) -> Self {
        let (root, leaf, _) = pair(schnorr_leaf_script(xonly), FAIL_LEAF.to_vec(), LEAF_VERSION);
        Template::new(Kind::Schnorr, root, Some(leaf), None)
    }

    pub fn mldsa44(public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN]) -> Self {
        let (root, leaf, _) = pair(mldsa44_leaf_script(public_key), FAIL_LEAF.to_vec(), LEAF_VERSION);
        Template::new(Kind::Mldsa44, root, None, Some(leaf))
    }

    pub fn mixed(xonly: &[u8; 32], public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN]) -> Self {
        let (root, schnorr, mldsa44) =
            pair(schnorr_leaf_script(xonly), mldsa44_leaf_script(public_key), TRIPWIRED_LEAF_VERSION);
        Template::new(Kind::Mixed, root, Some(schnorr), Some(mldsa44))
    }

    pub fn slh1(public_key: &[u8; SLHDSA128S_PUBLIC_KEY_LEN]) -> Self {
        let (root, leaf, _) = pair(slhdsa128s_leaf_script(public_key), FAIL_LEAF.to_vec(), LEAF_VERSION);
        Template { slhdsa128s_leaf: Some(leaf), ..Template::new(Kind::Slh1, root, None, None) }
    }

    /// pq2: the S1 leaf beside the SLH1 leaf, both 0xe2, at depth one; control blocks `e3 <sibling hash>`.
    pub fn pq2(mldsa44_key: &[u8; MLDSA44_PUBLIC_KEY_LEN], slhdsa128s_key: &[u8; SLHDSA128S_PUBLIC_KEY_LEN]) -> Self {
        let (root, mldsa44, slhdsa128s) =
            pair(mldsa44_leaf_script(mldsa44_key), slhdsa128s_leaf_script(slhdsa128s_key), LATTICE_TRIPWIRED_LEAF_VERSION);
        Template { slhdsa128s_leaf: Some(slhdsa128s), ..Template::new(Kind::Pq2, root, None, Some(mldsa44)) }
    }

    /// The leaf a spend along `path` runs, if this template has one.
    pub fn leaf(&self, path: Path) -> Option<&Leaf> {
        match path {
            Path::Schnorr => self.schnorr_leaf.as_ref(),
            Path::Mldsa44 => self.mldsa44_leaf.as_ref(),
            Path::Slhdsa128s => self.slhdsa128s_leaf.as_ref(),
        }
    }
}

/// The public tree of an output at derivation version 2.
#[derive(Clone, Debug)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct V2Tree {
    pub template: keys_v2::Template,
    pub root: [u8; 32],
    pub script_pubkey: Vec<u8>,
    pub address: String,
    pub schnorr_leaf: Option<Leaf>,
    pub mldsa44_leaf: Leaf,
    pub slhdsa128s_leaf: Leaf,
}

#[cfg_attr(not(test), allow(dead_code))]
impl V2Tree {
    fn new(template: keys_v2::Template, root: [u8; 32], schnorr_leaf: Option<Leaf>, mldsa44_leaf: Leaf, slhdsa128s_leaf: Leaf) -> Self {
        Self { template, root, script_pubkey: script_pubkey(&root), address: address(&root), schnorr_leaf, mldsa44_leaf, slhdsa128s_leaf }
    }

    pub fn c0_pq2(mldsa44_key: &[u8; MLDSA44_PUBLIC_KEY_LEN], slhdsa128s_key: &[u8; SLHDSA128S_PUBLIC_KEY_LEN]) -> Self {
        let (root, ml, slh) = pair(mldsa44_leaf_script(mldsa44_key), slhdsa128s_leaf_script(slhdsa128s_key), LEAF_VERSION);
        Self::new(keys_v2::Template::C0Pq2, root, None, ml, slh)
    }

    pub fn e2_pq2(mldsa44_key: &[u8; MLDSA44_PUBLIC_KEY_LEN], slhdsa128s_key: &[u8; SLHDSA128S_PUBLIC_KEY_LEN]) -> Self {
        let (root, ml, slh) = pair(mldsa44_leaf_script(mldsa44_key), slhdsa128s_leaf_script(slhdsa128s_key), LATTICE_TRIPWIRED_LEAF_VERSION);
        Self::new(keys_v2::Template::E2Pq2, root, None, ml, slh)
    }

    pub fn e4_hybrid3(xonly: &[u8; 32], mldsa44_key: &[u8; MLDSA44_PUBLIC_KEY_LEN], slhdsa128s_key: &[u8; SLHDSA128S_PUBLIC_KEY_LEN]) -> Self {
        let version = STANDING_LEAF_VERSION;
        let a = schnorr_leaf_script(xonly);
        let b = mldsa44_leaf_script(mldsa44_key);
        let c = slhdsa128s_leaf_script(slhdsa128s_key);
        let ha = leaf_hash(&a, version);
        let hb = leaf_hash(&b, version);
        let hc = leaf_hash(&c, version);
        let hbc = branch_hash(&hb, &hc);
        let root = branch_hash(&ha, &hbc);
        let schnorr = Leaf { script: a, version, hash: ha, control_block: control_block(version, &[hbc]) };
        let ml = Leaf { script: b, version, hash: hb, control_block: control_block(version, &[hc, ha]) };
        let slh = Leaf { script: c, version, hash: hc, control_block: control_block(version, &[hb, ha]) };
        Self::new(keys_v2::Template::E4Hybrid3, root, Some(schnorr), ml, slh)
    }

    /// The leaf a spend along `path` runs, if this template has one.
    pub fn leaf(&self, path: Path) -> Option<&Leaf> {
        match path {
            Path::Schnorr => self.schnorr_leaf.as_ref(),
            Path::Mldsa44 => Some(&self.mldsa44_leaf),
            Path::Slhdsa128s => Some(&self.slhdsa128s_leaf),
        }
    }
}

/// A valid address of a kind that has spending rules on Ark-0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    /// Lower case.
    pub address: String,
    pub script_pubkey: Vec<u8>,
    /// The smallest output the node relays to this kind of script.
    pub dust: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationError {
    /// Not a segwit address: a typo, a bad checksum, the wrong checksum for its version, mixed case.
    NotAnAddress,
    /// A valid address of another network.
    OtherNetwork,
    /// A valid address of a version or length without spending rules here: anyone could spend it.
    Unsupported,
}

/// The web wallet's rule (dest.ts): version 0 with 20 or 32 bytes, version 1 with 32 (Taproot), version 2
/// with 32 (P2MR). Surrounding white space is ignored; one case throughout, as BIP-173 asks.
pub fn parse_destination(text: &str) -> Result<Destination, DestinationError> {
    let text = text.trim();
    let has_upper = text.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = text.chars().any(|c| c.is_ascii_lowercase());
    if text.is_empty() || (has_upper && has_lower) {
        return Err(DestinationError::NotAnAddress);
    }
    let lower = text.to_ascii_lowercase();
    let (hrp, version, program) = bech32::segwit::decode(&lower).map_err(|_| DestinationError::NotAnAddress)?;
    if hrp.as_str() != HRP {
        return Err(DestinationError::OtherNetwork);
    }
    let v = version.to_u8();
    let supported = matches!((v, program.len()), (0, 20) | (0, 32) | (1, 32) | (2, 32));
    if !supported {
        return Err(DestinationError::Unsupported);
    }
    let mut script_pubkey = Vec::with_capacity(program.len() + 2);
    script_pubkey.push(if v == 0 { 0 } else { 0x50 + v });
    script_pubkey.push(program.len() as u8);
    script_pubkey.extend_from_slice(&program);
    let dust = if v == 0 && program.len() == 20 { 294 } else { 330 };
    Ok(Destination { address: lower, script_pubkey, dust })
}

/// The merkle root of a P2MR address of this network, or None.
#[cfg(test)]
pub fn decode_p2mr_address(address: &str) -> Option<[u8; 32]> {
    let d = parse_destination(address).ok()?;
    if d.script_pubkey.len() == 34 && d.script_pubkey[0] == 0x50 + P2MR_WITNESS_VERSION {
        d.script_pubkey[2..].try_into().ok()
    } else {
        None
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::Value;

    pub(crate) const WEB_SLH: &str = include_str!("../tests/vectors/web-wallet-slh-vectors.json");

    pub(crate) fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/vectors/p2mr.json")).expect("vectors parse")
    }

    pub(crate) fn h(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("a hex string")).expect("valid hex")
    }

    fn sha(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }

    fn check_leaf(leaf: &Leaf, v: &Value) {
        assert_eq!(leaf.script.len() as u64, v["leaf_script_len"].as_u64().unwrap());
        assert_eq!(sha(&leaf.script), v["leaf_script_sha256"].as_str().unwrap());
        assert_eq!(hex::encode(leaf.hash), v["leaf_hash"].as_str().unwrap());
        assert_eq!(hex::encode(&leaf.control_block), v["control_block"].as_str().unwrap());
    }

    #[test]
    fn slh1_trees_match_the_web_wallet() {
        let web: Value = serde_json::from_str(WEB_SLH).unwrap();
        for wallet in web["wallets"].as_array().unwrap() {
            let public_key = h(&wallet["public_key"]).try_into().unwrap();
            let tree = Template::slh1(&public_key);
            let leaf = tree.leaf(Path::Slhdsa128s).unwrap();
            assert_eq!(serde_json::to_value(tree.kind).unwrap(), "slh1");
            assert!(tree.leaf(Path::Schnorr).is_none());
            assert!(tree.leaf(Path::Mldsa44).is_none());
            assert_eq!(leaf.version, 0xc0);
            assert_eq!(leaf.script, h(&wallet["leaf_script"]));
            assert_eq!(leaf.hash.as_slice(), h(&wallet["leaf_hash"]));
            assert_eq!(leaf_hash(&FAIL_LEAF, leaf.version).as_slice(), h(&wallet["fail_leaf_hash"]));
            assert_eq!(tree.root.as_slice(), h(&wallet["merkle_root"]));
            assert_eq!(tree.script_pubkey, h(&wallet["script_pubkey"]));
            assert_eq!(leaf.control_block, h(&wallet["control_block"]));
            assert_eq!(leaf.control_block.len(), 33);
            assert_eq!(tree.address, wallet["address"].as_str().unwrap());
        }
    }

    #[test]
    fn m5_trees_and_spends_match_the_reference() {
        use crate::keys_v2::Template as V2Template;
        use crate::tx::{mldsa44_witness, schnorr_witness, script_path_sighash, slhdsa128s_witness, Transaction, TxOut};
        use crate::{mldsa, slhdsa};
        use sha2::Sha512;

        // Byte-for-byte copies of vectors/m5 from p2mr-ts at commit 8434bb7.
        let cases = [
            (V2Template::C0Pq2, include_str!("../tests/vectors/m5/p2mr_m5_c0_pq2.json"),
                "16dc6d20795f7ae6f6327523cb4f5e9bba92b6f1c582e0bcb63fd6e1c1c97050"),
            (V2Template::E2Pq2, include_str!("../tests/vectors/m5/p2mr_m5_e2_pq2.json"),
                "fe047c2ed4172cfaa612e2d751ef2069e5d2382e17230edd6fa686e228de7d3a"),
            (V2Template::E4Hybrid3, include_str!("../tests/vectors/m5/p2mr_m5_hybrid3.json"),
                "87ce1a6a67be336eb704e779aa5ff3f97875d783c04298fba99648d5e80228e2"),
        ];

        for (template, json, digest) in cases {
            assert_eq!(sha(json.as_bytes()), digest, "{}", template.name());
            let vector: Value = serde_json::from_str(json).unwrap();
            let keys = &vector["keys"];
            let label = |algorithm: &str| keys[algorithm]["label"].as_str().unwrap().as_bytes();
            let ml = mldsa::keypair_from_seed(&Sha256::digest(label("mldsa44")).into()).unwrap();
            let slh_seed = Sha512::digest(label("slhdsa128s"));
            let slh = slhdsa::keypair_from_seed(slh_seed[..48].try_into().unwrap()).unwrap();
            assert_eq!(keys["mldsa44"]["seed"], "SHA256(label)");
            assert_eq!(keys["slhdsa128s"]["seed"], "SHA512(label)[0..48]");
            assert_eq!(sha(&ml.public[..]), keys["mldsa44"]["publicKeySha256"].as_str().unwrap());
            assert_eq!(slh.public.as_slice(), h(&keys["slhdsa128s"]["publicKey"]).as_slice());

            let hybrid = template == V2Template::E4Hybrid3;
            let ec = hybrid.then(|| {
                assert_eq!(keys["schnorr"]["secret"], "SHA256(label)");
                let pair = secp256k1::Keypair::from_secret_bytes(Sha256::digest(label("schnorr")).into()).unwrap();
                assert_eq!(pair.x_only_public_key().0.to_string(), keys["schnorr"]["xonlyPublicKey"].as_str().unwrap());
                pair
            });
            let tree = match template {
                V2Template::C0Pq2 => V2Tree::c0_pq2(&ml.public, &slh.public),
                V2Template::E2Pq2 => V2Tree::e2_pq2(&ml.public, &slh.public),
                V2Template::E4Hybrid3 => {
                    let xonly = ec.as_ref().unwrap().x_only_public_key().0.to_byte_array();
                    V2Tree::e4_hybrid3(&xonly, &ml.public, &slh.public)
                }
            };
            assert_eq!(tree.template, template);
            let expected = &vector["tree"];
            assert_eq!(hex::encode(tree.root), expected["merkleRoot"].as_str().unwrap());
            assert_eq!(tree.script_pubkey, h(&expected["scriptPubKey"]));
            assert_eq!(tree.address, expected["signetAddress"].as_str().unwrap());
            let regtest = bech32::segwit::encode(Hrp::parse("bcrt").unwrap(), Fe32::Z, &tree.root).unwrap();
            assert_eq!(regtest, expected["regtestAddress"].as_str().unwrap());

            let two_paths = [Path::Mldsa44, Path::Slhdsa128s];
            let three_paths = [Path::Schnorr, Path::Mldsa44, Path::Slhdsa128s];
            let paths: &[Path] = if hybrid { &three_paths } else { &two_paths };
            if hybrid {
                let branch = branch_hash(&tree.mldsa44_leaf.hash, &tree.slhdsa128s_leaf.hash);
                assert_eq!(hex::encode(branch), expected["branchBC"].as_str().unwrap());
                assert_eq!(&tree.leaf(Path::Schnorr).unwrap().control_block[1..], &branch[..]);
            } else {
                assert!(expected.get("branchBC").is_none());
                assert!(tree.leaf(Path::Schnorr).is_none());
            }
            if template == V2Template::E2Pq2 {
                let legacy = Template::pq2(&ml.public, &slh.public);
                assert_eq!(tree.root, legacy.root);
                assert_eq!(tree.script_pubkey, legacy.script_pubkey);
                assert_eq!(tree.address, legacy.address);
                for path in three_paths {
                    assert_eq!(tree.leaf(path), legacy.leaf(path));
                }
            }

            let leaves = expected["leaves"].as_array().unwrap();
            assert_eq!(leaves.len(), paths.len());
            let spend = &vector["spend"];
            let signed_hex = spend["tx"].as_str().unwrap();
            let signed = Transaction::decode_segwit_hex(signed_hex).unwrap();
            assert_eq!(hex::encode(signed.encode(true)), signed_hex);
            assert!(Transaction::decode_segwit_hex(&format!("{signed_hex}00")).is_none());
            assert!(Transaction::decode_segwit_hex(&signed_hex[..signed_hex.len() - 2]).is_none());
            let mut unsigned = signed.clone();
            for input in &mut unsigned.inputs {
                input.witness.clear();
            }
            let mut rebuilt = unsigned.clone();
            let spent: Vec<_> = spend["spentOutputs"].as_array().unwrap().iter().map(|output| {
                let script_pubkey = h(&output["scriptPubKey"]);
                assert_eq!(script_pubkey, tree.script_pubkey);
                TxOut { sats: output["amount"].as_u64().unwrap(), script_pubkey }
            }).collect();
            let inputs = spend["inputs"].as_array().unwrap();
            assert_eq!(inputs.len(), paths.len());
            assert_eq!(signed.inputs.len(), paths.len());
            assert_eq!(spent.len(), paths.len());

            for (i, &path) in paths.iter().enumerate() {
                let leaf = tree.leaf(path).unwrap();
                let (script_template, spend_path, key_version, witness_size) = match path {
                    Path::Schnorr => ("schnorr", "schnorr", SCHNORR_KEY_VERSION, 135),
                    Path::Mldsa44 => ("S1", "s1", MLDSA44_KEY_VERSION, if hybrid { 3_827 } else { 3_795 }),
                    Path::Slhdsa128s => ("SLH1", "slh1", SLHDSA128S_KEY_VERSION, if hybrid { 8_004 } else { 7_972 }),
                };
                let name = ["A", "B", "C"][i];
                let depth = if hybrid && path != Path::Schnorr { 2 } else { 1 };
                let v = &leaves[i];
                assert_eq!(v["name"], name);
                assert_eq!(v["template"], script_template);
                assert_eq!(v["depth"].as_u64().unwrap(), depth as u64);
                assert_eq!(leaf.control_block.len(), 1 + 32 * depth);
                assert_eq!(u64::from(leaf.version), expected["leafVersion"].as_u64().unwrap());
                assert_eq!(hex::encode(&leaf.control_block[..1]), expected["controlByte"].as_str().unwrap());
                assert_eq!(leaf.script, h(&v["script"]));
                assert_eq!(leaf.hash.as_slice(), h(&v["leafHash"]).as_slice());
                assert_eq!(leaf.control_block, h(&v["controlBlock"]));

                let input = &inputs[i];
                assert_eq!(input["inputIndex"].as_u64().unwrap(), i as u64);
                assert_eq!(input["path"], spend_path);
                assert_eq!(input["leaf"], name);
                assert_eq!(input["keyVersion"].as_u64().unwrap(), u64::from(key_version));
                assert_eq!(input["hashType"].as_u64().unwrap(), 0);
                let message = script_path_sighash(&unsigned, i, &spent, &leaf.hash, key_version);
                assert_eq!(message.as_slice(), h(&input["sigHash"]).as_slice());
                let (signature, witness) = match path {
                    Path::Schnorr => {
                        let sig = secp256k1::schnorr::sign_with_aux_rand(&message, ec.as_ref().unwrap(), &[0; 32]).to_byte_array();
                        (sig.to_vec(), schnorr_witness(&sig, leaf))
                    }
                    Path::Mldsa44 => {
                        let sig = mldsa::sign_deterministic(&message, MLDSA44_CONTEXT, &ml.secret).unwrap();
                        (sig.to_vec(), mldsa44_witness(&sig, leaf))
                    }
                    Path::Slhdsa128s => {
                        let sig = slhdsa::sign_known_answer(&message, SLHDSA128S_CONTEXT, &slh.secret).unwrap();
                        (sig.to_vec(), slhdsa128s_witness(&sig[..], leaf))
                    }
                };
                assert_eq!(signature, h(&input["signature"]));
                let expected_witness: Vec<_> = input["witness"].as_array().unwrap().iter().map(h).collect();
                assert_eq!(signed.inputs[i].witness, expected_witness);
                assert_eq!(witness, expected_witness);
                let mut serialized = Vec::new();
                compact_size(witness.len(), &mut serialized);
                for element in &witness {
                    compact_size(element.len(), &mut serialized);
                    serialized.extend_from_slice(element);
                }
                assert_eq!(serialized.len(), witness_size);
                assert_eq!(serialized.len() as u64, input["witnessSize"].as_u64().unwrap());
                rebuilt.inputs[i].witness = witness;
            }
            assert_eq!(hex::encode(rebuilt.encode(true)), signed_hex);
        }
    }

    #[test]
    fn templates_match_the_reference() {
        for k in vectors()["keys"].as_array().unwrap() {
            let xonly: [u8; 32] = h(&k["xonly"]).try_into().unwrap();
            let seed: [u8; 32] = h(&k["seed"]).try_into().unwrap();
            let secret = crate::keys::Secret::Legacy { seed: crate::keys::SecretBytes(zeroize::Zeroizing::new(seed)) };
            let keys = crate::keys::Keys::from_secret(&secret).unwrap();
            assert_eq!(keys.xonly(Kind::Schnorr), xonly);
            assert_eq!(sha(keys.mldsa44_public_key(Kind::Mldsa44)), k["mldsa44_public_key_sha256"].as_str().unwrap());

            let s = Template::schnorr(&xonly);
            assert_eq!(s.address, k["schnorr"]["address"].as_str().unwrap());
            assert_eq!(hex::encode(&s.script_pubkey), k["schnorr"]["script_pubkey"].as_str().unwrap());
            assert_eq!(hex::encode(&s.schnorr_leaf.as_ref().unwrap().script), k["schnorr"]["leaf_script"].as_str().unwrap());
            check_leaf(s.schnorr_leaf.as_ref().unwrap(), &k["schnorr"]);

            let m = Template::mldsa44(keys.mldsa44_public_key(Kind::Mldsa44));
            assert_eq!(keys.template(Kind::Mldsa44).address, m.address);
            assert_eq!(m.address, k["mldsa44"]["address"].as_str().unwrap());
            assert_eq!(hex::encode(&m.script_pubkey), k["mldsa44"]["script_pubkey"].as_str().unwrap());
            check_leaf(m.mldsa44_leaf.as_ref().unwrap(), &k["mldsa44"]);

            let x = Template::mixed(&xonly, keys.mldsa44_public_key(Kind::Mldsa44));
            assert_eq!(keys.template(Kind::Mixed).address, x.address);
            assert_eq!(x.address, k["mixed"]["address"].as_str().unwrap());
            assert_eq!(hex::encode(&x.script_pubkey), k["mixed"]["script_pubkey"].as_str().unwrap());
            check_leaf(x.schnorr_leaf.as_ref().unwrap(), &k["mixed"]["schnorr_leaf"]);
            check_leaf(x.mldsa44_leaf.as_ref().unwrap(), &k["mixed"]["mldsa44_leaf"]);
            assert_eq!(decode_p2mr_address(&x.address), Some(x.root));
        }
    }

    #[test]
    fn destinations_match_the_reference() {
        for d in vectors()["destinations"].as_array().unwrap() {
            let text = d["text"].as_str().unwrap();
            let got = parse_destination(text);
            match d["result"].as_str().unwrap() {
                "ok" => {
                    let got = got.unwrap_or_else(|e| panic!("{text:?}: {e:?}"));
                    assert_eq!(got.address, d["address"].as_str().unwrap());
                    assert_eq!(hex::encode(&got.script_pubkey), d["script_pubkey"].as_str().unwrap());
                    assert_eq!(got.dust, d["dust"].as_u64().unwrap());
                }
                "not_an_address" => assert_eq!(got, Err(DestinationError::NotAnAddress), "{text:?}"),
                "other_network" => assert_eq!(got, Err(DestinationError::OtherNetwork), "{text:?}"),
                "unsupported" => assert_eq!(got, Err(DestinationError::Unsupported), "{text:?}"),
                other => panic!("unknown result {other}"),
            }
        }
    }

    #[test]
    fn refuses_mixed_case_and_unsupported_programs() {
        assert_eq!(parse_destination("tb1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KXPJZSX"), Err(DestinationError::NotAnAddress));
        // BIP-350's version 16 test address, re-encoded for tb: a valid address nobody can be paid at here.
        let v16 = bech32::segwit::encode(Hrp::parse("tb").unwrap(), Fe32::try_from(16u8).unwrap(), &[0x75, 0x1e]).unwrap();
        assert_eq!(parse_destination(&v16), Err(DestinationError::Unsupported));
        let v2_short = bech32::segwit::encode(Hrp::parse("tb").unwrap(), Fe32::Z, &[7u8; 20]).unwrap();
        assert_eq!(parse_destination(&v2_short), Err(DestinationError::Unsupported));
    }
}

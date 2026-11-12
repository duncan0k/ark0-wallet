//! Derivation version 2, reserved for future use: no address or request uses these keys yet.
//! Version 1 stays unchanged and opens every existing address.
//!
//! A 24-word wallet uses its standard 64-byte BIP-39 seed without a passphrase. HKDF-Extract
//! is HMAC-SHA512 keyed with "ark0-wallet key derivation v2" over that seed. HKDF-Expand
//! gives two 32-byte roots, with info("ark0-wallet", "v2", net, "ec root") or "pq root".
//! Each info field has a two-byte big-endian length prefix; each info is 60 bytes. net is
//! SHA-256 of the signet challenge script bytes, including a private network's own challenge.
//! On Ark-0 net is afd1fcbb77d445f14e06eb1a7dff52807c71d7765c311e6181e698734337b38e.
//! A legacy ark0w1 wallet instead uses HMAC-SHA256 keyed with "ark0-wallet v2 ec root" or
//! "ark0-wallet v2 pq root" over its 32-byte seed followed by net.
//!
//! Below either kind of roots, L(a,t,c,i) is ASCII "ark0-wallet v2 " followed by algorithm,
//! space, template, space, decimal chain, slash, decimal index, without leading zeros or a
//! trailing space. Algorithms are schnorr, mldsa44 and slhdsa128s; template names match
//! [a-z0-9-]{3,16}, chain is 0 (receive) or 1 (change), index is 0 through 2147483647.
//! c0-pq2 and e2-pq2 have both PQ keys; e4-hybrid3 also has Schnorr. No keys are shared.
//! s = HMAC-SHA256(L(schnorr,t,c,i), ec_root || 00). The Schnorr secret d is
//! HMAC-SHA256("ark0-wallet v2 schnorr key", s || u8(k)), read big-endian, at the first
//! k in 0..=255 with 1 <= d < secp256k1's order; exhaustion is an error. Its public key
//! is BIP-340 x-only. s belongs only to this output, isolating the rescue witness.
//! xi = HMAC-SHA256(L(mldsa44,t,c,i), pq_root || 00) feeds FIPS 204 KeyGen_internal.
//! B concatenates HMAC-SHA256(L(slhdsa128s,t,c,i), pq_root || 00) and the same with 01.
//! B[0..48] feeds FIPS 205 slh_keygen_internal as SK.seed, SK.prf, PK.seed (16 each).
//! Every secret buffer and HMAC intermediate is wiped on drop; key pairs erase secrets.
//! Key bytes are passed by value to secp256k1's constructor, which has no borrowing form in
//! this version, so the temporary copies left on the stack are not wiped; the library's
//! key pair is erased when SchnorrKey is dropped.
//! Rescue statement 0x01's K is 1..=64 printable ASCII bytes, excluding lengths 28 and
//! 29 (tokens of 64 or 65 bytes are excluded). The constant K is 26 bytes; every possible
//! output label is 30..=55 bytes and also satisfies this rule. This is not BIP-32.

// Version 2 is reserved for future app use; only the self-test uses it today.
#![cfg_attr(not(test), allow(dead_code))]

use crate::keys::Secret;
use crate::{mldsa, slhdsa};
use secp256k1::{Keypair, XOnlyPublicKey};
use zeroize::Zeroizing;

pub const SALT: &[u8] = b"ark0-wallet key derivation v2";
pub const EC_ROOT_LABEL: &[u8] = b"ark0-wallet v2 ec root";
pub const PQ_ROOT_LABEL: &[u8] = b"ark0-wallet v2 pq root";
pub const SCHNORR_KEY_LABEL: &[u8] = b"ark0-wallet v2 schnorr key";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    TemplateName,
    Chain,
    Index,
    Algorithm,
    NoSchnorrKey,
    NoSchnorrLeaf,
    SchnorrSignature,
    StatementKey,
    Phrase,
    Mldsa44,
    Slhdsa128s,
}

pub const fn check_statement_key(key: &[u8]) -> Result<(), Error> {
    if key.is_empty() || key.len() > 64 || key.len() == 28 || key.len() == 29 {
        return Err(Error::StatementKey);
    }
    let mut i = 0;
    while i < key.len() {
        if key[i] < 0x20 || key[i] > 0x7e {
            return Err(Error::StatementKey);
        }
        i += 1;
    }
    Ok(())
}
const _: () = assert!(check_statement_key(SCHNORR_KEY_LABEL).is_ok());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Template { C0Pq2, E2Pq2, E4Hybrid3 }

impl Template {
    pub fn name(self) -> &'static str {
        match self {
            Self::C0Pq2 => "c0-pq2",
            Self::E2Pq2 => "e2-pq2",
            Self::E4Hybrid3 => "e4-hybrid3",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position { template: Template, chain: i64, index: i64 }

impl Position {
    pub fn new(template: Template, chain: i64, index: i64) -> Result<Self, Error> {
        check_position(chain, index)?;
        Ok(Self { template, chain, index })
    }
}

fn check_position(chain: i64, index: i64) -> Result<(), Error> {
    if chain != 0 && chain != 1 { return Err(Error::Chain); }
    if !(0..=0x7fff_ffff).contains(&index) { return Err(Error::Index); }
    Ok(())
}

pub fn key_label(algorithm: &str, template: &str, chain: i64, index: i64) -> Result<String, Error> {
    if !matches!(algorithm, "schnorr" | "mldsa44" | "slhdsa128s") { return Err(Error::Algorithm); }
    if !(3..=16).contains(&template.len()) || !template.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return Err(Error::TemplateName);
    }
    check_position(chain, index)?;
    let label = format!("ark0-wallet v2 {algorithm} {template} {chain}/{index}");
    check_statement_key(label.as_bytes())?;
    Ok(label)
}

fn label(algorithm: &str, p: Position) -> Result<String, Error> {
    key_label(algorithm, p.template.name(), p.chain, p.index)
}

fn sha256_into(parts: &[&[u8]], out: &mut [u8; 32]) {
    use sha2::block_api::Sha256VarCore;
    use sha2::digest::block_api::{Buffer, UpdateCore, VariableOutputCore};
    let mut core = Sha256VarCore::new(32).expect("SHA-256 has a 32-byte output");
    let mut buffer = Buffer::<Sha256VarCore>::default();
    for p in parts { buffer.digest_blocks(p, |blocks| core.update_blocks(blocks)); }
    let out: &mut sha2::digest::Output<Sha256VarCore> = (&mut out[..]).try_into().expect("32 bytes");
    core.finalize_variable_core(&mut buffer, out);
}

/// RFC 2104, including keys longer than one block; sha2's zeroize feature wipes core and buffer.
fn hmac_sha256_into(key: &[u8], parts: &[&[u8]], out: &mut [u8; 32]) {
    let mut block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let mut hashed = Zeroizing::new([0u8; 32]);
        sha256_into(&[key], &mut hashed);
        block[..32].copy_from_slice(&hashed[..]);
    } else { block[..key.len()].copy_from_slice(key); }
    let mut pad = Zeroizing::new([0u8; 64]);
    for (p, k) in pad.iter_mut().zip(block.iter()) { *p = k ^ 0x36; }
    let mut inner = Zeroizing::new([0u8; 32]);
    let mut parts_with_pad: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
    parts_with_pad.push(&pad[..]);
    parts_with_pad.extend_from_slice(parts);
    sha256_into(&parts_with_pad, &mut inner);
    drop(parts_with_pad);
    for (p, k) in pad.iter_mut().zip(block.iter()) { *p = k ^ 0x5c; }
    sha256_into(&[&pad[..], &inner[..]], out);
}

// Same wiping SHA-512 implementation as v1; keep keys.rs byte-for-byte unchanged.
fn sha512_into(parts: &[&[u8]], out: &mut [u8; 64]) {
    use sha2::block_api::Sha512VarCore;
    use sha2::digest::block_api::{Buffer, UpdateCore, VariableOutputCore};
    let mut core = Sha512VarCore::new(64).expect("SHA-512 has a 64-byte output");
    let mut buffer = Buffer::<Sha512VarCore>::default();
    for p in parts {
        buffer.digest_blocks(p, |blocks| core.update_blocks(blocks));
    }
    let out: &mut sha2::digest::Output<Sha512VarCore> = (&mut out[..]).try_into().expect("64 bytes");
    core.finalize_variable_core(&mut buffer, out);
}

/// HMAC-SHA-512 (RFC 2104) of `parts` under `key`, into `out`, computed here over sha2 so that every
/// intermediate is wiped: the key block, both pads (key xor ipad, key xor opad) and the inner hash live in
/// buffers wiped on drop, and both hash states are wiped when they are dropped.
fn hmac_sha512_into(key: &[u8], parts: &[&[u8]], out: &mut [u8; 64]) {
    const BLOCK: usize = 128;
    let mut block = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        let mut hashed = Zeroizing::new([0u8; 64]);
        sha512_into(&[key], &mut hashed);
        block[..64].copy_from_slice(&hashed[..]);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut pad = Zeroizing::new([0u8; BLOCK]);
    for (p, k) in pad.iter_mut().zip(block.iter()) {
        *p = k ^ 0x36;
    }
    let mut inner = Zeroizing::new([0u8; 64]);
    let mut inner_parts: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
    inner_parts.push(&pad[..]);
    inner_parts.extend_from_slice(parts);
    sha512_into(&inner_parts, &mut inner);
    drop(inner_parts);
    for (p, k) in pad.iter_mut().zip(block.iter()) {
        *p = k ^ 0x5c;
    }
    sha512_into(&[&pad[..], &inner[..]], out);
}

fn root_info(net: &[u8; 32], kind: &[u8; 7]) -> Vec<u8> {
    let mut out = Vec::with_capacity(60);
    for field in [b"ark0-wallet".as_slice(), b"v2", net, kind] {
        out.extend_from_slice(&(field.len() as u16).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn expand_root(prk: &[u8; 64], info: &[u8], out: &mut [u8; 32]) {
    let mut block = Zeroizing::new([0u8; 64]);
    hmac_sha512_into(prk, &[info, &[1]], &mut block);
    out.copy_from_slice(&block[..32]);
}

/// Secret roots are deliberately neither printable nor clonable.
pub struct Roots {
    ec_root: Zeroizing<[u8; 32]>,
    pq_root: Zeroizing<[u8; 32]>,
}

impl Roots {
    pub fn from_secret(secret: &Secret, net: &[u8; 32]) -> Result<Self, Error> {
        let mut roots = Self::from_parts(Zeroizing::new([0; 32]), Zeroizing::new([0; 32]));
        match secret {
            Secret::Bip39 { entropy } => {
                let mnemonic = bip39::Mnemonic::from_entropy_in(bip39::Language::English, entropy.0.as_ref()).map_err(|_| Error::Phrase)?;
                let seed = Zeroizing::new(mnemonic.to_seed_normalized(""));
                let mut prk = Zeroizing::new([0u8; 64]);
                hmac_sha512_into(SALT, &[&seed[..]], &mut prk);
                expand_root(&prk, &root_info(net, b"ec root"), &mut roots.ec_root);
                expand_root(&prk, &root_info(net, b"pq root"), &mut roots.pq_root);
            }
            Secret::Legacy { seed } => {
                hmac_sha256_into(EC_ROOT_LABEL, &[&seed.0[..], net], &mut roots.ec_root);
                hmac_sha256_into(PQ_ROOT_LABEL, &[&seed.0[..], net], &mut roots.pq_root);
            }
        }
        Ok(roots)
    }

    pub fn from_parts(ec_root: Zeroizing<[u8; 32]>, pq_root: Zeroizing<[u8; 32]>) -> Self {
        Self { ec_root, pq_root }
    }
}

fn block(root: &[u8; 32], label: &str, counter: u8) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    hmac_sha256_into(label.as_bytes(), &[root, &[counter]], &mut out);
    out
}

/// All secret values, including unsuccessful candidates, stay in wiping buffers.
pub struct SchnorrKey {
    pub s: Zeroizing<[u8; 32]>,
    d: Zeroizing<[u8; 32]>,
    pair: Keypair,
    pub attempt: u8,
}

impl SchnorrKey {
    pub fn xonly(&self) -> XOnlyPublicKey { self.pair.x_only_public_key().0 }

    /// BIP-340 over a 32-byte message, checked before return; auxiliary randomness must
    /// be fresh in use and is fixed only by the tests.
    pub fn sign_schnorr_with(&self, message: &[u8; 32], aux: &[u8; 32]) -> Result<[u8; 64], Error> {
        let signature = secp256k1::schnorr::sign_with_aux_rand(message, &self.pair, aux);
        secp256k1::schnorr::verify(&signature, message, &self.xonly()).map_err(|_| Error::SchnorrSignature)?;
        Ok(signature.to_byte_array())
    }
}
impl Drop for SchnorrKey {
    fn drop(&mut self) { self.pair.non_secure_erase(); }
}

fn schnorr_with(s: Zeroizing<[u8; 32]>, mut mac: impl FnMut(&[u8], &[&[u8]], &mut [u8; 32])) -> Result<SchnorrKey, Error> {
    let mut d = Zeroizing::new([0u8; 32]);
    for attempt in 0..=255u8 {
        mac(SCHNORR_KEY_LABEL, &[&s[..], &[attempt]], &mut d);
        if let Ok(pair) = Keypair::from_secret_bytes(*d) {
            return Ok(SchnorrKey { s, d, pair, attempt });
        }
    }
    Err(Error::NoSchnorrKey)
}

pub fn schnorr(roots: &Roots, p: Position) -> Result<SchnorrKey, Error> {
    if p.template != Template::E4Hybrid3 { return Err(Error::NoSchnorrLeaf); }
    schnorr_with(block(&roots.ec_root, &label("schnorr", p)?, 0), hmac_sha256_into)
}

fn mldsa44_xi(roots: &Roots, p: Position) -> Result<Zeroizing<[u8; 32]>, Error> {
    Ok(block(&roots.pq_root, &label("mldsa44", p)?, 0))
}
pub fn mldsa44(roots: &Roots, p: Position) -> Result<mldsa::KeyPair, Error> {
    let xi = mldsa44_xi(roots, p)?;
    mldsa::keypair_from_seed(&xi).map_err(|_| Error::Mldsa44)
}

fn slhdsa128s_seed48(roots: &Roots, p: Position) -> Result<Zeroizing<[u8; 48]>, Error> {
    let label = label("slhdsa128s", p)?;
    let mut b = Zeroizing::new([0u8; 64]);
    b[..32].copy_from_slice(&block(&roots.pq_root, &label, 0)[..]);
    b[32..].copy_from_slice(&block(&roots.pq_root, &label, 1)[..]);
    let mut seed48 = Zeroizing::new([0u8; 48]);
    seed48.copy_from_slice(&b[..48]);
    Ok(seed48)
}
pub fn slhdsa128s(roots: &Roots, p: Position) -> Result<slhdsa::KeyPair, Error> {
    let seed48 = slhdsa128s_seed48(roots, p)?;
    slhdsa::keypair_from_seed(&seed48).map_err(|_| Error::Slhdsa128s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{SecretBytes, ARK0_CHALLENGE};
    use crate::p2mr::{MLDSA44_CONTEXT, SLHDSA128S_CONTEXT};
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    const WEB: &str = include_str!("../tests/vectors/web-wallet-v2-vectors.json");
    const DESKTOP: &str = include_str!("../tests/vectors/derivation-v2.json");

    // Tokenize the ASCII source without comments or string contents, keeping punctuation so
    // visibility restrictions and multiline declarations can be checked without dependencies.
    fn public_secret_type_declarations(source: &str) -> Vec<String> {
        let bytes = source.as_bytes();
        let mut tokens = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_whitespace() {
                i += 1;
            } else if bytes[i..].starts_with(b"//") {
                while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            } else if bytes[i..].starts_with(b"/*") {
                i += 2;
                let mut depth = 1;
                while i < bytes.len() && depth != 0 {
                    if bytes[i..].starts_with(b"/*") { depth += 1; i += 2; }
                    else if bytes[i..].starts_with(b"*/") { depth -= 1; i += 2; }
                    else { i += 1; }
                }
            } else if bytes[i] == b'"' {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' { i = (i + 2).min(bytes.len()); }
                    else if bytes[i] == b'"' { i += 1; break; }
                    else { i += 1; }
                }
            } else {
                let start = i;
                i += 1;
                if bytes[start].is_ascii_alphanumeric() || bytes[start] == b'_' {
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
                }
                tokens.push(&source[start..i]);
            }
        }
        let mut exposed = Vec::new();
        for (i, token) in tokens.iter().enumerate() {
            if *token != "pub" { continue; }
            let mut start = i + 1;
            if tokens.get(start) == Some(&"(") {
                while start < tokens.len() && tokens[start] != ")" { start += 1; }
                start += 1;
            }
            let Some(&kind) = tokens.get(start) else { continue; };
            let semicolon_item = matches!(kind, "type" | "use" | "static")
                || (kind == "const" && tokens.get(start + 1) != Some(&"fn"));
            let header_item = matches!(kind, "fn" | "async" | "unsafe" | "extern" | "const"
                | "struct" | "enum" | "union" | "trait" | "impl" | "mod");
            let mut depth = 0usize;
            let mut end = start;
            while end < tokens.len() {
                let token = tokens[end];
                if header_item && !semicolon_item && matches!(token, "{" | ";") { break; }
                if depth == 0 && (token == ";" || (!header_item && !semicolon_item && matches!(token, "," | "}" | ")"))) { break; }
                match token {
                    "<" | "(" | "[" | "{" => depth += 1,
                    ">" | ")" | "]" | "}" => depth = depth.saturating_sub(1),
                    _ => (),
                }
                end += 1;
            }
            if tokens[start..end].iter().any(|token| matches!(*token, "Keypair" | "SecretKey")) {
                exposed.push(tokens[i..end].join(" "));
            }
        }
        exposed
    }

    #[test]
    fn public_api_does_not_expose_secret_key_types() {
        let (production, _) = include_str!("keys_v2.rs").split_once("#[cfg(test)]\nmod tests {").expect("test module boundary");
        assert_eq!(public_secret_type_declarations(production), Vec::<String>::new());
        // These source fixtures cover the accessor regression and each other prohibited item.
        for source in [
            "pub fn keypair(&self) -> &Keypair { &self.pair }",
            "pub(crate) fn keypair(\n &self,\n) -> &secp256k1::Keypair\n{ &self.pair }",
            "pub(super) fn secret() -> SecretKey { unreachable!() }",
            "pub pair: Keypair,",
            "pub pair: Result<u8, SecretKey>,",
            "pub type Pair = secp256k1::Keypair;",
            "pub const KEY: SecretKey = value;",
            "pub use secp256k1::{Keypair, SecretKey};",
        ] {
            assert!(!public_secret_type_declarations(source).is_empty(), "{source}");
        }
        assert!(public_secret_type_declarations(
            "pub struct Key { pub s: [u8; 32], pair: Keypair } // pub fn keypair() -> Keypair"
        ).is_empty());
    }

    fn bytes<const N: usize>(v: &Value) -> Zeroizing<[u8; N]> {
        let mut out = Zeroizing::new([0u8; N]);
        hex::decode_to_slice(v.as_str().unwrap(), &mut out[..]).unwrap();
        out
    }
    fn equal_hex(actual: &[u8], expected: &Value) {
        assert_eq!(hex::encode(actual), expected.as_str().unwrap());
    }
    fn fixed_roots(v: &Value) -> Roots {
        Roots::from_parts(bytes(&v["ec_root"]), bytes(&v["pq_root"]))
    }
    fn position(v: &Value) -> Position {
        let template = match v["template"].as_str().unwrap() {
            "c0-pq2" => Template::C0Pq2,
            "e2-pq2" => Template::E2Pq2,
            "e4-hybrid3" => Template::E4Hybrid3,
            _ => panic!("unknown vector template"),
        };
        Position::new(template, v["chain"].as_i64().unwrap(), v["index"].as_i64().unwrap()).unwrap()
    }
    fn check_outputs(roots: &Roots, outputs: &Value, signatures: bool) {
        assert_eq!(outputs.as_array().unwrap().len(), 12);
        let templates = [Template::C0Pq2, Template::E2Pq2, Template::E4Hybrid3];
        let positions = [(0, 0), (0, 1), (1, 0), (1, 2147483647)];
        for (i, v) in outputs.as_array().unwrap().iter().enumerate() {
            let p = position(v);
            assert_eq!(p, Position::new(templates[i / 4], positions[i % 4].0, positions[i % 4].1).unwrap());
            for algorithm in ["schnorr", "mldsa44", "slhdsa128s"] {
                if algorithm == "schnorr" && p.template != Template::E4Hybrid3 {
                    assert!(v.get(algorithm).is_none());
                    assert_eq!(schnorr(roots, p).err(), Some(Error::NoSchnorrLeaf));
                } else {
                    assert_eq!(label(algorithm, p).unwrap(), v[algorithm]["label"].as_str().unwrap());
                }
            }
            let ml = mldsa44(roots, p).unwrap();
            equal_hex(&mldsa44_xi(roots, p).unwrap()[..], &v["mldsa44"]["xi"]);
            equal_hex(&Sha256::digest(&ml.public[..]), &v["mldsa44"]["public_key_sha256"]);
            let slh = slhdsa128s(roots, p).unwrap();
            equal_hex(&slhdsa128s_seed48(roots, p).unwrap()[..], &v["slhdsa128s"]["seed48"]);
            equal_hex(&slh.public, &v["slhdsa128s"]["public_key"]);
            if p.template == Template::E4Hybrid3 {
                let ec = schnorr(roots, p).unwrap();
                equal_hex(&ec.s[..], &v["schnorr"]["s"]);
                equal_hex(&ec.d[..], &v["schnorr"]["secret_key"]);
                equal_hex(&ec.xonly().to_byte_array(), &v["schnorr"]["xonly"]);
                assert_eq!(u64::from(ec.attempt), v["schnorr"]["attempt"].as_u64().unwrap());
                if signatures {
                    let sigs = &v["signatures"];
                    let message = bytes::<32>(&sigs["message"]);
                    let aux = bytes::<32>(&sigs["schnorr_aux"]);
                    equal_hex(&Sha256::digest(b"ark0-wallet v2 test vector aux"), &sigs["schnorr_aux"]);
                    let sig = ec.sign_schnorr_with(&message, &aux).unwrap();
                    equal_hex(&sig, &sigs["schnorr_fixed_aux"]);
                }
            }
            if signatures {
                let sigs = &v["signatures"];
                equal_hex(&Sha256::digest(b"ark0-wallet v2 test vector message"), &sigs["message"]);
                equal_hex(&Sha256::digest(b"ark0-wallet v2 test vector opt_rand")[..16], &sigs["slhdsa128s_opt_rand"]);
                let message = bytes::<32>(&sigs["message"]);
                let sig = mldsa::sign_deterministic(&message[..], MLDSA44_CONTEXT, &ml.secret).unwrap();
                equal_hex(&Sha256::digest(sig), &sigs["mldsa44_deterministic_sha256"]);
                let randomness = bytes::<16>(&sigs["slhdsa128s_opt_rand"]);
                let sig = slhdsa::sign_with_randomness(&message[..], SLHDSA128S_CONTEXT, &slh.secret, &randomness).unwrap();
                equal_hex(&Sha256::digest(&sig[..]), &sigs["slhdsa128s_fixed_randomness_sha256"]);
            }
        }
    }

    #[test]
    fn web_vector_pin_and_keys() {
        // Byte-for-byte copy from the web wallet repository at commit 12d797b.
        assert_eq!(hex::encode(Sha256::digest(WEB.as_bytes())), "d9a11114c7e5e72c35aa7e220e2bfcb3c3eb15eb2d7749541b60f6021ff8e494");
        let web: Value = serde_json::from_str(WEB).unwrap();
        assert_eq!(web["derivation"], 2);
        assert_eq!(web["signet_challenge"], ARK0_CHALLENGE);
        let net = crate::keys::network_id(ARK0_CHALLENGE);
        equal_hex(&net, &web["network_id"]);
        equal_hex(&Sha256::digest(b"regtest"), &web["regtest_network_id"]);
        assert_eq!(web["labels"]["ec_root"], std::str::from_utf8(EC_ROOT_LABEL).unwrap());
        assert_eq!(web["labels"]["pq_root"], std::str::from_utf8(PQ_ROOT_LABEL).unwrap());
        assert_eq!(web["labels"]["schnorr_key"], std::str::from_utf8(SCHNORR_KEY_LABEL).unwrap());
        assert_eq!(web["labels"]["key"], "ark0-wallet v2 <algorithm> <template> <chain>/<index>");
        assert_eq!(web["positions"], json!([[0,0], [0,1], [1,0], [1,2147483647]]));
        assert_eq!(web["template_keys"], json!({"c0-pq2": ["mldsa44", "slhdsa128s"], "e2-pq2": ["mldsa44", "slhdsa128s"], "e4-hybrid3": ["schnorr", "mldsa44", "slhdsa128s"]}));
        assert_eq!(web["common"].as_array().unwrap().len(), 1);
        check_outputs(&fixed_roots(&web["common"][0]), &web["common"][0]["outputs"], true);
        assert_eq!(web["wallets"].as_array().unwrap().len(), 2);
        for w in web["wallets"].as_array().unwrap() {
            let secret = Secret::Legacy { seed: SecretBytes(bytes(&w["seed"])) };
            assert_eq!(secret.recovery_text().as_str(), w["backup_code"].as_str().unwrap());
            let roots = Roots::from_secret(&secret, &net).unwrap();
            equal_hex(&roots.ec_root[..], &w["ec_root"]);
            equal_hex(&roots.pq_root[..], &w["pq_root"]);
            check_outputs(&roots, &w["outputs"], false);
        }
        for earlier in web["labels"]["earlier_hmac_keys"].as_array().unwrap() {
            for constant in [EC_ROOT_LABEL, PQ_ROOT_LABEL, SCHNORR_KEY_LABEL] {
                assert_ne!(earlier.as_str().unwrap().as_bytes(), constant);
            }
            for output in web["common"][0]["outputs"].as_array().unwrap() {
                for algorithm in ["schnorr", "mldsa44", "slhdsa128s"] {
                    if let Some(key) = output.get(algorithm) { assert_ne!(&key["label"], earlier); }
                }
            }
        }
    }

    #[test]
    fn desktop_vectors_and_common_agreement() {
        let desktop: Value = serde_json::from_str(DESKTOP).unwrap();
        let web: Value = serde_json::from_str(WEB).unwrap();
        let v1: Value = serde_json::from_str(include_str!("../tests/vectors/derivation.json")).unwrap();
        assert_eq!(desktop["generator"], "tools/derivation/derive.py");
        assert_eq!(desktop["derivation"], 2);
        assert_eq!(desktop["salt"], std::str::from_utf8(SALT).unwrap());
        assert_eq!(desktop["signet_challenge"], ARK0_CHALLENGE);
        assert_eq!(desktop["network_id"], web["network_id"]);
        for key in ["ec_root", "pq_root", "key", "schnorr_key"] { assert_eq!(desktop["labels"][key], web["labels"][key]); }
        let net = bytes::<32>(&desktop["network_id"]);
        assert_eq!(desktop["wallets"].as_array().unwrap().len(), 4);
        for (i, w) in desktop["wallets"].as_array().unwrap().iter().enumerate() {
            // The v1 vectors anchor all four phrases, entropy values and BIP-39 seeds.
            for field in ["entropy", "phrase", "bip39_seed"] { assert_eq!(w[field], v1["wallets"][i][field]); }
            let secret = Secret::from_phrase(w["phrase"].as_str().unwrap()).unwrap();
            let entropy = match &secret { Secret::Bip39 { entropy } => &entropy.0, _ => panic!("BIP-39 vector") };
            equal_hex(&entropy[..], &w["entropy"]);
            let mnemonic = bip39::Mnemonic::from_entropy_in(bip39::Language::English, &entropy[..]).unwrap();
            let seed = Zeroizing::new(mnemonic.to_seed_normalized(""));
            equal_hex(&seed[..], &w["bip39_seed"]);
            let mut prk = Zeroizing::new([0u8; 64]);
            hmac_sha512_into(SALT, &[&seed[..]], &mut prk);
            equal_hex(&prk[..], &w["prk"]);
            for (kind, field) in [(b"ec root", "ec_root_info"), (b"pq root", "pq_root_info")] {
                let info = root_info(&net, kind);
                assert_eq!(info.len(), 60);
                equal_hex(&info, &w[field]);
            }
            let roots = Roots::from_secret(&secret, &net).unwrap();
            equal_hex(&roots.ec_root[..], &w["ec_root"]);
            equal_hex(&roots.pq_root[..], &w["pq_root"]);
            check_outputs(&roots, &w["outputs"], false);
        }
        let common = &desktop["common"];
        assert_eq!(common["ec_root"], web["common"][0]["ec_root"]);
        assert_eq!(common["pq_root"], web["common"][0]["pq_root"]);
        check_outputs(&fixed_roots(common), &common["outputs"], false);
        for (i, output) in common["outputs"].as_array().unwrap().iter().enumerate() {
            let other = &web["common"][0]["outputs"][i];
            for field in ["template", "chain", "index", "schnorr", "mldsa44", "slhdsa128s"] {
                assert_eq!(output.get(field), other.get(field));
            }
        }
    }

    #[test]
    fn rescue_statement_fields() {
        let web: Value = serde_json::from_str(WEB).unwrap();
        let v = &web["rescue_statement_01"];
        let roots = Roots::from_secret(&Secret::Legacy { seed: SecretBytes(bytes(&v["seed"])) }, &bytes(&web["network_id"])).unwrap();
        let key = schnorr(&roots, position(v)).unwrap();
        assert_eq!(v["x_is"], "s");
        assert_eq!(v["K"], std::str::from_utf8(SCHNORR_KEY_LABEL).unwrap());
        equal_hex(&key.s[..], &v["x"]);
        equal_hex(&key.d[..], &v["y"]);
        assert_eq!(v["suffix"], key.attempt);
        equal_hex(&key.xonly().to_byte_array(), &v["P"]);
        let mut public = Zeroizing::new(vec![SCHNORR_KEY_LABEL.len() as u8]);
        public.extend_from_slice(SCHNORR_KEY_LABEL);
        public.push(key.attempt);
        public.extend_from_slice(&key.d[..]);
        assert_eq!(public.len(), 60);
        equal_hex(&public, &v["pub"]);
        let mut token = Zeroizing::new(vec![3u8, 1]);
        token.extend_from_slice(&public);
        equal_hex(&token, &v["token"]);
        assert_eq!(v["token_length"], token.len());
        assert_eq!(token.len(), 62);
        equal_hex(&crate::p2mr::tagged_hash("P2MR/Rescue/Key", &[&[0], &key.xonly().to_byte_array()]), &v["pk_commitment"]);
    }

    #[test]
    fn invalid_cases_and_statement_key_bounds() {
        let web: Value = serde_json::from_str(WEB).unwrap();
        for case in web["invalid"].as_array().unwrap() {
            let why = case["why"].as_str().unwrap();
            let (actual, expected) = if let Some(k) = case.get("K") {
                (check_statement_key(k.as_str().unwrap().as_bytes()), Error::StatementKey)
            } else {
                let expected = if why.starts_with("index") { Error::Index }
                    else if why.starts_with("chain") { Error::Chain }
                    else if why.starts_with("template") { Error::TemplateName }
                    else { Error::Algorithm };
                (key_label(case["algorithm"].as_str().unwrap(), case["template"].as_str().unwrap(),
                           case["chain"].as_i64().unwrap(), case["index"].as_i64().unwrap()).map(|_| ()), expected)
            };
            assert_eq!(actual, Err(expected), "{why}");
        }
        assert_eq!(Position::new(Template::C0Pq2, 2, 0), Err(Error::Chain));
        assert_eq!(Position::new(Template::C0Pq2, 0, 2147483648), Err(Error::Index));
        assert_eq!(check_statement_key(SCHNORR_KEY_LABEL), Ok(()));
        for template in [Template::C0Pq2, Template::E2Pq2, Template::E4Hybrid3] {
            for algorithm in ["schnorr", "mldsa44", "slhdsa128s"] {
                for chain in [0, 1] {
                    for index in [0, 9, 10, 2147483647] {
                        let text = key_label(algorithm, template.name(), chain, index).unwrap();
                        assert!((30..=55).contains(&text.len()));
                        assert_eq!(check_statement_key(text.as_bytes()), Ok(()));
                    }
                }
            }
        }
        assert_eq!(key_label("schnorr", "abc", 0, 0).unwrap().len(), 30);
        assert_eq!(key_label("slhdsa128s", "abcdefghijklmnop", 1, 2147483647).unwrap().len(), 55);
        for n in [1, 27, 30, 64] { assert_eq!(check_statement_key(&vec![b' '; n]), Ok(())); }
        assert_eq!(check_statement_key(&[0x7f]), Err(Error::StatementKey));
    }

    #[test]
    fn schnorr_rejection_sampling() {
        let n: [u8; 32] = hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141").unwrap().try_into().unwrap();
        for miss in [[0u8; 32], n, [255u8; 32]] {
            let found = schnorr_with(Zeroizing::new([7; 32]), |key, parts, out| {
                assert_eq!(key, SCHNORR_KEY_LABEL);
                assert_eq!(parts[0], &[7u8; 32]);
                if parts[1] == [0] { out.copy_from_slice(&miss); }
                else { out.fill(0); out[31] = 1; }
            }).unwrap();
            assert_eq!(found.attempt, 1);
            assert_eq!(found.d[31], 1);
        }
        let mut attempts = Vec::new();
        let result = schnorr_with(Zeroizing::new([0; 32]), |_, parts, out| {
            attempts.push(parts[1][0]);
            out.copy_from_slice(&n);
        });
        assert_eq!(result.err(), Some(Error::NoSchnorrKey));
        assert_eq!(attempts, (0..=255u8).collect::<Vec<_>>());
    }

    #[test]
    fn hmac_sha256_rfc4231_and_block_boundaries() {
        let cases = [
            (vec![0x0b; 20], b"Hi There".to_vec(), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (b"Jefe".to_vec(), b"what do ya want for nothing?".to_vec(), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            (vec![0xaa; 20], vec![0xdd; 50], "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
            ((1..=25u8).collect(), vec![0xcd; 50], "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
            (vec![0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
            (vec![0xaa; 131], b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(), "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
        ];
        for (key, message, expected) in cases {
            let mut out = Zeroizing::new([0u8; 32]);
            hmac_sha256_into(&key, &[&message], &mut out);
            assert_eq!(hex::encode(&out[..]), expected);
        }
        use hmac::{Hmac, KeyInit, Mac};
        for key_len in [0, 1, 63, 64, 65, 200] {
            for message_len in [0, 1, 63, 64, 65, 200] {
                let key = Zeroizing::new(vec![0xa5; key_len]);
                let message = Zeroizing::new(vec![0x5a; message_len]);
                let mut out = Zeroizing::new([0u8; 32]);
                let split = message_len / 2;
                hmac_sha256_into(&key, &[&message[..split], &message[split..]], &mut out);
                let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap();
                mac.update(&message);
                assert_eq!(&out[..], mac.finalize().as_bytes().as_slice());
            }
        }
    }
}

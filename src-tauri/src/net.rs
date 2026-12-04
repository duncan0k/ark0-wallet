//! The network the wallet is built for. A release build has Ark-0's parameters, fixed in the code
//! (`RELEASE`). A build with the `privnet` feature, for tests on a private network only, reads them once
//! at startup from the JSON file that `ARK0_PRIVNET_CONFIG` names, and keeps its files under an app
//! identifier of its own: it never opens or writes a release wallet's files.
use crate::chain::{H4T, H5, MLDSA44_HEIGHT, P2MR_HEIGHT, PQBLOCK_HEIGHT, PQBLOCK_KEY, PQBLOCK_NEXT_KEY, SLHDSA128S_HEIGHT, TRIPWIRE_HEIGHT, V2_FIRST_HEIGHT};
use crate::keys::ARK0_CHALLENGE;

/// The parameters of a network: its signet challenge, the two API bases, the buried heights, the lattice
/// and standing tripwire outputs, the version 2 scan start and the ML-DSA-44 block signature.
#[derive(Debug, PartialEq, Eq)]
pub struct Network {
    pub challenge: &'static str,
    pub api_bases: [&'static str; 2],
    pub p2mr_height: u32,
    pub mldsa44_height: u32,
    pub tripwire_height: u32,
    pub slhdsa128s_height: u32,
    /// H4T, the height of `p2mr_lattice_tripwire`.
    pub h4t: u32,
    pub lattice_tripwires: &'static [&'static str],
    pub v2_first_height: u32,
    /// None when this network has no standing rules or 0xe4 leaves.
    pub standing: Option<Standing>,
    pub pqblock_height: u32,
    pub pqblock_key: &'static str,
    pub pqblock_next_key: Option<&'static str>,
}

/// An outpoint and its pinned x-only key (EC) or key SHA-256 (ML-DSA-44), when fixed by the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StandingPin {
    pub outpoint: &'static str,
    pub key: Option<&'static str>,
}

/// The standing rules' height and two independent groups of tripwires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    pub height: u32,
    pub ec: &'static [StandingPin],
    pub mldsa: &'static [StandingPin],
}

/// Ark-0's three lattice tripwires, outputs 0, 1 and 2 of `LATTICE_TRIPWIRE_TXID` (a test checks it).
const ARK0_LATTICE: [&str; 3] = [
    "aac5a1fef01545c338de92bceda520684a49682f2ec546900a4dbe99eba8827c:0",
    "aac5a1fef01545c338de92bceda520684a49682f2ec546900a4dbe99eba8827c:1",
    "aac5a1fef01545c338de92bceda520684a49682f2ec546900a4dbe99eba8827c:2",
];

/// Ark-0's standing tripwires, with the keys the node reports for these fixed outputs.
const ARK0_STANDING_EC: [StandingPin; 1] = [StandingPin {
    outpoint: "4319a38c0842846474ff038b54f22aec844147a97c2abc462bfb92957c1bc3a0:1",
    key: Some("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"),
}];
const ARK0_STANDING_MLDSA: [StandingPin; 1] = [StandingPin {
    outpoint: "aac5a1fef01545c338de92bceda520684a49682f2ec546900a4dbe99eba8827c:0",
    key: Some("591dae318a0fdde81a590eab8c8581e07657d2c30b97cf31d87bafe636c92805"),
}];

/// Ark-0.
pub const RELEASE: Network = Network {
    challenge: ARK0_CHALLENGE,
    api_bases: [crate::api::DEFAULT_BASE, crate::sources::SECOND_BASE],
    p2mr_height: P2MR_HEIGHT,
    mldsa44_height: MLDSA44_HEIGHT,
    tripwire_height: TRIPWIRE_HEIGHT,
    slhdsa128s_height: SLHDSA128S_HEIGHT,
    h4t: H4T,
    lattice_tripwires: &ARK0_LATTICE,
    v2_first_height: V2_FIRST_HEIGHT,
    standing: Some(Standing { height: H5, ec: &ARK0_STANDING_EC, mldsa: &ARK0_STANDING_MLDSA }),
    pqblock_height: PQBLOCK_HEIGHT,
    pqblock_key: PQBLOCK_KEY,
    pqblock_next_key: if PQBLOCK_NEXT_KEY.is_empty() { None } else { Some(PQBLOCK_NEXT_KEY) },
};

/// The network of this build: Ark-0 unless the `privnet` feature is on.
#[cfg(not(feature = "privnet"))]
pub fn network() -> &'static Network {
    &RELEASE
}

#[cfg(feature = "privnet")]
pub use privnet::{load, network, APP_IDENTIFIER};

#[cfg(feature = "privnet")]
pub mod privnet {
    use super::{Network, Standing, StandingPin};
    use serde_json::Value;
    use std::sync::OnceLock;

    /// The environment variable that names the network's JSON file.
    pub const CONFIG_ENV: &str = "ARK0_PRIVNET_CONFIG";
    /// The app identifier of this build, and so its data directory: never the release's.
    pub const APP_IDENTIFIER: &str = "si.ark0.wallet.privnet";

    static LOADED: OnceLock<Network> = OnceLock::new();

    /// The private network read by `load`. Before that, a unit test gets Ark-0's parameters (so that the
    /// suite runs unchanged with the feature on); anything else stops.
    pub fn network() -> &'static Network {
        match LOADED.get() {
            Some(n) => n,
            #[cfg(test)]
            None => &super::RELEASE,
            #[cfg(not(test))]
            None => panic!("the private network is read at startup ({CONFIG_ENV})"),
        }
    }

    /// Reads the file `ARK0_PRIVNET_CONFIG` names, once. The file:
    /// {"api_bases": [a, b], "signet_challenge": hex, "heights": {"p2mr", "mldsa44", "tripwire",
    /// "slhdsa128s", "p2mr_lattice_tripwire"}, "lattice_tripwires": ["txid:vout", ...],
    /// "pqblock": {"height", "key": hex or null, "next_key": optional hex or null}}.
    /// Block keys are lowercase hex of 1,312 bytes. Optional: "v2_first_height" (at least 1, default 1),
    /// and both "heights.p2mr_standing" and "standing_tripwires": {"ec": [...], "mldsa": [...]}, each
    /// group 1 to 16 distinct outpoints without pinned keys. The standing height must be at least
    /// "tripwire" and "slhdsa128s". A base is https://, or http:// to 127.0.0.1.
    pub fn load() -> Result<&'static Network, String> {
        if let Some(n) = LOADED.get() {
            return Ok(n);
        }
        let path = std::env::var(CONFIG_ENV).map_err(|_| format!("{CONFIG_ENV} names no file"))?;
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
        let network = parse(&serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?)?;
        Ok(LOADED.get_or_init(|| network))
    }

    fn leak(s: &str) -> &'static str {
        Box::leak(s.to_string().into_boxed_str())
    }

    fn hex_of(v: Option<&Value>, what: &str, len: Option<usize>) -> Result<&'static str, String> {
        let s = v.and_then(Value::as_str).ok_or(format!("{what}: a hex string"))?;
        let bytes = hex::decode(s).map_err(|_| format!("{what}: not hex"))?;
        if s.is_empty() || len.is_some_and(|n| bytes.len() != n) || s != hex::encode(&bytes) {
            return Err(format!("{what}: lower-case hex{}", len.map(|n| format!(" of {n} bytes")).unwrap_or_default()));
        }
        Ok(leak(s))
    }

    fn base(v: &Value) -> Result<&'static str, String> {
        let s = v.as_str().ok_or("api_bases: strings")?.trim_end_matches('/');
        let local = s.strip_prefix("http://127.0.0.1:").is_some_and(|port| port.parse::<u16>().is_ok_and(|p| p > 0));
        if !(local || (s.starts_with("https://") && s.len() > "https://".len())) {
            return Err(format!("api_bases: {s} is neither https:// nor http://127.0.0.1:<port>"));
        }
        Ok(leak(s))
    }

    fn standing_tripwires(v: &Value, group: &str) -> Result<&'static [StandingPin], String> {
        let what = format!("standing_tripwires.{group}");
        let list = v.get(group).and_then(Value::as_array).filter(|l| !l.is_empty() && l.len() <= 16)
            .ok_or(format!("{what}: 1 to 16 outpoints"))?;
        let mut seen = std::collections::HashSet::new();
        let mut pins = Vec::new();
        for o in list {
            let s = o.as_str().ok_or(format!("{what}: strings"))?;
            let (txid, vout) = s.split_once(':').ok_or(format!("{s}: txid:vout"))?;
            hex_of(Some(&Value::from(txid)), "standing tripwire txid", Some(32))?;
            vout.parse::<u32>().ok().filter(|n| n.to_string() == vout).ok_or(format!("{s}: txid:vout"))?;
            if !seen.insert(s) {
                return Err(format!("{what}: duplicate outpoint {s}"));
            }
            pins.push(StandingPin { outpoint: leak(s), key: None });
        }
        Ok(Box::leak(pins.into_boxed_slice()))
    }

    pub(crate) fn parse(v: &Value) -> Result<Network, String> {
        let bases = v.get("api_bases").and_then(Value::as_array).filter(|b| b.len() == 2).ok_or("api_bases: two bases")?;
        let heights = v.get("heights").ok_or("heights")?;
        let h = |name: &str| -> Result<u32, String> {
            heights.get(name).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).filter(|n| *n >= 1).ok_or(format!("heights.{name}: a height of at least 1"))
        };
        let lattice: Vec<&'static str> = v
            .get("lattice_tripwires")
            .and_then(Value::as_array)
            .filter(|l| !l.is_empty() && l.len() <= 16)
            .ok_or("lattice_tripwires: 1 to 16 outpoints")?
            .iter()
            .map(|o| {
                let s = o.as_str().ok_or("lattice_tripwires: strings")?;
                let (txid, vout) = s.split_once(':').ok_or(format!("{s}: txid:vout"))?;
                hex_of(Some(&Value::from(txid)), "lattice tripwire txid", Some(32))?;
                vout.parse::<u32>().ok().filter(|n| n.to_string() == vout).ok_or(format!("{s}: txid:vout"))?;
                Ok(leak(s))
            })
            .collect::<Result<_, String>>()?;
        let v2_first_height = match v.get("v2_first_height") {
            None => 1,
            Some(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()).filter(|n| *n >= 1)
                .ok_or("v2_first_height: a height of at least 1")?,
        };
        let standing = match (heights.get("p2mr_standing"), v.get("standing_tripwires")) {
            (None, None) => None,
            (Some(_), Some(groups)) => {
                let height = h("p2mr_standing")?;
                if height < h("tripwire")? || height < h("slhdsa128s")? {
                    return Err("heights.p2mr_standing: must be at or above tripwire and slhdsa128s".into());
                }
                Some(Standing {
                    height,
                    ec: standing_tripwires(groups, "ec")?,
                    mldsa: standing_tripwires(groups, "mldsa")?,
                })
            }
            _ => return Err("heights.p2mr_standing and standing_tripwires: both or neither are required".into()),
        };
        let pqblock = v.get("pqblock").ok_or("pqblock")?;
        let pqblock_height = pqblock.get("height").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).ok_or("pqblock.height")?;
        let pqblock_key = match pqblock.get("key") {
            None | Some(Value::Null) => super::RELEASE.pqblock_key,
            key => hex_of(key, "pqblock.key", Some(crate::mldsa::PUBLIC_KEY_LEN))?,
        };
        let pqblock_next_key = match pqblock.get("next_key") {
            None | Some(Value::Null) => None,
            key => Some(hex_of(key, "pqblock.next_key", Some(crate::mldsa::PUBLIC_KEY_LEN))?),
        };
        let network = Network {
            challenge: hex_of(v.get("signet_challenge"), "signet_challenge", None)?,
            api_bases: [base(&bases[0])?, base(&bases[1])?],
            p2mr_height: h("p2mr")?,
            mldsa44_height: h("mldsa44")?,
            tripwire_height: h("tripwire")?,
            slhdsa128s_height: h("slhdsa128s")?,
            h4t: h("p2mr_lattice_tripwire")?,
            lattice_tripwires: Box::leak(lattice.into_boxed_slice()),
            v2_first_height,
            standing,
            pqblock_height,
            pqblock_key,
            pqblock_next_key,
        };
        if network.challenge == super::RELEASE.challenge {
            return Err("signet_challenge: Ark-0's; this build is for a private network".into());
        }
        Ok(network)
    }

    #[cfg(test)]
    mod tests {
        use serde_json::json;

        fn private_file() -> serde_json::Value {
            json!({
                "api_bases": ["http://127.0.0.1:18501", "http://127.0.0.1:18502"],
                "signet_challenge": "51",
                "heights": {"p2mr": 1, "mldsa44": 2, "tripwire": 3, "slhdsa128s": 4, "p2mr_lattice_tripwire": 120},
                "lattice_tripwires": [format!("{}:0", "ab".repeat(32))],
                "pqblock": {"height": 1_000_000, "key": null}
            })
        }

        fn standing_file() -> serde_json::Value {
            let mut v = private_file();
            v["v2_first_height"] = json!(55);
            v["heights"]["p2mr_standing"] = json!(150);
            v["standing_tripwires"] = json!({
                "ec": [format!("{}:0", "cd".repeat(32))],
                "mldsa": [format!("{}:1", "ef".repeat(32))]
            });
            v
        }

        #[test]
        fn high_standing_heights_parse_and_leave_existing_gates_unchanged_below_activation() {
            use crate::chain::tests::m5_state_with;
            use crate::chain::{check_with, Chain, E4LockTimeError, LOCKTIME_THRESHOLD};
            let gates = |c: &Chain| (
                c.mldsa44_allowed, c.mixed_allowed, c.pq2_allowed, c.pq2_spendable, c.c0_pq2_allowed,
                c.source_not_upgraded, c.lock_time(), c.lock_time_for(false), c.lock_time_for(true),
            );
            for h5 in [LOCKTIME_THRESHOLD, u32::MAX] {
                let mut v = standing_file();
                v["heights"]["p2mr_standing"] = json!(h5);
                let net = super::parse(&v).unwrap();
                assert_eq!(net.standing.unwrap().height, h5);
                let c = check_with(&m5_state_with(126, &net), &net).unwrap();
                assert_eq!((c.m5_listed, c.standing_height, c.standing_tip), (Some(true), Some(h5), Some(126)));
                assert!(!c.e4_allowed && !c.standing_active && !c.e4_spendable);
                assert_eq!((c.e4_lock_time(false), c.e4_lock_time(true)), (Err(E4LockTimeError::Closed), Err(E4LockTimeError::Closed)));
                assert!(c.c0_pq2_allowed);
                assert_eq!(c.v2_template(), Some("c0-pq2"));
                let without = super::Network { standing: None, ..net };
                let baseline = check_with(&m5_state_with(126, &without), &without).unwrap();
                assert_eq!(gates(&c), gates(&baseline));
                assert_eq!(c.v2_template(), baseline.v2_template());
            }
        }

        #[test]
        fn old_files_keep_their_defaults_even_with_a_null_next_block_key() {
            for next_key in [false, true] {
                let mut v = private_file();
                if next_key { v["pqblock"]["next_key"] = json!(null); }
                let n = super::parse(&v).unwrap();
                assert_eq!((n.v2_first_height, n.standing), (1, None));
                assert_eq!((n.pqblock_height, n.pqblock_key), (1_000_000, crate::net::RELEASE.pqblock_key));
                assert_eq!(n.pqblock_next_key, None);
            }
        }

        #[test]
        fn standing_files_pin_outpoints_without_keys_and_allow_a_shared_outpoint() {
            let next_key = "ab".repeat(crate::mldsa::PUBLIC_KEY_LEN);
            for expected_next_key in [None, Some(next_key.as_str())] {
                let mut v = standing_file();
                if let Some(next_key) = expected_next_key {
                    v["pqblock"]["next_key"] = json!(next_key);
                }
                let n = super::parse(&v).unwrap();
                assert_eq!(n.pqblock_next_key, expected_next_key);
                let s = n.standing.unwrap();
                assert_eq!((n.v2_first_height, s.height), (55, 150));
                assert_eq!((s.ec.len(), s.mldsa.len()), (1, 1));
                assert_eq!(s.ec[0].outpoint, format!("{}:0", "cd".repeat(32)));
                assert_eq!(s.mldsa[0].outpoint, format!("{}:1", "ef".repeat(32)));
                assert!(s.ec[0].key.is_none() && s.mldsa[0].key.is_none());
                let mut v = v.clone();
                v.as_object_mut().unwrap().remove("v2_first_height");
                v["standing_tripwires"]["mldsa"] = v["standing_tripwires"]["ec"].clone();
                let n = super::parse(&v).unwrap();
                assert_eq!(n.pqblock_next_key, expected_next_key);
                assert_eq!(n.v2_first_height, 1);
                assert_eq!(n.standing.unwrap().ec, n.standing.unwrap().mldsa);
                // Each group accepts its full limit, independently.
                for group in ["ec", "mldsa"] {
                    v["standing_tripwires"][group] = json!((0..16).map(|i| format!("{}:{i}", "cd".repeat(32))).collect::<Vec<_>>());
                }
                let n = super::parse(&v).unwrap();
                assert_eq!(n.pqblock_next_key, expected_next_key);
                let s = n.standing.unwrap();
                assert_eq!((s.ec.len(), s.mldsa.len()), (16, 16));
            }
        }

        #[test]
        fn the_scan_start_must_be_a_positive_height() {
            for bad in [json!(0), json!(-1), json!(1.5), json!("55"), json!(true), json!(null), json!(4_294_967_296u64)] {
                let mut v = private_file();
                v["v2_first_height"] = bad.clone();
                assert!(super::parse(&v).unwrap_err().contains("v2_first_height"), "{bad}");
            }
            let mut v = private_file();
            v["v2_first_height"] = json!(1);
            assert_eq!(super::parse(&v).unwrap().v2_first_height, 1);
        }

        #[test]
        fn standing_fields_are_paired_and_the_height_follows_both_opcode_heights() {
            let mut v = standing_file();
            v["heights"].as_object_mut().unwrap().remove("p2mr_standing");
            assert!(super::parse(&v).unwrap_err().contains("both or neither"));
            let mut v = standing_file();
            v.as_object_mut().unwrap().remove("standing_tripwires");
            assert!(super::parse(&v).unwrap_err().contains("both or neither"));
            for bad in [json!(0), json!(-1), json!(1.5), json!("150"), json!(false), json!(null), json!(4_294_967_296u64)] {
                let mut v = standing_file();
                v["heights"]["p2mr_standing"] = bad.clone();
                assert!(super::parse(&v).unwrap_err().contains("p2mr_standing"), "{bad}");
            }
            for (tripwire, slhdsa128s) in [(6, 4), (3, 6)] {
                let mut v = standing_file();
                v["heights"]["tripwire"] = json!(tripwire);
                v["heights"]["slhdsa128s"] = json!(slhdsa128s);
                v["heights"]["p2mr_standing"] = json!(5);
                assert!(super::parse(&v).unwrap_err().contains("at or above"));
            }
            let mut v = standing_file();
            v["heights"]["tripwire"] = json!(4);
            v["heights"]["p2mr_standing"] = json!(4);
            assert_eq!(super::parse(&v).unwrap().standing.unwrap().height, 4);
        }

        #[test]
        fn standing_groups_refuse_bad_types_outpoints_duplicates_and_sizes() {
            for bad in [json!(null), json!(false), json!([]), json!("ec"), json!({})] {
                let mut v = standing_file();
                v["standing_tripwires"] = bad.clone();
                assert!(super::parse(&v).is_err(), "{bad}");
            }
            for group in ["ec", "mldsa"] {
                let mut v = standing_file();
                v["standing_tripwires"].as_object_mut().unwrap().remove(group);
                assert!(super::parse(&v).is_err(), "{group}");
                for bad in [
                    json!(null), json!(true), json!({}), json!("outpoint"), json!([]),
                    json!([1]), json!([null]), json!(["ab:0"]),
                    json!([format!("{}:0", "AB".repeat(32))]),
                    json!([format!("{}:01", "ab".repeat(32))]),
                    json!([format!("{}:-1", "ab".repeat(32))]),
                    json!([format!("{}:4294967296", "ab".repeat(32))]),
                    json!([format!("{}:0", "ab".repeat(32)), format!("{}:0", "ab".repeat(32))]),
                    json!((0..17).map(|i| format!("{}:{i}", "ab".repeat(32))).collect::<Vec<_>>()),
                ] {
                    let mut v = standing_file();
                    v["standing_tripwires"][group] = bad.clone();
                    assert!(super::parse(&v).is_err(), "{group}: {bad}");
                }
            }
        }

        #[test]
        fn optional_next_block_key_is_checked() {
            let mut v = json!({
                "api_bases": ["http://127.0.0.1:1", "http://127.0.0.1:2"],
                "signet_challenge": "51",
                "heights": {"p2mr": 1, "mldsa44": 2, "tripwire": 3, "slhdsa128s": 4, "p2mr_lattice_tripwire": 5},
                "lattice_tripwires": [format!("{}:0", "ab".repeat(32))],
                "pqblock": {"height": 20, "key": null}
            });
            assert_eq!(super::parse(&v).unwrap().pqblock_next_key, None);
            v["pqblock"]["next_key"] = serde_json::Value::Null;
            assert_eq!(super::parse(&v).unwrap().pqblock_next_key, None);
            let valid = "ab".repeat(crate::mldsa::PUBLIC_KEY_LEN);
            v["pqblock"]["next_key"] = json!(valid);
            assert_eq!(super::parse(&v).unwrap().pqblock_next_key, Some(valid.as_str()));
            for bad in ["ab".repeat(crate::mldsa::PUBLIC_KEY_LEN - 1), valid.to_uppercase(),
                "gg".repeat(crate::mldsa::PUBLIC_KEY_LEN), String::new()]
            {
                v["pqblock"]["next_key"] = json!(bad);
                assert!(super::parse(&v).unwrap_err().contains("pqblock.next_key"));
            }
        }

        #[test]
        fn before_a_file_is_read_a_unit_test_sees_ark0() {
            let n = super::network();
            assert_eq!(n, &crate::net::RELEASE);
            assert_eq!(n.lattice_tripwires, (0..3).map(|v| format!("{}:{v}", crate::chain::LATTICE_TRIPWIRE_TXID)).collect::<Vec<_>>());
            assert_eq!(n.api_bases, ["https://wallet.ark0.si", "https://wallet2.ark0.si"]);
        }

        #[test]
        fn a_private_network_file_is_read_and_checked() {
            let good = json!({
                "api_bases": ["http://127.0.0.1:18501/", "http://127.0.0.1:18502"],
                "signet_challenge": "51",
                "heights": {"p2mr": 1, "mldsa44": 2, "tripwire": 3, "slhdsa128s": 4, "p2mr_lattice_tripwire": 120},
                "lattice_tripwires": [format!("{}:0", "ab".repeat(32))],
                "pqblock": {"height": 1_000_000, "key": null}
            });
            let n = super::parse(&good).unwrap();
            assert_eq!((n.api_bases, n.h4t, n.challenge), (["http://127.0.0.1:18501", "http://127.0.0.1:18502"], 120, "51"));
            for (field, bad) in [
                ("api_bases", json!(["http://example.com", "http://127.0.0.1:1"])),
                ("api_bases", json!(["http://127.0.0.1:1"])),
                ("signet_challenge", json!(crate::keys::ARK0_CHALLENGE)),
                ("signet_challenge", json!("5G")),
                ("lattice_tripwires", json!([])),
                ("lattice_tripwires", json!(["ab:0"])),
            ] {
                let mut v = good.clone();
                v[field] = bad;
                assert!(super::parse(&v).is_err(), "{field}");
            }
            let mut v = good.clone();
            v["heights"]["p2mr_lattice_tripwire"] = json!(0);
            assert!(super::parse(&v).is_err());
        }
    }
}


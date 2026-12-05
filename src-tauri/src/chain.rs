//! What the node behind the API says about the chain, and what the wallet may do on it.
//!
//! No address is handed out until the node is on Ark-0 (its signet challenge) with P2MR active: a `tb1z`
//! prefix alone says nothing about the rules the node enforces, and where they are not enforced a witness
//! version 2 output is anyone's. The ML-DSA-44 address waits six blocks past M1's height, the mixed one six
//! past M3's, and the mixed one also waits until the drill tripwire's state is known: it decides which of
//! the two leaves a spend can use. These are the web wallet's rules (chain.ts, p2mr-ts).
//!
//! pq2 (M4) waits six blocks past H4T, the height of the lattice tripwire rules (leaf version 0xe2), and
//! until the lattice tripwire state is known: read at the current tip, about Ark-0's three tripwires, with a
//! flag that agrees with them; a node that does not report those rules at all is on Ark-0
//! still, it just offers no pq2. Unknown state never opens anything: no pq2 address, no ML-DSA-44 leaf.
//!
//! e4-hybrid3 (M5) waits six blocks past H5 and for both sources to know the standing state. Its two
//! tripwire groups independently disable Schnorr and ML-DSA-44; SLH-DSA always remains. Until that gate
//! opens, version 2 uses c0-pq2 once OP_CHECKSLHDSA128S is six blocks deep.
#[cfg(test)]
use crate::keys::ARK0_CHALLENGE;
use crate::net::{Network, Standing, StandingPin};
use crate::p2mr::{Path, LATTICE_TRIPWIRED_LEAF_VERSION, TRIPWIRED_LEAF_VERSION};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;

/// Blocks past an activation height before its addresses are handed out: room for a reorganization.
pub const MARGIN: u32 = 6;
/// An nLockTime below this value is a block height; from this value on it is a time.
pub const LOCKTIME_THRESHOLD: u32 = 500_000_000;
// Bound each tripwire group before reading an API list.
const MAX_TRIPWIRES: usize = 16;
/// Ark-0's buried deployments: P2MR from block 1, OP_CHECKMLDSA44 (M1) from 8,600, the 0xe0 leaves and
/// the drill's tripwire (M3) from 30,000. They belong to the network the wallet is built for, like its
/// challenge: an API that reports other heights is not describing it, and cannot open an address or set
/// a lock time before the network does.
pub const P2MR_HEIGHT: u32 = 1;
pub const MLDSA44_HEIGHT: u32 = 8_600;
pub const TRIPWIRE_HEIGHT: u32 = 30_000;
/// OP_CHECKSLHDSA128S (M4-S) from 32,000, and H4T: leaves of version 0xe2 and the lattice tripwires
/// (`p2mr_lattice_tripwire`, M4-T) from 55,000. A node that does not report them gives no pq2; one that
/// reports other heights is not describing Ark-0.
pub const SLHDSA128S_HEIGHT: u32 = 32_000;
pub const H4T: u32 = 55_000;
/// H5: leaves of version 0xe4 and the standing tripwire rules, from 73,000.
pub const H5: u32 = 73_000;
/// The first height the version 2 wallet scans on Ark-0.
pub const V2_FIRST_HEIGHT: u32 = 55_000;
/// The transaction that made Ark-0's three lattice tripwires (outputs 0, 1 and 2; `net::RELEASE` lists
/// them).
#[cfg(test)]
pub const LATTICE_TRIPWIRE_TXID: &str = "aac5a1fef01545c338de92bceda520684a49682f2ec546900a4dbe99eba8827c";

/// M2: from this height every block carries an ML-DSA-44 signature by this key.
pub const PQBLOCK_HEIGHT: u32 = 20_000;
pub const PQBLOCK_KEY: &str = concat!(
    "b92b2c1f1eca027e10bcb4f379c98691585d9d9479cbf2c76a1ba1c10fcc4692",
    "9a4b2ad4a17e065f0948a95ccf4e33b9aa8598ac2db4c8e8b8683528e6dde8b9",
    "121f466d53b924fa926a81ba5ee4439d42ddca021c49dd708189ec800c7a0c97",
    "ed7ff61ea8b63b2ada6725a9d5742c612a95fa2b4d47ec12568c1a7dbb853cae",
    "82c67132869102e8e807d9010dab70bf4479bd97de88698393f52b388569bba6",
    "7324ccec2301cd82cfde4baf1ae6772e51d87cfd1f28377573540b7f21bcccc3",
    "0d48a8325f58b5ad64d1e97fc948a5ed491a5ebfd7c9273b16afae6228af4663",
    "c4fae55749ee4b30cd5e8b63bfed6ee81b5e9703d9cd5df3c1042c9217ce54cd",
    "d174ff3df75030cbc4cb949ba5ff85c8890a9d97db9329bf43178a5d7c0ddefa",
    "35df0cafa587cab73d6d16e072931df07ac5d7a93c067de13b5f1e018d0e3079",
    "7c1308688b97a0ad11759915c4c27a0d46df710fb365f5e63801f1b3ba61776a",
    "3f4887e96a904ae0bab70225ff1fd8c089d3fc4fa36f9c63568d1891ed9706f5",
    "0b9345a4ff892d6e42631f283d92ab37a59c10e7923c193ba138b02fe013ff43",
    "a7ddbe31f9e66cc07875f13dd279d8874a7821dc0c50fb1be4a2862ba4a1b1ac",
    "43d7cfcccba701f8e2e5fd820c23a8f4cdfa0334deacc74e518686025d721440",
    "368551e527617472ba07995e1dba85d0a5edb9d76893321f20193f9f3dbbe5ef",
    "c2ec488ca3fd85bfde0976d72d4974874e972976df8b7e3c93a1b0c0a3f7b65b",
    "74975537faf97f5118cbbbb057eda8be2d07bf872b1ca92b401b0e83aed98d49",
    "c1e2dafb9d4fba5e2134048895b8b3af408043f487203bcd4e73bbb51a9eb991",
    "01e4299ba95a71b533f1736836acfb39bbd4360aa4fac599f0f436559e44ba83",
    "0f3f398052afa84bfe52d9b501163a81bcfdbe55a0da2998dfe28605fb48e751",
    "865251e004d13f09f59044ca12d8276813ac07ea02b1015ecbce907de6a03bf2",
    "e2a3d26d8c55cac17717e9b6480de4a8fc278601b25e1700d0454446b61f722f",
    "edff052e90fa189df0316b03dad33c78d5a940d9f0e1c83f06f3f8a49a005e42",
    "73fcd4dc586151a92ae716004d27bd25373a4fa3cfcd6789087587dfba504927",
    "425dd159e378e32a52b3d94f59c8a7073c84c170a80348df9f99503d76fa87b9",
    "989b21e81a95b657ad1909ff11751ebcd9abd2ccd7fb94d1ecc4fdf46fd98641",
    "33fa79bb87562decdba3383b414524cb2a6839b55c7424209b61736160504b3c",
    "c9f9cd3313baf2d96341b84c9cbd71c5271ba7b089ab05abd30ad20a50d311c4",
    "8dca40fcdeb0590ace32b5eed15a37854ed9d60b12343c9d0281ee48d8ec2a3a",
    "f4d2e5ca335481b880ec513735c0d06126e406b5ed8efb74400c5fdfb88a6f24",
    "8dd223e054a3e477687fa944cf395d1adf1a77862a029684c1544c4f09473e5d",
    "f21077d25c843223839ecf98b86c37cdec05c7f18e7d7683af3f803b9f24dd7d",
    "032876f57d41ce2ef425ea8b1c4baee134eefca561c537e0b6706839a079fcd5",
    "780cd3e6728724f22a35b6971057e09a1b5b9dae4b8ca3e8f87dad31d06d5285",
    "3d037e2a33d4997f65a6cef50bc6c2e4e28b1476c09f61206046436a684a47d5",
    "28ceb5305e9180d8274a04b1810e39d09cc72663897e2e73ed0afd0377fe428e",
    "46e3b4bcdc720d96e9f513ef62c535a776300ebfdf6e308512ee99b2806a616d",
    "249b13d0872c5387e033081dce811b9af597243154788b6982d950ef72b57bff",
    "c619b712e33df29b7b39ba04931068783e2bcac08011e9ef4a5b8875dccbc4cc",
    "fc8974a6e31d3270043e779b5e3bdabd40f01cfc0f7438937d505a2897cdf0dc",
);

/// N: the ML-DSA-44 public key for the planned change of block keys (1,312 bytes, lowercase hex).
pub const PQBLOCK_NEXT_KEY: &str = concat!(
    "2ed38637b9d3529b2314bc13f53376c8bf46f91c9682477a9a28bba0ed0e51b0",
    "4cadfff769d2aa37d7b4759b415767cee24b60bd2ef28699a1f019968c305e45",
    "ae6858cd5c3299485ed6f0eeb090529de34743928d95d67894ce9bed3ed8f5ea",
    "fe34fc86714056840d6f6dac58007e3a7e8afb48bea57f4bf9683677be143552",
    "84204572956e9782e725b514a358d81fa7fc1f9784d6d571600e01e06dd2a325",
    "d83ddf420b3ca3b64220b755748258bd45e29383da4e4d2706718c0984520ada",
    "b4fa5fe653a84f69d0a611cc1b0e92f1f80be27c68d950015a95f6148e03e97c",
    "75170b07254ea1477b2e835321d93a5e3c40cd31990bd43b02fb4ca0b2adb854",
    "751c56b5239cac8ee4036db8dfcac10153ec2e56e8d60f1bcd6639f7738a2245",
    "502838a132f0bb0bb3aae55dc93ea524b257e48f40510e8e562b6a451a9c3b76",
    "1c875d8dc71008fafa8cfce589731ac9bafc1c35ec91f33125a2745fdbcaee04",
    "4dc96c16b1e41837683dd07bd986a7271f18c6b29c8c40f79b7d0c9a50a4fa0c",
    "29b30f5723a7c3e86bb4671d18e8a1c22885e1430f9b19ab3d78909fc5d47153",
    "774a3768b9694dac28386e77fdd486a764992b88c5a749c8c8aea2005ff64585",
    "d3596809e2687cff1341be55c29a7fa190bc2147d9d9d627e96e1c7dbdc79141",
    "c53aa51ba73e0eb9ee1b3359d5b2d0f6300e6f82507ac79179e452db535cc225",
    "ddafc3216399449c291572abeed9b7077df8091dc6aa19a97d1e510599147b0b",
    "3c39505d06244eb438fc5d314318ec3f6272c3930180b03c7fb6f2460f21c70f",
    "a62d32c82eec7701df9079f98bb0d39c5d10153398307ca6c2139fc593cb1f92",
    "ae23b4735d307da00c68c9ad85b74f661d563821892a087ee9330554556cde9a",
    "f8d7ed740179ce1551a0ce9d93cce1385d0b4681ec7cd18326c57b4f40a36890",
    "4485fae90961bdd85b037c2b5a5b423e96c2234c6f414d91621908d79ea4221a",
    "786082a73c7fb680adccad1898b2d953723f9074639d75f2041fe61c2ae9a2ef",
    "131027e6ff1d3e7ee4049ed2cad3d5499eca82a50f10616b11117d181e0b1c17",
    "314f0bcd921cda9fd0d5731accd5805d8b0910421546f9b0f678a17bf9783dbe",
    "119682b78991e930a407c160ba54a9e2ce3e74ad68b5e01f08687524ede69322",
    "db1b1b79be6f456bab0098bbc747e59e5d9b7dc520f9a1affda881d0b9a71d78",
    "b6a3cf0a82aa43d1a660248b3c25ad61cb2525310de4d62ca9d3c87539ddcdcd",
    "9a46945561d659c534d296b6846cc0e1445aacd805089079be5fea901593826b",
    "6655e8bb1a1f509092819acc437218e3343a218554bee1ae7507a48ade6aedfe",
    "bf60757b90e9d51c15ba1d136efe9b869b7d5fab978c2380b3b0aa46b7196dae",
    "ed0f155bc8cb7c9081d5a2295408f2f53cc8091f077ee3cfe7056314e372dea0",
    "1c81d171a799b7b9a06736c30de349fe5fb5d9e8d52b1515ba80348163ed7712",
    "cfce1cf9a27ec57553a1cdc4267e351738dd691b1fee1971fa39ba9a6e4a9f9a",
    "dedd99def833dc1b797ead03bf869731902d0dea0fe522c2e8fb4ff3ef0bcde4",
    "06676af70951d778f1d52cd30d36ea4b4ef80692dda310f3845269b0f8e5c7c5",
    "4d68afb7e229b636f0a27fe093f879e72ad87d58be1f2d53efe56d929496a3d7",
    "1a31df75fd424a482b3e8d18c5df845f98b3c263d07af684b075657670e61c8f",
    "6bb3a6c593f3e75fb89432378519bd4d849a30422e630871584f66cf8ff81651",
    "fb64dd9f78c4ce226606457c8e2e1ad7faca9318876d6b98a434a315269e670f",
    "692d3dd3439206faab0bd000149a1e26bdb70ee63d145d50de551f393dedafb0",
);
/// The SHA-256 supplied with N, used to catch a copying error.
#[cfg_attr(not(test), allow(dead_code))]
pub const PQBLOCK_NEXT_KEY_SHA256: &str =
    "149064210fb9a5d18886d49c9924b05a1c00bd4dba9d773aa8539d00c683e6e9";

#[cfg(all(not(debug_assertions), not(feature = "privnet")))]
const _: () = assert!(
    PQBLOCK_NEXT_KEY.len() == 2 * crate::mldsa::PUBLIC_KEY_LEN,
    "PQBLOCK_NEXT_KEY must be filled before a release build",
);

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Tripwire {
    pub outpoint: String,
    pub unspent: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Chain {
    pub tip: u32,
    /// When the tip block was made, seconds since 1970.
    pub tip_time: Option<u64>,
    /// M1: from here the node runs OP_CHECKMLDSA44.
    pub mldsa44_height: Option<u32>,
    pub mldsa44_allowed: bool,
    /// M3: from here the node runs leaves of version 0xe0.
    pub tripwire_height: Option<u32>,
    /// The tip the tripwire state was read at (the gate of the mixed address goes by it).
    pub tripwire_tip: Option<u32>,
    /// Whether elliptic-curve checks in 0xe0 leaves fail from the next block on; None when unknown.
    pub ec_disabled: Option<bool>,
    pub tripwires: Vec<Tripwire>,
    pub mixed_allowed: bool,
    /// H4T when the node reports both M4 deployments at Ark-0's heights; None when it reports neither or
    /// not both (then there is no pq2).
    pub lattice_height: Option<u32>,
    /// The tip the lattice tripwire state was read at; None when the state is unknown.
    pub lattice_tip: Option<u32>,
    /// Whether ML-DSA-44 checks in 0xe2 leaves fail from the next block on; None when unknown.
    pub mldsa_disabled: Option<bool>,
    /// The lattice tripwires as the node reports them.
    pub lattice_tripwires: Vec<LatticeTripwire>,
    /// pq2 addresses and outputs may be made: the tip is at least H4T + 6 and the state is known.
    pub pq2_allowed: bool,
    /// pq2 coins may be spent (through the SLH-DSA leaf when the state is unknown): the tip is at least
    /// H4T + 6.
    pub pq2_spendable: bool,
    /// What the source lists of the two M4 deployments: Some(true) both, at this network's heights;
    /// Some(false) not the lattice tripwire: neither, or OP_CHECKSLHDSA128S alone at its height (a node of the
    /// release before M4-T); None anything else.
    pub m4_listed: Option<bool>,
    /// Of the two sources, one lists both M4 deployments and the other has not upgraded (`m4_listed` false):
    /// which is why there is no pq2.
    pub source_not_upgraded: bool,
    /// Some(true) when p2mr_standing is buried at this network's height; Some(false) when absent;
    /// None for any other listing, including one on a network without standing rules.
    pub m5_listed: Option<bool>,
    pub standing_height: Option<u32>,
    /// The current tip the standing state was read at; None when unknown.
    pub standing_tip: Option<u32>,
    pub standing_ec_disabled: Option<bool>,
    pub standing_mldsa_disabled: Option<bool>,
    pub standing_ec_tripwires: Vec<StandingTripwire>,
    pub standing_mldsa_tripwires: Vec<StandingTripwire>,
    /// The tip has reached H5: 0xe4 leaves are executed.
    pub standing_active: bool,
    /// e4-hybrid3 addresses and outputs may be made: H5 + 6, with a known standing state.
    pub e4_allowed: bool,
    /// e4-hybrid3 coins may be spent from H5 + 6, through SLH-DSA when the state is unknown.
    pub e4_spendable: bool,
    pub c0_pq2_allowed: bool,
    /// One source lists M5 at its height and the other has not upgraded.
    pub m5_not_upgraded: bool,
    /// Only one source answered: no e4-hybrid3 address or output may be made.
    pub one_source: bool,
}

/// A standing tripwire as reported; only the key field of its own group may be present.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StandingTripwire {
    pub outpoint: String,
    pub unspent: bool,
    pub key: Option<String>,
    pub key_sha256: Option<String>,
    pub label: Option<String>,
}

struct StandingState {
    ec_disabled: bool,
    mldsa_disabled: bool,
    ec_tripwires: Vec<StandingTripwire>,
    mldsa_tripwires: Vec<StandingTripwire>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LatticeTripwire {
    pub outpoint: String,
    pub unspent: bool,
    /// SHA-256 of the output's ML-DSA-44 key, when the node gives it.
    pub key_sha256: Option<String>,
    /// The node's name for it ("NUMS ML-DSA-44", "destroyed key", "drill"), when it gives one.
    pub label: Option<String>,
}

/// The status of a verified pq2 output (design section 8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Pq2Status {
    /// Confirmed at or above H4T: every spend of it comes when both of its leaves are executed.
    Protected,
    /// Not yet confirmed.
    Pending,
    /// Confirmed below H4T (a payment made before activation, or a deep reorganization): a spend could come
    /// while 0xe2 leaves are not executed.
    Unprotected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainProblem {
    /// Another chain, or an answer that does not say which.
    WrongChain,
    /// Ark-0, but without P2MR active.
    P2mrInactive,
}

/// Why a transaction creating an e4-hybrid3 output cannot get a height lock time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum E4LockTimeError {
    /// No e4-hybrid3 output may be made under the current chain state.
    Closed,
    /// The required lock time is at least LOCKTIME_THRESHOLD, so consensus reads it as a time.
    NotAHeight(u32),
}

impl std::fmt::Display for E4LockTimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => f.write_str("No e4-hybrid3 output may be made now."),
            Self::NotAHeight(t) => write!(f, "The required lock time {t} is a time rather than a block height."),
        }
    }
}

fn height(v: &Value) -> Option<u32> {
    v.as_u64().and_then(|n| u32::try_from(n).ok())
}

/// A buried deployment's height, as getdeploymentinfo gives it.
fn buried(deployments: &Value, name: &str) -> Option<u32> {
    let d = deployments.get(name)?;
    if d.get("type")?.as_str()? != "buried" {
        return None;
    }
    height(d.get("height")?)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_outpoint(s: &str) -> bool {
    match s.split_once(':') {
        Some((txid, vout)) => is_hex64(txid) && vout.parse::<u32>().is_ok_and(|n| n.to_string() == vout),
        None => false,
    }
}

/// The tripwire state when every field is of its type; None otherwise (it is then unknown).
fn tripwire_state(v: &Value) -> Option<(u32, u32, String, bool, Vec<Tripwire>)> {
    let tip_hash = v.get("tip_hash")?.as_str()?;
    if !is_hex64(tip_hash) {
        return None;
    }
    let list = v.get("tripwires")?.as_array()?;
    if list.is_empty() || list.len() > MAX_TRIPWIRES {
        return None;
    }
    let mut tripwires = Vec::new();
    let mut seen = HashSet::new();
    for t in list {
        let outpoint = t.get("outpoint")?.as_str()?;
        let unspent = match t.get("state")?.as_str()? {
            "unspent" => true,
            "missing" => false,
            _ => return None,
        };
        if !is_outpoint(outpoint) || !seen.insert(outpoint) {
            return None;
        }
        tripwires.push(Tripwire { outpoint: outpoint.to_string(), unspent });
    }
    Some((
        height(v.get("tip_height")?)?,
        height(v.get("height")?)?,
        v.get("leaf_version")?.as_str()?.to_string(),
        v.get("ec_disabled_next_block")?.as_bool()?,
        tripwires,
    ))
}

/// A label as a node writes it: short printable ASCII.
fn is_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// What `deployments` says of a deployment Ark-0 may not have yet: Ok(None) when it is not listed or is
/// listed in a form the wallet does not read (unknown: no pq2), Ok(Some) at Ark-0's height, and the wrong
/// chain when it is a buried deployment at any other height.
fn optional_buried(deployments: &Value, name: &str, pinned: u32) -> Result<Option<u32>, ChainProblem> {
    match deployments.get(name).map(|_| buried(deployments, name)) {
        None | Some(None) => Ok(None),
        Some(Some(h)) if h == pinned => Ok(Some(h)),
        Some(Some(_)) => Err(ChainProblem::WrongChain),
    }
}

/// The lattice tripwire state, gettripwireinfo's `lattice` object read at `read_at`, when every field
/// is of its type, the tripwires are exactly the network's, and the flag is what the node computes from
/// them: false while the rules are not active in the next block (read_at + 1 < height), else true exactly
/// when any tripwire is missing. (height, ML-DSA-44 disabled from the next block, the tripwires); None
/// otherwise: it is then unknown.
fn lattice_state(v: &Value, read_at: u32, net: &Network) -> Option<(u32, bool, Vec<LatticeTripwire>)> {
    if v.get("leaf_version")?.as_str()? != format!("{LATTICE_TRIPWIRED_LEAF_VERSION:x}") {
        return None;
    }
    let list = v.get("tripwires")?.as_array()?;
    if list.is_empty() || list.len() > MAX_TRIPWIRES {
        return None;
    }
    let mut tripwires = Vec::new();
    let mut seen = HashSet::new();
    for t in list {
        let outpoint = t.get("outpoint")?.as_str()?;
        let unspent = match t.get("state")?.as_str()? {
            "unspent" => true,
            "missing" => false,
            _ => return None,
        };
        if !is_outpoint(outpoint) || !seen.insert(outpoint) {
            return None;
        }
        // Optional, but a field that is there must be of its type.
        let key_sha256 = match t.get("key_sha256") {
            None => None,
            Some(k) => Some(k.as_str().filter(|k| is_hex64(k))?.to_string()),
        };
        let label = match t.get("label") {
            None => None,
            Some(l) => Some(l.as_str().filter(|l| is_label(l))?.to_string()),
        };
        tripwires.push(LatticeTripwire { outpoint: outpoint.to_string(), unspent, key_sha256, label });
    }
    let pinned: HashSet<&str> = net.lattice_tripwires.iter().copied().collect();
    if seen.len() != pinned.len() || !seen.iter().all(|o| pinned.contains(*o)) {
        return None;
    }
    let height = height(v.get("height")?)?;
    let disabled = v.get("mldsa_disabled_next_block")?.as_bool()?;
    let expected = read_at.saturating_add(1) >= height && tripwires.iter().any(|t| !t.unspent);
    if disabled != expected {
        return None;
    }
    Some((height, disabled, tripwires))
}

/// A key may be omitted; when given it must be the network's pinned key, never an API-chosen one.
fn standing_key(v: &Value, name: &str, pinned: Option<&str>) -> Option<Option<String>> {
    match v.get(name) {
        None => Some(None),
        Some(k) => {
            let key = k.as_str()?;
            if !is_hex64(key) || pinned != Some(key) {
                return None;
            }
            Some(Some(key.to_string()))
        }
    }
}

fn standing_group(v: &Value, pins: &[StandingPin], ec: bool) -> Option<Vec<StandingTripwire>> {
    let list = v.as_array()?;
    if list.is_empty() || list.len() > MAX_TRIPWIRES || list.len() != pins.len() {
        return None;
    }
    let mut seen = HashSet::new();
    let mut tripwires = Vec::new();
    for t in list {
        let outpoint = t.get("outpoint")?.as_str()?;
        let (txid, vout) = outpoint.split_once(':')?;
        let canonical_index = vout.parse::<u32>().is_ok_and(|n| n.to_string() == vout);
        if !is_hex64(txid) || !canonical_index || !seen.insert(outpoint) {
            return None;
        }
        let pin = pins.iter().find(|p| p.outpoint == outpoint)?;
        let unspent = match t.get("state")?.as_str()? {
            "unspent" => true,
            "missing" => false,
            _ => return None,
        };
        let key = standing_key(t, "key", if ec { pin.key } else { None })?;
        let key_sha256 = standing_key(t, "key_sha256", if ec { None } else { pin.key })?;
        let label = match t.get("label") {
            None => None,
            Some(l) => Some(l.as_str().filter(|l| is_label(l))?.to_string()),
        };
        tripwires.push(StandingTripwire { outpoint: outpoint.to_string(), unspent, key, key_sha256, label });
    }
    Some(tripwires)
}

/// The standing object at the current snapshot: exact height, leaf version and pinned groups, with
/// both flags following the node's next-block rule. Each group has its own outpoint set.
fn standing_state(v: &Value, read_at: u32, standing: &Standing) -> Option<StandingState> {
    if v.get("leaf_version")?.as_str()? != "e4" || height(v.get("height")?)? != standing.height {
        return None;
    }
    let ec_tripwires = standing_group(v.get("ec_tripwires")?, standing.ec, true)?;
    let mldsa_tripwires = standing_group(v.get("mldsa_tripwires")?, standing.mldsa, false)?;
    let ec_disabled = v.get("ec_disabled_next_block")?.as_bool()?;
    let mldsa_disabled = v.get("mldsa_disabled_next_block")?.as_bool()?;
    let active_next = read_at.saturating_add(1) >= standing.height;
    if ec_disabled != (active_next && ec_tripwires.iter().any(|t| !t.unspent))
        || mldsa_disabled != (active_next && mldsa_tripwires.iter().any(|t| !t.unspent))
    {
        return None;
    }
    Some(StandingState { ec_disabled, mldsa_disabled, ec_tripwires, mldsa_tripwires })
}

/// The chain the API's /api/state describes, when it is this build's network with P2MR active.
pub fn check(state: &Value) -> Result<Chain, ChainProblem> {
    check_with(state, crate::net::network())
}

/// As `check`, against the network supplied by the caller.
pub fn check_with(state: &Value, net: &Network) -> Result<Chain, ChainProblem> {
    let tip = state.get("blocks").and_then(height).ok_or(ChainProblem::WrongChain)?;
    if state.get("chain").and_then(Value::as_str) != Some("signet")
        || state.get("signet_challenge").and_then(Value::as_str) != Some(net.challenge)
    {
        return Err(ChainProblem::WrongChain);
    }
    let deployments = state.get("deployments").filter(|d| d.is_object()).ok_or(ChainProblem::WrongChain)?;
    if deployments.get("p2mr").and_then(|p| p.get("active")).and_then(Value::as_bool) != Some(true) {
        return Err(ChainProblem::P2mrInactive);
    }
    if buried(deployments, "p2mr") != Some(net.p2mr_height)
        || buried(deployments, "p2mr_mldsa44") != Some(net.mldsa44_height)
        || buried(deployments, "p2mr_tripwire") != Some(net.tripwire_height)
    {
        return Err(ChainProblem::WrongChain);
    }
    let (mldsa44_height, tripwire_height) = (Some(net.mldsa44_height), Some(net.tripwire_height));
    // Both M4 deployments, or no pq2: leaf B needs OP_CHECKSLHDSA128S, the 0xe2 leaves need H4T.
    let slhdsa128s = optional_buried(deployments, "p2mr_slhdsa128s", net.slhdsa128s_height)?;
    let lattice_height = optional_buried(deployments, "p2mr_lattice_tripwire", net.h4t)?.filter(|_| slhdsa128s.is_some());
    let m4_listed = match (deployments.get("p2mr_slhdsa128s").is_some(), deployments.get("p2mr_lattice_tripwire").is_some()) {
        (false, false) => Some(false),
        (true, false) if slhdsa128s.is_some() => Some(false),
        _ => lattice_height.map(|_| true),
    };
    // M5 never changes chain identity: a missing, unreadable or differently placed deployment just
    // leaves 0xe4 unavailable on this source.
    let m5_listed = match deployments.get("p2mr_standing") {
        None => Some(false),
        Some(_) => net.standing.as_ref()
            .filter(|s| buried(deployments, "p2mr_standing") == Some(s.height))
            .map(|_| true),
    };
    let standing_height = net.standing.as_ref().filter(|_| m5_listed == Some(true)).map(|s| s.height);
    // The state counts only for the height and leaf version the mixed address is built for, read at a
    // tip the node has reached.
    let known = state.get("tripwire").and_then(tripwire_state).filter(|(at, h3, leaf, _, _)| {
        *at <= tip && Some(*h3) == tripwire_height && *leaf == format!("{TRIPWIRED_LEAF_VERSION:x}")
    });
    let tripwire_tip = known.as_ref().map(|k| k.0);
    // The lattice state is read in the same snapshot as the M3 state (gettripwireinfo): it counts only at a
    // tip the node has reached, for H4T and leaf version 0xe2, and only when the node runs those rules.
    let tripwire = state.get("tripwire");
    // Only a snapshot of the current tip counts: an older one may predate a spent tripwire.
    let read_at = tripwire
        .filter(|t| t.get("tip_hash").and_then(Value::as_str).is_some_and(is_hex64))
        .and_then(|t| t.get("tip_height"))
        .and_then(height)
        .filter(|at| *at == tip);
    let lattice = match (lattice_height, read_at) {
        (Some(h4t), Some(at)) => tripwire.and_then(|t| t.get("lattice")).and_then(|l| lattice_state(l, at, net)).filter(|(h, _, _)| *h == h4t).map(|l| (at, l)),
        _ => None,
    };
    let standing = match (standing_height, read_at, net.standing.as_ref()) {
        (Some(_), Some(at), Some(pins)) => tripwire.and_then(|t| t.get("standing"))
            .and_then(|s| standing_state(s, at, pins)).map(|s| (at, s)),
        _ => None,
    };
    let standing_tip = standing.as_ref().map(|(at, _)| *at);
    let standing_active = standing_height.is_some_and(|h| tip >= h);
    let e4_spendable = standing_height.and_then(|h| h.checked_add(MARGIN)).is_some_and(|h| tip >= h);
    let e4_allowed = slhdsa128s.is_some() && e4_spendable
        && matches!((standing_height.and_then(|h| h.checked_add(MARGIN)), standing_tip), (Some(h), Some(at)) if at >= h);
    let c0_pq2_allowed = slhdsa128s.and_then(|h| h.max(net.p2mr_height).max(net.mldsa44_height).checked_add(MARGIN))
        .is_some_and(|h| tip >= h);
    let lattice_tip = lattice.as_ref().map(|(at, _)| *at);
    let pq2_allowed = matches!((lattice_height, lattice_tip), (Some(h), Some(t)) if t >= h.saturating_add(MARGIN) && tip >= h.saturating_add(MARGIN));
    let pq2_spendable = lattice_height.is_some_and(|h| tip >= h.saturating_add(MARGIN));
    let mldsa44_allowed = mldsa44_height.is_some_and(|h| tip >= h.saturating_add(MARGIN));
    let mixed_allowed = matches!((tripwire_height, tripwire_tip), (Some(h3), Some(t)) if t >= h3.saturating_add(MARGIN));
    Ok(Chain {
        tip,
        tip_time: state.get("time").and_then(Value::as_u64),
        mldsa44_height,
        mldsa44_allowed,
        tripwire_height,
        tripwire_tip,
        ec_disabled: known.as_ref().map(|k| k.3),
        tripwires: known.map(|k| k.4).unwrap_or_default(),
        mixed_allowed,
        lattice_height,
        lattice_tip,
        mldsa_disabled: lattice.as_ref().map(|(_, l)| l.1),
        lattice_tripwires: lattice.map(|(_, l)| l.2).unwrap_or_default(),
        pq2_allowed,
        pq2_spendable,
        m4_listed,
        source_not_upgraded: false,
        m5_listed,
        standing_height,
        standing_tip,
        standing_ec_disabled: standing.as_ref().map(|(_, s)| s.ec_disabled),
        standing_mldsa_disabled: standing.as_ref().map(|(_, s)| s.mldsa_disabled),
        standing_ec_tripwires: standing.as_ref().map(|(_, s)| s.ec_tripwires.clone()).unwrap_or_default(),
        standing_mldsa_tripwires: standing.map(|(_, s)| s.mldsa_tripwires).unwrap_or_default(),
        standing_active,
        e4_allowed,
        e4_spendable,
        c0_pq2_allowed,
        m5_not_upgraded: false,
        one_source: false,
    })
}

impl Chain {
    /// nLockTime of the wallet's transactions: M3's height while the mixed address may be handed out,
    /// else M1's while the ML-DSA-44 one may, else 0 (spendLockTime in chain.ts).
    pub fn lock_time(&self) -> u32 {
        if self.mixed_allowed {
            if let Some(h3) = self.tripwire_height {
                return h3;
            }
        }
        if self.mldsa44_allowed {
            return self.mldsa44_height.unwrap_or(0);
        }
        0
    }

    /// nLockTime of a transaction the wallet builds: H4T when it creates a pq2 output (change included),
    /// which it does only while pq2 is open; otherwise as `lock_time`.
    pub fn lock_time_for(&self, creates_pq2: bool) -> u32 {
        match self.lattice_height {
            Some(h4t) if creates_pq2 && self.pq2_allowed => h4t,
            _ => self.lock_time(),
        }
    }

    /// The receiving and change template for version 2, recomputed from the current chain.
    pub fn v2_template(&self) -> Option<&'static str> {
        if self.e4_allowed {
            Some("e4-hybrid3")
        } else if self.c0_pq2_allowed {
            Some("c0-pq2")
        } else {
            None
        }
    }

    /// Height nLockTime for any transaction creating an e4-hybrid3 output, change included: the higher
    /// of the existing funding lock time and H5. Refuses a closed gate or a lock time consensus reads
    /// as a time. A caller must handle the error and recheck this gate when confirming the spend.
    pub fn e4_lock_time(&self, creates_pq2: bool) -> Result<u32, E4LockTimeError> {
        if !self.e4_allowed {
            return Err(E4LockTimeError::Closed);
        }
        let h5 = self.standing_height.ok_or(E4LockTimeError::Closed)?;
        let t = self.lock_time_for(creates_pq2).max(h5);
        if t >= LOCKTIME_THRESHOLD {
            return Err(E4LockTimeError::NotAHeight(t));
        }
        Ok(t)
    }

    /// The permitted e4-hybrid3 leaves in witness-size order; an unknown state leaves SLH-DSA alone.
    pub fn e4_spend_paths(&self) -> Vec<Path> {
        let mut paths = Vec::new();
        if let (Some(ec), Some(mldsa)) = (self.standing_ec_disabled, self.standing_mldsa_disabled) {
            if !ec { paths.push(Path::Schnorr); }
            if !mldsa { paths.push(Path::Mldsa44); }
        }
        paths.push(Path::Slhdsa128s);
        paths
    }

    /// Status of a verified e4-hybrid3 output at its confirmation height, or unconfirmed (None).
    pub fn e4_status(&self, height: Option<u32>) -> Option<Pq2Status> {
        let h5 = self.standing_height?;
        Some(match height {
            None => Pq2Status::Pending,
            Some(h) if h >= h5 => Pq2Status::Protected,
            Some(_) => Pq2Status::Unprotected,
        })
    }

    /// The leaf a spend from the mixed address takes: Schnorr while elliptic-curve checks are on, ML-DSA-44
    /// once they are off, none while that is unknown.
    pub fn mixed_path(&self) -> Option<Path> {
        self.ec_disabled.map(|off| if off { Path::Mldsa44 } else { Path::Schnorr })
    }

    /// Whether a pq2 spend may go through the ML-DSA-44 leaf, when the user asks for it: only while the node
    /// reports that ML-DSA-44 checks in 0xe2 leaves still work in the next block. Unknown means no.
    pub fn pq2_mldsa44_allowed(&self) -> bool {
        self.mldsa_disabled == Some(false)
    }

    /// The leaf a pq2 spend takes: SLH-DSA unless the user asks for ML-DSA-44 and that is allowed.
    pub fn pq2_path(&self, wanted: Option<Path>) -> Path {
        if wanted == Some(Path::Mldsa44) && self.pq2_mldsa44_allowed() {
            Path::Mldsa44
        } else {
            Path::Slhdsa128s
        }
    }

    /// The status of a verified pq2 output (one whose tree the wallet has checked is exactly its own S1 and
    /// SLH1 at 0xe2) confirmed at `height`, or unconfirmed (None); None when H4T is unknown.
    pub fn pq2_status(&self, height: Option<u32>) -> Option<Pq2Status> {
        let h4t = self.lattice_height?;
        Some(match height {
            None => Pq2Status::Pending,
            Some(h) if h >= h4t => Pq2Status::Protected,
            Some(_) => Pq2Status::Unprotected,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) fn state(tip: u32, ec_disabled: bool) -> Value {
        json!({
            "chain": "signet",
            "signet_challenge": ARK0_CHALLENGE,
            "blocks": tip,
            "time": 1760000000u64,
            "deployments": {
                "p2mr": {"type": "buried", "active": true, "height": 1},
                "p2mr_mldsa44": {"type": "buried", "active": true, "height": 8600},
                "p2mr_tripwire": {"type": "buried", "active": true, "height": 30000}
            },
            "tripwire": {
                "tip_hash": "00".repeat(32), "tip_height": tip, "height": 30000, "leaf_version": "e0",
                "tripwires": [{"outpoint": format!("{}:0", "ab".repeat(32)), "state": if ec_disabled { "missing" } else { "unspent" }}],
                "ec_disabled_next_block": ec_disabled
            }
        })
    }

    /// A state from a node that runs the M4 rules: both deployments, and the lattice tripwire state in
    /// gettripwireinfo's `lattice` object.
    pub(crate) fn m4_state(tip: u32, mldsa_disabled: bool) -> Value {
        let mut s = state(tip, false);
        s["deployments"]["p2mr_slhdsa128s"] = json!({"type": "buried", "active": tip >= 32000, "height": 32000});
        s["deployments"]["p2mr_lattice_tripwire"] = json!({"type": "buried", "active": tip >= H4T, "height": H4T});
        s["tripwire"]["lattice"] = json!({
            "height": H4T, "leaf_version": "e2",
            "tripwires": [
                {"outpoint": format!("{LATTICE_TRIPWIRE_TXID}:0"), "state": "unspent", "key_sha256": "591dae318a0fdde81a590eab8c8581e07657d2c30b97cf31d87bafe636c92805", "label": "NUMS ML-DSA-44"},
                {"outpoint": format!("{LATTICE_TRIPWIRE_TXID}:1"), "state": if mldsa_disabled { "missing" } else { "unspent" }, "label": "destroyed key"},
                {"outpoint": format!("{LATTICE_TRIPWIRE_TXID}:2"), "state": "unspent"}
            ],
            "mldsa_disabled_next_block": mldsa_disabled
        });
        s
    }

    /// A node with M5 configured, including the metadata it fixes for Ark-0.
    pub(crate) fn m5_state(tip: u32, ec_disabled: bool, mldsa_disabled: bool) -> Value {
        let mut s = m4_state(tip, false);
        s["deployments"]["p2mr_standing"] = json!({"type": "buried", "active": tip >= H5, "height": H5});
        s["tripwire"]["standing"] = json!({
            "height": H5, "leaf_version": "e4",
            "ec_tripwires": [{
                "outpoint": "4319a38c0842846474ff038b54f22aec844147a97c2abc462bfb92957c1bc3a0:1",
                "state": if ec_disabled { "missing" } else { "unspent" },
                "key": "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0",
                "label": "BIP-341 NUMS"
            }],
            "mldsa_tripwires": [{
                "outpoint": "aac5a1fef01545c338de92bceda520684a49682f2ec546900a4dbe99eba8827c:0",
                "state": if mldsa_disabled { "missing" } else { "unspent" },
                "key_sha256": "591dae318a0fdde81a590eab8c8581e07657d2c30b97cf31d87bafe636c92805",
                "label": "NUMS ML-DSA-44"
            }],
            "ec_disabled_next_block": ec_disabled,
            "mldsa_disabled_next_block": mldsa_disabled
        });
        s
    }

    /// An unspent snapshot for an explicit network, independent of this build's loaded parameters.
    pub(crate) fn m5_state_with(tip: u32, net: &Network) -> Value {
        let mut s = m5_state(tip, false, false);
        s["signet_challenge"] = json!(net.challenge);
        for (name, height) in [
            ("p2mr", net.p2mr_height), ("p2mr_mldsa44", net.mldsa44_height),
            ("p2mr_tripwire", net.tripwire_height), ("p2mr_slhdsa128s", net.slhdsa128s_height),
            ("p2mr_lattice_tripwire", net.h4t),
        ] {
            s["deployments"][name] = json!({"type": "buried", "active": tip >= height, "height": height});
        }
        s["tripwire"]["height"] = json!(net.tripwire_height);
        s["tripwire"]["lattice"]["height"] = json!(net.h4t);
        s["tripwire"]["lattice"]["tripwires"] = json!(net.lattice_tripwires.iter()
            .map(|outpoint| json!({"outpoint": outpoint, "state": "unspent"})).collect::<Vec<_>>());
        match net.standing {
            Some(standing) => {
                s["deployments"]["p2mr_standing"] = json!({"type": "buried", "active": tip >= standing.height, "height": standing.height});
                s["tripwire"]["standing"]["height"] = json!(standing.height);
                for (group, pins, key_field) in [
                    ("ec_tripwires", standing.ec, "key"), ("mldsa_tripwires", standing.mldsa, "key_sha256"),
                ] {
                    s["tripwire"]["standing"][group] = json!(pins.iter().map(|pin| {
                        let mut wire = json!({"outpoint": pin.outpoint, "state": "unspent"});
                        if let Some(key) = pin.key { wire[key_field] = json!(key); }
                        wire
                    }).collect::<Vec<_>>());
                }
            }
            None => {
                s["deployments"].as_object_mut().unwrap().remove("p2mr_standing");
                s["tripwire"].as_object_mut().unwrap().remove("standing");
            }
        }
        s
    }

    fn assert_standing_unknown(c: &Chain) {
        assert_eq!((c.standing_tip, c.standing_ec_disabled, c.standing_mldsa_disabled), (None, None, None));
        assert!(c.standing_ec_tripwires.is_empty() && c.standing_mldsa_tripwires.is_empty());
        assert!(!c.e4_allowed);
        assert_eq!(c.e4_spend_paths(), vec![Path::Slhdsa128s]);
        assert_eq!((c.e4_lock_time(false), c.e4_lock_time(true)), (Err(E4LockTimeError::Closed), Err(E4LockTimeError::Closed)));
    }

    #[test]
    fn e4_funding_lock_time_rejects_standing_heights_read_as_time() {
        assert_eq!(LOCKTIME_THRESHOLD, 500_000_000);
        for h5 in [LOCKTIME_THRESHOLD - 1, LOCKTIME_THRESHOLD] {
            let net = Network {
                standing: Some(Standing { height: h5, ..crate::net::RELEASE.standing.unwrap() }),
                ..crate::net::RELEASE
            };
            let tip = h5 + MARGIN;
            let c = check_with(&m5_state_with(tip, &net), &net).unwrap();
            assert!(c.e4_allowed && c.pq2_allowed);
            assert_eq!((c.standing_tip, c.standing_ec_disabled, c.standing_mldsa_disabled), (Some(tip), Some(false), Some(false)));
            let expected = if h5 == LOCKTIME_THRESHOLD { Err(E4LockTimeError::NotAHeight(h5)) } else { Ok(h5) };
            assert_eq!(c.e4_lock_time(false), expected);
            assert_eq!(c.e4_lock_time(true), expected);
        }
        assert!(E4LockTimeError::NotAHeight(LOCKTIME_THRESHOLD).to_string().contains("500000000"));
        assert_eq!(E4LockTimeError::Closed.to_string(), "No e4-hybrid3 output may be made now.");
    }

    #[test]
    fn e4_funding_lock_time_checks_the_pq2_lock_against_the_height_boundary() {
        for h4t in [LOCKTIME_THRESHOLD - 1, LOCKTIME_THRESHOLD] {
            let net = Network { h4t, ..crate::net::RELEASE };
            let c = check_with(&m5_state_with(h4t + MARGIN, &net), &net).unwrap();
            assert!(c.e4_allowed && c.pq2_allowed);
            assert_eq!(c.lock_time_for(true), h4t);
            assert_eq!(c.e4_lock_time(false), Ok(H5));
            let expected = if h4t == LOCKTIME_THRESHOLD { Err(E4LockTimeError::NotAHeight(h4t)) } else { Ok(h4t) };
            assert_eq!(c.e4_lock_time(true), expected);
        }
    }

    #[test]
    fn e4_funding_lock_time_keeps_valid_values_on_release_and_private_networks() {
        const PINS: [StandingPin; 1] = [StandingPin {
            outpoint: "abababababababababababababababababababababababababababababababab:0",
            key: None,
        }];
        let private = Network {
            challenge: "51", p2mr_height: 1, mldsa44_height: 2, tripwire_height: 3, slhdsa128s_height: 4,
            h4t: 120,
            lattice_tripwires: &["abababababababababababababababababababababababababababababababab:1"],
            standing: Some(Standing { height: 100, ec: &PINS, mldsa: &PINS }),
            ..crate::net::RELEASE
        };
        for (net, tip, ordinary, pq2) in [
            (Network { ..crate::net::RELEASE }, H5 + MARGIN, 73_000, 73_000),
            (private, 126, 100, 120),
        ] {
            let mut c = check_with(&m5_state_with(tip, &net), &net).unwrap();
            assert!(c.e4_allowed && c.pq2_allowed);
            assert_eq!(c.e4_lock_time(false), Ok(ordinary));
            assert_eq!(c.e4_lock_time(true), Ok(pq2));
            // Missing height is a closed gate even if a caller retained an old allowed flag.
            c.standing_height = None;
            assert_eq!((c.e4_lock_time(false), c.e4_lock_time(true)), (Err(E4LockTimeError::Closed), Err(E4LockTimeError::Closed)));
        }
    }

    #[test]
    fn standing_outpoints_accept_canonical_u32_indices_and_reject_other_forms() {
        const PINS: [StandingPin; 2] = [
            StandingPin {
                outpoint: "abababababababababababababababababababababababababababababababab:1000000",
                key: None,
            },
            StandingPin {
                outpoint: "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd:4294967295",
                key: None,
            },
        ];
        let net = Network {
            standing: Some(Standing { height: H5, ec: &PINS, mldsa: &PINS }),
            ..crate::net::RELEASE
        };
        let s = m5_state_with(H5 + MARGIN, &net);
        let c = check_with(&s, &net).unwrap();
        assert!(c.e4_allowed);
        assert_eq!((c.standing_tip, c.standing_ec_disabled, c.standing_mldsa_disabled), (Some(H5 + MARGIN), Some(false), Some(false)));
        for group in [&c.standing_ec_tripwires, &c.standing_mldsa_tripwires] {
            assert_eq!(group.iter().map(|wire| wire.outpoint.as_str()).collect::<Vec<_>>(), PINS.iter().map(|pin| pin.outpoint).collect::<Vec<_>>());
        }
        for group in ["ec_tripwires", "mldsa_tripwires"] {
            for (index, vout) in [(0, "01000000"), (1, "4294967296"), (0, "+1000000")] {
                let mut bad = s.clone();
                let (txid, _) = PINS[index].outpoint.split_once(':').unwrap();
                bad["tripwire"]["standing"][group][index]["outpoint"] = json!(format!("{txid}:{vout}"));
                assert_standing_unknown(&check_with(&bad, &net).unwrap());
            }
            for (index, pin) in PINS.iter().enumerate() {
                let mut bad = s.clone();
                bad["tripwire"]["standing"][group][index]["outpoint"] = json!(pin.outpoint.to_ascii_uppercase());
                assert_standing_unknown(&check_with(&bad, &net).unwrap());
                // The M3 and lattice readers accept the same canonical indices.
                assert!(is_outpoint(pin.outpoint));
            }
        }
    }

    #[test]
    fn m3_and_lattice_outpoints_require_canonical_u32_indices() {
        let net = Network {
            lattice_tripwires: &[
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1000000",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:4294967295",
            ],
            ..crate::net::RELEASE
        };
        let tip = H4T + MARGIN;
        let mut s = m5_state_with(tip, &net);
        s["tripwire"]["tripwires"] = s["tripwire"]["lattice"]["tripwires"].clone();
        s["tripwire"]["ec_disabled_next_block"] = json!(false);
        assert!(tripwire_state(&s["tripwire"]).is_some());
        assert!(lattice_state(&s["tripwire"]["lattice"], tip, &net).is_some());
        // Pin the malformed value too, so a mismatch cannot explain the lattice rejection.
        const BAD_PINS: [&[&str]; 4] = [
            &[
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:01",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:4294967295",
            ],
            &[
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:+1",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:4294967295",
            ],
            &[
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:4294967296",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:4294967295",
            ],
            &[
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:4294967295",
            ],
        ];
        for pins in BAD_PINS {
            let outpoint = pins[0];
            let bad_net = Network { lattice_tripwires: pins, ..net };
            s["tripwire"]["tripwires"][0]["outpoint"] = json!(outpoint);
            s["tripwire"]["lattice"]["tripwires"][0]["outpoint"] = json!(outpoint);
            assert!(tripwire_state(&s["tripwire"]).is_none(), "{outpoint}");
            assert!(lattice_state(&s["tripwire"]["lattice"], tip, &bad_net).is_none(), "{outpoint}");
        }
    }

    #[test]
    fn standing_deployments_never_change_chain_identity_or_existing_gates() {
        let baseline = serde_json::to_value(check(&m4_state(H5 + 6, false)).unwrap()).unwrap();
        for deployment in [
            None,
            Some(json!({"type": "bip9", "height": H5})),
            Some(json!({"type": "buried"})),
            Some(json!({"type": "buried", "height": H5 - 1})),
            Some(json!({"type": "buried", "height": H5 + 1})),
            Some(json!({"type": "buried", "height": "73000"})),
            Some(json!(null)), Some(json!([])), Some(json!(false)),
        ] {
            let mut s = m5_state(H5 + 6, false, false);
            match deployment.as_ref() {
                Some(d) => s["deployments"]["p2mr_standing"] = d.clone(),
                None => { s["deployments"].as_object_mut().unwrap().remove("p2mr_standing"); }
            }
            let c = check(&s).unwrap();
            assert_eq!(c.m5_listed, if deployment.is_none() { Some(false) } else { None });
            assert_eq!(c.standing_height, None);
            assert!(!c.standing_active && !c.e4_spendable);
            assert_standing_unknown(&c);
            assert_eq!(c.v2_template(), Some("c0-pq2"));
            assert_eq!((c.lock_time(), c.lock_time_for(true)), (TRIPWIRE_HEIGHT, H4T));
            let actual = serde_json::to_value(&c).unwrap();
            for (name, value) in baseline.as_object().unwrap() {
                // The baseline includes the new fields; compare every pre-M5 field by name.
                if ["tip", "tip_time", "mldsa44_height", "mldsa44_allowed", "tripwire_height",
                    "tripwire_tip", "ec_disabled", "tripwires", "mixed_allowed", "lattice_height",
                    "lattice_tip", "mldsa_disabled", "lattice_tripwires", "pq2_allowed", "pq2_spendable",
                    "m4_listed", "source_not_upgraded"].contains(&name.as_str())
                {
                    assert_eq!(&actual[name], value, "{name}: {deployment:?}");
                }
            }
        }
    }

    #[test]
    fn a_pre_activation_standing_snapshot_is_known_even_when_both_groups_are_missing() {
        let mut s = m5_state(H5 - 100, false, false);
        for group in ["ec_tripwires", "mldsa_tripwires"] {
            s["tripwire"]["standing"][group][0]["state"] = json!("missing");
        }
        let c = check(&s).unwrap();
        assert_eq!((c.m5_listed, c.standing_height, c.standing_tip), (Some(true), Some(H5), Some(H5 - 100)));
        assert_eq!((c.standing_ec_disabled, c.standing_mldsa_disabled), (Some(false), Some(false)));
        assert!(!c.standing_active && !c.e4_allowed && !c.e4_spendable);
        assert!(!c.standing_ec_tripwires[0].unspent && !c.standing_mldsa_tripwires[0].unspent);
    }

    #[test]
    fn version_two_switches_templates_at_h5_plus_six_and_back_on_a_reorganization() {
        assert_eq!(crate::net::RELEASE.v2_first_height, V2_FIRST_HEIGHT);
        for (tip, open) in [(H5 + 5, false), (H5 + 6, true), (H5 + 5, false)] {
            let c = check(&m5_state(tip, false, false)).unwrap();
            assert_eq!((c.standing_height, c.standing_tip), (Some(H5), Some(tip)));
            assert_eq!((c.standing_ec_disabled, c.standing_mldsa_disabled), (Some(false), Some(false)));
            assert!(c.standing_active && c.c0_pq2_allowed);
            assert_eq!((c.e4_allowed, c.e4_spendable), (open, open));
            assert_eq!(c.v2_template(), Some(if open { "e4-hybrid3" } else { "c0-pq2" }));
            assert_eq!(c.standing_ec_tripwires[0].key.as_deref(), Some("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"));
            assert_eq!(c.standing_ec_tripwires[0].label.as_deref(), Some("BIP-341 NUMS"));
            assert_eq!(c.standing_mldsa_tripwires[0].key_sha256.as_deref(), Some("591dae318a0fdde81a590eab8c8581e07657d2c30b97cf31d87bafe636c92805"));
            assert_eq!(c.standing_mldsa_tripwires[0].label.as_deref(), Some("NUMS ML-DSA-44"));
        }
        assert!(!check(&m5_state(H5 - 1, false, false)).unwrap().standing_active);
        assert!(check(&m5_state(H5, false, false)).unwrap().standing_active);
    }

    #[test]
    fn standing_flags_follow_each_group_only_when_the_next_block_reaches_h5() {
        for (group, flag) in [("ec_tripwires", "ec_disabled_next_block"), ("mldsa_tripwires", "mldsa_disabled_next_block")] {
            for missing in [false, true] {
                for tip in [H5 - 2, H5 - 1, H5, H5 + 6] {
                    let mut s = m5_state(tip, false, false);
                    s["tripwire"]["standing"][group][0]["state"] = json!(if missing { "missing" } else { "unspent" });
                    let expected = tip >= H5 - 1 && missing;
                    s["tripwire"]["standing"][flag] = json!(expected);
                    let c = check(&s).unwrap();
                    assert_eq!(c.standing_tip, Some(tip), "{group}: {tip}, {missing}");
                    assert_eq!(c.standing_ec_disabled, Some(group == "ec_tripwires" && expected));
                    assert_eq!(c.standing_mldsa_disabled, Some(group == "mldsa_tripwires" && expected));
                    s["tripwire"]["standing"][flag] = json!(!expected);
                    assert_standing_unknown(&check(&s).unwrap());
                }
            }
        }
    }

    #[test]
    fn check_with_reads_two_pinned_outpoints_and_keeps_the_groups_independent() {
        const PINS: [StandingPin; 2] = [
            StandingPin {
                outpoint: "0000000000000000000000000000000000000000000000000000000000000000:0",
                key: Some("0000000000000000000000000000000000000000000000000000000000000000"),
            },
            StandingPin {
                outpoint: "1111111111111111111111111111111111111111111111111111111111111111:1",
                key: Some("1111111111111111111111111111111111111111111111111111111111111111"),
            },
        ];
        let net = Network { standing: Some(Standing { height: H5, ec: &PINS, mldsa: &PINS }), ..crate::net::RELEASE };
        for (group, flag, ec) in [("ec_tripwires", "ec_disabled_next_block", true), ("mldsa_tripwires", "mldsa_disabled_next_block", false)] {
            let mut s = m5_state(H5 + 6, false, false);
            for (name, key) in [("ec_tripwires", "key"), ("mldsa_tripwires", "key_sha256")] {
                s["tripwire"]["standing"][name] = json!(PINS.iter().map(|p| {
                    let mut wire = json!({"outpoint": p.outpoint, "state": "unspent"});
                    wire[key] = json!(p.key.unwrap());
                    wire
                }).collect::<Vec<_>>());
            }
            s["tripwire"]["standing"][group][1]["state"] = json!("missing");
            s["tripwire"]["standing"][flag] = json!(true);
            let c = check_with(&s, &net).unwrap();
            assert!(c.e4_allowed);
            assert_eq!((c.standing_ec_disabled, c.standing_mldsa_disabled), (Some(ec), Some(!ec)));
            assert_eq!((c.standing_ec_tripwires.len(), c.standing_mldsa_tripwires.len()), (2, 2));
            // Each group's copy of a shared outpoint has its own state.
            assert_eq!(c.standing_ec_tripwires[1].unspent, !ec);
            assert_eq!(c.standing_mldsa_tripwires[1].unspent, ec);
            s["tripwire"]["standing"][flag] = json!(false);
            assert_standing_unknown(&check_with(&s, &net).unwrap());
            // A pinned outpoint may not be omitted or repeated within either group.
            s["tripwire"]["standing"][flag] = json!(true);
            let valid = s.clone();
            s["tripwire"]["standing"][group].as_array_mut().unwrap().pop();
            assert_standing_unknown(&check_with(&s, &net).unwrap());
            let mut s = valid;
            s["tripwire"]["standing"][group][1] = s["tripwire"]["standing"][group][0].clone();
            assert_standing_unknown(&check_with(&s, &net).unwrap());
        }
    }

    #[test]
    fn unpinned_keys_must_be_absent_and_a_network_without_standing_has_no_e4() {
        const PINS: [StandingPin; 1] = [StandingPin {
            outpoint: "0000000000000000000000000000000000000000000000000000000000000000:0",
            key: None,
        }];
        let net = Network { standing: Some(Standing { height: H5, ec: &PINS, mldsa: &PINS }), ..crate::net::RELEASE };
        let mut s = m5_state(H5 + 6, false, false);
        for group in ["ec_tripwires", "mldsa_tripwires"] {
            s["tripwire"]["standing"][group] = json!([{"outpoint": PINS[0].outpoint, "state": "unspent"}]);
        }
        assert!(check_with(&s, &net).unwrap().e4_allowed);
        // A single outpoint may be in both groups with different states.
        s["tripwire"]["standing"]["ec_tripwires"][0]["state"] = json!("missing");
        s["tripwire"]["standing"]["ec_disabled_next_block"] = json!(true);
        let c = check_with(&s, &net).unwrap();
        assert_eq!((c.standing_ec_disabled, c.standing_mldsa_disabled), (Some(true), Some(false)));
        for (group, key) in [("ec_tripwires", "key"), ("mldsa_tripwires", "key_sha256")] {
            let mut bad = s.clone();
            bad["tripwire"]["standing"][group][0][key] = json!("00".repeat(32));
            assert_standing_unknown(&check_with(&bad, &net).unwrap());
        }
        let net = Network { standing: None, ..crate::net::RELEASE };
        for h in [1, H5, H5 + 1] {
            let mut s = m5_state(H5 + 6, false, false);
            s["deployments"]["p2mr_standing"]["height"] = json!(h);
            let c = check_with(&s, &net).unwrap();
            assert_eq!((c.m5_listed, c.standing_height), (None, None));
            assert!(!c.e4_spendable && c.pq2_allowed && c.c0_pq2_allowed);
            assert_standing_unknown(&c);
        }
    }

    #[test]
    fn check_with_uses_its_network_for_lattice_outpoints_too() {
        const LATTICE: [&str; 1] = ["0000000000000000000000000000000000000000000000000000000000000000:0"];
        let net = Network { lattice_tripwires: &LATTICE, ..crate::net::RELEASE };
        let mut s = m4_state(H4T + 6, false);
        s["tripwire"]["lattice"]["tripwires"] = json!([{"outpoint": LATTICE[0], "state": "unspent"}]);
        assert!(check_with(&s, &net).unwrap().pq2_allowed);
        assert!(!check(&s).unwrap().pq2_allowed);
    }

    #[test]
    fn e4_spend_paths_follow_both_flags_and_unknown_leaves_slh_alone() {
        for (ec, mldsa, paths) in [
            (false, false, vec![Path::Schnorr, Path::Mldsa44, Path::Slhdsa128s]),
            (true, false, vec![Path::Mldsa44, Path::Slhdsa128s]),
            (false, true, vec![Path::Schnorr, Path::Slhdsa128s]),
            (true, true, vec![Path::Slhdsa128s]),
        ] {
            let c = check(&m5_state(H5 + 6, ec, mldsa)).unwrap();
            assert!(c.e4_allowed);
            assert_eq!(c.e4_spend_paths(), paths);
        }
        let mut s = m5_state(H5 + 6, false, false);
        s["tripwire"].as_object_mut().unwrap().remove("standing");
        let c = check(&s).unwrap();
        assert_standing_unknown(&c);
        assert!(c.e4_spendable && c.standing_active && c.pq2_allowed);
    }

    #[test]
    fn e4_funding_lock_time_never_goes_below_the_standing_height() {
        let c = check(&m5_state(H5 + 6, false, false)).unwrap();
        assert_eq!((c.e4_lock_time(false), c.e4_lock_time(true)), (Ok(H5), Ok(H5)));
        assert_eq!((c.lock_time(), c.lock_time_for(false), c.lock_time_for(true)), (TRIPWIRE_HEIGHT, TRIPWIRE_HEIGHT, H4T));
        let mut unknown = m5_state(H5 + 6, false, false);
        unknown["tripwire"].as_object_mut().unwrap().remove("standing");
        for s in [m5_state(H5 + 5, false, false), unknown, m4_state(H5 + 6, false)] {
            let c = check(&s).unwrap();
            assert_eq!((c.e4_lock_time(false), c.e4_lock_time(true)), (Err(E4LockTimeError::Closed), Err(E4LockTimeError::Closed)));
        }
        // On another network the existing pq2 lock may be higher than its standing height.
        let net = Network { standing: Some(Standing { height: 33_000, ..crate::net::RELEASE.standing.unwrap() }), ..crate::net::RELEASE };
        let mut s = m5_state(H4T + 6, false, false);
        s["deployments"]["p2mr_standing"]["height"] = json!(33_000);
        s["tripwire"]["standing"]["height"] = json!(33_000);
        let c = check_with(&s, &net).unwrap();
        assert_eq!((c.e4_lock_time(false), c.e4_lock_time(true)), (Ok(33_000), Ok(H4T)));
    }

    #[test]
    fn e4_status_uses_the_confirmation_height_and_requires_a_standing_deployment() {
        let c = check(&m5_state(H5 + 6, false, false)).unwrap();
        assert_eq!(c.e4_status(Some(H5 - 1)), Some(Pq2Status::Unprotected));
        assert_eq!(c.e4_status(Some(H5)), Some(Pq2Status::Protected));
        assert_eq!(c.e4_status(Some(H5 + 1)), Some(Pq2Status::Protected));
        assert_eq!(c.e4_status(None), Some(Pq2Status::Pending));
        let c = check(&m4_state(H5 + 6, false)).unwrap();
        for h in [None, Some(H5 - 1), Some(H5)] { assert_eq!(c.e4_status(h), None); }
    }

    #[test]
    fn c0_pq2_requires_all_three_opcode_deployments_and_six_blocks() {
        for (tip, allowed) in [(32_005, false), (32_006, true)] {
            let c = check(&m4_state(tip, false)).unwrap();
            assert_eq!(c.c0_pq2_allowed, allowed);
            assert_eq!(c.v2_template(), if allowed { Some("c0-pq2") } else { None });
        }
        for deployment in [None, Some(json!({"type": "bip9", "height": SLHDSA128S_HEIGHT})), Some(json!({"type": "buried"}))] {
            let mut s = m5_state(H5 + 6, false, false);
            match deployment {
                None => { s["deployments"].as_object_mut().unwrap().remove("p2mr_slhdsa128s"); }
                Some(d) => s["deployments"]["p2mr_slhdsa128s"] = d,
            }
            let c = check(&s).unwrap();
            assert!(!c.c0_pq2_allowed && !c.e4_allowed);
            assert_eq!(c.v2_template(), None);
            assert_eq!(c.standing_tip, Some(H5 + 6));
        }
    }

    #[test]
    fn standing_snapshots_require_the_current_tip_and_strict_field_types() {
        let unknown = |s: &Value, what: &str| {
            let c = check(s).unwrap();
            assert_eq!(c.standing_height, Some(H5), "{what}");
            assert!(c.standing_active && c.e4_spendable && c.c0_pq2_allowed, "{what}");
            assert_standing_unknown(&c);
        };
        for at in [H5 + 5, H5 + 7] {
            let mut s = m5_state(H5 + 6, false, false);
            s["tripwire"]["tip_height"] = json!(at);
            unknown(&s, "another snapshot tip");
        }
        for name in ["tip_height", "tip_hash"] {
            let mut s = m5_state(H5 + 6, false, false);
            s["tripwire"].as_object_mut().unwrap().remove(name);
            unknown(&s, name);
            for bad in [json!(null), json!(false), json!([]), json!({}), json!("wrong"), json!(-1)] {
                let mut s = m5_state(H5 + 6, false, false);
                s["tripwire"][name] = bad;
                unknown(&s, name);
            }
        }
        let mut s = m5_state(H5 + 6, false, false);
        s["tripwire"]["tip_hash"] = json!("AB".repeat(32));
        unknown(&s, "upper-case hash");
        for bad in [json!(null), json!(false), json!([]), json!("e4")] {
            let mut s = m5_state(H5 + 6, false, false);
            s["tripwire"]["standing"] = bad;
            unknown(&s, "standing is not an object");
        }
        let mut s = m5_state(H5 + 6, false, false);
        s["tripwire"].as_object_mut().unwrap().remove("standing");
        unknown(&s, "no standing object");
        for name in ["height", "leaf_version", "ec_tripwires", "mldsa_tripwires", "ec_disabled_next_block", "mldsa_disabled_next_block"] {
            let mut s = m5_state(H5 + 6, false, false);
            s["tripwire"]["standing"].as_object_mut().unwrap().remove(name);
            unknown(&s, name);
        }
        for (name, bad) in [
            ("height", json!(null)), ("height", json!("73000")), ("height", json!(false)),
            ("height", json!(-1)), ("height", json!(1.5)), ("height", json!(4_294_967_296u64)),
            ("height", json!(H5 - 1)), ("height", json!(H5 + 1)),
            ("leaf_version", json!("c0")), ("leaf_version", json!("E4")),
            ("leaf_version", json!(228)), ("leaf_version", json!(null)),
            ("ec_disabled_next_block", json!("false")), ("ec_disabled_next_block", json!(0)),
            ("ec_disabled_next_block", json!(null)), ("ec_disabled_next_block", json!([])),
            ("mldsa_disabled_next_block", json!("false")), ("mldsa_disabled_next_block", json!(0)),
            ("mldsa_disabled_next_block", json!(null)), ("mldsa_disabled_next_block", json!({})),
        ] {
            let mut s = m5_state(H5 + 6, false, false);
            s["tripwire"]["standing"][name] = bad;
            unknown(&s, name);
        }
        for (group, key) in [("ec_tripwires", "key"), ("mldsa_tripwires", "key_sha256")] {
            for bad in [json!(null), json!(false), json!({}), json!("outpoint"), json!([]),
                json!((0..17).map(|i| json!({"outpoint": format!("{}:{i}", "ab".repeat(32)), "state": "unspent"})).collect::<Vec<_>>())]
            {
                let mut s = m5_state(H5 + 6, false, false);
                s["tripwire"]["standing"][group] = bad;
                unknown(&s, group);
            }
            let mut s = m5_state(H5 + 6, false, false);
            let duplicate = s["tripwire"]["standing"][group][0].clone();
            s["tripwire"]["standing"][group].as_array_mut().unwrap().push(duplicate);
            unknown(&s, "duplicate outpoint");
            for name in ["outpoint", "state"] {
                let mut s = m5_state(H5 + 6, false, false);
                s["tripwire"]["standing"][group][0].as_object_mut().unwrap().remove(name);
                unknown(&s, name);
                for bad in [json!(null), json!(false), json!([]), json!({}), json!(1)] {
                    let mut s = m5_state(H5 + 6, false, false);
                    s["tripwire"]["standing"][group][0][name] = bad;
                    unknown(&s, name);
                }
            }
            for bad in [json!("ab:0"), json!(format!("{}:0", "ab".repeat(32))), json!(format!("{}:01", "ab".repeat(32)))] {
                let mut s = m5_state(H5 + 6, false, false);
                s["tripwire"]["standing"][group][0]["outpoint"] = bad;
                unknown(&s, "wrong outpoint");
            }
            let mut s = m5_state(H5 + 6, false, false);
            s["tripwire"]["standing"][group][0]["state"] = json!("spent");
            unknown(&s, "unknown outpoint state");
            for name in [key, "label"] {
                for bad in [json!(null), json!(false), json!([]), json!({}), json!(1)] {
                    let mut s = m5_state(H5 + 6, false, false);
                    s["tripwire"]["standing"][group][0][name] = bad;
                    unknown(&s, name);
                }
            }
            for bad in [json!("abc"), json!("AB".repeat(32)), json!("00".repeat(32))] {
                let mut s = m5_state(H5 + 6, false, false);
                s["tripwire"]["standing"][group][0][key] = bad;
                unknown(&s, "wrong pinned key");
            }
            for bad in [json!(""), json!("a\nb"), json!("x".repeat(65)), json!("\u{00e9}")] {
                let mut s = m5_state(H5 + 6, false, false);
                s["tripwire"]["standing"][group][0]["label"] = bad;
                unknown(&s, "not a short printable ASCII label");
            }
        }
        // Keys and labels are optional, even for a pinned output; only given values are checked.
        let mut s = m5_state(H5 + 6, false, false);
        for group in ["ec_tripwires", "mldsa_tripwires"] {
            s["tripwire"]["standing"][group][0].as_object_mut().unwrap().retain(|k, _| k == "outpoint" || k == "state");
        }
        assert!(check(&s).unwrap().e4_allowed);
        // A malformed M5-only object cannot close any pre-existing gate.
        s["tripwire"]["standing"] = json!("unknown");
        let c = check(&s).unwrap();
        assert!(c.mldsa44_allowed && c.mixed_allowed && c.pq2_allowed && c.pq2_spendable);
        assert_standing_unknown(&c);
    }

    #[test]
    fn a_lattice_state_that_contradicts_itself_or_names_other_tripwires_is_unknown() {
        // A missing tripwire beside "not disabled", and the reverse.
        let mut s = m4_state(H4T + 100, false);
        s["tripwire"]["lattice"]["tripwires"][0]["state"] = json!("missing");
        assert_eq!(check(&s).unwrap().mldsa_disabled, None);
        let mut s = m4_state(H4T + 100, false);
        s["tripwire"]["lattice"]["mldsa_disabled_next_block"] = json!(true);
        assert_eq!(check(&s).unwrap().mldsa_disabled, None);
        // Any outpoints other than Ark-0's three: one too few, one too many, one changed, one twice.
        let wire = |o: String| json!({"outpoint": o, "state": "unspent"});
        for list in [
            json!([wire(format!("{LATTICE_TRIPWIRE_TXID}:0")), wire(format!("{LATTICE_TRIPWIRE_TXID}:1"))]),
            json!([wire(format!("{LATTICE_TRIPWIRE_TXID}:0")), wire(format!("{LATTICE_TRIPWIRE_TXID}:1")), wire(format!("{LATTICE_TRIPWIRE_TXID}:2")), wire(format!("{LATTICE_TRIPWIRE_TXID}:3"))]),
            json!([wire(format!("{LATTICE_TRIPWIRE_TXID}:0")), wire(format!("{LATTICE_TRIPWIRE_TXID}:1")), wire(format!("{}:2", "ab".repeat(32)))]),
            json!([wire(format!("{LATTICE_TRIPWIRE_TXID}:0")), wire(format!("{LATTICE_TRIPWIRE_TXID}:1")), wire(format!("{LATTICE_TRIPWIRE_TXID}:1"))]),
        ] {
            let mut s = m4_state(H4T + 100, false);
            s["tripwire"]["lattice"]["tripwires"] = list.clone();
            let c = check(&s).unwrap();
            assert_eq!((c.mldsa_disabled, c.pq2_allowed), (None, false), "{list}");
            assert!(!c.pq2_mldsa44_allowed());
        }
        // Before the rules are active in the next block, the node says "not disabled" whatever the outputs.
        let mut s = m4_state(H4T - 2, false);
        s["tripwire"]["lattice"]["tripwires"][1]["state"] = json!("missing");
        assert_eq!(check(&s).unwrap().mldsa_disabled, Some(false));
        let mut s = m4_state(H4T - 2, false);
        s["tripwire"]["lattice"]["mldsa_disabled_next_block"] = json!(true);
        assert_eq!(check(&s).unwrap().mldsa_disabled, None);
        // From the block before H4T on, the flag must follow the outputs.
        let mut s = m4_state(H4T - 1, false);
        s["tripwire"]["lattice"]["tripwires"][1]["state"] = json!("missing");
        assert_eq!(check(&s).unwrap().mldsa_disabled, None);
        assert_eq!(check(&m4_state(H4T - 1, true)).unwrap().mldsa_disabled, Some(true));
    }

    #[test]
    fn a_lattice_state_read_below_the_tip_is_unknown() {
        // Read at 55,006 while the node is at 60,000: an old "not disabled" says nothing about now.
        let mut s = m4_state(60_000, false);
        s["tripwire"]["tip_height"] = json!(H4T + 6);
        let c = check(&s).unwrap();
        assert_eq!((c.lattice_tip, c.mldsa_disabled, c.pq2_allowed), (None, None, false));
        assert!(!c.pq2_mldsa44_allowed());
        assert_eq!(c.pq2_path(Some(Path::Mldsa44)), Path::Slhdsa128s);
        // One block behind is behind too.
        let mut s = m4_state(60_000, false);
        s["tripwire"]["tip_height"] = json!(59_999);
        assert_eq!(check(&s).unwrap().mldsa_disabled, None);
        assert_eq!(check(&m4_state(60_000, false)).unwrap().mldsa_disabled, Some(false));
    }

    #[test]
    fn pq2_opens_at_h4t_plus_six_and_not_at_h4t_plus_five() {
        let c = check(&m4_state(H4T + 5, false)).unwrap();
        assert_eq!((c.lattice_height, c.lattice_tip, c.mldsa_disabled), (Some(H4T), Some(H4T + 5), Some(false)));
        assert!(!c.pq2_allowed);
        // Without pq2 open, a transaction keeps the lock time of the rules before it.
        assert_eq!((c.lock_time_for(true), c.lock_time_for(false)), (TRIPWIRE_HEIGHT, TRIPWIRE_HEIGHT));
        let c = check(&m4_state(H4T + 6, false)).unwrap();
        assert!(c.pq2_allowed);
        assert_eq!((c.lock_time_for(true), c.lock_time_for(false)), (H4T, TRIPWIRE_HEIGHT));
        assert_eq!(c.lattice_tripwires.len(), 3);
        assert_eq!(c.lattice_tripwires[0].label.as_deref(), Some("NUMS ML-DSA-44"));
        assert_eq!(c.lattice_tripwires[2].key_sha256, None);
        // The SLH-DSA leaf by default; the ML-DSA-44 leaf only when asked and allowed.
        assert_eq!((c.pq2_path(None), c.pq2_path(Some(Path::Mldsa44))), (Path::Slhdsa128s, Path::Mldsa44));
        let c = check(&m4_state(H4T + 100, true)).unwrap();
        assert!(c.pq2_allowed && !c.pq2_mldsa44_allowed());
        assert_eq!(c.pq2_path(Some(Path::Mldsa44)), Path::Slhdsa128s);
        assert!(!c.lattice_tripwires[1].unspent);
        // A reorganization back below H4T + 6 closes it again; the state read at a tip the node has not
        // reached does not count.
        assert!(!check(&m4_state(H4T + 2, false)).unwrap().pq2_allowed);
        let mut s = m4_state(H4T + 5, false);
        s["tripwire"]["tip_height"] = json!(H4T + 6);
        let c = check(&s).unwrap();
        assert_eq!((c.lattice_tip, c.mldsa_disabled, c.pq2_allowed), (None, None, false));
        // Spending waits for H4T + 6 as well, but not for the state: unknown means the SLH-DSA leaf.
        assert!(!check(&m4_state(H4T + 5, false)).unwrap().pq2_spendable);
        assert!(check(&m4_state(H4T + 6, false)).unwrap().pq2_spendable);
        let mut s = m4_state(H4T + 6, false);
        s["tripwire"].as_object_mut().unwrap().remove("lattice");
        let c = check(&s).unwrap();
        assert!(c.pq2_spendable && !c.pq2_allowed);
        assert_eq!(c.pq2_path(Some(Path::Mldsa44)), Path::Slhdsa128s);
    }

    #[test]
    fn pq2_status_follows_the_confirmation_height() {
        let c = check(&m4_state(H4T + 10, false)).unwrap();
        assert_eq!(c.pq2_status(None), Some(Pq2Status::Pending));
        assert_eq!(c.pq2_status(Some(H4T)), Some(Pq2Status::Protected));
        assert_eq!(c.pq2_status(Some(H4T + 9)), Some(Pq2Status::Protected));
        assert_eq!(c.pq2_status(Some(H4T - 1)), Some(Pq2Status::Unprotected));
        // Recomputed from what the chain says now: after a reorganization the same output may be pending
        // again or confirmed at another height.
        assert_eq!(check(&state(40_000, false)).unwrap().pq2_status(Some(H4T)), None);
    }

    #[test]
    fn todays_nodes_are_ark0_without_pq2_and_other_heights_are_another_chain() {
        // No M4 deployment at all, as today: not the wrong chain, simply no pq2.
        let c = check(&state(60_000, false)).unwrap();
        assert_eq!((c.lattice_height, c.lattice_tip, c.mldsa_disabled, c.pq2_allowed), (None, None, None, false));
        assert!(c.lattice_tripwires.is_empty());
        // Only one of the two: no pq2 either (leaf B needs OP_CHECKSLHDSA128S, the leaves need H4T).
        for name in ["p2mr_slhdsa128s", "p2mr_lattice_tripwire"] {
            let mut s = m4_state(H4T + 10, false);
            s["deployments"].as_object_mut().unwrap().remove(name);
            let c = check(&s).unwrap();
            assert_eq!((c.lattice_height, c.pq2_allowed, c.mldsa_disabled), (None, false, None), "{name}");
        }
        // Either reported at another height: another chain, whatever else the answer says.
        for (name, height) in [("p2mr_slhdsa128s", 31_999), ("p2mr_slhdsa128s", 55_000), ("p2mr_lattice_tripwire", 54_000), ("p2mr_lattice_tripwire", 1)] {
            let mut s = m4_state(H4T + 10, false);
            s["deployments"][name]["height"] = json!(height);
            assert_eq!(check(&s), Err(ChainProblem::WrongChain), "{name} at {height}");
            let mut s = state(40_000, false);
            s["deployments"][name] = json!({"type": "buried", "active": true, "height": height});
            assert_eq!(check(&s), Err(ChainProblem::WrongChain), "{name} at {height} alone");
        }
        // Listed in a form the wallet does not read: unknown, no pq2, not a reason to distrust the rest.
        for broken in [json!({"type": "bip9", "height": H4T}), json!({"type": "buried"}), json!({"type": "buried", "height": "55000"}), json!(null), json!([])] {
            let mut s = m4_state(H4T + 10, false);
            s["deployments"]["p2mr_lattice_tripwire"] = broken.clone();
            let c = check(&s).unwrap();
            assert_eq!((c.lattice_height, c.pq2_allowed), (None, false), "{broken}");
        }
    }

    #[test]
    fn the_lattice_state_is_parsed_strictly_and_unknown_is_never_a_default() {
        let unknown = |s: &Value, what: &str| {
            let c = check(s).unwrap();
            assert_eq!(c.lattice_height, Some(H4T), "{what}");
            assert_eq!((c.lattice_tip, c.mldsa_disabled, c.pq2_allowed), (None, None, false), "{what}");
            assert!(c.lattice_tripwires.is_empty(), "{what}");
            // Unknown: no ML-DSA-44 leaf, and a spend goes through the SLH-DSA leaf.
            assert!(!c.pq2_mldsa44_allowed(), "{what}");
            assert_eq!(c.pq2_path(Some(Path::Mldsa44)), Path::Slhdsa128s, "{what}");
        };
        let edits: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
            ("no lattice object", Box::new(|s| { s["tripwire"].as_object_mut().unwrap().remove("lattice"); })),
            ("lattice not an object", Box::new(|s| s["tripwire"]["lattice"] = json!("e2"))),
            ("no flag", Box::new(|s| { s["tripwire"]["lattice"].as_object_mut().unwrap().remove("mldsa_disabled_next_block"); })),
            ("flag not a boolean", Box::new(|s| s["tripwire"]["lattice"]["mldsa_disabled_next_block"] = json!("false"))),
            ("flag null", Box::new(|s| s["tripwire"]["lattice"]["mldsa_disabled_next_block"] = json!(null))),
            ("flag a number", Box::new(|s| s["tripwire"]["lattice"]["mldsa_disabled_next_block"] = json!(0))),
            ("other height", Box::new(|s| s["tripwire"]["lattice"]["height"] = json!(H4T + 1))),
            ("height a string", Box::new(|s| s["tripwire"]["lattice"]["height"] = json!("55000"))),
            ("no height", Box::new(|s| { s["tripwire"]["lattice"].as_object_mut().unwrap().remove("height"); })),
            ("leaf version e0", Box::new(|s| s["tripwire"]["lattice"]["leaf_version"] = json!("e0"))),
            ("leaf version upper case", Box::new(|s| s["tripwire"]["lattice"]["leaf_version"] = json!("E2"))),
            ("leaf version a number", Box::new(|s| s["tripwire"]["lattice"]["leaf_version"] = json!(226))),
            ("no tripwires", Box::new(|s| { s["tripwire"]["lattice"].as_object_mut().unwrap().remove("tripwires"); })),
            ("empty tripwires", Box::new(|s| s["tripwire"]["lattice"]["tripwires"] = json!([]))),
            ("too many tripwires", Box::new(|s| s["tripwire"]["lattice"]["tripwires"] = json!((0..=MAX_TRIPWIRES).map(|i| json!({"outpoint": format!("{}:{i}", "cd".repeat(32)), "state": "unspent"})).collect::<Vec<_>>()))),
            ("a tripwire's state unknown", Box::new(|s| s["tripwire"]["lattice"]["tripwires"][0]["state"] = json!("spent"))),
            ("a tripwire without state", Box::new(|s| { s["tripwire"]["lattice"]["tripwires"][0].as_object_mut().unwrap().remove("state"); })),
            ("a malformed outpoint", Box::new(|s| s["tripwire"]["lattice"]["tripwires"][0]["outpoint"] = json!("c1:0"))),
            ("an outpoint twice", Box::new(|s| s["tripwire"]["lattice"]["tripwires"][1]["outpoint"] = s["tripwire"]["lattice"]["tripwires"][0]["outpoint"].clone())),
            ("a key hash that is not one", Box::new(|s| s["tripwire"]["lattice"]["tripwires"][0]["key_sha256"] = json!("abc"))),
            ("a key hash in upper case", Box::new(|s| s["tripwire"]["lattice"]["tripwires"][0]["key_sha256"] = json!("AB".repeat(32)))),
            ("a key hash null", Box::new(|s| s["tripwire"]["lattice"]["tripwires"][0]["key_sha256"] = json!(null))),
            ("a label not a string", Box::new(|s| s["tripwire"]["lattice"]["tripwires"][0]["label"] = json!(7))),
            ("a label with a line break", Box::new(|s| s["tripwire"]["lattice"]["tripwires"][0]["label"] = json!("a\nb"))),
            ("a label far too long", Box::new(|s| s["tripwire"]["lattice"]["tripwires"][0]["label"] = json!("x".repeat(65)))),
            ("no tip hash", Box::new(|s| { s["tripwire"].as_object_mut().unwrap().remove("tip_hash"); })),
            ("no tip height", Box::new(|s| { s["tripwire"].as_object_mut().unwrap().remove("tip_height"); })),
        ];
        for (what, edit) in edits {
            let mut s = m4_state(H4T + 100, false);
            edit(&mut s);
            unknown(&s, what);
        }
        // Optional fields may be left out.
        let mut s = m4_state(H4T + 100, false);
        for t in s["tripwire"]["lattice"]["tripwires"].as_array_mut().unwrap() {
            t.as_object_mut().unwrap().retain(|k, _| k == "outpoint" || k == "state");
        }
        let c = check(&s).unwrap();
        assert!(c.pq2_allowed && c.lattice_tripwires.iter().all(|t| t.key_sha256.is_none() && t.label.is_none()));
        // The M3 state and the lattice state are independent: one unknown leaves the other as it is.
        let mut s = m4_state(H4T + 100, true);
        s["tripwire"]["leaf_version"] = json!("c0");
        let c = check(&s).unwrap();
        assert_eq!((c.ec_disabled, c.mldsa_disabled, c.pq2_allowed), (None, Some(true), true));
    }

    #[test]
    fn gates_and_lock_time_follow_the_heights() {
        let c = check(&state(30005, false)).unwrap();
        assert!(c.mldsa44_allowed && !c.mixed_allowed);
        assert_eq!(c.lock_time(), 8600);
        let c = check(&state(30006, false)).unwrap();
        assert!(c.mixed_allowed);
        assert_eq!(c.lock_time(), 30000);
        assert_eq!(c.mixed_path(), Some(Path::Schnorr));
        let c = check(&state(40000, true)).unwrap();
        assert_eq!(c.mixed_path(), Some(Path::Mldsa44));
        assert!(!c.tripwires[0].unspent);
        let c = check(&state(8605, false)).unwrap();
        assert!(!c.mldsa44_allowed);
        assert_eq!(c.lock_time(), 0);
    }

    #[test]
    fn tripwire_lists_accept_the_real_size_and_the_limit_but_refuse_more() {
        for count in [2, MAX_TRIPWIRES, MAX_TRIPWIRES + 1] {
            let mut s = state(40000, false);
            s["tripwire"]["tripwires"] = json!((0..count).map(|i| json!({
                "outpoint": format!("{}:{i}", "ab".repeat(32)), "state": "unspent"
            })).collect::<Vec<_>>());
            let c = check(&s).unwrap();
            if count <= MAX_TRIPWIRES {
                assert_eq!(c.tripwires.len(), count);
                assert_eq!(c.ec_disabled, Some(false));
                assert!(c.mixed_allowed);
            } else {
                assert!(tripwire_state(&s["tripwire"]).is_none());
                assert!(c.tripwires.is_empty());
                assert_eq!((c.tripwire_tip, c.ec_disabled, c.mixed_path()), (None, None, None));
                assert!(!c.mixed_allowed);
            }
        }
    }

    #[test]
    fn duplicate_tripwire_outpoints_are_unknown_even_when_the_states_match() {
        for status in ["unspent", "missing"] {
            let mut s = state(40000, false);
            let mut duplicate = s["tripwire"]["tripwires"][0].clone();
            duplicate["state"] = json!(status);
            s["tripwire"]["tripwires"].as_array_mut().unwrap().push(duplicate);
            assert!(tripwire_state(&s["tripwire"]).is_none());
            let c = check(&s).unwrap();
            assert!(c.tripwires.is_empty());
            assert_eq!((c.tripwire_tip, c.ec_disabled, c.mixed_path()), (None, None, None));
            assert!(!c.mixed_allowed);
        }
    }

    #[test]
    fn another_chain_or_a_malformed_tripwire_is_not_trusted() {
        let mut s = state(40000, false);
        s["signet_challenge"] = json!("51");
        assert_eq!(check(&s), Err(ChainProblem::WrongChain));
        let mut s = state(40000, false);
        s["deployments"]["p2mr"]["active"] = json!(false);
        assert_eq!(check(&s), Err(ChainProblem::P2mrInactive));
        // An API that moves the network's deployments earlier is not describing Ark-0.
        for (name, height) in [("p2mr_mldsa44", 100), ("p2mr_tripwire", 1), ("p2mr", 0)] {
            let mut s = state(40000, false);
            s["deployments"][name]["height"] = json!(height);
            assert_eq!(check(&s), Err(ChainProblem::WrongChain), "{name}");
        }
        let mut s = state(40000, false);
        s["tripwire"]["leaf_version"] = json!("c0");
        let c = check(&s).unwrap();
        assert_eq!((c.ec_disabled, c.mixed_allowed), (None, false));
        let mut s = state(40000, false);
        s["tripwire"]["tripwires"][0]["outpoint"] = json!("xyz:0");
        assert_eq!(check(&s).unwrap().ec_disabled, None);
        // Read at a tip past the node's own: it would open the mixed address early.
        let mut s = state(30001, false);
        s["tripwire"]["tip_height"] = json!(30006);
        let c = check(&s).unwrap();
        assert_eq!((c.tripwire_tip, c.mixed_allowed), (None, false));
    }
}

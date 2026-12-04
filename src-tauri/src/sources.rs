//! Two independently hosted APIs: what can be spent needs both, what may already have been paid needs either.
use crate::api::{Api, ApiError, BroadcastResult, CheckResult, Coin, Coins, History, Incoming, TxStatus};
use crate::chain::{self, Chain, ChainProblem};
use crate::proof;
use std::collections::{HashMap, HashSet};
use std::future::{poll_fn, Future};
use std::task::Poll;

pub const SECOND_BASE: &str = "https://wallet2.ark0.si";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    pub one_source: bool,
    pub disagree: bool,
}

impl Flags {
    pub fn take<T>(&mut self, answer: Answer<T>) -> T {
        self.one_source |= answer.flags.one_source;
        self.disagree |= answer.flags.disagree;
        answer.value
    }
}

// A failed query keeps its flags, so a refresh of an old payment does not lose the one-node warning.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer<T> {
    pub value: T,
    pub flags: Flags,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateError {
    Api(ApiError),
    Chain(ChainProblem),
}

// Both are polled in the same task: no extra runtime, no request left running in the background.
async fn together<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let (mut a, mut b) = (std::pin::pin!(a), std::pin::pin!(b));
    let (mut left, mut right) = (None, None);
    poll_fn(|cx| {
        if left.is_none() {
            if let Poll::Ready(value) = a.as_mut().poll(cx) { left = Some(value); }
        }
        if right.is_none() {
            if let Poll::Ready(value) = b.as_mut().poll(cx) { right = Some(value); }
        }
        if left.is_some() && right.is_some() {
            Poll::Ready((left.take().expect("left answered"), right.take().expect("right answered")))
        } else {
            Poll::Pending
        }
    }).await
}

fn combine<T, E>(left: Result<T, E>, right: Result<T, E>, merge: impl FnOnce(T, T) -> (T, bool)) -> Answer<Result<T, E>> {
    let mut flags = Flags::default();
    let value = match (left, right) {
        (Ok(a), Ok(b)) => {
            let (value, disagree) = merge(a, b);
            flags.disagree = disagree;
            Ok(value)
        }
        (Ok(value), Err(_)) | (Err(_), Ok(value)) => {
            flags.one_source = true;
            Ok(value)
        }
        (Err(error), Err(_)) => Err(error),
    };
    Answer { value, flags }
}

fn merge_chain(mut a: Chain, mut b: Chain) -> (Chain, bool) {
    if a.tip > b.tip { std::mem::swap(&mut a, &mut b); }
    let wires = |c: &Chain| c.tripwires.iter().map(|t| (t.outpoint.clone(), t.unspent)).collect::<HashMap<_, _>>();
    let lattice_wires = |c: &Chain| c.lattice_tripwires.iter().map(|t| (t.outpoint.clone(), t.unspent)).collect::<HashMap<_, _>>();
    let standing_wires = |tripwires: &[chain::StandingTripwire]| tripwires.iter().map(|t| (t.outpoint.clone(), t.clone())).collect::<HashMap<_, _>>();
    let disagree = b.tip - a.tip > 6 || a.ec_disabled != b.ec_disabled || wires(&a) != wires(&b)
        || a.lattice_height != b.lattice_height || a.mldsa_disabled != b.mldsa_disabled || lattice_wires(&a) != lattice_wires(&b)
        || a.standing_height != b.standing_height || a.standing_ec_disabled != b.standing_ec_disabled
        || a.standing_mldsa_disabled != b.standing_mldsa_disabled
        || standing_wires(&a.standing_ec_tripwires) != standing_wires(&b.standing_ec_tripwires)
        || standing_wires(&a.standing_mldsa_tripwires) != standing_wires(&b.standing_mldsa_tripwires);
    // pq2 opens only when both run the M4 rules and know the lattice state; if either sees ML-DSA-44 disabled,
    // it is disabled, and unknown on either side stays unknown.
    a.mldsa_disabled = match (a.mldsa_disabled, b.mldsa_disabled) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    };
    a.lattice_height = a.lattice_height.filter(|h| b.lattice_height == Some(*h));
    a.source_not_upgraded = matches!((a.m4_listed, b.m4_listed), (Some(true), Some(false)) | (Some(false), Some(true)));
    a.lattice_tip = a.lattice_tip.zip(b.lattice_tip).map(|(x, y)| x.min(y));
    a.pq2_allowed &= b.pq2_allowed && a.lattice_height.is_some();
    a.pq2_spendable &= b.pq2_spendable && a.lattice_height.is_some();
    let mut lattice_positions = a.lattice_tripwires.iter().enumerate().map(|(i, t)| (t.outpoint.clone(), i)).collect::<HashMap<_, _>>();
    for wire in std::mem::take(&mut b.lattice_tripwires) {
        match lattice_positions.get(&wire.outpoint) {
            Some(&i) => a.lattice_tripwires[i].unspent &= wire.unspent,
            None => {
                lattice_positions.insert(wire.outpoint.clone(), a.lattice_tripwires.len());
                a.lattice_tripwires.push(wire);
            }
        }
    }
    // M5 is stricter than the lattice merge: unknown on either side makes both standing flags
    // unknown, even when the other sees a disabled check.
    let standing = a.standing_ec_disabled.zip(a.standing_mldsa_disabled)
        .zip(b.standing_ec_disabled.zip(b.standing_mldsa_disabled));
    (a.standing_ec_disabled, a.standing_mldsa_disabled) = match standing {
        Some(((ec_a, mldsa_a), (ec_b, mldsa_b))) => (Some(ec_a || ec_b), Some(mldsa_a || mldsa_b)),
        None => (None, None),
    };
    a.standing_height = a.standing_height.filter(|h| b.standing_height == Some(*h));
    a.standing_tip = a.standing_tip.zip(b.standing_tip).map(|(x, y)| x.min(y));
    a.m5_not_upgraded = matches!((a.m5_listed, b.m5_listed), (Some(true), Some(false)) | (Some(false), Some(true)));
    a.standing_active &= b.standing_active;
    a.e4_allowed &= b.e4_allowed && a.standing_height.is_some()
        && a.standing_ec_disabled.is_some() && a.standing_mldsa_disabled.is_some();
    a.e4_spendable &= b.e4_spendable && a.standing_height.is_some();
    a.c0_pq2_allowed &= b.c0_pq2_allowed;
    for (left, right) in [
        (&mut a.standing_ec_tripwires, &mut b.standing_ec_tripwires),
        (&mut a.standing_mldsa_tripwires, &mut b.standing_mldsa_tripwires),
    ] {
        let mut positions = left.iter().enumerate().map(|(i, t)| (t.outpoint.clone(), i)).collect::<HashMap<_, _>>();
        for wire in std::mem::take(right) {
            match positions.get(&wire.outpoint) {
                Some(&i) => left[i].unspent &= wire.unspent,
                None => {
                    positions.insert(wire.outpoint.clone(), left.len());
                    left.push(wire);
                }
            }
        }
    }
    // The mixed address opens only when both know the tripwire state; if either sees it pulled, the ML-DSA-44 leaf is used.
    a.ec_disabled = match (a.ec_disabled, b.ec_disabled) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    };
    a.tripwire_tip = a.tripwire_tip.zip(b.tripwire_tip).map(|(x, y)| x.min(y));
    a.mixed_allowed &= b.mixed_allowed;
    let mut positions = a.tripwires.iter().enumerate().map(|(i, t)| (t.outpoint.clone(), i)).collect::<HashMap<_, _>>();
    for wire in b.tripwires {
        match positions.get(&wire.outpoint) {
            Some(&i) => a.tripwires[i].unspent &= wire.unspent,
            None => {
                positions.insert(wire.outpoint.clone(), a.tripwires.len());
                a.tripwires.push(wire);
            }
        }
    }
    (a, disagree)
}

fn amounts(coins: &[Coin]) -> HashMap<String, u64> {
    coins.iter().map(|c| (c.outpoint(), c.sats)).collect()
}

fn union<T>(mut left: Vec<T>, right: Vec<T>, key: impl Fn(&T) -> String) -> Vec<T> {
    let mut seen: HashSet<String> = left.iter().map(&key).collect();
    left.extend(right.into_iter().filter(|item| seen.insert(key(item))));
    left
}

fn merge_coins(mut a: Coins, b: Coins) -> (Coins, bool) {
    let other = amounts(&b.spendable);
    let incoming = |c: &Coins| c.incoming.iter().map(|i| (format!("{}:{}", i.txid, i.vout), i.sats)).collect::<HashMap<_, _>>();
    let disagree = amounts(&a.spendable) != other || amounts(&a.pending) != amounts(&b.pending)
        || incoming(&a) != incoming(&b) || a.spent_by != b.spent_by || a.unnamed_spenders != b.unnamed_spenders
        || a.truncated != b.truncated || a.incoming_complete != b.incoming_complete;
    // A confirmed coin only one source lists at all (say the other is a block behind) is shown as not yet
    // confirmed by both: among the payments on their way, which are never spent, and never as spendable.
    let listed = |c: &Coins| c.spendable.iter().chain(&c.pending).map(Coin::outpoint).collect::<HashSet<_>>();
    let (in_a, in_b) = (listed(&a), listed(&b));
    let lone: Vec<Incoming> = a.spendable.iter().filter(|c| !in_b.contains(&c.outpoint()))
        .chain(b.spendable.iter().filter(|c| !in_a.contains(&c.outpoint())))
        .map(|c| Incoming { txid: c.txid.clone(), vout: c.vout, sats: c.sats })
        .collect();
    let heights: HashMap<_, _> = b.spendable.iter().chain(&b.pending).map(|c| (c.outpoint(), c.height)).collect();
    let left_heights: HashMap<_, _> = a.spendable.iter().chain(&a.pending).map(|c| (c.outpoint(), c.height)).collect();
    let mut disagree = disagree;
    for coin in a.spendable.iter_mut().chain(&mut a.pending) {
        if let Some(&height) = heights.get(&coin.outpoint()) {
            disagree |= height != coin.height;
            coin.height = coin.height.min(height);
        }
    }
    a.spendable.retain(|c| other.get(&c.outpoint()) == Some(&c.sats));
    let mut b = b;
    for coin in &mut b.pending {
        if let Some(&height) = left_heights.get(&coin.outpoint()) {
            coin.height = coin.height.min(height);
        }
    }
    a.pending = union(a.pending, b.pending, Coin::outpoint);
    a.incoming = union(union(a.incoming, b.incoming, |i| format!("{}:{}", i.txid, i.vout)), lone, |i| format!("{}:{}", i.txid, i.vout));
    for (outpoint, txids) in b.spent_by { a.spent_by.entry(outpoint).or_default().extend(txids); }
    a.unnamed_spenders.extend(b.unnamed_spenders);
    a.listed_outpoints.extend(b.listed_outpoints);
    a.incoming_complete &= b.incoming_complete;
    a.truncated |= b.truncated;
    (a, disagree)
}

fn merge_status(a: TxStatus, b: TxStatus) -> (TxStatus, bool) {
    let disagree = a != b;
    let rank = |s: &TxStatus| match s {
        TxStatus::Confirmed { confirmations } => (2, *confirmations),
        TxStatus::Mempool => (1, 0),
        TxStatus::Unknown => (0, 0),
    };
    (if rank(&a) >= rank(&b) { a } else { b }, disagree)
}

fn merge_broadcast(a: BroadcastResult, b: BroadcastResult) -> BroadcastResult {
    use BroadcastResult::*;
    match (a, b) {
        (sent @ Sent { .. }, _) | (_, sent @ Sent { .. }) => sent,
        (rejected @ Rejected { .. }, Rejected { .. } | Failed { .. })
        | (Failed { .. }, rejected @ Rejected { .. }) => rejected,
        (failed @ Failed { .. }, Failed { .. }) => failed,
        _ => Unknown,
    }
}

async fn checked_state(api: &Api) -> Result<Chain, StateError> {
    let state = api.state().await.map_err(StateError::Api)?;
    chain::check(&state).map_err(StateError::Chain)
}

pub struct Sources {
    first: Api,
    second: Api,
    // Tests may use a chain signed with a test key; real builds always use the deployed key.
    #[cfg(test)]
    verify_proof: fn(&str, &serde_json::Value) -> Result<u32, proof::ProofError>,
}

impl Default for Sources {
    fn default() -> Self {
        let [first, second] = crate::net::network().api_bases;
        Sources::new(Api::new(first), Api::new(second))
    }
}

impl Sources {
    pub fn new(first: Api, second: Api) -> Self {
        Sources {
            first, second,
            #[cfg(test)]
            verify_proof: proof::verify,
        }
    }

    pub fn bases(&self) -> String {
        format!("{}, {}", self.first.base(), self.second.base())
    }

    pub async fn state(&self) -> Answer<Result<Chain, StateError>> {
        let (a, b) = together(checked_state(&self.first), checked_state(&self.second)).await;
        // An answer naming the wrong network cannot be covered by the other, healthy one.
        for answer in [&a, &b] {
            if let Err(StateError::Chain(problem)) = answer {
                return Answer { value: Err(StateError::Chain(*problem)), flags: Flags::default() };
            }
        }
        let mut answer = combine(a, b, merge_chain);
        if let Ok(chain) = &mut answer.value {
            chain.one_source = answer.flags.one_source;
            if chain.one_source {
                // The missing source has unknown standing state. Existing gates still use the
                // answering source, and e4 coins remain spendable through SLH-DSA.
                chain.standing_tip = None;
                chain.standing_ec_disabled = None;
                chain.standing_mldsa_disabled = None;
                chain.standing_ec_tripwires.clear();
                chain.standing_mldsa_tripwires.clear();
                chain.e4_allowed = false;
            }
        }
        answer
    }

    #[cfg(test)]
    pub async fn coins(&self, address: &str) -> Answer<Result<Coins, ApiError>> {
        let (a, b) = together(self.first.coins(address), self.second.coins(address)).await;
        combine(a, b, merge_coins)
    }

    pub async fn coins_batch(&self, addresses: &[String]) -> Result<(u32, Vec<Answer<Result<Coins, ApiError>>>), ApiError> {
        let (a, b) = together(self.first.coins_batch(addresses), self.second.coins_batch(addresses)).await;
        let (tip, entries): (_, Vec<_>) = match (a, b) {
            (Ok((a_tip, a)), Ok((b_tip, b))) => (
                a_tip.min(b_tip), a.into_iter().zip(b).map(|(a, b)| combine(Ok(a), Ok(b), merge_coins)).collect()
            ),
            (Ok((tip, entries)), Err(_)) | (Err(_), Ok((tip, entries))) => (
                tip, entries.into_iter().map(|coins| Answer {
                    value: Ok(coins), flags: Flags { one_source: true, disagree: false },
                }).collect()
            ),
            (Err(error), Err(_)) => return Err(error),
        };
        let mut listed = HashMap::new();
        for (address, answer) in addresses.iter().zip(&entries) {
            if let Ok(coins) = &answer.value {
                crate::api::check_coin_addresses(&mut listed, address, coins)?;
            }
        }
        Ok((tip, entries))
    }

    /// Address history from both: used when either says so (the cautious answer for handing addresses
    /// out), and the lower tip, so that the next check from there misses no block of either.
    pub async fn history(&self, addresses: &[String], from: u32, to: u32) -> Answer<Result<History, ApiError>> {
        let (a, b) = together(self.first.history(addresses, from, to), self.second.history(addresses, from, to)).await;
        combine(a, b, |a, b| {
            let disagree = a.used != b.used;
            let used = a.used.iter().zip(&b.used).map(|(x, y)| *x || *y).collect();
            (History { tip_height: a.tip_height.min(b.tip_height), from: a.from, to: a.to.min(b.to), used }, disagree)
        })
    }

    pub async fn tx_status(&self, txid: &str) -> Answer<Result<TxStatus, ApiError>> {
        let (a, b) = together(self.first.tx_status(txid), self.second.tx_status(txid)).await;
        // Unknown only when both say unknown: it must not wipe out a payment not yet settled.
        if matches!((&a, &b), (Ok(TxStatus::Unknown), Err(_)) | (Err(_), Ok(TxStatus::Unknown))) {
            let error = a.err().or_else(|| b.err()).expect("one source failed");
            return Answer { value: Err(error), flags: Flags { one_source: true, disagree: false } };
        }
        combine(a, b, merge_status)
    }

    pub async fn proof(&self, txid: &str) -> Answer<Result<u32, ApiError>> {
        let mut best = None;
        let mut flags = Flags::default();
        for (index, api) in [&self.first, &self.second].into_iter().enumerate() {
            if let Ok(Some(answer)) = api.proof(txid).await {
                #[cfg(not(test))]
                let verified = proof::verify(txid, &answer);
                #[cfg(test)]
                let verified = (self.verify_proof)(txid, &answer);
                if let Ok(blocks) = verified {
                    if best.is_none_or(|count| blocks > count) {
                        best = Some(blocks);
                        flags.one_source = index != 0;
                    }
                    if blocks >= proof::REQUIRED_BLOCKS { break; }
                }
            }
        }
        Answer { value: best.ok_or(ApiError::Malformed), flags }
    }

    pub async fn broadcast(&self, hex: &str, txid: &str) -> Answer<BroadcastResult> {
        let (a, b) = together(self.first.broadcast(hex, txid), self.second.broadcast(hex, txid)).await;
        let answered = |r: &BroadcastResult| matches!(r, BroadcastResult::Sent { .. } | BroadcastResult::Rejected { .. });
        let flags = Flags { one_source: answered(&a) != answered(&b), disagree: answered(&a) && answered(&b) && a != b };
        Answer { value: merge_broadcast(a, b), flags }
    }

    pub async fn check(&self, hex: &str) -> Answer<CheckResult> {
        let first = self.first.check(hex).await;
        if !matches!(first, CheckResult::Failed { .. }) {
            return Answer { value: first, flags: Flags::default() };
        }
        let second = self.second.check(hex).await;
        let flags = Flags { one_source: !matches!(second, CheckResult::Failed { .. }), disagree: false };
        Answer { value: second, flags }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::api::tests::{response, serve, serve_with, utxo};
    use crate::chain::tests::state;
    use crate::p2mr::Path;
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};
    use tauri::async_runtime::block_on;

    pub(crate) fn down() -> Api {
        let (api, server) = serve(vec![]);
        server.join().unwrap();
        api
    }

    pub(crate) fn synthetic_sources(first: Api, second: Api) -> Sources {
        Sources { verify_proof: proof::tests::verify_synthetic, ..Sources::new(first, second) }
    }

    pub(crate) fn coins(utxos: Vec<Value>) -> String {
        json!({"utxos": utxos, "unconfirmed": [], "unconfirmed_complete": true, "truncated": false}).to_string()
    }

    fn standing_pair(a: Value, b: Value) -> Answer<Result<Chain, StateError>> {
        let (left, first) = serve(vec![response(200, &a.to_string())]);
        let (right, second) = serve(vec![response(200, &b.to_string())]);
        let answer = block_on(Sources::new(left, right).state());
        first.join().unwrap();
        second.join().unwrap();
        answer
    }

    #[test]
    fn bounded_history_keeps_uses_and_takes_the_lower_coverage() {
        let asked = ["tb1zaa".to_string(), "tb1zbb".to_string()];
        let history = |tip, to, first, second| response(200, &json!({
            "tip_height": tip, "tip_hash": "ab".repeat(32), "from": 10, "to": to,
            "addresses": [{"address": "tb1zaa", "used": first}, {"address": "tb1zbb", "used": second}],
        }).to_string());
        let a = history(22, 18, true, false);
        let b = history(19, 16, false, true);
        let bad = response(503, r#"{"error":"unavailable"}"#);
        for (left, right, expected) in [
            (a.clone(), b.clone(), Some((19, 16, vec![true, true], false, true))),
            (bad.clone(), b, Some((19, 16, vec![false, true], true, false))),
            (a, bad.clone(), Some((22, 18, vec![true, false], true, false))),
            (bad.clone(), bad, None),
        ] {
            let (left, first) = serve(vec![left]);
            let (right, second) = serve(vec![right]);
            let answer = block_on(Sources::new(left, right).history(&asked, 10, 20));
            first.join().unwrap();
            second.join().unwrap();
            match expected {
                Some((tip, to, used, one_source, disagree)) => {
                    assert_eq!(answer.flags, Flags { one_source, disagree });
                    assert_eq!(answer.value.unwrap(), History { tip_height: tip, from: 10, to, used });
                }
                None => assert_eq!(answer.value, Err(ApiError::Unreachable)),
            }
        }
    }

    #[test]
    fn batch_merges_each_address_and_drops_sources_that_list_height_zero() {
        use crate::api::tests::coin_batch_fixture;
        let asked = ["tb1zaa".to_string(), "tb1zbb".to_string()];
        let left_body = coin_batch_fixture(20, &[("tb1zaa", vec![utxo('a', 0, 1000)]), ("tb1zbb", vec![utxo('b', 0, 2000)])]);
        let right_body = coin_batch_fixture(18, &[("tb1zaa", vec![utxo('a', 0, 1000)]), ("tb1zbb", vec![])]);
        let mut invalid = left_body.clone();
        invalid["addresses"][0]["utxos"][0]["height"] = json!(0);
        let lookup = |a: &Value, b: &Value| {
            let (left, first) = serve(vec![response(200, &a.to_string())]);
            let (right, second) = serve(vec![response(200, &b.to_string())]);
            let result = block_on(Sources::new(left, right).coins_batch(&asked));
            first.join().unwrap();
            second.join().unwrap();
            result
        };
        let (tip, replies) = lookup(&left_body, &right_body).unwrap();
        assert_eq!(tip, 18);
        assert_eq!(replies[0].flags, Flags::default());
        assert_eq!(replies[0].value.as_ref().unwrap().spendable.len(), 1);
        assert!(replies[1].flags.disagree && replies[1].value.as_ref().unwrap().spendable.is_empty());
        for (a, b) in [(&invalid, &right_body), (&right_body, &invalid)] {
            let (tip, replies) = lookup(a, b).unwrap();
            assert_eq!(tip, 18);
            assert!(replies.iter().all(|r| r.flags.one_source && !r.flags.disagree));
            assert!(replies[1].value.as_ref().unwrap().incoming.is_empty());
        }
        assert_eq!(lookup(&invalid, &invalid), Err(ApiError::Malformed));
    }

    #[test]
    fn confirmed_and_pending_coins_keep_the_lower_height_in_either_order() {
        for gate in [crate::chain::H4T, crate::chain::H5] {
            let coin = |height| Coin { txid: "a".repeat(64), vout: 0, sats: 1000, height };
            for (a, b) in [(gate - 1, gate), (gate, gate - 1), (gate, gate)] {
                for pending in [false, true] {
                    let coins = |height| if pending { Coins { pending: vec![coin(height)], ..Coins::default() } }
                        else { Coins { spendable: vec![coin(height)], ..Coins::default() } };
                    let (merged, disagree) = merge_coins(coins(a), coins(b));
                    assert_eq!(disagree, a != b);
                    assert_eq!(if pending { merged.pending } else { merged.spendable }, vec![coin(a.min(b))]);
                }
            }
        }
    }

    #[test]
    fn e4_opens_when_both_sources_agree_on_the_rules_and_current_state() {
        use crate::chain::tests::m5_state;
        use crate::chain::H5;
        let answer = standing_pair(m5_state(H5 + 6, false, false), m5_state(H5 + 6, false, false));
        assert_eq!(answer.flags, Flags::default());
        let c = answer.value.unwrap();
        assert_eq!((c.standing_height, c.standing_tip), (Some(H5), Some(H5 + 6)));
        assert_eq!((c.standing_ec_disabled, c.standing_mldsa_disabled), (Some(false), Some(false)));
        assert!(c.standing_active && c.e4_allowed && c.e4_spendable && c.c0_pq2_allowed && c.pq2_allowed);
        assert!(!c.m5_not_upgraded && !c.source_not_upgraded && !c.one_source);
        assert_eq!(c.v2_template(), Some("e4-hybrid3"));
        assert_eq!(c.e4_spend_paths(), vec![Path::Schnorr, Path::Mldsa44, Path::Slhdsa128s]);
        assert_eq!((c.e4_lock_time(false), c.e4_lock_time(true)), (Ok(H5), Ok(H5)));
    }

    #[test]
    fn an_old_or_differently_configured_m5_peer_closes_only_e4() {
        use crate::chain::tests::{m4_state, m5_state};
        use crate::chain::{H4T, H5, TRIPWIRE_HEIGHT};
        for reverse in [false, true] {
            for kind in ["absent", "other height", "not buried"] {
                let good = m5_state(H5 + 6, false, false);
                let mut other = if kind == "absent" { m4_state(H5 + 6, false) } else { good.clone() };
                if kind == "other height" {
                    other["deployments"]["p2mr_standing"]["height"] = json!(H5 + 1);
                } else if kind == "not buried" {
                    other["deployments"]["p2mr_standing"]["type"] = json!("bip9");
                }
                let answer = if reverse { standing_pair(other, good) } else { standing_pair(good, other) };
                assert_eq!(answer.flags, Flags { one_source: false, disagree: true }, "{kind}");
                let c = answer.value.unwrap();
                assert_eq!(c.m5_not_upgraded, kind == "absent", "{kind}");
                assert_eq!(c.standing_height, None);
                assert!(!c.e4_allowed && !c.e4_spendable && !c.source_not_upgraded && !c.one_source);
                assert_eq!((c.standing_tip, c.standing_ec_disabled, c.standing_mldsa_disabled), (None, None, None));
                assert_eq!(c.e4_spend_paths(), vec![Path::Slhdsa128s]);
                assert!(c.mldsa44_allowed && c.mixed_allowed && c.pq2_allowed && c.pq2_spendable && c.c0_pq2_allowed);
                assert_eq!(c.v2_template(), Some("c0-pq2"));
                assert_eq!((c.lock_time(), c.lock_time_for(true)), (TRIPWIRE_HEIGHT, H4T));
            }
        }
    }

    #[test]
    fn known_standing_flags_merge_by_either_disabled_and_unknown_overrides_both() {
        use crate::chain::tests::m5_state;
        use crate::chain::H5;
        for reverse in [false, true] {
            let a = m5_state(H5 + 6, true, false);
            let b = m5_state(H5 + 6, false, true);
            let answer = if reverse { standing_pair(b, a) } else { standing_pair(a, b) };
            assert!(answer.flags.disagree && !answer.flags.one_source);
            let c = answer.value.unwrap();
            assert!(c.e4_allowed);
            assert_eq!((c.standing_ec_disabled, c.standing_mldsa_disabled), (Some(true), Some(true)));
            assert!(!c.standing_ec_tripwires[0].unspent && !c.standing_mldsa_tripwires[0].unspent);
            assert_eq!(c.e4_spend_paths(), vec![Path::Slhdsa128s]);
            for (ec, mldsa) in [(true, false), (false, true), (true, true)] {
                let known = m5_state(H5 + 6, ec, mldsa);
                let mut unknown = m5_state(H5 + 6, false, false);
                unknown["tripwire"].as_object_mut().unwrap().remove("standing");
                let answer = if reverse { standing_pair(unknown, known) } else { standing_pair(known, unknown) };
                assert!(answer.flags.disagree && !answer.flags.one_source);
                let c = answer.value.unwrap();
                assert_eq!((c.standing_ec_disabled, c.standing_mldsa_disabled, c.standing_tip), (None, None, None));
                assert!(!c.e4_allowed && c.e4_spendable && c.standing_active && c.pq2_allowed && c.c0_pq2_allowed);
                assert_eq!(c.standing_height, Some(H5));
                assert_eq!(c.v2_template(), Some("c0-pq2"));
                assert_eq!(c.e4_spend_paths(), vec![Path::Slhdsa128s]);
                // The union retains the known source's tripwires, without opening an unknown state.
                assert_eq!((c.standing_ec_tripwires.len(), c.standing_mldsa_tripwires.len()), (1, 1));
                assert_eq!(c.standing_ec_tripwires[0].unspent, !ec);
                assert_eq!(c.standing_mldsa_tripwires[0].unspent, !mldsa);
            }
        }
    }

    #[test]
    fn the_lower_standing_tip_controls_e4_and_both_sources_need_slhdsa128s() {
        use crate::chain::tests::m5_state;
        use crate::chain::H5;
        for reverse in [false, true] {
            for (low, high, open) in [(H5 + 5, H5 + 7, false), (H5 + 6, H5 + 8, true)] {
                let (a, b) = (m5_state(low, false, false), m5_state(high, false, false));
                let answer = if reverse { standing_pair(b, a) } else { standing_pair(a, b) };
                assert_eq!(answer.flags, Flags::default());
                let c = answer.value.unwrap();
                assert_eq!((c.tip, c.standing_tip), (low, Some(low)));
                assert_eq!((c.e4_allowed, c.e4_spendable), (open, open));
                assert!(c.c0_pq2_allowed);
            }
            let good = m5_state(H5 + 6, false, false);
            let mut missing = good.clone();
            missing["deployments"].as_object_mut().unwrap().remove("p2mr_slhdsa128s");
            let answer = if reverse { standing_pair(missing, good) } else { standing_pair(good, missing) };
            let c = answer.value.unwrap();
            assert!(!c.e4_allowed && !c.c0_pq2_allowed);
            assert_eq!(c.v2_template(), None);
            assert_eq!(c.standing_tip, Some(H5 + 6));
        }
    }

    #[test]
    fn either_standing_groups_metadata_difference_is_a_disagreement() {
        use crate::chain::tests::m5_state;
        use crate::chain::H5;
        for reverse in [false, true] {
            for group in ["ec_tripwires", "mldsa_tripwires"] {
                let good = m5_state(H5 + 6, false, false);
                let mut other = good.clone();
                other["tripwire"]["standing"][group][0]["label"] = json!("tripwire");
                let answer = if reverse { standing_pair(other, good) } else { standing_pair(good, other) };
                assert!(answer.flags.disagree);
                assert!(answer.value.unwrap().e4_allowed);
            }
        }
    }

    #[test]
    fn one_source_keeps_existing_gates_but_clears_standing_state_in_either_position() {
        use crate::chain::tests::m5_state;
        use crate::chain::H5;
        for reverse in [false, true] {
            for (ec, mldsa) in [(false, false), (true, true)] {
                let state = m5_state(H5 + 6, ec, mldsa);
                let before = chain::check(&state).unwrap();
                assert!(before.e4_allowed);
                let (live, server) = serve(vec![response(200, &state.to_string())]);
                let sources = if reverse { Sources::new(down(), live) } else { Sources::new(live, down()) };
                let answer = block_on(sources.state());
                server.join().unwrap();
                assert_eq!(answer.flags, Flags { one_source: true, disagree: false });
                let c = answer.value.unwrap();
                assert!(c.one_source && !c.e4_allowed);
                assert_eq!((c.standing_ec_disabled, c.standing_mldsa_disabled, c.standing_tip), (None, None, None));
                assert!(c.standing_ec_tripwires.is_empty() && c.standing_mldsa_tripwires.is_empty());
                assert_eq!((c.standing_height, c.standing_active, c.e4_spendable), (before.standing_height, before.standing_active, before.e4_spendable));
                assert_eq!((c.pq2_allowed, c.pq2_spendable, c.c0_pq2_allowed), (before.pq2_allowed, before.pq2_spendable, before.c0_pq2_allowed));
                assert!(c.e4_spendable && c.pq2_allowed && c.c0_pq2_allowed);
                assert_eq!((c.mldsa44_allowed, c.mixed_allowed), (before.mldsa44_allowed, before.mixed_allowed));
                assert_eq!((c.lock_time_for(false), c.lock_time_for(true)), (before.lock_time_for(false), before.lock_time_for(true)));
                assert_eq!((c.m5_listed, c.m5_not_upgraded, c.source_not_upgraded), (Some(true), false, false));
                assert_eq!(c.v2_template(), Some("c0-pq2"));
                assert_eq!(c.e4_spend_paths(), vec![Path::Slhdsa128s]);
                assert_eq!((c.e4_lock_time(false), c.e4_lock_time(true)), (Err(chain::E4LockTimeError::Closed), Err(chain::E4LockTimeError::Closed)));
            }
        }
    }

    #[test]
    fn reads_and_broadcasts_wait_for_both_requests_before_either_reply() {
        let txid = "a".repeat(64);
        for operation in 0..4 {
            let count = Arc::new(AtomicUsize::new(0));
            let gate = |count: Arc<AtomicUsize>| move || {
                count.fetch_add(1, Ordering::SeqCst);
                let deadline = Instant::now() + Duration::from_secs(5);
                while count.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(1));
                }
                assert_eq!(count.load(Ordering::SeqCst), 2, "both requests must be in flight");
            };
            let body = match operation {
                0 => state(40_000, false).to_string(),
                1 => coins(vec![]),
                2 => json!({"status": "mempool"}).to_string(),
                _ => json!({"txid": txid}).to_string(),
            };
            let (a, first) = serve_with(vec![response(200, &body)], gate(count.clone()));
            let (b, second) = serve_with(vec![response(200, &body)], gate(count));
            let sources = Sources::new(a, b);
            block_on(async {
                match operation {
                    0 => { sources.state().await.value.unwrap(); }
                    1 => { sources.coins("tb1ztest").await.value.unwrap(); }
                    2 => { sources.tx_status(&txid).await.value.unwrap(); }
                    _ => { assert!(matches!(sources.broadcast("00", &txid).await.value, BroadcastResult::Sent { .. })); }
                }
            });
            assert_eq!(first.join().unwrap().len(), 1);
            assert_eq!(second.join().unwrap().len(), 1);
        }
    }

    #[test]
    fn pq2_needs_both_sources_and_either_sees_ml_dsa_disabled() {
        use crate::chain::tests::m4_state;
        use crate::chain::H4T;
        let run = |a: Value, b: Value| {
            let (left, first) = serve(vec![response(200, &a.to_string())]);
            let (right, second) = serve(vec![response(200, &b.to_string())]);
            let answer = block_on(Sources::new(left, right).state());
            first.join().unwrap();
            second.join().unwrap();
            answer
        };
        for reverse in [false, true] {
            let pair = |a: Value, b: Value| if reverse { run(b, a) } else { run(a, b) };
            // Both open, one sees ML-DSA-44 disabled: disabled, and the answers disagree.
            let answer = pair(m4_state(H4T + 10, true), m4_state(H4T + 10, false));
            let c = answer.value.unwrap();
            assert!(answer.flags.disagree && c.pq2_allowed);
            assert_eq!(c.mldsa_disabled, Some(true));
            assert!(!c.lattice_tripwires[1].unspent);
            // One without the lattice state: unknown, no pq2.
            let mut b = m4_state(H4T + 10, false);
            b["tripwire"].as_object_mut().unwrap().remove("lattice");
            let c = pair(m4_state(H4T + 10, false), b).value.unwrap();
            assert_eq!((c.mldsa_disabled, c.pq2_allowed), (None, false));
            // One node that does not run the M4 rules: no pq2 at all.
            let c = pair(m4_state(H4T + 10, false), state(H4T + 10, false)).value.unwrap();
            assert_eq!((c.lattice_height, c.pq2_allowed), (None, false));
            // The lower tip decides the gate.
            let c = pair(m4_state(H4T + 5, false), m4_state(H4T + 7, false)).value.unwrap();
            assert_eq!((c.lattice_tip, c.pq2_allowed), (Some(H4T + 5), false));
        }
    }

    #[test]
    fn lower_tip_controls_activation_and_six_blocks_is_the_boundary() {
        for (a, b, disagree) in [(30_006, 30_012, false), (30_013, 30_006, true), (8_605, 8_612, true)] {
            let (left, first) = serve(vec![response(200, &state(a, false).to_string())]);
            let (right, second) = serve(vec![response(200, &state(b, false).to_string())]);
            let answer = block_on(Sources::new(left, right).state());
            first.join().unwrap();
            second.join().unwrap();
            assert_eq!(answer.flags, Flags { one_source: false, disagree });
            let chain = answer.value.unwrap();
            assert_eq!(chain.tip, a.min(b));
            assert_eq!(chain.tripwire_tip, Some(a.min(b)));
            assert_eq!(chain.mldsa44_allowed, a.min(b) >= 8_606);
            assert_eq!(chain.mixed_allowed, a.min(b) >= 30_006);
        }
    }

    #[test]
    fn either_tripwire_wins_and_unknown_never_opens_the_mixed_address() {
        for reverse in [false, true] {
            for unknown in [false, true] {
                let a = state(40_000, true);
                let mut b = state(40_000, false);
                if unknown { b.as_object_mut().unwrap().remove("tripwire"); }
                let (a, b) = if reverse { (b, a) } else { (a, b) };
                let (left, first) = serve(vec![response(200, &a.to_string())]);
                let (right, second) = serve(vec![response(200, &b.to_string())]);
                let answer = block_on(Sources::new(left, right).state());
                first.join().unwrap();
                second.join().unwrap();
                assert!(answer.flags.disagree && !answer.flags.one_source);
                let chain = answer.value.unwrap();
                assert_eq!(chain.ec_disabled, Some(true));
                assert_eq!(chain.mixed_path(), Some(Path::Mldsa44));
                assert_eq!(chain.mixed_allowed, !unknown);
                assert!(!chain.tripwires[0].unspent);
            }
        }
    }

    #[test]
    fn tripwire_merge_keeps_the_union_and_either_missing_state_in_both_orders() {
        let wire = |c: char, status| json!({"outpoint": format!("{}:0", c.to_string().repeat(64)), "state": status});
        let mut a = state(40_000, false);
        let mut b = state(40_001, true);
        a["tripwire"]["tripwires"] = json!([wire('a', "unspent"), wire('b', "unspent")]);
        b["tripwire"]["tripwires"] = json!([wire('b', "missing"), wire('c', "unspent")]);
        for reverse in [false, true] {
            let (a, b) = if reverse { (&b, &a) } else { (&a, &b) };
            let (chain, disagree) = merge_chain(chain::check(a).unwrap(), chain::check(b).unwrap());
            assert!(disagree);
            assert_eq!((chain.tip, chain.tripwire_tip, chain.ec_disabled), (40_000, Some(40_000), Some(true)));
            assert!(chain.mixed_allowed);
            assert_eq!(chain.tripwires.len(), 3);
            let wires = chain.tripwires.iter().map(|t| (t.outpoint.clone(), t.unspent)).collect::<HashMap<_, _>>();
            assert_eq!(wires, HashMap::from([
                (format!("{}:0", "a".repeat(64)), true),
                (format!("{}:0", "b".repeat(64)), false),
                (format!("{}:0", "c".repeat(64)), true),
            ]));
        }
        let mut b = a.clone();
        b["tripwire"]["tripwires"].as_array_mut().unwrap().reverse();
        let (chain, disagree) = merge_chain(chain::check(&a).unwrap(), chain::check(&b).unwrap());
        assert!(!disagree);
        assert_eq!(chain.tripwires, chain::check(&a).unwrap().tripwires);
    }

    #[test]
    fn a_wrong_or_malformed_chain_is_fatal_even_with_a_good_peer() {
        let good = state(40_000, false);
        let mut wrong = good.clone();
        wrong["signet_challenge"] = json!("51");
        let mut inactive = good.clone();
        inactive["deployments"]["p2mr"]["active"] = json!(false);
        let mut heights = good.clone();
        heights["deployments"]["p2mr_mldsa44"]["height"] = json!(1);
        for (bad, expected) in [(json!({}), ChainProblem::WrongChain), (json!([]), ChainProblem::WrongChain),
            (wrong, ChainProblem::WrongChain), (heights, ChainProblem::WrongChain), (inactive, ChainProblem::P2mrInactive)] {
            for reverse in [false, true] {
                let (a, b) = if reverse { (&good, &bad) } else { (&bad, &good) };
                let (left, first) = serve(vec![response(200, &a.to_string())]);
                let (right, second) = serve(vec![response(200, &b.to_string())]);
                let answer = block_on(Sources::new(left, right).state());
                first.join().unwrap();
                second.join().unwrap();
                assert_eq!(answer.value, Err(StateError::Chain(expected)));
            }
        }
    }

    #[test]
    fn amounts_must_match_and_pending_and_incoming_are_unions() {
        let pending = |c, sats, by| {
            let mut u = utxo(c, 0, sats);
            u["spent_in_mempool"] = json!(true);
            u["spent_by"] = json!(by);
            u
        };
        let incoming = |c: char, sats| json!({"txid": c.to_string().repeat(64), "vout": 0, "sats": sats});
        let a = json!({"utxos": [utxo('a', 0, 1000), utxo('b', 0, 2000), utxo('c', 0, 3000),
            pending('d', 4000, "f".repeat(64)), utxo('e', 0, 5000)],
            "unconfirmed": [incoming('1', 100), incoming('2', 200)], "unconfirmed_complete": true});
        let b = json!({"utxos": [utxo('a', 0, 1000), utxo('b', 0, 2001),
            pending('d', 4000, "f".repeat(64)), pending('e', 5000, "1".repeat(64)), pending('f', 6000, "2".repeat(64))],
            "unconfirmed": [incoming('2', 200), incoming('3', 300)], "unconfirmed_complete": false, "truncated": true});
        for reverse in [false, true] {
            let (a, b) = if reverse { (&b, &a) } else { (&a, &b) };
            let (left, first) = serve(vec![response(200, &a.to_string())]);
            let (right, second) = serve(vec![response(200, &b.to_string())]);
            let answer = block_on(Sources::new(left, right).coins("tb1ztest"));
            first.join().unwrap();
            second.join().unwrap();
            assert_eq!(answer.flags, Flags { one_source: false, disagree: true });
            let found = answer.value.unwrap();
            assert_eq!(found.spendable, vec![Coin { txid: "a".repeat(64), vout: 0, sats: 1000, height: 10 }]);
            assert_eq!(found.pending.len(), 3);
            assert_eq!(found.pending.iter().map(|c| c.sats).sum::<u64>(), 15_000);
            assert_eq!(found.spent_by.len(), 3);
            // c, listed by one source only, is among the payments on their way, never spendable.
            assert_eq!(found.incoming.len(), 4);
            assert_eq!(found.incoming.iter().map(|i| i.sats).sum::<u64>(), 3_600);
            assert!(found.incoming.iter().any(|i| i.txid == "c".repeat(64) && i.sats == 3_000));
            assert!(found.truncated && !found.incoming_complete);
        }
    }

    #[test]
    fn a_coin_only_one_source_lists_is_shown_on_its_way_never_spendable() {
        // Source B a block behind: A lists a confirmed 100,000 sat output, B nothing; both answers complete.
        let a = json!({"utxos": [utxo('a', 0, 100_000)], "unconfirmed": [], "unconfirmed_complete": true, "truncated": false});
        let b = json!({"utxos": [], "unconfirmed": [], "unconfirmed_complete": true, "truncated": false});
        for reverse in [false, true] {
            let (a, b) = if reverse { (&b, &a) } else { (&a, &b) };
            let (left, first) = serve(vec![response(200, &a.to_string())]);
            let (right, second) = serve(vec![response(200, &b.to_string())]);
            let answer = block_on(Sources::new(left, right).coins("tb1ztest"));
            first.join().unwrap();
            second.join().unwrap();
            assert!(answer.flags.disagree);
            let found = answer.value.unwrap();
            assert!(found.spendable.is_empty() && found.pending.is_empty() && found.spent_by.is_empty());
            assert_eq!(found.incoming, vec![Incoming { txid: "a".repeat(64), vout: 0, sats: 100_000 }]);
        }
    }

    #[test]
    fn pending_spenders_and_unnamed_spenders_are_kept_in_both_source_orders() {
        for unnamed in [false, true] {
            let mut a = utxo('a', 0, 1_000);
            a["spent_in_mempool"] = json!(true);
            a["spent_by"] = json!("1".repeat(64));
            let mut b = a.clone();
            if unnamed {
                b.as_object_mut().unwrap().remove("spent_by");
            } else {
                b["spent_by"] = json!("2".repeat(64));
            }
            for reverse in [false, true] {
                let (a, b) = if reverse { (&b, &a) } else { (&a, &b) };
                let (left, first) = serve(vec![response(200, &coins(vec![a.clone()]))]);
                let (right, second) = serve(vec![response(200, &coins(vec![b.clone()]))]);
                let answer = block_on(Sources::new(left, right).coins("tb1ztest"));
                first.join().unwrap();
                second.join().unwrap();
                assert_eq!(answer.flags, Flags { one_source: false, disagree: true });
                let found = answer.value.unwrap();
                let outpoint = format!("{}:0", "a".repeat(64));
                let spenders = if unnamed { HashSet::from(["1".repeat(64)]) } else { HashSet::from(["1".repeat(64), "2".repeat(64)]) };
                assert_eq!(found.pending.len(), 1);
                assert_eq!(found.spent_by[&outpoint], spenders);
                assert_eq!(found.unnamed_spenders, if unnamed { HashSet::from([outpoint]) } else { HashSet::new() });
            }
        }
    }

    #[test]
    fn list_order_is_not_disagreement_and_flags_belong_to_one_operation() {
        let a = coins(vec![utxo('a', 0, 1000), utxo('b', 0, 2000)]);
        let b = coins(vec![utxo('b', 0, 2000), utxo('a', 0, 1000)]);
        let (left, first) = serve(vec![response(200, &a), response(200, &a)]);
        let (right, second) = serve(vec![response(500, "{}"), response(200, &b)]);
        let sources = Sources::new(left, right);
        let (failed, agreed) = block_on(async { (sources.coins("x").await, sources.coins("x").await) });
        first.join().unwrap();
        second.join().unwrap();
        assert!(failed.value.is_ok() && failed.flags.one_source);
        assert_eq!(agreed.flags, Flags::default());
        assert_eq!(agreed.value.unwrap().spendable.len(), 2);
    }

    #[test]
    fn statuses_choose_the_furthest_and_unknown_requires_two_answers() {
        let bodies = [json!({"status": "unknown"}), json!({"status": "mempool"}),
            json!({"status": "confirmed", "confirmations": 2}), json!({"status": "confirmed", "confirmations": 10})];
        let statuses = [TxStatus::Unknown, TxStatus::Mempool, TxStatus::Confirmed { confirmations: 2 }, TxStatus::Confirmed { confirmations: 10 }];
        let mut left = Vec::new();
        let mut right = Vec::new();
        for a in &bodies {
            for b in &bodies {
                left.push(response(200, &a.to_string()));
                right.push(response(200, &b.to_string()));
            }
        }
        left.push(response(200, &bodies[0].to_string()));
        right.push(response(500, "{}"));
        left.push(response(500, "{}"));
        right.push(response(200, &bodies[0].to_string()));
        let (a, first) = serve(left);
        let (b, second) = serve(right);
        let sources = Sources::new(a, b);
        let answers = block_on(async {
            let mut answers = Vec::new();
            for _ in 0..18 { answers.push(sources.tx_status(&"a".repeat(64)).await); }
            answers
        });
        first.join().unwrap();
        second.join().unwrap();
        for a in 0..4 {
            for b in 0..4 {
                assert_eq!(answers[a * 4 + b].value, Ok(statuses[a.max(b)].clone()));
                assert_eq!(answers[a * 4 + b].flags, Flags { one_source: false, disagree: a != b });
            }
        }
        for answer in &answers[16..] { assert!(answer.value.is_err() && answer.flags.one_source); }
    }

    #[test]
    fn one_node_down_is_used_in_either_position_and_two_down_fail() {
        for reverse in [false, true] {
            let txid = "a".repeat(64);
            let (live, server) = serve(vec![response(200, &state(40_000, false).to_string()),
                response(200, &coins(vec![utxo('a', 0, 1000)])), response(200, r#"{"status":"mempool"}"#),
                response(200, &json!({"txid": txid}).to_string()), response(200, r#"{"allowed":true,"vsize":100,"fee":200}"#)]);
            let sources = if reverse { Sources::new(down(), live) } else { Sources::new(live, down()) };
            let (state, coins, status, broadcast, check) = block_on(async {
                (sources.state().await, sources.coins("x").await, sources.tx_status(&txid).await,
                    sources.broadcast("00", &txid).await, sources.check("00").await)
            });
            server.join().unwrap();
            assert!(state.value.is_ok() && state.flags.one_source);
            assert_eq!(coins.value.unwrap().spendable.len(), 1);
            assert!(coins.flags.one_source);
            assert_eq!(status.value, Ok(TxStatus::Mempool));
            assert!(status.flags.one_source);
            assert!(matches!(broadcast.value, BroadcastResult::Sent { .. }) && broadcast.flags.one_source);
            assert!(matches!(check.value, CheckResult::Allowed { .. }));
            assert_eq!(check.flags.one_source, reverse);
        }
        let sources = Sources::new(down(), down());
        block_on(async {
            assert!(sources.state().await.value.is_err());
            assert!(sources.coins("x").await.value.is_err());
            assert!(sources.tx_status(&"a".repeat(64)).await.value.is_err());
            assert!(sources.proof(&"a".repeat(64)).await.value.is_err());
            assert_eq!(sources.broadcast("00", &"a".repeat(64)).await.value, BroadcastResult::Unknown);
            assert!(matches!(sources.check("00").await.value, CheckResult::Failed { .. }));
        });
    }

    #[test]
    fn malformed_and_http_errors_are_failures_and_do_not_mask_bad_chains() {
        for bad in [response(200, "not JSON"), response(500, "{}"), response(429, r#"{"error":"limit"}"#)] {
            let (a, first) = serve(vec![bad.clone(), bad.clone(), bad]);
            let (b, second) = serve(vec![response(200, &state(40_000, false).to_string()),
                response(200, &coins(vec![])), response(200, r#"{"status":"confirmed","confirmations":2}"#)]);
            let sources = Sources::new(a, b);
            let (state, coins, status) = block_on(async {
                (sources.state().await, sources.coins("x").await, sources.tx_status(&"a".repeat(64)).await)
            });
            first.join().unwrap();
            second.join().unwrap();
            assert!(state.value.is_ok() && state.flags.one_source);
            assert!(coins.value.is_ok() && coins.flags.one_source);
            assert!(status.value.is_ok() && status.flags.one_source);
        }
        let (bad, server) = serve(vec![response(200, "{}")]);
        let answer = block_on(Sources::new(down(), bad).state());
        server.join().unwrap();
        assert_eq!(answer.value, Err(StateError::Chain(ChainProblem::WrongChain)));
        let (a, first) = serve(vec![response(200, "{}"), response(200, "{}")]);
        let (b, second) = serve(vec![response(200, &coins(vec![])), response(200, r#"{"status":"mempool"}"#)]);
        let sources = Sources::new(a, b);
        let (coins, status) = block_on(async { (sources.coins("x").await, sources.tx_status(&"a".repeat(64)).await) });
        first.join().unwrap();
        second.join().unwrap();
        assert!(coins.value.is_ok() && coins.flags.one_source);
        assert!(status.value.is_ok() && status.flags.one_source);
    }

    #[test]
    fn every_broadcast_combination_and_both_origins() {
        let txid = "a".repeat(64);
        let responses = [response(200, &json!({"txid": txid}).to_string()),
            response(422, r#"{"error":"rejected","reason":"bad-input"}"#), response(503, r#"{"error":"unavailable"}"#), response(500, "{}")];
        let mut left = Vec::new();
        let mut right = Vec::new();
        for a in &responses {
            for b in &responses { left.push(a.clone()); right.push(b.clone()); }
        }
        let (a, first) = serve(left);
        let (b, second) = serve(right);
        let (first_base, second_base) = (a.base().to_string(), b.base().to_string());
        let sources = Sources::new(a, b);
        let answers = block_on(async {
            let mut answers = Vec::new();
            for _ in 0..16 { answers.push(sources.broadcast("00", &txid).await.value); }
            answers
        });
        let first = first.join().unwrap();
        let second = second.join().unwrap();
        // Rows and columns are sent, rejected, failed, unknown; an unknown outcome never becomes a certain refusal.
        let expected = [[0, 0, 0, 0], [0, 1, 1, 3], [0, 1, 2, 3], [0, 3, 3, 3]];
        for (i, answer) in answers.iter().enumerate() {
            let kind = match answer {
                BroadcastResult::Sent { txid: sent } => { assert_eq!(sent, &txid); 0 }
                BroadcastResult::Rejected { reason } => { assert_eq!(reason, "bad-input"); 1 }
                BroadcastResult::Failed { error } => { assert_eq!(error, "unavailable"); 2 }
                BroadcastResult::Unknown => 3,
            };
            assert_eq!(kind, expected[i / 4][i % 4], "broadcast pair {i}");
        }
        for (requests, base) in [(first, first_base), (second, second_base)] {
            assert_eq!(requests.len(), 16);
            for request in requests {
                assert!(request.starts_with("POST /api/broadcast HTTP/1.1\r\n"));
                assert!(request.to_lowercase().contains(&format!("\r\norigin: {base}\r\n")));
            }
        }
    }

    #[test]
    fn check_uses_the_second_only_after_a_failure() {
        let allowed = response(200, r#"{"allowed":true,"vsize":100,"fee":200}"#);
        let rejected = response(200, r#"{"allowed":false,"reason":"bad-input"}"#);
        let (a, first) = serve(vec![allowed.clone(), rejected.clone(), response(500, "{}"), response(200, "{}"), response(500, "{}")]);
        let (b, second) = serve(vec![allowed, rejected, response(429, r#"{"error":"limit"}"#)]);
        let sources = Sources::new(a, b);
        let answers = block_on(async {
            let mut answers = Vec::new();
            for _ in 0..5 { answers.push(sources.check("00").await); }
            answers
        });
        assert_eq!(first.join().unwrap().len(), 5);
        assert_eq!(second.join().unwrap().len(), 3);
        assert_eq!(answers[0].value, CheckResult::Allowed { vsize: 100, fee: 200 });
        assert_eq!(answers[1].value, CheckResult::Rejected { reason: "bad-input".into() });
        assert!(!answers[0].flags.one_source && !answers[1].flags.one_source);
        assert_eq!(answers[2].value, answers[0].value);
        assert_eq!(answers[3].value, answers[1].value);
        assert!(answers[2].flags.one_source && answers[3].flags.one_source);
        assert_eq!(answers[4].value, CheckResult::Failed { error: "limit".into() });
    }

    #[test]
    fn proof_keeps_the_longest_verified_answer_and_stops_at_six_blocks() {
        let full = proof::tests::chain(proof::REQUIRED_BLOCKS);
        let txid = full["txid"].as_str().unwrap();
        let shortened = |count: u32| {
            let mut answer = full.clone();
            answer["tip"] = json!(answer["height"].as_u64().unwrap() + u64::from(count) - 1);
            answer["blocks"].as_array_mut().unwrap().truncate(count as usize);
            answer
        };
        for (a, b, expected, fallback) in [(1, 6, 6, true), (1, 5, 5, true), (5, 1, 5, false), (5, 5, 5, false)] {
            let (left, first) = serve(vec![response(200, &shortened(a).to_string())]);
            let (right, second) = serve(vec![response(200, &shortened(b).to_string())]);
            let answer = block_on(synthetic_sources(left, right).proof(txid));
            assert_eq!((first.join().unwrap().len(), second.join().unwrap().len()), (1, 1));
            assert_eq!(answer.value, Ok(expected));
            assert_eq!(answer.flags, Flags { one_source: fallback, disagree: false });
        }
        // A full proof from the first API: the second is never asked (its socket listens, nothing connects).
        let (left, first) = serve(vec![response(200, &shortened(proof::REQUIRED_BLOCKS).to_string())]);
        let (right, listener) = crate::api::tests::idle();
        let answer = block_on(synthetic_sources(left, right).proof(txid));
        assert_eq!(first.join().unwrap().len(), 1);
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
        assert_eq!(answer.value, Ok(proof::REQUIRED_BLOCKS));
        assert_eq!(answer.flags, Flags::default());
        let mut bad = full.clone();
        bad["blocks"][0]["coinbase_branch"] = json!(["ab".repeat(32)]);
        for reply in [response(200, &bad.to_string()), response(404, r#"{"error":"not_found"}"#), response(500, "{}")] {
            let (left, first) = serve(vec![response(200, &shortened(5).to_string())]);
            let (right, second) = serve(vec![reply]);
            let answer = block_on(synthetic_sources(left, right).proof(txid));
            assert_eq!((first.join().unwrap().len(), second.join().unwrap().len()), (1, 1));
            assert_eq!(answer.value, Ok(5));
            assert_eq!(answer.flags, Flags::default());
        }
    }

    #[test]
    fn proof_falls_back_on_absence_errors_and_invalid_proofs() {
        let proof = proof::tests::real_proof();
        let txid = proof["txid"].as_str().unwrap();
        let good = response(200, &proof.to_string());
        let mut bad = proof.clone();
        bad["blocks"][0]["coinbase_branch"] = json!(["ab".repeat(32)]);
        let (a, first) = serve(vec![good.clone(), response(200, &bad.to_string()), response(200, "{}"),
            response(404, r#"{"error":"not_found"}"#), response(500, "{}"), response(200, "not JSON"), response(200, "{}")]);
        let mut fallbacks = vec![good; 6];
        fallbacks.push(response(404, r#"{"error":"not_confirmed"}"#));
        let (b, second) = serve(fallbacks);
        let sources = Sources::new(a, b);
        let answers = block_on(async {
            let mut answers = Vec::new();
            for _ in 0..7 { answers.push(sources.proof(txid).await); }
            answers
        });
        let first = first.join().unwrap();
        let second = second.join().unwrap();
        assert_eq!((first.len(), second.len()), (7, 7));
        for (i, answer) in answers[..6].iter().enumerate() {
            assert_eq!(answer.value, Ok(1));
            assert_eq!(answer.flags.one_source, i != 0);
        }
        assert!(answers[6].value.is_err());
        assert!(first.iter().chain(&second).all(|r| r.starts_with(&format!("GET /api/proof?txid={txid} HTTP/1.1\r\n"))));
    }
}

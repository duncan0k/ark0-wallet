//! Spends: coin selection, the fee, signing, and the checks a signed transaction passes before it is
//! broadcast. The rules are the web wallet's (spend.ts): version 2, every input at nSequence 0xfffffffd,
//! nLockTime from the chain (chain.rs), 2 sat/vB, at most 100,000 bytes, SIGHASH_DEFAULT, every signature
//! checked here before the transaction leaves.
use crate::api::Coin;
use crate::keys::{KeyError, Keys, Pq2Keys};
use crate::keys_v2::{self, Position, Roots, Template as V2Template};
use crate::{mldsa, slhdsa};
use crate::p2mr::{
    self, Destination, Kind, Leaf, Path, Template, MLDSA44_KEY_VERSION, MLDSA44_SIGNATURE_CHUNKS, SCHNORR_KEY_VERSION, SLHDSA128S_KEY_VERSION,
    V2Tree, MLDSA44_CONTEXT, SLHDSA128S_CONTEXT, SLHDSA128S_SIGNATURE_CHUNKS,
};
use crate::tx::{
    display_hex, mldsa44_witness, schnorr_witness, script_path_sighash, slhdsa128s_witness, OutPoint, Sizes, Transaction, TxIn, TxOut, SEQUENCE,
};
use serde::Serialize;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Ark-0 has no fee market; the joining guide pays 2 as well.
pub const FEE_RATE: u64 = 2;
/// The largest transaction built, serialized, and the most the broadcast API takes.
pub const MAX_TX_BYTES: usize = 100_000;
/// Change smaller than this is left to the fee instead.
pub const CHANGE_DUST: u64 = 330;
const MAX_E4_INPUTS: usize = 12;

/// One of the wallet's addresses, with the leaf its spends take.
#[derive(Clone, Debug)]
pub struct Account {
    pub template: Template,
    pub path: Path,
}

impl Account {
    pub fn new(template: Template, path: Path) -> Option<Account> {
        template.leaf(path)?;
        Some(Account { template, path })
    }

    pub fn kind(&self) -> Kind {
        self.template.kind
    }

    pub fn leaf(&self) -> &Leaf {
        self.template.leaf(self.path).expect("checked in new")
    }

    fn spent_output(&self, coin: &Coin) -> TxOut {
        TxOut { sats: coin.sats, script_pubkey: self.template.script_pubkey.clone() }
    }

    /// Witness elements of the sizes the real ones will have.
    fn placeholder_witness(&self) -> Vec<Vec<u8>> {
        let leaf = self.leaf();
        let mut w: Vec<Vec<u8>> = match self.path {
            Path::Schnorr => vec![vec![0; 64]],
            Path::Mldsa44 => MLDSA44_SIGNATURE_CHUNKS.iter().map(|&n| vec![0; n]).collect(),
            Path::Slhdsa128s => SLHDSA128S_SIGNATURE_CHUNKS.iter().map(|&n| vec![0; n]).collect(),
        };
        w.push(leaf.script.clone());
        w.push(leaf.control_block.clone());
        w
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Amount {
    Sats(u64),
    /// Everything the coins hold, less the fee.
    All,
}

#[derive(Clone, Debug, Serialize)]
pub struct Plan {
    /// The coins spent, largest first.
    pub coins: Vec<Coin>,
    /// The destination first, then the change if there is any.
    pub outputs: Vec<(u64, Vec<u8>)>,
    pub send: u64,
    pub change: u64,
    pub fee: u64,
    pub sizes: Sizes,
    /// Coins of a "send everything" that did not fit in one transaction.
    pub left: usize,
    pub lock_time: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanError {
    NoCoins,
    /// The coins do not cover the amount and the fee.
    Insufficient,
    /// The coins needed do not fit in one transaction.
    TooLarge,
    /// The amount, or all there is less the fee, is below the destination's dust limit.
    BelowDust,
    /// The payment leaves change worth keeping, and no change address may be handed out now.
    NeedsChange,
}

pub fn unsigned_transaction(coins: &[Coin], outputs: &[(u64, Vec<u8>)], lock_time: u32) -> Transaction {
    Transaction {
        version: 2,
        lock_time,
        inputs: coins
            .iter()
            .map(|c| TxIn { prevout: OutPoint::from_display(&c.txid, c.vout).expect("a checked txid"), sequence: SEQUENCE, witness: vec![] })
            .collect(),
        outputs: outputs.iter().map(|(sats, spk)| TxOut { sats: *sats, script_pubkey: spk.clone() }).collect(),
    }
}

/// Sizes of the transaction once signed.
pub fn measure(account: &Account, coins: &[Coin], outputs: &[(u64, Vec<u8>)], lock_time: u32) -> Sizes {
    let mut tx = unsigned_transaction(coins, outputs, lock_time);
    for input in &mut tx.inputs {
        input.witness = account.placeholder_witness();
    }
    tx.sizes()
}

fn fee_of(sizes: &Sizes) -> u64 {
    sizes.vsize as u64 * FEE_RATE
}

/// Coins for a spend from one account, largest first, and the outputs (planSpend in spend.ts). The coins
/// of `coins` that are also in `required` are all spent, before any other.
pub fn plan_spend(
    account: &Account,
    coins: &[Coin],
    required: &[Coin],
    destination: &Destination,
    amount: Amount,
    lock_time: u32,
) -> Result<Plan, PlanError> {
    plan_spend_to(account, coins, required, destination, amount, lock_time, Some(&account.template.script_pubkey))
}

/// `plan_spend` with the change going to `change`, or
/// with no change output at all when `change` is None: whatever is left over then goes to the fee, and
/// a payment that would need change worth keeping is refused (`NeedsChange`).
pub fn plan_spend_to(
    account: &Account,
    coins: &[Coin],
    required: &[Coin],
    destination: &Destination,
    amount: Amount,
    lock_time: u32,
    change: Option<&Vec<u8>>,
) -> Result<Plan, PlanError> {
    let mut sorted = coins.to_vec();
    sorted.sort_by(|a, b| b.sats.cmp(&a.sats).then_with(|| a.txid.cmp(&b.txid)).then_with(|| a.vout.cmp(&b.vout)));
    sorted.sort_by_key(|c| !required.contains(c));
    let must = sorted.iter().take_while(|c| required.contains(c)).count();
    if sorted.is_empty() {
        return Err(PlanError::NoCoins);
    }
    let pay = |sats: u64| (sats, destination.script_pubkey.clone());
    let change_script = change.cloned().unwrap_or_default();
    let back = |sats: u64| (sats, change_script.clone());
    let mut chosen: Vec<Coin> = Vec::new();
    let mut total: u64 = 0;
    let plan = |chosen: &[Coin], outputs: Vec<(u64, Vec<u8>)>, send, change, fee, sizes, left| Plan {
        coins: chosen.to_vec(),
        outputs,
        send,
        change,
        fee,
        sizes,
        left,
        lock_time,
    };

    match amount {
        Amount::All => {
            for coin in &sorted {
                let mut trial = chosen.clone();
                trial.push(coin.clone());
                if measure(account, &trial, &[pay(0)], lock_time).size > MAX_TX_BYTES {
                    break;
                }
                chosen = trial;
                total += coin.sats;
            }
            if chosen.is_empty() || chosen.len() < must {
                return Err(PlanError::TooLarge);
            }
            let sizes = measure(account, &chosen, &[pay(0)], lock_time);
            let fee = fee_of(&sizes);
            let send = total.checked_sub(fee).filter(|s| *s >= destination.dust).ok_or(PlanError::BelowDust)?;
            Ok(plan(&chosen, vec![pay(send)], send, 0, fee, sizes, sorted.len() - chosen.len()))
        }
        Amount::Sats(amount) => {
            if amount < destination.dust {
                return Err(PlanError::BelowDust);
            }
            let mut needs_change = false;
            for coin in &sorted {
                chosen.push(coin.clone());
                total += coin.sats;
                let split = measure(account, &chosen, &[pay(amount), back(0)], lock_time);
                if split.size > MAX_TX_BYTES {
                    return Err(PlanError::TooLarge);
                }
                if chosen.len() < must {
                    continue;
                }
                let split_fee = fee_of(&split);
                if let Some(left) = total.checked_sub(amount + split_fee).filter(|c| *c >= CHANGE_DUST) {
                    if change.is_none() {
                        // Change worth keeping, and nowhere to put it.
                        needs_change = true;
                        continue;
                    }
                    return Ok(plan(&chosen, vec![pay(amount), back(left)], amount, left, split_fee, split, 0));
                }
                let whole = measure(account, &chosen, &[pay(amount)], lock_time);
                if total >= amount && total - amount >= fee_of(&whole) && !needs_change {
                    return Ok(plan(&chosen, vec![pay(amount)], amount, 0, total - amount, whole, 0));
                }
            }
            Err(if needs_change { PlanError::NeedsChange } else { PlanError::Insufficient })
        }
    }
}

/// One version 2 coin and the public data for the leaf that will spend it.
#[derive(Clone, Debug)]
pub struct V2Input {
    pub coin: Coin,
    pub chain: u32,
    pub index: u32,
    pub tree: Arc<V2Tree>,
    pub path: Path,
}

impl V2Input {
    pub fn witness_size(&self) -> usize {
        let leaf = self.tree.leaf(self.path).expect("a leaf of the input's template");
        witness_size(self.path, leaf.script.len(), leaf.control_block.len())
    }

    fn fallback_witness_size(&self) -> usize {
        if self.tree.template == V2Template::E4Hybrid3 {
            let leaf = &self.tree.slhdsa128s_leaf;
            witness_size(Path::Slhdsa128s, leaf.script.len(), leaf.control_block.len())
        } else {
            self.witness_size()
        }
    }
}

/// Serialized witness: the element count, then each element with its CompactSize length.
pub fn witness_size(path: Path, script: usize, control: usize) -> usize {
    let element = |n: usize| if n < 0xfd { 1 + n } else { 3 + n };
    let chunks: &[usize] = match path {
        Path::Schnorr => &[64],
        Path::Mldsa44 => &MLDSA44_SIGNATURE_CHUNKS,
        Path::Slhdsa128s => &SLHDSA128S_SIGNATURE_CHUNKS,
    };
    1 + chunks.iter().map(|&n| element(n)).sum::<usize>() + element(script) + element(control)
}

/// A trial always has a witness and fewer than 253 inputs (even the smallest template in a plan
/// takes more than 3,700 bytes with its fallback witness). Each stripped input adds 41 bytes.
fn v2_sizes(outputs_size: usize, inputs: usize, witness_size: usize) -> Sizes {
    let base = outputs_size + 41 * inputs;
    let size = base + 2 + witness_size;
    let weight = base * 3 + size;
    Sizes { size, base, weight, vsize: weight.div_ceil(4) }
}

/// Selects version 2 inputs, measuring their own leaves for the fee and every hybrid input at
/// SLH1 for admission. Returns the public inputs in transaction order and the fallback size.
pub fn plan_v2_spend(
    candidates: &[V2Input],
    required: &[Coin],
    destination: &Destination,
    amount: Amount,
    lock_time: u32,
    change: Option<&[u8]>,
) -> Result<(Plan, Vec<V2Input>, usize), PlanError> {
    if required.iter().any(|coin| !candidates.iter().any(|input| input.coin == *coin)) {
        return Err(PlanError::TooLarge);
    }
    if candidates.is_empty() {
        return Err(PlanError::NoCoins);
    }
    if matches!(amount, Amount::Sats(sats) if sats < destination.dust) {
        return Err(PlanError::BelowDust);
    }
    let mut sorted: Vec<&V2Input> = candidates.iter().collect();
    sorted.sort_by(|a, b| {
        let (a, b) = (&a.coin, &b.coin);
        (!required.contains(a)).cmp(&!required.contains(b))
            .then_with(|| b.sats.cmp(&a.sats))
            .then_with(|| a.txid.cmp(&b.txid))
            .then_with(|| a.vout.cmp(&b.vout))
    });
    let must = sorted.iter().take_while(|input| required.contains(&input.coin)).count();
    let pay = |sats| (sats, destination.script_pubkey.clone());
    // All version 2 change scripts have 34 bytes. Even without an available address, measure the
    // real shape to decide whether the remainder is worth keeping.
    let back = |sats| (sats, change.unwrap_or(&[0; 34]).to_vec());
    let whole_base = unsigned_transaction(&[], &[pay(0)], lock_time).encode(false).len();
    let split_base = unsigned_transaction(&[], &[pay(0), back(0)], lock_time).encode(false).len();
    let mut chosen: Vec<&V2Input> = Vec::new();
    let mut total = 0;
    let mut actual_witness = 0;
    let mut fallback_witness = 0;
    let mut hybrids = 0;
    let mut skipped = false;
    let mut needs_change = false;
    let make_plan = |chosen: Vec<&V2Input>, send, change, fee, sizes, fallback, left| {
        let mut outputs = vec![pay(send)];
        if change > 0 {
            outputs.push(back(change));
        }
        let coins = chosen.iter().map(|i| i.coin.clone()).collect();
        let inputs = chosen.into_iter().cloned().collect();
        (Plan { coins, outputs, send, change, fee, sizes, left, lock_time }, inputs, fallback)
    };
    for input in sorted {
        let n = chosen.len() + 1;
        let next_hybrids = hybrids + (input.tree.template == V2Template::E4Hybrid3) as usize;
        let next_fallback = fallback_witness + input.fallback_witness_size();
        let fallback = v2_sizes(whole_base, n, next_fallback).size;
        let must_spend = required.contains(&input.coin);
        if next_hybrids > MAX_E4_INPUTS || fallback > MAX_TX_BYTES {
            if must_spend {
                return Err(PlanError::TooLarge);
            }
            skipped = true;
            continue;
        }
        let next_total = total + input.coin.sats;
        let next_actual = actual_witness + input.witness_size();
        if let Amount::Sats(send) = amount {
            if n >= must {
                let split = v2_sizes(split_base, n, next_actual);
                let change_fee = fee_of(&split);
                if let Some(left) = next_total.checked_sub(send + change_fee).filter(|c| *c >= CHANGE_DUST) {
                    let split_fallback = v2_sizes(split_base, n, next_fallback).size;
                    if split_fallback > MAX_TX_BYTES {
                        if must_spend {
                            return Err(PlanError::TooLarge);
                        }
                        skipped = true;
                        continue;
                    }
                    if change.is_some() {
                        chosen.push(input);
                        return Ok(make_plan(chosen, send, left, change_fee, split, split_fallback, 0));
                    }
                    needs_change = true;
                } else {
                    let whole = v2_sizes(whole_base, n, next_actual);
                    if !needs_change && next_total >= send + fee_of(&whole) {
                        chosen.push(input);
                        return Ok(make_plan(chosen, send, 0, next_total - send, whole, fallback, 0));
                    }
                }
            }
        }
        chosen.push(input);
        total = next_total;
        actual_witness = next_actual;
        fallback_witness = next_fallback;
        hybrids = next_hybrids;
    }
    if chosen.len() < must || chosen.is_empty() {
        return Err(PlanError::TooLarge);
    }
    if amount == Amount::All {
        let sizes = v2_sizes(whole_base, chosen.len(), actual_witness);
        let fee = fee_of(&sizes);
        let send = total.checked_sub(fee).filter(|s| *s >= destination.dust).ok_or(PlanError::BelowDust)?;
        let fallback = v2_sizes(whole_base, chosen.len(), fallback_witness).size;
        let left = candidates.len() - chosen.len();
        return Ok(make_plan(chosen, send, 0, fee, sizes, fallback, left));
    }
    Err(if needs_change { PlanError::NeedsChange } else if skipped { PlanError::TooLarge } else { PlanError::Insufficient })
}

#[derive(Clone, Debug, Serialize)]
pub struct Signed {
    pub hex: String,
    /// Display order.
    pub txid: String,
    pub sizes: Sizes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignError {
    Key(KeyError),
    V2Derivation,
    /// The input's leaf proof, the signed size or the fee differs from the plan.
    Mismatch,
}

/// Signs every input of `tx` (which spends `coins` of `account`) with `sign`, given the path and the
/// message; the witness goes in place.
fn sign_inputs<F>(tx: &mut Transaction, account: &Account, coins: &[Coin], mut sign: F) -> Result<(), KeyError>
where
    F: FnMut(Path, &[u8; 32]) -> Result<Vec<u8>, KeyError>,
{
    let spent: Vec<TxOut> = coins.iter().map(|c| account.spent_output(c)).collect();
    let leaf = account.leaf();
    let key_version = match account.path {
        Path::Schnorr => SCHNORR_KEY_VERSION,
        Path::Mldsa44 => MLDSA44_KEY_VERSION,
        Path::Slhdsa128s => SLHDSA128S_KEY_VERSION,
    };
    let messages: Vec<[u8; 32]> = (0..tx.inputs.len()).map(|i| script_path_sighash(tx, i, &spent, &leaf.hash, key_version)).collect();
    for (input, message) in tx.inputs.iter_mut().zip(messages) {
        let signature = sign(account.path, &message)?;
        input.witness = match account.path {
            Path::Schnorr => schnorr_witness(&signature.try_into().map_err(|_| KeyError::NoKey)?, leaf),
            Path::Mldsa44 => mldsa44_witness(&signature, leaf),
            Path::Slhdsa128s => slhdsa128s_witness(&signature, leaf),
        };
    }
    Ok(())
}

fn finish(plan: &Plan, tx: Transaction) -> Result<Signed, SignError> {
    let sizes = tx.sizes();
    let spent: u64 = plan.coins.iter().map(|c| c.sats).sum();
    let paid: u64 = tx.outputs.iter().map(|o| o.sats).sum();
    if sizes != plan.sizes || sizes.size > MAX_TX_BYTES || spent.checked_sub(paid) != Some(plan.fee) || plan.fee < fee_of(&sizes) {
        return Err(SignError::Mismatch);
    }
    Ok(Signed { hex: hex::encode(tx.encode(true)), txid: display_hex(&tx.txid()), sizes })
}

/// Signs a plan with fresh randomness and checks the result against it.
pub fn sign_plan(plan: &Plan, account: &Account, keys: &Keys) -> Result<Signed, SignError> {
    let kind = account.kind();
    if kind == Kind::Slh1
        && (account.path != Path::Slhdsa128s || keys.slh1_template().as_ref() != Some(&account.template))
    {
        return Err(SignError::Mismatch);
    }
    let mut tx = unsigned_transaction(&plan.coins, &plan.outputs, plan.lock_time);
    sign_inputs(&mut tx, account, &plan.coins, |path, message| match path {
        Path::Schnorr => keys.sign_schnorr(kind, message).map(|s| s.to_vec()),
        Path::Mldsa44 => keys.sign_mldsa44(kind, message).map(|s| s.to_vec()),
        Path::Slhdsa128s if kind == Kind::Slh1 => keys.sign_slh1(message).map(|s| s.to_vec()),
        Path::Slhdsa128s => Err(KeyError::Slhdsa128s),
    })
    .map_err(SignError::Key)?;
    finish(plan, tx)
}

/// Signs a plan spending coins of one pq2 address (whose keys are `keys`) through the account's leaf, with
/// fresh randomness, every signature verified, and checks the result against the plan.
pub fn sign_pq2_plan(plan: &Plan, account: &Account, keys: &Pq2Keys) -> Result<Signed, SignError> {
    if account.kind() != Kind::Pq2 || account.template.script_pubkey != keys.template().script_pubkey {
        return Err(SignError::Mismatch);
    }
    let mut tx = unsigned_transaction(&plan.coins, &plan.outputs, plan.lock_time);
    sign_inputs(&mut tx, account, &plan.coins, |path, message| match path {
        Path::Mldsa44 => keys.sign_mldsa44(message).map(|s| s.to_vec()),
        Path::Slhdsa128s => keys.sign_slhdsa128s(message).map(|s| s.to_vec()),
        Path::Schnorr => Err(KeyError::Schnorr),
    })
    .map_err(SignError::Key)?;
    finish(plan, tx)
}

/// Signs each version 2 input from its position and checks the signed transaction against the plan.
pub fn sign_v2_plan(plan: &Plan, inputs: &[V2Input], roots: &Roots) -> Result<Signed, SignError> {
    if inputs.is_empty() || !inputs.iter().map(|i| &i.coin).eq(&plan.coins)
        || inputs.iter().filter(|i| i.tree.template == V2Template::E4Hybrid3).count() > MAX_E4_INPUTS
    {
        return Err(SignError::Mismatch);
    }
    if inputs.iter().any(|i| i.tree.leaf(i.path).is_none()) {
        return Err(SignError::Mismatch);
    }
    let mut tx = unsigned_transaction(&plan.coins, &plan.outputs, plan.lock_time);
    let fallback = tx.encode(false).len() + 2 + inputs.iter().map(V2Input::fallback_witness_size).sum::<usize>();
    if fallback > MAX_TX_BYTES {
        return Err(SignError::Mismatch);
    }
    let spent: Vec<TxOut> = inputs.iter().map(|i| TxOut {
        sats: i.coin.sats,
        script_pubkey: i.tree.script_pubkey.clone(),
    }).collect();
    for (index, input) in inputs.iter().enumerate() {
        let position = Position::new(input.tree.template, i64::from(input.chain), i64::from(input.index))
            .map_err(|_| SignError::Mismatch)?;
        let leaf = input.tree.leaf(input.path).ok_or(SignError::Mismatch)?;
        let message = |script: Vec<u8>, key_version| {
            check_v2_leaf(&input.tree, leaf, &script)?;
            Ok(script_path_sighash(&tx, index, &spent, &leaf.hash, key_version))
        };
        let witness = v2_witness(roots, position, input.path, leaf, message)?;
        tx.inputs[index].witness = witness;
    }
    finish(plan, tx)
}

fn check_v2_leaf(tree: &V2Tree, leaf: &Leaf, script: &[u8]) -> Result<(), SignError> {
    let (&header, proof) = leaf.control_block.split_first().ok_or(SignError::Mismatch)?;
    let siblings = proof.chunks_exact(32);
    if script != leaf.script.as_slice() || leaf.version & 1 != 0 || header != (leaf.version | 1)
        || !siblings.remainder().is_empty()
    {
        return Err(SignError::Mismatch);
    }
    let mut root = p2mr::leaf_hash(script, leaf.version);
    if root != leaf.hash {
        return Err(SignError::Mismatch);
    }
    for sibling in siblings {
        root = p2mr::branch_hash(&root, sibling.try_into().expect("a 32-byte sibling"));
    }
    let script_pubkey = tree.script_pubkey.as_slice();
    if !p2mr::is_p2mr(script_pubkey) || &script_pubkey[2..] != root.as_slice() || p2mr::address(&root) != tree.address {
        return Err(SignError::Mismatch);
    }
    Ok(())
}

fn v2_witness(
    roots: &Roots, position: Position, path: Path, leaf: &Leaf,
    message: impl FnOnce(Vec<u8>, u8) -> Result<[u8; 32], SignError>,
) -> Result<Vec<Vec<u8>>, SignError> {
    match path {
        Path::Schnorr => {
            let key = keys_v2::schnorr(roots, position).map_err(|_| SignError::V2Derivation)?;
            let message = message(p2mr::schnorr_leaf_script(&key.xonly().to_byte_array()), SCHNORR_KEY_VERSION)?;
            let mut aux = Zeroizing::new([0; 32]);
            getrandom::fill(&mut aux[..]).map_err(|_| SignError::Key(KeyError::Randomness))?;
            let signature = key.sign_schnorr_with(&message, &aux).map_err(|_| SignError::Key(KeyError::Schnorr))?;
            Ok(schnorr_witness(&signature, leaf))
        }
        Path::Mldsa44 => {
            let key = keys_v2::mldsa44(roots, position).map_err(|_| SignError::V2Derivation)?;
            let message = message(p2mr::mldsa44_leaf_script(&key.public), MLDSA44_KEY_VERSION)?;
            let error = SignError::Key(KeyError::Mldsa44);
            let signature = mldsa::sign(&message, MLDSA44_CONTEXT, &key.secret).map_err(|_| error)?;
            if !mldsa::verify(&signature, &message, MLDSA44_CONTEXT, &key.public) {
                return Err(error);
            }
            Ok(mldsa44_witness(&signature, leaf))
        }
        Path::Slhdsa128s => {
            let key = keys_v2::slhdsa128s(roots, position).map_err(|_| SignError::V2Derivation)?;
            let message = message(p2mr::slhdsa128s_leaf_script(&key.public), SLHDSA128S_KEY_VERSION)?;
            let error = SignError::Key(KeyError::Slhdsa128s);
            let signature = slhdsa::sign(&message, SLHDSA128S_CONTEXT, &key.secret).map_err(|_| error)?;
            if !slhdsa::verify(&signature, &message, SLHDSA128S_CONTEXT, &key.public) {
                return Err(error);
            }
            Ok(slhdsa128s_witness(&signature[..], leaf))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Secret, SecretBytes};
    use crate::p2mr::tests::{h, vectors};
    use crate::p2mr::{parse_destination, Template};
    use crate::tx::{mldsa44_witness, slhdsa128s_witness};
    use sha2::Digest;
    use zeroize::Zeroizing;

    fn v2_input(tree: &Arc<V2Tree>, path: Path, vout: u32, sats: u64) -> V2Input {
        V2Input {
            coin: Coin { txid: "ab".repeat(32), vout, sats, height: 73_000 },
            chain: 0,
            index: 0,
            tree: tree.clone(),
            path,
        }
    }

    #[test]
    fn hybrid_inputs_are_admitted_at_their_slh_size_and_required_inputs_may_not_be_skipped() {
        let hybrid = Arc::new(V2Tree::e4_hybrid3(&[1; 32], &[2; mldsa::PUBLIC_KEY_LEN], &[3; slhdsa::PUBLIC_KEY_LEN]));
        let to = parse_destination(&hybrid.address).unwrap();
        let coins: Vec<_> = (0..13).map(|vout| v2_input(&hybrid, Path::Schnorr, vout, 100_000)).collect();
        let (all, inputs, fallback) = plan_v2_spend(&coins, &[], &to, Amount::All, 0, None).unwrap();
        assert_eq!((all.coins.len(), all.left), (12, 1));
        assert_eq!(inputs[0].witness_size(), 135);
        assert_eq!(inputs[0].fallback_witness_size(), 8_004);
        let base = unsigned_transaction(&all.coins, &all.outputs, 0).encode(false).len();
        assert_eq!(fallback, base + 2 + 12 * 8_004);
        assert!(fallback <= MAX_TX_BYTES);
        let required: Vec<_> = coins.iter().map(|i| i.coin.clone()).collect();
        assert_eq!(plan_v2_spend(&coins, &required, &to, Amount::All, 0, None).unwrap_err(), PlanError::TooLarge);
        assert_eq!(plan_v2_spend(&coins, &[], &to, Amount::Sats(1_200_000), 0, Some(&to.script_pubkey)).unwrap_err(), PlanError::TooLarge);
    }

    #[test]
    fn selection_skips_a_large_fallback_witness_and_admits_a_smaller_c0_coin() {
        let hybrid = Arc::new(V2Tree::e4_hybrid3(&[1; 32], &[2; mldsa::PUBLIC_KEY_LEN], &[3; slhdsa::PUBLIC_KEY_LEN]));
        let c0 = Arc::new(V2Tree::c0_pq2(&[4; mldsa::PUBLIC_KEY_LEN], &[5; slhdsa::PUBLIC_KEY_LEN]));
        let to = parse_destination(&hybrid.address).unwrap();
        let mut coins: Vec<_> = (0..11).map(|vout| v2_input(&hybrid, Path::Schnorr, vout, 100_000)).collect();
        coins.push(v2_input(&c0, Path::Mldsa44, 11, 90_000));
        coins.push(v2_input(&hybrid, Path::Schnorr, 12, 80_000));
        coins.push(v2_input(&c0, Path::Mldsa44, 13, 70_000));
        let (all, inputs, fallback) = plan_v2_spend(&coins, &[], &to, Amount::All, 0, None).unwrap();
        assert_eq!(all.left, 1);
        assert_eq!(inputs.iter().filter(|i| i.tree.template == V2Template::E4Hybrid3).count(), 11);
        assert!(inputs.iter().any(|i| i.coin.vout == 13));
        assert!(!inputs.iter().any(|i| i.coin.vout == 12));
        assert!(fallback <= MAX_TX_BYTES && all.sizes.size < fallback);
        let (fixed, inputs, fallback) = plan_v2_spend(&coins, &[], &to, Amount::Sats(1_230_000), 0, Some(&to.script_pubkey)).unwrap();
        assert_eq!(inputs.last().unwrap().coin.vout, 13);
        assert!(fixed.change >= CHANGE_DUST && fallback <= MAX_TX_BYTES);
        assert_eq!(fixed.fee, fee_of(&fixed.sizes));
    }

    #[test]
    fn v2_signing_checks_each_planned_position_against_the_session_roots() {
        let roots = Roots::from_parts(Zeroizing::new([1; 32]), Zeroizing::new([2; 32]));
        let pos = Position::new(V2Template::E4Hybrid3, 0, 0).unwrap();
        let tree = Arc::new(keys_v2::tree(&roots, pos).unwrap());
        let to = parse_destination(&tree.address).unwrap();
        let coin = v2_input(&tree, Path::Schnorr, 0, 100_000);
        let (plan, mut inputs, _) = plan_v2_spend(&[coin], &[], &to, Amount::All, 0, None).unwrap();
        inputs[0].index = 1;
        assert_eq!(sign_v2_plan(&plan, &inputs, &roots).unwrap_err(), SignError::Mismatch);
    }

    #[test]
    fn v2_signing_uses_the_selected_key_and_checks_the_leaf_proof() {
        let roots = Roots::from_parts(Zeroizing::new([1; 32]), Zeroizing::new([2; 32]));
        let position = Position::new(V2Template::E4Hybrid3, 0, 0).unwrap();
        let tree = Arc::new(keys_v2::tree(&roots, position).unwrap());
        let to = parse_destination(&tree.address).unwrap();
        let coins = [v2_input(&tree, Path::Mldsa44, 0, 100_000), v2_input(&tree, Path::Slhdsa128s, 1, 90_000)];
        let (plan, inputs, _) = plan_v2_spend(&coins, &[], &to, Amount::All, 0, None).unwrap();

        // The planned control blocks already commit to the Schnorr leaf. Only the PQ root is needed.
        let signing_roots = Roots::from_parts(Zeroizing::new([3; 32]), Zeroizing::new([2; 32]));
        assert_eq!(sign_v2_plan(&plan, &inputs, &signing_roots).unwrap().sizes, plan.sizes);

        let mut wrong_leaf = inputs.clone();
        let other = Position::new(V2Template::E4Hybrid3, 0, 1).unwrap();
        wrong_leaf[0].tree = Arc::new(keys_v2::tree(&roots, other).unwrap());
        assert_eq!(sign_v2_plan(&plan, &wrong_leaf, &roots).unwrap_err(), SignError::Mismatch);

        for byte in [0, 1] {
            let mut wrong_block = inputs.clone();
            Arc::make_mut(&mut wrong_block[0].tree).mldsa44_leaf.control_block[byte] ^= 1;
            assert_eq!(sign_v2_plan(&plan, &wrong_block, &roots).unwrap_err(), SignError::Mismatch);
        }
    }

    fn keys_of(seed_hex: &str) -> Keys {
        let seed: [u8; 32] = hex::decode(seed_hex).unwrap().try_into().unwrap();
        Keys::from_secret(&Secret::Legacy { seed: SecretBytes(Zeroizing::new(seed)) }).unwrap()
    }

    fn account(keys: &Keys, kind: &str, signature: &str) -> Account {
        let path = if signature == "schnorr" { Path::Schnorr } else { Path::Mldsa44 };
        let kind = match kind {
            "schnorr" => Kind::Schnorr,
            "mldsa44" => Kind::Mldsa44,
            _ => Kind::Mixed,
        };
        Account::new(keys.template(kind), path).unwrap()
    }

    /// Every spend of the vectors, signed deterministically, input by input with its own account.
    #[test]
    fn signed_transactions_match_the_reference() {
        let v = vectors();
        let aux: [u8; 32] = h(&v["constants"]["schnorr_aux"]).try_into().unwrap();
        for s in v["spends"].as_array().unwrap() {
            let keys = keys_of(s["seed"].as_str().unwrap());
            let inputs = s["inputs"].as_array().unwrap();
            let coins: Vec<Coin> = inputs
                .iter()
                .map(|i| Coin { txid: i["txid"].as_str().unwrap().into(), vout: i["vout"].as_u64().unwrap() as u32, sats: i["sats"].as_u64().unwrap(), height: 1 })
                .collect();
            let accounts: Vec<Account> = inputs.iter().map(|i| account(&keys, i["account"].as_str().unwrap(), i["signature"].as_str().unwrap())).collect();
            let outputs: Vec<(u64, Vec<u8>)> =
                s["outputs"].as_array().unwrap().iter().map(|o| (o["sats"].as_u64().unwrap(), h(&o["script_pubkey"]))).collect();
            let mut tx = unsigned_transaction(&coins, &outputs, s["lock_time"].as_u64().unwrap() as u32);
            assert_eq!(hex::encode(tx.encode(true)), s["unsigned_hex"].as_str().unwrap());
            // Inputs from different accounts: each signed with the spent outputs of all of them.
            let spent: Vec<TxOut> = coins.iter().zip(&accounts).map(|(c, a)| a.spent_output(c)).collect();
            for (i, a) in accounts.iter().enumerate() {
                let key_version = if a.path == Path::Schnorr { SCHNORR_KEY_VERSION } else { MLDSA44_KEY_VERSION };
                let message = script_path_sighash(&tx, i, &spent, &a.leaf().hash, key_version);
                assert_eq!(hex::encode(message), s["sighashes"][i].as_str().unwrap(), "{} input {i}", s["description"]);
                tx.inputs[i].witness = match a.path {
                    Path::Schnorr => schnorr_witness(&keys.sign_schnorr_with(a.kind(), &message, &aux).unwrap(), a.leaf()),
                    Path::Mldsa44 => mldsa44_witness(&keys.sign_mldsa44_deterministic(a.kind(), &message), a.leaf()),
                    Path::Slhdsa128s => unreachable!("the reference spends have no SLH-DSA input"),
                };
            }
            assert_eq!(hex::encode(tx.encode(true)), s["signed_hex"].as_str().unwrap(), "{}", s["description"]);
            assert_eq!(display_hex(&tx.txid()), s["txid"].as_str().unwrap());
            assert_eq!(display_hex(&tx.wtxid()), s["wtxid"].as_str().unwrap());
            let sizes = tx.sizes();
            assert_eq!((sizes.size, sizes.base, sizes.weight, sizes.vsize), (
                s["size"].as_u64().unwrap() as usize,
                s["base_size"].as_u64().unwrap() as usize,
                s["weight"].as_u64().unwrap() as usize,
                s["vsize"].as_u64().unwrap() as usize,
            ));
            // The placeholder witness measures the same as the real one.
            if accounts.iter().all(|a| a.path == accounts[0].path && a.kind() == accounts[0].kind()) {
                assert_eq!(measure(&accounts[0], &coins, &outputs, tx.lock_time), sizes);
            }
        }
    }

    fn pq2_vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/vectors/pq2.json")).expect("vectors parse")
    }

    fn pq2_keys_of(v: &serde_json::Value, name: &str) -> Pq2Keys {
        let k = v["keys"].as_array().unwrap().iter().find(|k| k["name"] == name).unwrap();
        let keys = Pq2Keys::from_seeds(&h(&k["mldsa44_seed"]).try_into().unwrap(), &h(&k["slhdsa128s_seed"]).try_into().unwrap());
        assert_eq!(hex::encode(sha2::Sha256::digest(keys.mldsa44_public_key())), k["mldsa44_public_key_sha256"].as_str().unwrap());
        assert_eq!(hex::encode(keys.slhdsa128s_public_key()), k["slhdsa128s_public_key"].as_str().unwrap());
        keys
    }

    /// The pq2 tree, its control blocks, scriptPubKey and address, and spends through either leaf: every
    /// byte as p2mr-ts makes it (tools/vectors/pq2.ts), signatures included.
    #[test]
    fn pq2_outputs_and_spends_match_p2mr_ts() {
        use sha2::Digest;
        let v = pq2_vectors();
        for o in v["outputs"].as_array().unwrap() {
            let t = pq2_keys_of(&v, o["keys"].as_str().unwrap()).template();
            assert_eq!(hex::encode(t.root), o["root"].as_str().unwrap());
            assert_eq!(hex::encode(&t.script_pubkey), o["script_pubkey"].as_str().unwrap());
            assert_eq!(t.address, o["address"].as_str().unwrap());
            for (leaf, view) in [(t.mldsa44_leaf.as_ref().unwrap(), &o["mldsa44_leaf"]), (t.slhdsa128s_leaf.as_ref().unwrap(), &o["slhdsa128s_leaf"])] {
                assert_eq!(leaf.version, 0xe2);
                assert_eq!(leaf.script.len() as u64, view["script_len"].as_u64().unwrap());
                assert_eq!(hex::encode(sha2::Sha256::digest(&leaf.script)), view["script_sha256"].as_str().unwrap());
                assert_eq!(hex::encode(leaf.hash), view["leaf_hash"].as_str().unwrap());
                assert_eq!(hex::encode(&leaf.control_block), view["control_block"].as_str().unwrap());
                assert_eq!(leaf.control_block[0], 0xe3);
            }
            assert_eq!(hex::encode(&t.slhdsa128s_leaf.as_ref().unwrap().script), o["slhdsa128s_leaf"]["script"].as_str().unwrap());
        }
        for s in v["spends"].as_array().unwrap() {
            let keys = pq2_keys_of(&v, s["keys"].as_str().unwrap());
            let path = if s["leaf"] == "mldsa44" { Path::Mldsa44 } else { Path::Slhdsa128s };
            let account = Account::new(keys.template(), path).unwrap();
            let coins: Vec<Coin> = s["inputs"].as_array().unwrap().iter()
                .map(|i| Coin { txid: i["txid"].as_str().unwrap().into(), vout: i["vout"].as_u64().unwrap() as u32, sats: i["sats"].as_u64().unwrap(), height: 1 })
                .collect();
            let outputs: Vec<(u64, Vec<u8>)> = s["outputs"].as_array().unwrap().iter().map(|o| (o["sats"].as_u64().unwrap(), h(&o["script_pubkey"]))).collect();
            let lock_time = s["lock_time"].as_u64().unwrap() as u32;
            assert_eq!(lock_time, crate::chain::H4T);
            let mut tx = unsigned_transaction(&coins, &outputs, lock_time);
            assert_eq!(hex::encode(tx.encode(false)), s["unsigned_hex"].as_str().unwrap(), "{}", s["description"]);
            let spent: Vec<TxOut> = coins.iter().map(|c| account.spent_output(c)).collect();
            let key_version = if path == Path::Mldsa44 { MLDSA44_KEY_VERSION } else { SLHDSA128S_KEY_VERSION };
            for i in 0..coins.len() {
                let message = script_path_sighash(&tx, i, &spent, &account.leaf().hash, key_version);
                assert_eq!(hex::encode(message), s["sighashes"][i].as_str().unwrap(), "{} input {i}", s["description"]);
                tx.inputs[i].witness = match (path, s["opt_rand"].as_str()) {
                    (Path::Mldsa44, _) => mldsa44_witness(&keys.sign_mldsa44_deterministic(&message), account.leaf()),
                    (_, None) => slhdsa128s_witness(&keys.sign_slhdsa128s_deterministic(&message)[..], account.leaf()),
                    (_, Some(r)) => {
                        let r: [u8; 16] = hex::decode(r).unwrap().try_into().unwrap();
                        slhdsa128s_witness(&keys.sign_slhdsa128s_with(&message, &r)[..], account.leaf())
                    }
                };
            }
            assert_eq!(hex::encode(tx.encode(true)), s["signed_hex"].as_str().unwrap(), "{}", s["description"]);
            assert_eq!(display_hex(&tx.txid()), s["txid"].as_str().unwrap());
            assert_eq!(display_hex(&tx.wtxid()), s["wtxid"].as_str().unwrap());
            let sizes = tx.sizes();
            assert_eq!((sizes.size, sizes.base, sizes.weight, sizes.vsize), (
                s["size"].as_u64().unwrap() as usize, s["base_size"].as_u64().unwrap() as usize,
                s["weight"].as_u64().unwrap() as usize, s["vsize"].as_u64().unwrap() as usize,
            ));
            // The fee estimate: placeholders the size of the real witness, 7,972 bytes through the SLH-DSA
            // leaf and 3,795 through the ML-DSA-44 leaf (design section 8.1).
            assert_eq!(measure(&account, &coins, &outputs, lock_time), sizes);
            let mut one = Vec::new();
            crate::p2mr::compact_size(tx.inputs[0].witness.len(), &mut one);
            let witness_bytes = one.len() + tx.inputs[0].witness.iter().map(|w| { let mut n = Vec::new(); crate::p2mr::compact_size(w.len(), &mut n); n.len() + w.len() }).sum::<usize>();
            assert_eq!(witness_bytes as u64, s["witness_sizes"][0].as_u64().unwrap());
            assert_eq!(witness_bytes, if path == Path::Mldsa44 { 3_795 } else { 7_972 });
        }
    }

    fn rust_spend(keys: &Pq2Keys, change: &Pq2Keys, path: Path) -> serde_json::Value {
        let account = Account::new(keys.template(), path).unwrap();
        let coins = vec![
            Coin { txid: "33".repeat(32), vout: 1, sats: 200_000, height: 55_010 },
            Coin { txid: "44".repeat(32), vout: 0, sats: 70_000, height: 55_011 },
        ];
        let to = parse_destination(&Template::schnorr(&[6u8; 32]).address).unwrap();
        let plan = plan_spend_to(&account, &coins, &coins, &to, Amount::Sats(120_000), crate::chain::H4T, Some(&change.template().script_pubkey)).unwrap();
        let signed = sign_pq2_plan(&plan, &account, keys).unwrap();
        let tx = {
            let mut tx = unsigned_transaction(&plan.coins, &plan.outputs, plan.lock_time);
            let spent: Vec<TxOut> = plan.coins.iter().map(|c| account.spent_output(c)).collect();
            let key_version = if path == Path::Mldsa44 { MLDSA44_KEY_VERSION } else { SLHDSA128S_KEY_VERSION };
            let sighashes: Vec<String> = (0..plan.coins.len()).map(|i| hex::encode(script_path_sighash(&tx, i, &spent, &account.leaf().hash, key_version))).collect();
            tx.inputs.clear();
            (sighashes, tx)
        };
        serde_json::json!({
            "description": format!("Rust-signed (hedged) spend of two coins of one pq2 address through the {} leaf, change to a pq2 address on the change chain", if path == Path::Mldsa44 { "ML-DSA-44" } else { "SLH-DSA" }),
            "leaf": if path == Path::Mldsa44 { "mldsa44" } else { "slhdsa128s" },
            "address": account.template.address,
            "mldsa44_public_key": hex::encode(keys.mldsa44_public_key()),
            "slhdsa128s_public_key": hex::encode(keys.slhdsa128s_public_key()),
            "inputs": plan.coins.iter().map(|c| serde_json::json!({"txid": c.txid, "vout": c.vout, "sats": c.sats})).collect::<Vec<_>>(),
            "outputs": plan.outputs.iter().map(|(sats, spk)| serde_json::json!({"sats": sats, "script_pubkey": hex::encode(spk)})).collect::<Vec<_>>(),
            "sighashes": tx.0,
            "signed_hex": signed.hex,
            "txid": signed.txid,
        })
    }

    /// A pq2 spend signed here, through each leaf, that p2mr-ts verifies (tools/vectors/pq2.ts reads it).
    /// `PQW_WRITE_PQ2_VECTOR=1` writes a fresh one (new randomness); otherwise the one in the repository is
    /// checked here too: its keys are this wallet's (the first reference phrase, receiving index 0, change
    /// index 0), its transaction is what this code builds, and its signatures verify.
    #[test]
    fn pq2_rust_spend_vector() {
        use crate::keys::SecretBytes;
        let wallet = Keys::from_secret(&Secret::Bip39 { entropy: SecretBytes(Zeroizing::new([0u8; 32])) }).unwrap();
        let (keys, change) = (wallet.pq2(0, 0).unwrap(), wallet.pq2(1, 0).unwrap());
        let path_of = |leaf: &str| if leaf == "mldsa44" { Path::Mldsa44 } else { Path::Slhdsa128s };
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/pq2-rust.json");
        if std::env::var_os("PQW_WRITE_PQ2_VECTOR").is_some() {
            let spends: Vec<_> = [Path::Slhdsa128s, Path::Mldsa44].into_iter().map(|p| rust_spend(&keys, &change, p)).collect();
            let text = serde_json::to_string_pretty(&serde_json::json!({
                "_note": "Signed by the Rust core with fresh randomness (wallet.rs, pq2_rust_spend_vector); tools/vectors/pq2.ts verifies it with p2mr-ts.",
                "spends": spends,
            })).unwrap();
            std::fs::write(&file, text + "\n").unwrap();
        }
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let spends = v["spends"].as_array().unwrap();
        assert_eq!(spends.len(), 2);
        for s in spends {
            let path = path_of(s["leaf"].as_str().unwrap());
            let fresh = rust_spend(&keys, &change, path);
            // Everything but the signatures is what this code builds now.
            for field in ["address", "mldsa44_public_key", "slhdsa128s_public_key", "inputs", "outputs", "sighashes"] {
                assert_eq!(s[field], fresh[field], "{field}");
            }
            // The signed transaction carries signatures that verify over those messages.
            let signed = h(&s["signed_hex"]);
            let mut tx = unsigned_transaction(
                &s["inputs"].as_array().unwrap().iter().map(|i| Coin { txid: i["txid"].as_str().unwrap().into(), vout: i["vout"].as_u64().unwrap() as u32, sats: i["sats"].as_u64().unwrap(), height: 0 }).collect::<Vec<_>>(),
                &s["outputs"].as_array().unwrap().iter().map(|o| (o["sats"].as_u64().unwrap(), h(&o["script_pubkey"]))).collect::<Vec<_>>(),
                crate::chain::H4T,
            );
            let account = Account::new(keys.template(), path).unwrap();
            let sig_len = if path == Path::Mldsa44 { crate::mldsa::SIGNATURE_LEN } else { crate::slhdsa::SIGNATURE_LEN };
            // The witnesses sit at the end, before the lock time, in input order and of fixed sizes.
            let witness_len = if path == Path::Mldsa44 { 3_795 } else { 7_972 };
            let body = &signed[..signed.len() - 4];
            let witnesses = &body[body.len() - witness_len * tx.inputs.len()..];
            for (i, w) in witnesses.chunks(witness_len).enumerate() {
                let mut parts = Vec::new();
                let mut at = 1;
                let chunks: &[usize] = if path == Path::Mldsa44 { &MLDSA44_SIGNATURE_CHUNKS } else { &SLHDSA128S_SIGNATURE_CHUNKS };
                for &n in chunks {
                    at += if n < 0xfd { 1 } else { 3 };
                    parts.extend_from_slice(&w[at..at + n]);
                    at += n;
                }
                assert_eq!(parts.len(), sig_len);
                let message: [u8; 32] = h(&s["sighashes"][i]).try_into().unwrap();
                let valid = if path == Path::Mldsa44 {
                    crate::mldsa::verify(&parts.clone().try_into().unwrap(), &message, crate::p2mr::MLDSA44_CONTEXT, keys.mldsa44_public_key())
                } else {
                    crate::slhdsa::verify(&parts.clone().try_into().unwrap(), &message, crate::p2mr::SLHDSA128S_CONTEXT, keys.slhdsa128s_public_key())
                };
                assert!(valid, "input {i}");
                tx.inputs[i].witness = if path == Path::Mldsa44 { mldsa44_witness(&parts, account.leaf()) } else { slhdsa128s_witness(&parts, account.leaf()) };
            }
            assert_eq!(tx.encode(true), signed);
            assert_eq!(display_hex(&tx.txid()), s["txid"].as_str().unwrap());
            assert_eq!(tx.lock_time, crate::chain::H4T);
            assert!(tx.inputs.iter().all(|i| i.sequence == SEQUENCE));
        }
    }

    fn coins(sats: &[u64]) -> Vec<Coin> {
        sats.iter().enumerate().map(|(i, &s)| Coin { txid: format!("{:064x}", i + 1), vout: 0, sats: s, height: 1 }).collect()
    }

    #[test]
    fn plans_and_signs_like_the_web_wallet() {
        let keys = keys_of(&"11".repeat(32));
        let from = Account::new(keys.template(Kind::Mldsa44), Path::Mldsa44).unwrap();
        let to = parse_destination(&Template::schnorr(&[3u8; 32]).address).unwrap();
        // Change when it is worth keeping.
        let p = plan_spend(&from, &coins(&[50_000, 20_000]), &[], &to, Amount::Sats(10_000), 30000).unwrap();
        assert_eq!((p.coins.len(), p.outputs.len()), (1, 2));
        assert_eq!(p.fee, p.sizes.vsize as u64 * FEE_RATE);
        assert_eq!(p.send + p.change + p.fee, 50_000);
        let signed = sign_plan(&p, &from, &keys).unwrap();
        assert_eq!(signed.sizes, p.sizes);
        // Change below the dust limit goes to the fee.
        let p = plan_spend(&from, &coins(&[13_000]), &[], &to, Amount::Sats(10_800), 30000).unwrap();
        assert_eq!((p.outputs.len(), p.change), (1, 0));
        assert_eq!(p.fee, 13_000 - 10_800);
        // Everything.
        let p = plan_spend(&from, &coins(&[5_000, 7_000]), &[], &to, Amount::All, 30000).unwrap();
        assert_eq!((p.coins.len(), p.left, p.send + p.fee), (2, 0, 12_000));
        assert!(sign_plan(&p, &from, &keys).is_ok());
        // Refusals.
        assert_eq!(plan_spend(&from, &[], &[], &to, Amount::All, 30000).err(), Some(PlanError::NoCoins));
        assert_eq!(plan_spend(&from, &coins(&[1_000]), &[], &to, Amount::Sats(100), 30000).err(), Some(PlanError::BelowDust));
        assert_eq!(plan_spend(&from, &coins(&[1_000]), &[], &to, Amount::Sats(900), 30000).err(), Some(PlanError::Insufficient));
        assert_eq!(plan_spend(&from, &coins(&[2_000]), &[], &to, Amount::All, 30000).err(), Some(PlanError::BelowDust));
    }

    #[test]
    fn required_coins_are_spent_first() {
        let keys = keys_of(&"33".repeat(32));
        let from = Account::new(keys.template(Kind::Schnorr), Path::Schnorr).unwrap();
        let to = parse_destination(&Template::schnorr(&[5u8; 32]).address).unwrap();
        let all = coins(&[50_000, 20_000, 9_000]);
        // The smallest coin is required: it goes first, and the largest covers the rest.
        let p = plan_spend(&from, &all, &all[2..], &to, Amount::Sats(10_000), 0).unwrap();
        assert_eq!(p.coins, vec![all[2].clone(), all[0].clone()]);
        // Two required coins are both spent, though the first covers the amount alone.
        let p = plan_spend(&from, &all, &all[1..], &to, Amount::Sats(1_000), 0).unwrap();
        assert_eq!(p.coins, vec![all[1].clone(), all[2].clone()]);
        // A required coin that is not among the coins requires nothing.
        let elsewhere = Coin { txid: "ff".repeat(32), vout: 0, sats: 1_000, height: 1 };
        let p = plan_spend(&from, &all, &[elsewhere], &to, Amount::Sats(10_000), 0).unwrap();
        assert_eq!(p.coins, vec![all[0].clone()]);
    }

    #[test]
    fn a_tampered_plan_is_not_signed() {
        let keys = keys_of(&"22".repeat(32));
        let from = Account::new(keys.template(Kind::Schnorr), Path::Schnorr).unwrap();
        let to = parse_destination(&Template::schnorr(&[4u8; 32]).address).unwrap();
        let mut p = plan_spend(&from, &coins(&[50_000]), &[], &to, Amount::Sats(10_000), 0).unwrap();
        p.fee += 1;
        assert_eq!(sign_plan(&p, &from, &keys).err(), Some(SignError::Mismatch));
    }
}

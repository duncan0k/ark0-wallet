//! The network's API: the thin JSON service the Ark-0 web wallet uses (wallet.ark0.si). It sees addresses
//! and signed transactions, never a key. Every answer is checked for shape here, as api.ts checks it.
//!
//! TLS is rustls with the ring provider and the Mozilla root store, the same on every platform.
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

pub const DEFAULT_BASE: &str = "https://wallet.ark0.si";
const TIMEOUT: Duration = Duration::from_secs(20);
/// A GET the site answers "too many requests" or "try later" is asked again after its Retry-After seconds
/// (RETRY_DEFAULT when it gives none it can read, at least 1 and at most RETRY_MAX). The whole call, every
/// request and every wait, ends CALL_DEADLINE seconds after it starts: a request still running then is
/// unreachable, and a wait that would end past it is not taken (the answer then stands as before). A POST is
/// never asked again.
const RETRY_DEFAULT: u64 = 5;
const RETRY_MAX: u64 = 30;
const CALL_DEADLINE: u64 = 60;
const HISTORY_DEADLINE: u64 = 180;
const SCAN_TIMEOUT: u32 = 35;
pub const MAX_HISTORY_SPAN: u32 = 120_000;
pub const MAX_COIN_ADDRESSES: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiError {
    /// No answer: the network, DNS, TLS or a timeout.
    Unreachable,
    /// An answer that is not what the API gives.
    Malformed,
    /// Too many requests; try again shortly.
    Limit,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Coin {
    /// Display order.
    pub txid: String,
    pub vout: u32,
    pub sats: u64,
    pub height: u32,
}

impl Coin {
    pub fn outpoint(&self) -> String {
        format!("{}:{}", self.txid, self.vout)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Incoming {
    pub txid: String,
    pub vout: u32,
    pub sats: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Coins {
    /// Every readable outpoint named by the source, including outputs omitted from the balance.
    #[serde(skip)]
    pub(crate) listed_outpoints: HashSet<String>,
    /// Confirmed and not spent by a transaction in the mempool.
    pub spendable: Vec<Coin>,
    /// Confirmed, and spent by a transaction still waiting for a block.
    pub pending: Vec<Coin>,
    /// Every mempool transaction named as spending a pending coin, by outpoint.
    pub spent_by: HashMap<String, HashSet<String>>,
    /// Pending outpoints for which a source did not name the spender.
    pub unnamed_spenders: HashSet<String>,
    /// Payments to the address waiting for a block: shown, never spent.
    pub incoming: Vec<Incoming>,
    /// False when the API could not look through the whole mempool.
    pub incoming_complete: bool,
    /// The API lists at most a few hundred outputs of an address.
    pub truncated: bool,
}

/// The site's answer about addresses' history: whether any output was paid to each of them in a block from
/// `from` to `to` (confirmed payments only; mempool payments are in /api/utxos). A `tip_height`
/// below `from` (the site's tip went down in a reorganization) comes with nothing used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct History {
    pub tip_height: u32,
    pub from: u32,
    pub to: u32,
    /// One per address asked about, in the same order.
    pub used: Vec<bool>,
}

/// At most this many addresses per history request.
pub const MAX_HISTORY_ADDRESSES: usize = 20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TxStatus {
    Confirmed { confirmations: u32 },
    Mempool,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BroadcastResult {
    Sent { txid: String },
    /// The node refused it, with its reason.
    Rejected { reason: String },
    /// The node never saw it: "request", "limit" or "unavailable".
    Failed { error: String },
    /// No answer that says what happened: the node may or may not have it.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CheckResult {
    /// The node would take it into its mempool.
    Allowed { vsize: u64, fee: u64 },
    /// The node refused it, in its own words.
    Rejected { reason: String },
    Failed { error: String },
}

/// The most any output can hold: 21 million coins.
const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
/// The API lists a few hundred outputs of an address at most; a far longer list is not its answer.
const MAX_LISTED: usize = 10_000;
/// The largest answer read; the API's are a few kilobytes, a long list of outputs a few hundred.
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// A response's body, read in pieces and refused once it outgrows any answer the API gives.
async fn body_of(mut response: reqwest::Response) -> Result<Vec<u8>, ApiError> {
    if response.content_length().is_some_and(|n| n > MAX_BODY_BYTES as u64) {
        return Err(ApiError::Malformed);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ApiError::Unreachable)? {
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(ApiError::Malformed);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// A node's reason for refusing a transaction is one line (a rule's name, or a script error with its
/// detail); a longer one is cut, so that no answer can fill the record of payments.
const MAX_REASON_CHARS: usize = 500;

fn reason_of(body: &Value) -> String {
    body.get("reason").and_then(Value::as_str).unwrap_or("").chars().take(MAX_REASON_CHARS).collect()
}

pub fn is_txid(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn u32_of(v: &Value) -> Option<u32> {
    v.as_u64().and_then(|n| u32::try_from(n).ok())
}

fn proof_from(status: u16, body: Value) -> Result<Option<Value>, ApiError> {
    match status {
        200 if body.is_object() => Ok(Some(body)),
        404 if matches!(body.get("error").and_then(Value::as_str), Some("not_confirmed" | "not_found")) => Ok(None),
        _ => Err(ApiError::Malformed),
    }
}

/// The coins of an address, from /api/utxos's answer.
fn coins_from(status: u16, body: &Value) -> Result<Coins, ApiError> {
    let utxos = body.get("utxos").and_then(Value::as_array).filter(|_| status == 200).ok_or(ApiError::Malformed)?;
    if utxos.len() > MAX_LISTED {
        return Err(ApiError::Malformed);
    }
    let mut coins = Coins::default();
    // An answer naming one coin twice would make a transaction spend it twice: it is not used at all.
    for u in utxos {
        let txid = u.get("txid").and_then(Value::as_str).filter(|t| is_txid(t)).ok_or(ApiError::Malformed)?;
        let (vout, sats, height) = (
            u.get("vout").and_then(u32_of).ok_or(ApiError::Malformed)?,
            u.get("sats").and_then(Value::as_u64).filter(|s| *s <= MAX_MONEY).ok_or(ApiError::Malformed)?,
            u.get("height").and_then(u32_of).ok_or(ApiError::Malformed)?,
        );
        let coin = Coin { txid: txid.to_string(), vout, sats, height };
        if height == 0 || !coins.listed_outpoints.insert(coin.outpoint()) {
            return Err(ApiError::Malformed);
        }
        if u.get("spent_in_mempool").and_then(Value::as_bool).ok_or(ApiError::Malformed)? {
            if let Some(by) = u.get("spent_by").and_then(Value::as_str).filter(|t| is_txid(t)) {
                coins.spent_by.insert(coin.outpoint(), HashSet::from([by.to_string()]));
            } else {
                coins.unnamed_spenders.insert(coin.outpoint());
            }
            coins.pending.push(coin);
        } else {
            coins.spendable.push(coin);
        }
    }
    // Payments on their way are for display only: a malformed one is skipped and the list marked
    // incomplete; one already listed as confirmed counts once, as confirmed.
    let unconfirmed = body.get("unconfirmed").and_then(Value::as_array);
    coins.incoming_complete = body.get("unconfirmed_complete").and_then(Value::as_bool) == Some(true) && unconfirmed.is_some();
    let mut seen = coins.listed_outpoints.clone();
    if unconfirmed.is_some_and(|list| list.len() > MAX_LISTED) {
        coins.incoming_complete = false;
    }
    for (index, u) in unconfirmed.into_iter().flatten().enumerate() {
        let txid = u.get("txid").and_then(Value::as_str).filter(|t| is_txid(t));
        let vout = u.get("vout").and_then(u32_of);
        let (Some(txid), Some(vout)) = (txid, vout) else {
            coins.incoming_complete = false;
            continue;
        };
        let outpoint = format!("{txid}:{vout}");
        coins.listed_outpoints.insert(outpoint.clone());
        if index >= MAX_LISTED {
            continue;
        }
        let Some(sats) = u.get("sats").and_then(Value::as_u64).filter(|s| *s <= MAX_MONEY) else {
            coins.incoming_complete = false;
            continue;
        };
        if seen.insert(outpoint) {
            coins.incoming.push(Incoming { txid: txid.to_string(), vout, sats });
        }
    }
    coins.truncated = body.get("truncated").and_then(Value::as_bool) == Some(true);
    // No address can hold more than all the money there is; the wallet's sums stay far from overflowing.
    let total = coins.spendable.iter().chain(&coins.pending).map(|c| c.sats).chain(coins.incoming.iter().map(|i| i.sats))
        .try_fold(0u64, |sum, sats| sum.checked_add(sats).filter(|s| *s <= MAX_MONEY));
    if total.is_none() {
        return Err(ApiError::Malformed);
    }
    Ok(coins)
}

pub(crate) fn check_coin_addresses(
    listed: &mut HashMap<String, String>, address: &str, coins: &Coins,
) -> Result<(), ApiError> {
    for outpoint in &coins.listed_outpoints {
        let owner = listed.entry(outpoint.clone()).or_insert_with(|| address.to_string());
        if owner != address {
            return Err(ApiError::Malformed);
        }
    }
    Ok(())
}

fn batch_from(status: u16, body: &Value, addresses: &[String]) -> Result<(u32, Vec<Coins>), ApiError> {
    let object = body.as_object().filter(|o| status == 200 && o.len() == 3).ok_or(ApiError::Malformed)?;
    let tip = object.get("tip_height").and_then(u32_of).ok_or(ApiError::Malformed)?;
    object.get("tip_hash").and_then(Value::as_str).filter(|h| is_txid(h)).ok_or(ApiError::Malformed)?;
    let entries = object.get("addresses").and_then(Value::as_array)
        .filter(|e| e.len() == addresses.len()).ok_or(ApiError::Malformed)?;
    let mut listed = HashMap::new();
    let mut found = Vec::with_capacity(entries.len());
    for (entry, address) in entries.iter().zip(addresses) {
        let fields = entry.as_object().filter(|e| e.len() == 5).ok_or(ApiError::Malformed)?;
        if fields.get("address").and_then(Value::as_str) != Some(address.as_str())
            || !entry["utxos"].is_array() || !entry["unconfirmed"].is_array()
            || !entry["truncated"].is_boolean() || !entry["unconfirmed_complete"].is_boolean()
        {
            return Err(ApiError::Malformed);
        }
        let coins = coins_from(status, entry)?;
        if coins.spendable.iter().chain(&coins.pending).any(|c| c.height > tip) {
            return Err(ApiError::Malformed);
        }
        check_coin_addresses(&mut listed, address, &coins)?;
        found.push(coins);
    }
    Ok((tip, found))
}

/// The exact fields, requested start, covered end and ordered entries must agree with the request.
fn history_from(status: u16, body: &Value, addresses: &[String], from: u32, to: u32) -> Result<History, ApiError> {
    let object = body.as_object().filter(|_| status == 200).ok_or(ApiError::Malformed)?;
    if object.len() != 5 {
        return Err(ApiError::Malformed);
    }
    let tip_height = object.get("tip_height").and_then(u32_of).ok_or(ApiError::Malformed)?;
    object.get("tip_hash").and_then(Value::as_str).filter(|h| is_txid(h)).ok_or(ApiError::Malformed)?;
    let answered_from = object.get("from").and_then(u32_of).ok_or(ApiError::Malformed)?;
    if answered_from != from {
        return Err(ApiError::Malformed);
    }
    let covered = object.get("to").and_then(u32_of).ok_or(ApiError::Malformed)?;
    if (tip_height < from && covered != tip_height)
        || (tip_height >= from && !(from..=tip_height.min(to)).contains(&covered))
    {
        return Err(ApiError::Malformed);
    }
    let entries = object.get("addresses").and_then(Value::as_array).ok_or(ApiError::Malformed)?;
    if entries.len() != addresses.len() {
        return Err(ApiError::Malformed);
    }
    let mut used = Vec::with_capacity(entries.len());
    for (entry, address) in entries.iter().zip(addresses) {
        let entry = entry.as_object().filter(|e| e.len() == 2).ok_or(ApiError::Malformed)?;
        if entry.get("address").and_then(Value::as_str) != Some(address.as_str()) {
            return Err(ApiError::Malformed);
        }
        used.push(entry.get("used").and_then(Value::as_bool).ok_or(ApiError::Malformed)?);
    }
    // A tip below `from` (after a reorganization lowered it) is answered with nothing used; the caller
    // asks again from below that tip. Anything used there is not an answer the site gives.
    if tip_height < from && used.iter().any(|u| *u) {
        return Err(ApiError::Malformed);
    }
    Ok(History { tip_height, from, to: covered, used })
}

/// TLS with ring and the Mozilla roots: reqwest is built without a crypto provider of its own.
fn tls_config() -> rustls::ClientConfig {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("the ring provider supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// A 503 that asks to try again later: the site is busy, or cannot reach its node.
fn try_later(status: u16, body: &Value) -> bool {
    status == 503 && matches!(body.get("error").and_then(Value::as_str), Some("busy" | "unavailable"))
}

pub struct Api {
    base: String,
    client: reqwest::Client,
    /// One second of Retry-After and of CALL_DEADLINE (shorter in tests).
    unit: Duration,
    /// Whether a GET is asked again (tests that script one answer per request turn it off).
    retry: bool,
}

/// The seconds an answer asks to wait: its Retry-After as a number of seconds, RETRY_DEFAULT otherwise, from
/// 1 to RETRY_MAX.
fn retry_after(headers: &reqwest::header::HeaderMap) -> u64 {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(RETRY_DEFAULT)
        .clamp(1, RETRY_MAX)
}

/// An answer to ask again after a wait: 429 with "limit", or 503 with "busy" or "unavailable".
fn ask_again(status: u16, body: &Value) -> bool {
    (status == 429 && body.get("error").and_then(Value::as_str) == Some("limit")) || try_later(status, body)
}

fn valid_addresses(addresses: &[String], max: usize) -> bool {
    (1..=max).contains(&addresses.len())
        && addresses.iter().collect::<HashSet<_>>().len() == addresses.len()
        && addresses.iter().all(|a| !a.is_empty() && a.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
}

fn address_query(mut path: String, addresses: &[String]) -> String {
    for address in addresses {
        path.push_str("&address=");
        path.push_str(address);
    }
    path
}

fn client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .use_preconfigured_tls(tls_config())
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .timeout(TIMEOUT)
        .user_agent(concat!("ark0-wallet/", env!("CARGO_PKG_VERSION")))
}

impl Api {
    pub fn new(base: &str) -> Self {
        // A private network's API on this machine, as its file names it, in that build only.
        #[cfg(feature = "privnet")]
        let builder = match base.starts_with("http://127.0.0.1:") && crate::net::network().api_bases.contains(&base.trim_end_matches('/')) {
            true => client_builder().https_only(false).no_proxy(),
            false => client_builder(),
        };
        #[cfg(not(feature = "privnet"))]
        let builder = client_builder();
        let client = builder.build().expect("an HTTP client");
        Api { base: base.trim_end_matches('/').to_string(), client, unit: Duration::from_secs(1), retry: true }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    /// A GET, asked again while the site says to try later (`ask_again`), within the call's deadline. The wait holds
    /// nothing: every caller asks with no lock of the wallet's held but the address book's (app.rs), and checks
    /// after the answer that its wallet is still the open one.
    async fn get(&self, path: &str) -> Result<(u16, Value), ApiError> {
        self.get_until(path, CALL_DEADLINE, false).await
    }

    async fn get_until(&self, path: &str, seconds: u64, scan: bool) -> Result<(u16, Value), ApiError> {
        let deadline = tokio::time::Instant::now() + self.unit * seconds as u32;
        loop {
            // Each attempt, from connecting to the end of the body, gets only the time left.
            let attempt = async {
                let mut request = self.client.get(format!("{}{path}", self.base));
                if scan {
                    request = request.timeout(self.unit * SCAN_TIMEOUT);
                }
                let response = request.send().await.map_err(|_| ApiError::Unreachable)?;
                let status = response.status().as_u16();
                let wait = retry_after(response.headers());
                let body: Value = serde_json::from_slice(&body_of(response).await?).map_err(|_| ApiError::Malformed)?;
                Ok::<_, ApiError>((status, wait, body))
            };
            let (status, wait, body) = tokio::time::timeout_at(deadline, attempt).await.map_err(|_| ApiError::Unreachable)??;
            let pause = self.unit * wait as u32;
            let unavailable = status == 503 && body.get("error").and_then(Value::as_str) == Some("unavailable");
            if self.retry && !(scan && unavailable) && ask_again(status, &body)
                && tokio::time::Instant::now() + pause < deadline
            {
                tokio::time::sleep(pause).await;
                continue;
            }
            if status == 429 {
                return Err(ApiError::Limit);
            }
            return Ok((status, body));
        }
    }

    /// Posts carry the API's own origin: the service takes posts only from its pages (a browser rule
    /// against other sites posting through a visitor), and this client is not a browser page of another
    /// site. A dedicated way in for clients is a change on the service's side.
    async fn post(&self, path: &str, body: Value) -> Result<(u16, Value), ApiError> {
        let response = self
            .client
            .post(format!("{}{path}", self.base))
            .header("Origin", &self.base)
            .json(&body)
            .send()
            .await
            .map_err(|_| ApiError::Unreachable)?;
        let status = response.status().as_u16();
        let body = body_of(response).await.ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
        Ok((status, body))
    }

    pub async fn state(&self) -> Result<Value, ApiError> {
        let (status, body) = self.get("/api/state").await?;
        if status != 200 {
            return Err(ApiError::Malformed);
        }
        // The structure is left to chain::check: a state that parses but names no network must stop the other answer from passing.
        Ok(body)
    }

    #[cfg(test)]
    pub async fn coins(&self, address: &str) -> Result<Coins, ApiError> {
        let (status, body) = self.get(&format!("/api/utxos?address={address}")).await?;
        // "Try later", as for history: the site is busy or cannot reach its node, which says nothing of the answer.
        if try_later(status, &body) {
            return Err(ApiError::Unreachable);
        }
        coins_from(status, &body)
    }

    pub async fn coins_batch(&self, addresses: &[String]) -> Result<(u32, Vec<Coins>), ApiError> {
        if !valid_addresses(addresses, MAX_COIN_ADDRESSES) {
            return Err(ApiError::Malformed);
        }
        let path = address_query("/api/utxos?batch=1".to_string(), addresses);
        let (status, body) = self.get_until(&path, CALL_DEADLINE, true).await?;
        if try_later(status, &body) {
            return Err(ApiError::Unreachable);
        }
        batch_from(status, &body, addresses)
    }

    /// Whether outputs were paid in a bounded, inclusive range. An answer can cover only part of it.
    pub async fn history(&self, addresses: &[String], from: u32, to: u32) -> Result<History, ApiError> {
        if !valid_addresses(addresses, MAX_HISTORY_ADDRESSES) || to < from || to - from >= MAX_HISTORY_SPAN {
            return Err(ApiError::Malformed);
        }
        let path = address_query(format!("/api/history?from={from}&to={to}"), addresses);
        let (status, body) = self.get_until(&path, HISTORY_DEADLINE, true).await?;
        if try_later(status, &body) {
            return Err(ApiError::Unreachable);
        }
        history_from(status, &body, addresses, from, to)
    }
    pub async fn tx_status(&self, txid: &str) -> Result<TxStatus, ApiError> {
        if !is_txid(txid) {
            return Err(ApiError::Malformed);
        }
        let (status, body) = self.get(&format!("/api/tx?txid={txid}")).await?;
        if status != 200 {
            return Err(ApiError::Malformed);
        }
        match body.get("status").and_then(Value::as_str) {
            Some("confirmed") => match body.get("confirmations").and_then(u32_of) {
                Some(n) if n > 0 => Ok(TxStatus::Confirmed { confirmations: n }),
                _ => Err(ApiError::Malformed),
            },
            Some("mempool") => Ok(TxStatus::Mempool),
            Some("unknown") => Ok(TxStatus::Unknown),
            _ => Err(ApiError::Malformed),
        }
    }

    pub async fn proof(&self, txid: &str) -> Result<Option<Value>, ApiError> {
        if !is_txid(txid) {
            return Err(ApiError::Malformed);
        }
        let (status, body) = self.get(&format!("/api/proof?txid={txid}")).await?;
        proof_from(status, body)
    }

    /// Broadcast `hex`, whose txid is `txid`: a success must name that transaction.
    pub async fn broadcast(&self, hex: &str, txid: &str) -> BroadcastResult {
        let (status, body) = match self.post("/api/broadcast", json!({ "hex": hex })).await {
            Ok(answer) => answer,
            Err(_) => return BroadcastResult::Unknown,
        };
        let error = body.get("error").and_then(Value::as_str).unwrap_or("");
        match status {
            200 if body.get("txid").and_then(Value::as_str) == Some(txid) => BroadcastResult::Sent { txid: txid.to_string() },
            422 if error == "rejected" => BroadcastResult::Rejected { reason: reason_of(&body) },
            400 if error == "request" => BroadcastResult::Failed { error: error.into() },
            429 if error == "limit" => BroadcastResult::Failed { error: error.into() },
            503 if error == "unavailable" => BroadcastResult::Failed { error: error.into() },
            _ => BroadcastResult::Unknown,
        }
    }

    /// Has the node check `hex` (testmempoolaccept) without passing it on.
    pub async fn check(&self, hex: &str) -> CheckResult {
        let (status, body) = match self.post("/api/check", json!({ "hex": hex })).await {
            Ok(answer) => answer,
            Err(_) => return CheckResult::Failed { error: "unavailable".into() },
        };
        let allowed = body.get("allowed").and_then(Value::as_bool);
        if status == 200 && allowed == Some(true) {
            if let (Some(vsize), Some(fee)) = (body.get("vsize").and_then(Value::as_u64), body.get("fee").and_then(Value::as_u64)) {
                return CheckResult::Allowed { vsize, fee };
            }
        }
        if (status == 200 && allowed == Some(false)) || (status == 422 && body.get("error").and_then(Value::as_str) == Some("rejected")) {
            return CheckResult::Rejected { reason: reason_of(&body) };
        }
        if status == 429 {
            return CheckResult::Failed { error: "limit".into() };
        }
        CheckResult::Failed { error: "unavailable".into() }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread::{self, JoinHandle};
    use std::time::Instant;

    pub(crate) fn response(status: u16, body: &str) -> String {
        format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    }

    pub(crate) fn serve(responses: Vec<String>) -> (Api, JoinHandle<Vec<String>>) {
        serve_with(responses, || {})
    }

    /// An API at a socket that listens but never answers: a request to it is a connection left waiting in
    /// the listener's queue, so a test can tell that none was made.
    pub(crate) fn idle() -> (Api, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        (loopback(&listener), listener)
    }

    /// An API for a local test socket, not through any system proxy the build host may set.
    fn loopback(listener: &TcpListener) -> Api {
        let mut api = Api::new(&format!("http://{}", listener.local_addr().unwrap()));
        api.client = client_builder().https_only(false).no_proxy().build().unwrap();
        // Asked once, as each test's list of answers expects; the waits have tests of their own.
        api.retry = false;
        api
    }

    /// An answer with headers.
    pub(crate) fn response_with(status: u16, headers: &str, body: &str) -> String {
        format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
    }

    /// This API, asking again and waiting `unit` per second (of Retry-After and of the call's deadline).
    pub(crate) fn waiting(mut api: Api, unit: Duration) -> Api {
        api.unit = unit;
        api.retry = true;
        api
    }

    /// The test's answers, asked again with waits of `unit` per second.
    fn serve_waiting(responses: Vec<String>, unit: Duration) -> (Api, JoinHandle<Vec<String>>) {
        let (api, server) = serve(responses);
        (waiting(api, unit), server)
    }

    #[test]
    fn a_get_waits_as_the_site_asks_and_is_asked_again() {
        let unit = Duration::from_millis(20);
        let limit = |after: &str| response_with(429, after, r#"{"error":"limit"}"#);
        let busy = |after: &str| response_with(503, after, r#"{"error":"busy"}"#);
        let state = response(200, r#"{"chain":"signet"}"#);
        // Retry-After 2, then none (5), then an unreadable one (5): 12 seconds waited, then the answer.
        let (api, server) = serve_waiting(vec![limit("Retry-After: 2\r\n"), busy(""), busy("Retry-After: soon\r\n"), state.clone()], unit);
        let started = Instant::now();
        assert_eq!(tauri::async_runtime::block_on(api.state()), Ok(json!({"chain": "signet"})));
        let took = started.elapsed();
        assert_eq!(server.join().unwrap().len(), 4);
        assert!(took >= unit * 12 && took < unit * 40, "{took:?}");
        // A Retry-After above 30 is 30; "unavailable" is asked again too; legacy coins, tx and proof as state.
        let (api, server) = serve_waiting(vec![limit("Retry-After: 600\r\n"), response_with(503, "", r#"{"error":"unavailable"}"#), response(200, r#"{"status":"mempool"}"#)], unit);
        let started = Instant::now();
        assert_eq!(tauri::async_runtime::block_on(api.tx_status(&"a".repeat(64))), Ok(TxStatus::Mempool));
        assert!(started.elapsed() >= unit * 35 && started.elapsed() < unit * 60);
        assert_eq!(server.join().unwrap().len(), 3);
        // The call ends 60 seconds after it starts: a wait of 30, then a second that would end past 60 is not
        // taken, and the answer stands as before.
        let (api, server) = serve_waiting(vec![limit("Retry-After: 30\r\n"); 2], unit);
        assert_eq!(tauri::async_runtime::block_on(api.coins("tb1zaa")).map(|_| ()), Err(ApiError::Limit));
        assert_eq!(server.join().unwrap().len(), 2);
        let (api, server) = serve_waiting(vec![busy("Retry-After: 30\r\n"); 6], unit);
        assert_eq!(tauri::async_runtime::block_on(api.history(&["tb1zaa".to_string()], 0, 0)), Err(ApiError::Unreachable));
        assert_eq!(server.join().unwrap().len(), 6);
        // Other refusals are not asked again: a 429 without "limit", a 503 of another kind, a 400.
        for other in [response(429, r#"{"error":"other"}"#), response(503, r#"{"error":"down"}"#), response(400, r#"{"error":"request"}"#)] {
            let (api, server) = serve_waiting(vec![other], unit);
            let _ = tauri::async_runtime::block_on(api.proof(&"a".repeat(64)));
            assert_eq!(server.join().unwrap().len(), 1);
        }
    }

    #[test]
    fn a_get_ends_sixty_seconds_after_it_starts_however_slow_its_requests() {
        // The review's case on a clock of 20 ms a second: each answer takes 19 seconds, the first two are 429
        // with Retry-After 30, the third would succeed. Asked again only while the wait ends before the deadline,
        // the call ends at 60 seconds: the third request is cut off by it.
        let unit = Duration::from_millis(20);
        let slow = move || thread::sleep(unit * 19);
        let limit = response_with(429, "Retry-After: 30\r\n", r#"{"error":"limit"}"#);
        let (api, _server) = serve_with(vec![limit.clone(), limit, response(200, r#"{"chain":"signet"}"#)], slow);
        let api = waiting(api, unit);
        let started = Instant::now();
        let answer = tauri::async_runtime::block_on(api.state());
        let took = started.elapsed();
        assert!(answer.is_err(), "{answer:?}");
        assert!(took <= unit * 60 + Duration::from_millis(150), "the call took {took:?}, past its 60 seconds");
        // A request that does not answer at all is cut off by the deadline too.
        let (api, _listener) = idle();
        let api = waiting(api, unit);
        let started = Instant::now();
        assert_eq!(tauri::async_runtime::block_on(api.state()), Err(ApiError::Unreachable));
        assert!(started.elapsed() <= unit * 60 + Duration::from_millis(150));
    }

    #[test]
    fn a_post_is_never_asked_again() {
        let unit = Duration::from_millis(20);
        let (api, server) = serve_waiting(vec![response_with(429, "Retry-After: 1\r\n", r#"{"error":"limit"}"#)], unit);
        assert_eq!(tauri::async_runtime::block_on(api.broadcast("00", &"a".repeat(64))), BroadcastResult::Failed { error: "limit".into() });
        assert_eq!(server.join().unwrap().len(), 1);
        let (api, server) = serve_waiting(vec![response_with(503, "Retry-After: 1\r\n", r#"{"error":"unavailable"}"#)], unit);
        assert_eq!(tauri::async_runtime::block_on(api.broadcast("00", &"a".repeat(64))), BroadcastResult::Failed { error: "unavailable".into() });
        assert_eq!(server.join().unwrap().len(), 1);
    }

    pub(crate) fn serve_with(responses: Vec<String>, before_reply: impl Fn() + Send + 'static) -> (Api, JoinHandle<Vec<String>>) {
        serve_script(responses, before_reply, false)
    }

    pub(crate) fn serve_batches(responses: Vec<String>) -> (Api, JoinHandle<Vec<String>>) {
        serve_batches_with(responses, || {})
    }

    pub(crate) fn serve_batches_with(
        responses: Vec<String>, before_reply: impl Fn() + Send + 'static,
    ) -> (Api, JoinHandle<Vec<String>>) {
        serve_script(responses, before_reply, true)
    }

    fn serve_script(
        responses: Vec<String>, before_reply: impl Fn() + Send + 'static, batches: bool,
    ) -> (Api, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let api = loopback(&listener);
        listener.set_nonblocking(true).unwrap();
        let server = thread::spawn(move || {
            let mut requests = Vec::new();
            let mut responses = responses.into_iter();
            while let Some(mut reply) = responses.next() {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut socket = loop {
                    match listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => thread::sleep(Duration::from_millis(1)),
                        Err(e) => panic!("HTTP test did not receive its request: {e}"),
                    }
                };
                // On macOS an accepted socket inherits the listener's non-blocking mode; the reads below block.
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    assert!(request.len() < 8192);
                    let mut byte = [0];
                    socket.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                let request = String::from_utf8(request).unwrap();
                let length = request.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().unwrap())
                }).unwrap_or(0);
                assert!(length <= MAX_BODY_BYTES);
                // Read the whole POST body: otherwise a reset when the connection closes can overtake the answer already written.
                socket.read_exact(&mut vec![0; length]).unwrap();
                if batches {
                    let path = request.split_whitespace().nth(1).unwrap();
                    if let Some(query) = path.strip_prefix("/api/utxos?batch=1&") {
                        let addresses: Vec<_> = query.split('&').map(|a| a.strip_prefix("address=").unwrap()).collect();
                        let parts = std::iter::once(reply).chain(responses.by_ref().take(addresses.len() - 1));
                        reply = scripted_batch(&addresses, parts);
                    } else {
                        assert!(!path.starts_with("/api/utxos"));
                    }
                }
                requests.push(request);
                before_reply();
                socket.write_all(reply.as_bytes()).unwrap();
            }
            requests
        });
        (api, server)
    }

    /// Assemble the fixture's per-address entries in the order requested by the wallet.
    fn scripted_batch(addresses: &[&str], parts: impl Iterator<Item = String>) -> String {
        let mut entries = Vec::new();
        let mut refusal = None;
        for (address, part) in addresses.iter().zip(parts) {
            if !part.starts_with("HTTP/1.1 200 ") {
                refusal = Some(part);
                continue;
            }
            let (_, body) = part.split_once("\r\n\r\n").unwrap();
            let mut entry: Value = serde_json::from_str(body).unwrap();
            entry["address"] = json!(address);
            entries.push(entry);
        }
        refusal.unwrap_or_else(|| response(200, &json!({
            "tip_height": 40_000, "tip_hash": "ab".repeat(32), "addresses": entries,
        }).to_string()))
    }

    /// A fake API that answers every request from `answer(method and path, body)` until the returned flag
    /// is set: for tests that care what the wallet asks, not in which order.
    pub(crate) fn routed(answer: impl Fn(&str, &str) -> String + Send + 'static) -> (Api, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        use std::sync::atomic::{AtomicBool, Ordering};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let api = loopback(&listener);
        listener.set_nonblocking(true).unwrap();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        thread::spawn(move || {
            while !stopped.load(Ordering::SeqCst) {
                let mut socket = match listener.accept() {
                    Ok((socket, _)) => socket,
                    Err(_) => {
                        thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                };
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if socket.read_exact(&mut byte).is_err() {
                        break;
                    }
                    request.push(byte[0]);
                }
                let request = String::from_utf8_lossy(&request).to_string();
                let length = request.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().unwrap_or(0))
                }).unwrap_or(0);
                let mut body = vec![0; length];
                let _ = socket.read_exact(&mut body);
                let first = request.lines().next().unwrap_or("").to_string();
                let reply = answer(&first, &String::from_utf8_lossy(&body));
                let _ = socket.write_all(reply.as_bytes());
            }
        });
        (api, stop)
    }

    #[test]
    fn the_production_client_refuses_http_before_connecting() {
        let (local, listener) = idle();
        let api = Api::new(local.base());
        tauri::async_runtime::block_on(async {
            assert_eq!(api.state().await, Err(ApiError::Unreachable));
            assert_eq!(api.broadcast("00", &"a".repeat(64)).await, BroadcastResult::Unknown);
        });
        assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }

    #[test]
    fn redirects_never_receive_a_get_or_a_transaction_body() {
        let (target, listener) = idle();
        let txid = "a".repeat(64);
        for status in [301, 302, 303, 307, 308] {
            let redirect = format!("HTTP/1.1 {status} Redirect\r\nLocation: {}/redirected\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}", target.base());
            let (api, server) = serve(vec![redirect.clone(), redirect]);
            tauri::async_runtime::block_on(async {
                assert_eq!(api.state().await, Err(ApiError::Malformed));
                assert_eq!(api.broadcast("00", &txid).await, BroadcastResult::Unknown);
            });
            let requests = server.join().unwrap();
            assert_eq!(requests.len(), 2);
            assert!(requests[0].starts_with("GET /api/state "));
            assert!(requests[1].starts_with("POST /api/broadcast "));
            assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        }
    }

    #[test]
    fn proof_endpoint_uses_the_shared_body_limit_and_http_errors() {
        let txid = "a".repeat(64);
        let body = json!({"txid": txid, "height": 20_000, "tip": 20_000, "blocks": []});
        let (api, server) = serve(vec![
            response(200, &body.to_string()),
            response(404, r#"{"error":"not_confirmed"}"#),
            response(404, r#"{"error":"not_found"}"#),
            response(404, r#"{"error":"other"}"#),
            response(429, r#"{"error":"limit"}"#),
            response(500, "{}"), response(200, "[]"), response(200, "invalid JSON"),
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{{}}", MAX_BODY_BYTES + 1),
        ]);
        let results = tauri::async_runtime::block_on(async {
            let mut results = Vec::new();
            for _ in 0..9 { results.push(api.proof(&txid).await); }
            results
        });
        let requests = server.join().unwrap();
        assert_eq!(results[0], Ok(Some(body)));
        assert_eq!(results[1], Ok(None));
        assert_eq!(results[2], Ok(None));
        assert_eq!(results[3], Err(ApiError::Malformed));
        assert_eq!(results[4], Err(ApiError::Limit));
        for result in &results[5..] { assert_eq!(result, &Err(ApiError::Malformed)); }
        assert!(requests.iter().all(|r| r.starts_with(&format!("GET /api/proof?txid={txid} HTTP/1.1\r\n"))));
        assert_eq!(tauri::async_runtime::block_on(api.proof("invalid&txid=other")), Err(ApiError::Malformed));
        assert_eq!(tauri::async_runtime::block_on(api.proof(&"a".repeat(65))), Err(ApiError::Malformed));
    }

    #[test]
    fn history_answers_are_read_strictly() {
        let asked = vec!["tb1zaa".to_string(), "tb1zbb".to_string()];
        let good = json!({"tip_height": 60_000, "tip_hash": "ab".repeat(32), "from": 55_000, "to": 60_000,
            "addresses": [{"address": "tb1zaa", "used": true}, {"address": "tb1zbb", "used": false}]});
        assert_eq!(history_from(200, &good, &asked, 55_000, 60_000), Ok(History { tip_height: 60_000, from: 55_000, to: 60_000, used: vec![true, false] }));
        let broken: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
            ("an entry missing", Box::new(|v| { v["addresses"].as_array_mut().unwrap().pop(); })),
            ("an extra entry", Box::new(|v| v["addresses"].as_array_mut().unwrap().push(json!({"address": "tb1zcc", "used": false})))),
            ("reordered", Box::new(|v| v["addresses"].as_array_mut().unwrap().reverse())),
            ("used not a boolean", Box::new(|v| v["addresses"][1]["used"] = json!("false"))),
            ("used missing", Box::new(|v| { v["addresses"][1].as_object_mut().unwrap().remove("used"); })),
            ("an extra field in an entry", Box::new(|v| v["addresses"][1]["height"] = json!(1))),
            ("another address", Box::new(|v| v["addresses"][1]["address"] = json!("tb1zxx"))),
            ("an extra field", Box::new(|v| v["more"] = json!(1))),
            ("no tip hash", Box::new(|v| { v.as_object_mut().unwrap().remove("tip_hash"); })),
            ("a bad tip hash", Box::new(|v| v["tip_hash"] = json!("xyz"))),
            ("another from", Box::new(|v| v["from"] = json!(0))),
            ("used above a tip below from", Box::new(|v| v["tip_height"] = json!(54_999))),
            ("not an object", Box::new(|v| *v = json!([]))),
        ];
        for (what, edit) in broken {
            let mut v = good.clone();
            edit(&mut v);
            assert_eq!(history_from(200, &v, &asked, 55_000, 60_000), Err(ApiError::Malformed), "{what}");
        }
        assert_eq!(history_from(404, &good, &asked, 55_000, 60_000), Err(ApiError::Malformed));
        // A tip below `from` with nothing used is an answer: the caller asks again from below it.
        let mut lower = good.clone();
        lower["tip_height"] = json!(54_000);
        lower["to"] = json!(54_000);
        lower["addresses"][0]["used"] = json!(false);
        assert_eq!(history_from(200, &lower, &asked, 55_000, 60_000), Ok(History { tip_height: 54_000, from: 55_000, to: 54_000, used: vec![false, false] }));
        // Over HTTP: the query, and "try later" and refusals as errors.
        let body = good.to_string();
        let (api, server) = serve(vec![
            response(200, &body),
            response(503, r#"{"error":"busy"}"#),
            response(503, r#"{"error":"unavailable"}"#),
            response(400, r#"{"error":"request"}"#),
            response(404, r#"{"error":"not_found"}"#),
        ]);
        let results = tauri::async_runtime::block_on(async {
            let mut r = Vec::new();
            for _ in 0..5 { r.push(api.history(&asked, 55_000, 60_000).await); }
            r
        });
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("GET /api/history?from=55000&to=60000&address=tb1zaa&address=tb1zbb HTTP/1.1"));
        assert!(results[0].is_ok());
        assert_eq!(&results[1..], &[Err(ApiError::Unreachable), Err(ApiError::Unreachable), Err(ApiError::Malformed), Err(ApiError::Malformed)]);
        let too_many: Vec<String> = (0..21).map(|i| format!("tb1z{i}")).collect();
        assert_eq!(tauri::async_runtime::block_on(api.history(&too_many, 0, 0)), Err(ApiError::Malformed));
        assert_eq!(tauri::async_runtime::block_on(api.history(&["tb1z&x=1".to_string()], 0, 0)), Err(ApiError::Malformed));
    }

    pub(crate) fn coin_batch_fixture(tip: u32, entries: &[(&str, Vec<Value>)]) -> Value {
        let entries: Vec<_> = entries.iter().map(|(address, coins)| json!({
            "address": address, "utxos": coins, "truncated": false,
            "unconfirmed": [], "unconfirmed_complete": true,
        })).collect();
        json!({"tip_height": tip, "tip_hash": "ab".repeat(32), "addresses": entries})
    }

    #[test]
    fn bounded_history_validates_coverage_and_refuses_bad_requests_locally() {
        let addresses = vec!["tb1zaa".to_string()];
        let good = json!({"tip_height": 20, "tip_hash": "ab".repeat(32), "from": 10, "to": 12,
            "addresses": [{"address": "tb1zaa", "used": true}]});
        assert_eq!(history_from(200, &good, &addresses, 10, 15).unwrap().to, 12);
        for (tip, to, used) in [(20, 9, false), (20, 16, false), (11, 12, false), (9, 8, false), (9, 9, true)] {
            let mut bad = good.clone();
            bad["tip_height"] = json!(tip);
            bad["to"] = json!(to);
            bad["addresses"][0]["used"] = json!(used);
            assert_eq!(history_from(200, &bad, &addresses, 10, 15), Err(ApiError::Malformed));
        }
        let mut missing = good;
        missing.as_object_mut().unwrap().remove("to");
        assert_eq!(history_from(200, &missing, &addresses, 10, 15), Err(ApiError::Malformed));
        let (api, socket) = idle();
        tauri::async_runtime::block_on(async {
            assert_eq!(api.history(&addresses, 2, 1).await, Err(ApiError::Malformed));
            assert_eq!(api.history(&addresses, 2, 120_002).await, Err(ApiError::Malformed));
            assert_eq!(api.history(&[], 2, 2).await, Err(ApiError::Malformed));
        });
        assert_eq!(socket.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }

    #[test]
    fn batch_query_and_shape_are_checked() {
        let addresses = vec!["tb1zaa".to_string(), "tb1zbb".to_string()];
        let good = coin_batch_fixture(10, &[("tb1zaa", vec![utxo('a', 0, 1000)]), ("tb1zbb", vec![])]);
        let mut wrong = Vec::new();
        for field in ["tip_height", "tip_hash", "addresses"] {
            let mut bad = good.clone();
            bad.as_object_mut().unwrap().remove(field);
            wrong.push(bad);
        }
        for field in ["address", "utxos", "truncated", "unconfirmed", "unconfirmed_complete"] {
            let mut bad = good.clone();
            bad["addresses"][0].as_object_mut().unwrap().remove(field);
            wrong.push(bad);
        }
        let edits: &[fn(&mut Value)] = &[
            |b| { b["addresses"].as_array_mut().unwrap().pop(); },
            |b| b["addresses"].as_array_mut().unwrap().reverse(),
            |b| b["addresses"][1]["address"] = json!("tb1zcc"),
            |b| b["addresses"][1]["extra"] = json!(false),
            |b| b["extra"] = json!(false),
            |b| b["tip_height"] = json!(9),
            |b| { let coins = b["addresses"][0]["utxos"].clone(); b["addresses"][1]["utxos"] = coins; },
        ];
        for edit in edits {
            let mut bad = good.clone();
            edit(&mut bad);
            wrong.push(bad);
        }
        wrong.push(good["addresses"][0].clone());
        assert!(wrong.iter().all(|body| batch_from(200, body, &addresses) == Err(ApiError::Malformed)));
        let (api, server) = serve(vec![
            response(200, &good.to_string()),
            response(503, r#"{"error":"busy"}"#),
            response(503, r#"{"error":"unavailable"}"#),
        ]);
        tauri::async_runtime::block_on(async {
            assert_eq!(api.coins_batch(&addresses).await.unwrap().0, 10);
            for _ in 0..2 { assert_eq!(api.coins_batch(&addresses).await, Err(ApiError::Unreachable)); }
        });
        assert!(server.join().unwrap().iter().all(|r|
            r.starts_with("GET /api/utxos?batch=1&address=tb1zaa&address=tb1zbb HTTP/1.1")));
        let (api, socket) = idle();
        tauri::async_runtime::block_on(async {
            let too_many: Vec<_> = (0..21).map(|i| format!("tb1z{i}")).collect();
            for bad in [vec![], vec![addresses[0].clone(); 2], too_many] {
                assert_eq!(api.coins_batch(&bad).await, Err(ApiError::Malformed));
            }
        });
        assert_eq!(socket.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }

    #[test]
    fn zero_height_is_malformed_for_spendable_and_pending_coins() {
        for spent in [false, true] {
            let mut coin = utxo('a', 0, 1000);
            coin["height"] = json!(0);
            coin["spent_in_mempool"] = json!(spent);
            let body = coin_batch_fixture(10, &[("tb1zaa", vec![coin])]);
            assert_eq!(coins_from(200, &body["addresses"][0]), Err(ApiError::Malformed));
            assert_eq!(batch_from(200, &body, &["tb1zaa".to_string()]), Err(ApiError::Malformed));
        }
    }

    #[test]
    fn bounded_requests_wait_for_limit_and_busy_but_never_for_unavailable() {
        let unit = Duration::from_millis(20);
        let asked = ["tb1zaa".to_string()];
        let limit = response_with(429, "Retry-After: 30\r\n", r#"{"error":"limit"}"#);
        let busy = response_with(503, "Retry-After: 25\r\n", r#"{"error":"busy"}"#);
        let unavailable = response(503, r#"{"error":"unavailable"}"#);
        let history = response(200, &json!({"tip_height": 10, "tip_hash": "ab".repeat(32),
            "from": 10, "to": 10, "addresses": [{"address": "tb1zaa", "used": false}]}).to_string());
        let coins = response(200, &coin_batch_fixture(10, &[("tb1zaa", vec![])]).to_string());
        let (api, server) = serve_waiting(vec![limit.clone(), busy.clone(), limit.clone(), busy.clone(), history], unit);
        assert!(tauri::async_runtime::block_on(api.history(&asked, 10, 10)).is_ok());
        assert_eq!(server.join().unwrap().len(), 5);
        let (api, server) = serve_waiting(vec![limit.clone(), busy.clone(), coins], unit);
        assert!(tauri::async_runtime::block_on(api.coins_batch(&asked)).is_ok());
        assert_eq!(server.join().unwrap().len(), 3);
        let (api, server) = serve_waiting(vec![limit, busy.clone(), busy], unit);
        assert_eq!(tauri::async_runtime::block_on(api.coins_batch(&asked)), Err(ApiError::Unreachable));
        assert_eq!(server.join().unwrap().len(), 3);
        let (api, server) = serve_waiting(vec![unavailable.clone(), unavailable], unit);
        tauri::async_runtime::block_on(async {
            assert_eq!(api.history(&asked, 10, 10).await, Err(ApiError::Unreachable));
            assert_eq!(api.coins_batch(&asked).await, Err(ApiError::Unreachable));
        });
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with("GET /api/history?"));
        assert!(requests[1].starts_with("GET /api/utxos?"));
    }

    #[test]
    fn a_coin_lookup_the_site_cannot_answer_now_is_unreachable_not_malformed() {
        let (api, server) = serve(vec![
            response(503, r#"{"error":"busy"}"#),
            response(503, r#"{"error":"unavailable"}"#),
            response(503, r#"{"error":"other"}"#),
            response(500, r#"{"error":"internal"}"#),
        ]);
        let results = tauri::async_runtime::block_on(async {
            let mut r = Vec::new();
            for _ in 0..4 { r.push(api.coins("tb1zaa").await.map(|_| ())); }
            r
        });
        server.join().unwrap();
        assert_eq!(results, [Err(ApiError::Unreachable), Err(ApiError::Unreachable), Err(ApiError::Malformed), Err(ApiError::Malformed)]);
    }

    pub(crate) fn utxo(txid: char, vout: u32, sats: u64) -> Value {
        json!({ "txid": txid.to_string().repeat(64), "vout": vout, "sats": sats, "height": 10, "spent_in_mempool": false })
    }

    #[test]
    fn pending_coins_keep_named_and_unnamed_spenders() {
        for by in [None, Some(json!(null)), Some(json!("invalid")), Some(json!("2".repeat(64)))] {
            let mut pending = utxo('a', 0, 1_000);
            pending["spent_in_mempool"] = json!(true);
            if let Some(by) = &by { pending["spent_by"] = by.clone(); }
            let found = coins_from(200, &json!({"utxos": [pending]})).unwrap();
            let outpoint = format!("{}:0", "a".repeat(64));
            assert_eq!(found.pending.len(), 1);
            assert!(found.spendable.is_empty());
            if by == Some(json!("2".repeat(64))) {
                assert_eq!(found.spent_by[&outpoint], HashSet::from(["2".repeat(64)]));
                assert!(found.unnamed_spenders.is_empty());
            } else {
                assert!(found.spent_by.is_empty());
                assert_eq!(found.unnamed_spenders, HashSet::from([outpoint]));
            }
        }
    }

    #[test]
    fn answers_that_could_misplan_a_spend_are_refused() {
        let ok = coins_from(200, &json!({ "utxos": [utxo('a', 0, 1_000), utxo('a', 1, 2_000)] })).unwrap();
        assert_eq!(ok.spendable.len(), 2);
        // The same coin twice would be spent twice in one transaction.
        assert_eq!(coins_from(200, &json!({ "utxos": [utxo('a', 0, 1_000), utxo('a', 0, 1_000)] })), Err(ApiError::Malformed));
        // More than there can be in any output.
        assert_eq!(coins_from(200, &json!({ "utxos": [utxo('a', 0, MAX_MONEY + 1)] })), Err(ApiError::Malformed));
        let many: Vec<Value> = (0..=MAX_LISTED as u32).map(|v| utxo('b', v, 1)).collect();
        assert_eq!(coins_from(200, &json!({ "utxos": many })), Err(ApiError::Malformed));
        assert_eq!(coins_from(500, &json!({ "utxos": [] })), Err(ApiError::Malformed));
        // Together more than all the money there is.
        assert_eq!(coins_from(200, &json!({ "utxos": [utxo('a', 0, MAX_MONEY), utxo('a', 1, 1)] })), Err(ApiError::Malformed));
        // A refusal's reason is kept to one line's length.
        assert_eq!(reason_of(&json!({ "reason": "x".repeat(10_000) })).len(), MAX_REASON_CHARS);
        // A coin whose mempool state is missing is not taken as unspent.
        let mut unclear = utxo('c', 0, 1_000);
        unclear.as_object_mut().unwrap().remove("spent_in_mempool");
        assert_eq!(coins_from(200, &json!({ "utxos": [unclear] })), Err(ApiError::Malformed));
    }
}

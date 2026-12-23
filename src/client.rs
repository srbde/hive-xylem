use crate::errors::{BroadcastError, XylemError};
use crate::http::{
    build_http_client, read_body_capped, validate_node_urls, DEFAULT_MAX_RESPONSE_BYTES,
};
use crate::transaction::Transaction;
use crate::types::{
    AccountData, AppliedOperation, AssetAmount, Block, BlockHeader, ChainProperties,
    DynamicGlobalProperties, HistoryItem, Price, RCInfo, SavingsWithdraw, StreamingMode,
    VestingDelegation, WithdrawRoute,
};
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Result of a confirmed [`Client::broadcast_transaction_synchronous`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastReceipt {
    /// Transaction id (first 20 bytes of the SHA-256 of the unsigned bytes, hex).
    pub tx_id: String,
    /// Block that included the transaction, when the node reported it.
    pub block_num: Option<u64>,
    /// Index of the transaction inside that block, when the node reported it.
    pub trx_num: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
enum BroadcastVerdict {
    Confirmed(BroadcastReceipt),
    Failed(String),
}

/// Decide what one node's `broadcast_transaction_synchronous` answer means for `tx_id`.
/// `after_earlier_node` is true when a previous node has already been handed the transaction.
fn interpret_broadcast_response(
    body: &Value,
    tx_id: &str,
    after_earlier_node: bool,
) -> BroadcastVerdict {
    if let Some(err) = body.get("error").filter(|e| !e.is_null()) {
        if after_earlier_node
            && err
                .to_string()
                .to_ascii_lowercase()
                .contains("duplicate transaction")
        {
            return BroadcastVerdict::Confirmed(BroadcastReceipt {
                tx_id: tx_id.to_string(),
                block_num: None,
                trx_num: None,
            });
        }
        return BroadcastVerdict::Failed(format!("RPC error: {err}"));
    }
    match body.get("result") {
        Some(r)
            if r.get("id").and_then(Value::as_str) == Some(tx_id)
                && r.get("expired").and_then(Value::as_bool) != Some(true) =>
        {
            BroadcastVerdict::Confirmed(BroadcastReceipt {
                tx_id: tx_id.to_string(),
                block_num: r.get("block_num").and_then(Value::as_u64),
                trx_num: r.get("trx_num").and_then(Value::as_u64),
            })
        }
        _ => BroadcastVerdict::Failed(format!("result does not confirm tx {tx_id}")),
    }
}

pub struct Client {
    nodes: Vec<String>,
    current_node_index: AtomicUsize,
    http_client: reqwest::Client,
    max_response_bytes: usize,
}

/// Configures a [`Client`]. Defaults: no redirects, a 32 MiB response cap, plain `http` allowed
/// (use [`ClientBuilder::require_https`] to restrict it to `https` and loopback nodes).
#[derive(Debug, Clone)]
pub struct ClientBuilder {
    nodes: Vec<String>,
    timeout: Duration,
    connect_timeout: Option<Duration>,
    user_agent: Option<String>,
    max_response_bytes: usize,
    require_https: bool,
}

impl ClientBuilder {
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = Some(ua.into());
        self
    }

    /// Largest accepted response body in bytes (default 32 MiB).
    pub fn max_response_bytes(mut self, max: usize) -> Self {
        self.max_response_bytes = max;
        self
    }

    /// Reject plain-`http` nodes other than loopback ones when building.
    pub fn require_https(mut self, yes: bool) -> Self {
        self.require_https = yes;
        self
    }

    pub fn build(self) -> Result<Client, XylemError> {
        validate_node_urls(&self.nodes, !self.require_https)?;
        let http_client = build_http_client(
            self.timeout,
            self.connect_timeout,
            self.user_agent.as_deref(),
        )?;
        Ok(Client {
            nodes: self.nodes,
            current_node_index: AtomicUsize::new(0),
            http_client,
            max_response_bytes: self.max_response_bytes,
        })
    }
}

impl Client {
    /// Start configuring a client over `nodes`.
    pub fn builder(nodes: Vec<String>) -> ClientBuilder {
        ClientBuilder {
            nodes,
            timeout: Duration::from_secs(30),
            connect_timeout: None,
            user_agent: None,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            require_https: false,
        }
    }

    /// Client with default hardening (no redirects, 32 MiB response cap) and permissive URLs.
    /// Use [`Client::builder`] for stricter settings.
    pub fn new(nodes: Vec<String>, timeout_secs: u64) -> Self {
        let http_client = build_http_client(Duration::from_secs(timeout_secs), None, None)
            .unwrap_or_else(|_| reqwest::Client::new());

        Client {
            nodes,
            current_node_index: AtomicUsize::new(0),
            http_client,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    /// Decode a JSON body, enforcing the response cap while reading.
    async fn read_json(&self, mut resp: reqwest::Response) -> Result<Value, XylemError> {
        let buf = read_body_capped(&mut resp, self.max_response_bytes).await?;
        Ok(serde_json::from_slice(&buf)?)
    }

    pub fn nodes(&self) -> &Vec<String> {
        &self.nodes
    }

    fn get_current_node(&self) -> &str {
        if self.nodes.is_empty() {
            return "";
        }
        let idx = self.current_node_index.load(Ordering::Relaxed);
        &self.nodes[idx % self.nodes.len()]
    }

    fn rotate_node(&self) -> &str {
        if self.nodes.is_empty() {
            return "";
        }
        let prev = self.current_node_index.fetch_add(1, Ordering::Relaxed);
        &self.nodes[(prev + 1) % self.nodes.len()]
    }

    /// Make a JSON-RPC call to Hive node.
    pub async fn call(&self, api: &str, method: &str, params: Value) -> Result<Value, XylemError> {
        if self.nodes.is_empty() {
            return Err(XylemError::RpcError("no nodes configured".to_string()));
        }

        let mut last_err = None;
        let mut backoff = Duration::from_millis(100);

        for attempt in 0..3 {
            for _ in 0..self.nodes.len() {
                let node_url = self.get_current_node();

                let payload = serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": format!("{}.{}", api, method),
                    "params": params,
                    "id": 1
                });

                let res = self.http_client.post(node_url).json(&payload).send().await;

                match res {
                    Ok(resp) => {
                        if !resp.status().is_success() {
                            last_err = Some(XylemError::RpcError(format!(
                                "HTTP status {}",
                                resp.status()
                            )));
                            self.rotate_node();
                            continue;
                        }
                        match self.read_json(resp).await {
                            Ok(body_val) => {
                                if let Some(err_val) = body_val.get("error") {
                                    let err_code = err_val.get("code").and_then(|c| c.as_i64());
                                    if let Some(code) = err_code {
                                        if code == -32601 || code == -32603 {
                                            last_err = Some(XylemError::RpcError(format!(
                                                "node returned JSON-RPC error code {}",
                                                code
                                            )));
                                            self.rotate_node();
                                            continue;
                                        }
                                    }
                                    let err_msg = err_val
                                        .get("message")
                                        .and_then(|m| m.as_str())
                                        .unwrap_or("RPC error");
                                    return Err(XylemError::RpcError(err_msg.to_string()));
                                }
                                if let Some(res_val) = body_val.get("result") {
                                    return Ok(res_val.clone());
                                }
                                last_err = Some(XylemError::RpcError(
                                    "invalid response format".to_string(),
                                ));
                            }
                            Err(err) => {
                                last_err = Some(XylemError::RpcError(err.to_string()));
                            }
                        }
                    }
                    Err(err) => {
                        last_err = Some(XylemError::HttpError(err.to_string()));
                    }
                }

                // rotate node on error
                self.rotate_node();
            }

            if attempt < 2 {
                tokio::time::sleep(backoff).await;
                backoff *= 2;
            }
        }

        Err(last_err.unwrap_or_else(|| XylemError::RpcError("all nodes failed".to_string())))
    }

    /// Retrieve dynamic global properties.
    pub async fn get_dynamic_global_properties(
        &self,
    ) -> Result<DynamicGlobalProperties, XylemError> {
        let resp = self
            .call(
                "condenser_api",
                "get_dynamic_global_properties",
                serde_json::json!([]),
            )
            .await?;
        let props: DynamicGlobalProperties = serde_json::from_value(resp)?;
        Ok(props)
    }

    /// Convert a VESTS value to Hive Power (HP) using current dynamic global properties.
    pub async fn vests_to_hp(&self, vests: f64) -> Result<f64, XylemError> {
        let props = self.get_dynamic_global_properties().await?;
        let fund = AssetAmount::parse(&props.total_vesting_fund_hive).map_err(|err| {
            XylemError::SerializationError(format!(
                "failed to parse total_vesting_fund_hive: {}",
                err
            ))
        })?;
        let shares = AssetAmount::parse(&props.total_vesting_shares).map_err(|err| {
            XylemError::SerializationError(format!("failed to parse total_vesting_shares: {}", err))
        })?;

        if shares.amount == 0 {
            return Err(XylemError::SerializationError(
                "total_vesting_shares is zero".to_string(),
            ));
        }

        Ok(vests * (fund.to_f64() / shares.to_f64()))
    }

    /// Retrieve account data.
    pub async fn get_accounts(&self, names: &[String]) -> Result<Vec<AccountData>, XylemError> {
        let resp = self
            .call("condenser_api", "get_accounts", serde_json::json!([names]))
            .await?;
        let accounts: Vec<AccountData> = serde_json::from_value(resp)?;
        Ok(accounts)
    }

    /// Broadcast transaction to network.
    pub async fn broadcast_transaction(&self, tx: &Transaction) -> Result<Value, XylemError> {
        let tx_dict = tx.to_dict();
        let resp = self
            .call(
                "condenser_api",
                "broadcast_transaction",
                serde_json::json!([tx_dict]),
            )
            .await?;
        Ok(resp)
    }

    /// Broadcast with `condenser_api.broadcast_transaction_synchronous` and wait for inclusion.
    ///
    /// Unlike [`Client::broadcast_transaction`], this makes a single pass over the nodes (no
    /// retries or backoff, since the transaction is the same signed bytes either way) and only
    /// reports success when a node confirms *this exact transaction*: the result `id` equals the
    /// local transaction id and the result is not `expired`. On success the same signed bytes are
    /// also handed to a second node in the background.
    ///
    /// A `"duplicate transaction"` rejection counts as success only from the second node on,
    /// because only then has an earlier node demonstrably been handed the transaction; a lone
    /// (possibly dishonest) first node must not be able to make a dropped transaction look sent.
    ///
    /// Every failure after the transaction left this process is
    /// [`BroadcastError::OutcomeUnknown`].
    pub async fn broadcast_transaction_synchronous(
        &self,
        tx: &Transaction,
    ) -> Result<BroadcastReceipt, BroadcastError> {
        if self.nodes.is_empty() {
            return Err(BroadcastError::NotSent(XylemError::RpcError(
                "no nodes configured".to_string(),
            )));
        }
        if tx.signatures.is_empty() {
            return Err(BroadcastError::NotSent(XylemError::CryptoError(
                "transaction is not signed".to_string(),
            )));
        }
        let tx_id = tx.id().map_err(BroadcastError::NotSent)?;
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "condenser_api.broadcast_transaction_synchronous",
            "params": [tx.to_dict()],
        });

        let n = self.nodes.len();
        let start = self.current_node_index.load(Ordering::Relaxed) % n;
        let mut last_err = String::from("no response");
        let mut handed_to_earlier_node = false;
        for i in 0..n {
            let node = &self.nodes[(start + i) % n];
            let sent = self.http_client.post(node).json(&payload).send().await;
            let resp = match sent {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    handed_to_earlier_node = true;
                    last_err = format!("{node}: HTTP {}", r.status());
                    continue;
                }
                Err(e) => {
                    if !e.is_connect() {
                        handed_to_earlier_node = true;
                    }
                    last_err = format!("{node}: request error: {e}");
                    continue;
                }
            };
            let body = match self.read_json(resp).await {
                Ok(b) => b,
                Err(e) => {
                    handed_to_earlier_node = true;
                    last_err = format!("{node}: invalid response: {e}");
                    continue;
                }
            };
            match interpret_broadcast_response(&body, &tx_id, handed_to_earlier_node) {
                BroadcastVerdict::Confirmed(receipt) => {
                    if n > 1 {
                        let next = self.nodes[(start + i + 1) % n].clone();
                        let (http, payload) = (self.http_client.clone(), payload.clone());
                        tokio::spawn(async move {
                            let _ = http.post(next).json(&payload).send().await;
                        });
                    }
                    return Ok(receipt);
                }
                BroadcastVerdict::Failed(msg) => {
                    handed_to_earlier_node = true;
                    last_err = format!("{node}: {msg}");
                }
            }
        }
        Err(BroadcastError::OutcomeUnknown(last_err))
    }

    /// Retrieve account names associated with the given public keys.
    pub async fn get_key_references(&self, keys: &[String]) -> Result<Vec<String>, XylemError> {
        let resp = self
            .call(
                "condenser_api",
                "get_key_references",
                serde_json::json!([keys]),
            )
            .await?;
        let refs: Vec<Vec<String>> = serde_json::from_value(resp)?;
        Ok(refs.into_iter().flatten().collect())
    }

    /// Retrieve node's configuration map.
    pub async fn get_config(&self) -> Result<serde_json::Value, XylemError> {
        match self
            .call("database_api", "get_config", serde_json::json!({}))
            .await
        {
            Ok(resp) => Ok(resp),
            Err(_) => {
                // Fallback to condenser_api
                self.call("condenser_api", "get_config", serde_json::json!([]))
                    .await
            }
        }
    }

    /// Retrieve current chain properties.
    pub async fn get_chain_properties(&self) -> Result<ChainProperties, XylemError> {
        let resp = self
            .call(
                "condenser_api",
                "get_chain_properties",
                serde_json::json!([]),
            )
            .await?;
        let props: ChainProperties = serde_json::from_value(resp)?;
        Ok(props)
    }

    /// Retrieve current median history price for HIVE/HBD.
    pub async fn get_current_median_history_price(&self) -> Result<Price, XylemError> {
        let resp = self
            .call(
                "condenser_api",
                "get_current_median_history_price",
                serde_json::json!([]),
            )
            .await?;
        let price: Price = serde_json::from_value(resp)?;
        Ok(price)
    }

    /// Retrieve operation history of an account.
    pub async fn get_account_history(
        &self,
        account: &str,
        start: i64,
        limit: u32,
    ) -> Result<Vec<HistoryItem>, XylemError> {
        if limit > 1000 {
            return Err(XylemError::SerializationError(
                "limit cannot exceed 1000".to_string(),
            ));
        }
        let resp = self
            .call(
                "condenser_api",
                "get_account_history",
                serde_json::json!([account, start, limit]),
            )
            .await?;
        let history: Vec<HistoryItem> = serde_json::from_value(resp)?;
        Ok(history)
    }

    /// Retrieve active vesting delegations for delegator.
    pub async fn get_vesting_delegations(
        &self,
        delegator: &str,
        start: &str,
        limit: u32,
    ) -> Result<Vec<VestingDelegation>, XylemError> {
        if limit > 1000 {
            return Err(XylemError::SerializationError(
                "limit cannot exceed 1000".to_string(),
            ));
        }
        let resp = self
            .call(
                "condenser_api",
                "get_vesting_delegations",
                serde_json::json!([delegator, start, limit]),
            )
            .await?;
        let delegations: Vec<VestingDelegation> = serde_json::from_value(resp)?;
        Ok(delegations)
    }

    /// Retrieve withdraw vesting routes for an account (`route_type`: `"outgoing"`, `"incoming"`, or `"all"`).
    pub async fn get_withdraw_routes(
        &self,
        account: &str,
        route_type: &str,
    ) -> Result<Vec<WithdrawRoute>, XylemError> {
        let resp = self
            .call(
                "condenser_api",
                "get_withdraw_routes",
                serde_json::json!([account, route_type]),
            )
            .await?;
        let routes: Vec<WithdrawRoute> = serde_json::from_value(resp)?;
        Ok(routes)
    }

    /// Retrieve pending savings withdrawals initiated from an account.
    pub async fn get_savings_withdraw_from(
        &self,
        account: &str,
    ) -> Result<Vec<SavingsWithdraw>, XylemError> {
        let resp = self
            .call(
                "condenser_api",
                "get_savings_withdraw_from",
                serde_json::json!([account]),
            )
            .await?;
        let withdrawals: Vec<SavingsWithdraw> = serde_json::from_value(resp)?;
        Ok(withdrawals)
    }

    /// Retrieve block header for block_num.
    pub async fn get_block_header(&self, block_num: u32) -> Result<BlockHeader, XylemError> {
        let resp = self
            .call(
                "condenser_api",
                "get_block_header",
                serde_json::json!([block_num]),
            )
            .await?;
        let header: BlockHeader = serde_json::from_value(resp)?;
        Ok(header)
    }

    /// Retrieve full block by block_num.
    pub async fn get_block(&self, block_num: u32) -> Result<Block, XylemError> {
        let resp = self
            .call("condenser_api", "get_block", serde_json::json!([block_num]))
            .await?;
        if resp.is_null() {
            return Err(XylemError::RpcError(format!(
                "block {} not found",
                block_num
            )));
        }
        let block: Block = serde_json::from_value(resp)?;
        Ok(block)
    }

    /// Retrieve applied operations in a block.
    pub async fn get_ops_in_block(
        &self,
        block_num: u32,
        only_virtual: bool,
    ) -> Result<Vec<AppliedOperation>, XylemError> {
        let resp = self
            .call(
                "condenser_api",
                "get_ops_in_block",
                serde_json::json!([block_num, only_virtual]),
            )
            .await?;
        let ops: Vec<AppliedOperation> = serde_json::from_value(resp)?;
        Ok(ops)
    }

    /// Retrieve applied operations for a range of blocks concurrently.
    pub async fn get_ops_in_block_range(
        &self,
        starting_block_num: u32,
        count: u32,
    ) -> Result<Vec<AppliedOperation>, XylemError> {
        if count == 0 {
            return Err(XylemError::SerializationError(
                "block range count must be greater than 0".to_string(),
            ));
        }
        if count > 1000 {
            return Err(XylemError::SerializationError(
                "block range count cannot exceed 1000".to_string(),
            ));
        }

        use std::sync::Arc;
        use tokio::sync::Semaphore;

        let sem = Arc::new(Semaphore::new(20));
        let mut futures = Vec::new();

        for i in 0..count {
            let block_num = starting_block_num + i;
            let sem = sem.clone();
            futures.push(async move {
                let _permit = sem.acquire().await.map_err(|e| {
                    XylemError::RpcError(format!("semaphore acquire failed: {}", e))
                })?;
                self.get_ops_in_block(block_num, false).await
            });
        }

        let results: Vec<Result<Vec<AppliedOperation>, XylemError>> =
            futures::future::join_all(futures).await;

        let mut all_ops = Vec::new();
        for res in results {
            all_ops.extend(res?);
        }

        Ok(all_ops)
    }

    /// Retrieve Resource Credit resource parameters.
    pub async fn get_rc_resource_params(&self) -> Result<serde_json::Value, XylemError> {
        self.call("rc_api", "get_rc_resource_params", serde_json::json!({}))
            .await
    }

    /// Retrieve Resource Credit resource pool.
    pub async fn get_rc_resource_pool(&self) -> Result<serde_json::Value, XylemError> {
        self.call("rc_api", "get_rc_resource_pool", serde_json::json!({}))
            .await
    }

    /// Retrieve and calculate Resource Credit details for a specific account.
    pub async fn get_rc_mana(&self, account: &str) -> Result<RCInfo, XylemError> {
        if account.is_empty() {
            return Err(XylemError::SerializationError(
                "account name cannot be empty".to_string(),
            ));
        }

        let resp = self
            .call(
                "rc_api",
                "find_rc_accounts",
                serde_json::json!({ "accounts": [account] }),
            )
            .await?;

        let rc_accounts = resp
            .get("rc_accounts")
            .or_else(|| resp.get("result"))
            .and_then(|v| v.as_array())
            .ok_or_else(|| XylemError::RpcError("invalid RC accounts response".to_string()))?;

        if rc_accounts.is_empty() {
            return Err(XylemError::RpcError(format!(
                "no RC data found for account {}",
                account
            )));
        }

        let rc_account = &rc_accounts[0];
        let manabar = rc_account.get("rc_manabar");

        let max_rc = rc_account
            .get("max_rc")
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
            })
            .unwrap_or(0);

        let last_mana = manabar
            .and_then(|m| m.get("current_mana"))
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
                    .or_else(|| v.as_f64().map(|f| f as i64))
            })
            .unwrap_or(0);

        let last_update_time = manabar
            .and_then(|m| m.get("last_update_time"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);

        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        let mut current_mana = last_mana;
        if last_update_time > 0 && max_rc > 0 {
            let diff = (current_time - last_update_time).max(0);
            let regenerated = (diff as f64 * max_rc as f64) / (5.0 * 24.0 * 60.0 * 60.0);
            current_mana = ((last_mana as f64 + regenerated) as i64).min(max_rc);
        }

        let last_percent = if max_rc > 0 {
            (last_mana as f64 / max_rc as f64) * 100.0
        } else {
            0.0
        };

        let current_percent = if max_rc > 0 {
            (current_mana as f64 / max_rc as f64) * 100.0
        } else {
            0.0
        };

        Ok(RCInfo {
            last_mana,
            current_mana,
            max_mana: max_rc,
            last_update_time,
            last_percent,
            current_percent,
        })
    }

    /// Calculate current Resource Credit percentage.
    pub async fn calculate_rc_mana(&self, account_data: &AccountData) -> Result<f64, XylemError> {
        let info = self.get_rc_mana(&account_data.name).await?;
        Ok(info.current_percent)
    }

    /// Calculate the real-time Voting Power percentage of an account.
    pub fn calculate_vp_mana(&self, account_data: &AccountData) -> f64 {
        let max_mana = 10000.0;
        let mut current_mana = account_data.voting_power;

        if account_data.voting_manabar.current_mana > 0.0 {
            current_mana = account_data.voting_manabar.current_mana;
        }

        if account_data.voting_manabar.last_update_time > 0 {
            let current_time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let diff = (current_time - account_data.voting_manabar.last_update_time).max(0);
            let regenerated = (diff as f64 * max_mana) / (5.0 * 24.0 * 60.0 * 60.0);
            current_mana += regenerated;
            if current_mana > max_mana {
                current_mana = max_mana;
            }
        }

        (current_mana / max_mana) * 100.0
    }

    /// Stream blocks starting from start_block (or latest/irreversible if 0) indefinitely.
    pub fn stream_blocks(
        self: std::sync::Arc<Self>,
        start_block: u32,
        mode: StreamingMode,
    ) -> tokio::sync::mpsc::Receiver<Result<Block, XylemError>> {
        let (tx, rx) = tokio::sync::mpsc::channel(10);
        let client = self.clone();

        tokio::spawn(async move {
            let mut current = match client.get_dynamic_global_properties().await {
                Ok(props) => {
                    if mode == StreamingMode::Irreversible {
                        props.last_irreversible_block_num
                    } else {
                        props.head_block_number
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            };

            let mut seen = if start_block > 0 {
                if start_block > current {
                    let _ = tx
                        .send(Err(XylemError::RpcError(format!(
                            "start block {} cannot be in the future (current: {})",
                            start_block, current
                        ))))
                        .await;
                    return;
                }
                start_block
            } else {
                current
            };

            loop {
                // Poll properties
                match client.get_dynamic_global_properties().await {
                    Ok(props) => {
                        current = if mode == StreamingMode::Irreversible {
                            props.last_irreversible_block_num
                        } else {
                            props.head_block_number
                        };
                    }
                    Err(e) => {
                        if tx.send(Err(e)).await.is_err() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        continue;
                    }
                }

                while seen <= current {
                    match client.get_block(seen).await {
                        Ok(block) => {
                            if tx.send(Ok(block)).await.is_err() {
                                return;
                            }
                            seen += 1;
                        }
                        Err(e) => {
                            if tx.send(Err(e)).await.is_err() {
                                return;
                            }
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                }

                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        });

        rx
    }

    /// Stream applied operations starting from start_block (or latest/irreversible if 0), filtered by operation type.
    pub fn stream_operations(
        self: std::sync::Arc<Self>,
        start_block: u32,
        mode: StreamingMode,
        filter: Vec<String>,
    ) -> tokio::sync::mpsc::Receiver<Result<AppliedOperation, XylemError>> {
        let (tx, rx) = tokio::sync::mpsc::channel(100);
        let client = self.clone();

        tokio::spawn(async move {
            let mut current = match client.get_dynamic_global_properties().await {
                Ok(props) => {
                    if mode == StreamingMode::Irreversible {
                        props.last_irreversible_block_num
                    } else {
                        props.head_block_number
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            };

            let mut seen = if start_block > 0 {
                if start_block > current {
                    let _ = tx
                        .send(Err(XylemError::RpcError(format!(
                            "start block {} cannot be in the future (current: {})",
                            start_block, current
                        ))))
                        .await;
                    return;
                }
                start_block
            } else {
                current
            };

            let filter_set: std::collections::HashSet<String> = filter.into_iter().collect();

            loop {
                // Poll properties
                match client.get_dynamic_global_properties().await {
                    Ok(props) => {
                        current = if mode == StreamingMode::Irreversible {
                            props.last_irreversible_block_num
                        } else {
                            props.head_block_number
                        };
                    }
                    Err(e) => {
                        if tx.send(Err(e)).await.is_err() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        continue;
                    }
                }

                while seen <= current {
                    match client.get_ops_in_block(seen, false).await {
                        Ok(ops) => {
                            for op in ops {
                                let op_name = op.op.0.as_str();
                                if (filter_set.is_empty() || filter_set.contains(op_name))
                                    && tx.send(Ok(op)).await.is_err()
                                {
                                    return;
                                }
                            }
                            seen += 1;
                        }
                        Err(e) => {
                            if tx.send(Err(e)).await.is_err() {
                                return;
                            }
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                }

                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        });

        rx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_single_response_server(response_body: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{}", port);

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0; 4096];
                let _ = stream.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });

        url
    }

    #[tokio::test]
    async fn test_vests_to_hp() {
        let response_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "head_block_number": 100,
                "head_block_id": "0000006400000000000000000000000000000000",
                "time": "2026-06-09T12:00:00",
                "last_irreversible_block_num": 90,
                "total_vesting_fund_hive": "200000000.000 HIVE",
                "total_vesting_shares": "400000000000.000000 VESTS"
            }
        })
        .to_string();
        let url = spawn_single_response_server(response_body).await;
        let client = Client::new(vec![url], 2);

        let hp = client.vests_to_hp(10_000_000.0).await.unwrap();

        assert_eq!(hp, 5000.0);
    }

    #[tokio::test]
    async fn test_vests_to_hp_rejects_zero_total_vesting_shares() {
        let response_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "head_block_number": 100,
                "head_block_id": "0000006400000000000000000000000000000000",
                "time": "2026-06-09T12:00:00",
                "last_irreversible_block_num": 90,
                "total_vesting_fund_hive": "200000000.000 HIVE",
                "total_vesting_shares": "0.000000 VESTS"
            }
        })
        .to_string();
        let url = spawn_single_response_server(response_body).await;
        let client = Client::new(vec![url], 2);

        let err = client.vests_to_hp(10_000_000.0).await.unwrap_err();

        assert!(err.to_string().contains("total_vesting_shares is zero"));
    }

    #[tokio::test]
    async fn test_client_failover() {
        // Start a local server 1 that returns 502
        let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port1 = listener1.local_addr().unwrap().port();
        let url1 = format!("http://127.0.0.1:{}", port1);

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener1.accept().await {
                let mut buf = [0; 1024];
                let _ = stream.read(&mut buf).await;
                let response = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });

        // Start a local server 2 that returns JSON-RPC -32603, then success
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let url2 = format!("http://127.0.0.1:{}", port2);

        let call_count = Arc::new(AtomicU32::new(0));
        let call_count_clone = call_count.clone();

        tokio::spawn(async move {
            // First call (fails with JSON-RPC error)
            if let Ok((mut stream, _)) = listener2.accept().await {
                let mut buf = [0; 1024];
                let _ = stream.read(&mut buf).await;
                call_count_clone.fetch_add(1, Ordering::Relaxed);
                let response_body = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"Internal error"}}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
            // Second call (succeeds)
            if let Ok((mut stream, _)) = listener2.accept().await {
                let mut buf = [0; 1024];
                let _ = stream.read(&mut buf).await;
                call_count_clone.fetch_add(1, Ordering::Relaxed);
                let response_body = r#"{"jsonrpc":"2.0","id":1,"result":"success"}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });

        let client = Client::new(vec![url1, url2], 2);
        let res = client.call("test", "method", json!([])).await.unwrap();
        assert_eq!(res.as_str().unwrap(), "success");
        assert_eq!(call_count.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn test_get_ops_in_block_range() {
        use std::sync::atomic::{AtomicI64, Ordering};
        use std::sync::Arc;

        let max_concurrent_calls = Arc::new(AtomicI64::new(0));
        let active_calls = Arc::new(AtomicI64::new(0));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{}", port);

        let max_concurrent_calls_clone = max_concurrent_calls.clone();
        let active_calls_clone = active_calls.clone();

        tokio::spawn(async move {
            for _ in 0..5 {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let max_c = max_concurrent_calls_clone.clone();
                    let active_c = active_calls_clone.clone();
                    tokio::spawn(async move {
                        let mut buf = [0; 4096];
                        let _ = stream.read(&mut buf).await;

                        let current_active = active_c.fetch_add(1, Ordering::Relaxed) + 1;
                        let mut current_max = max_c.load(Ordering::Relaxed);
                        while current_active > current_max {
                            match max_c.compare_exchange_weak(
                                current_max,
                                current_active,
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                            ) {
                                Ok(_) => break,
                                Err(actual) => current_max = actual,
                            }
                        }

                        let req_str = String::from_utf8_lossy(&buf);
                        let block_num = if let Some(pos) = req_str.find("get_ops_in_block") {
                            if let Some(params_start) = req_str[pos..].find('[') {
                                let sub = &req_str[pos + params_start..];
                                if let Some(params_end) = sub.find(']') {
                                    let params_str = &sub[..params_end + 1];
                                    let params: Vec<serde_json::Value> =
                                        serde_json::from_str(params_str).unwrap_or_default();
                                    params.first().and_then(|v| v.as_u64()).unwrap_or(0) as u32
                                } else {
                                    0
                                }
                            } else {
                                0
                            }
                        } else {
                            0
                        };

                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

                        active_c.fetch_sub(1, Ordering::Relaxed);

                        let response_body = json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": [
                                {
                                    "trx_id": format!("trx-{}", block_num),
                                    "block": block_num,
                                    "trx_in_block": 0,
                                    "op_in_trx": 0,
                                    "virtual_op": false,
                                    "op": ["vote", {"voter": "alice"}]
                                }
                            ]
                        })
                        .to_string();

                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            response_body.len(),
                            response_body
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                    });
                }
            }
        });

        let client = Client::new(vec![url], 2);
        let ops = client.get_ops_in_block_range(100, 5).await.unwrap();

        assert_eq!(ops.len(), 5);
        for (i, op) in ops.iter().enumerate() {
            let expected_block = 100 + i as u32;
            assert_eq!(op.block, expected_block);
        }

        assert!(max_concurrent_calls.load(Ordering::Relaxed) > 1);

        // Test validation for count = 0
        let err_zero = client.get_ops_in_block_range(100, 0).await.unwrap_err();
        assert!(err_zero
            .to_string()
            .contains("block range count must be greater than 0"));

        // Test validation for count > 1000
        let err_too_large = client.get_ops_in_block_range(100, 1001).await.unwrap_err();
        assert!(err_too_large
            .to_string()
            .contains("block range count cannot exceed 1000"));
    }

    #[tokio::test]
    async fn test_get_ops_in_block_virtual_ops() {
        let response_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": [
                {
                    "trx_id": "0000000000000000000000000000000000000000",
                    "block": 90000000,
                    "trx_in_block": 4294967295u32,
                    "op_in_trx": 1,
                    "virtual_op": 1,
                    "timestamp": "2026-06-15T12:00:00",
                    "op": [
                        "fill_vesting_withdraw",
                        {
                            "from_account": "coldvault",
                            "to_account": "hotwallet",
                            "withdrawn": "1000.000000 VESTS",
                            "deposited": "0.500 HIVE"
                        }
                    ]
                },
                {
                    "trx_id": "0000000000000000000000000000000000000000",
                    "block": 90000000,
                    "trx_in_block": 4294967295u32,
                    "op_in_trx": 2,
                    "virtual_op": true,
                    "op": [
                        "fill_transfer_from_savings",
                        {
                            "from": "coldvault",
                            "to": "hotwallet",
                            "amount": "100.000 HBD",
                            "request_id": 7,
                            "memo": "tranche"
                        }
                    ]
                }
            ]
        })
        .to_string();
        let url = spawn_single_response_server(response_body).await;
        let client = Client::new(vec![url], 2);

        let ops = client.get_ops_in_block(90_000_000, true).await.unwrap();
        assert_eq!(ops.len(), 2);
        assert!(ops[0].virtual_op);
        assert_eq!(ops[0].op.0, "fill_vesting_withdraw");
        assert!(ops[1].virtual_op);
        assert_eq!(ops[1].op.0, "fill_transfer_from_savings");
    }

    #[tokio::test]
    async fn test_get_withdraw_routes() {
        let response_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": [
                {
                    "id": 42,
                    "from_account": "coldvault",
                    "to_account": "hotwallet",
                    "percent": 10000,
                    "auto_vest": false
                }
            ]
        })
        .to_string();
        let url = spawn_single_response_server(response_body).await;
        let client = Client::new(vec![url], 2);

        let routes = client
            .get_withdraw_routes("coldvault", "outgoing")
            .await
            .unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].id, 42);
        assert_eq!(routes[0].from_account, "coldvault");
        assert_eq!(routes[0].to_account, "hotwallet");
        assert_eq!(routes[0].percent, 10000);
        assert!(!routes[0].auto_vest);
    }

    #[tokio::test]
    async fn test_get_savings_withdraw_from() {
        let response_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": [
                {
                    "id": 99,
                    "from": "coldvault",
                    "to": "hotwallet",
                    "memo": "tranche-1",
                    "request_id": 7,
                    "amount": "250.000 HBD",
                    "complete": "2026-06-18T12:00:00"
                }
            ]
        })
        .to_string();
        let url = spawn_single_response_server(response_body).await;
        let client = Client::new(vec![url], 2);

        let withdrawals = client.get_savings_withdraw_from("coldvault").await.unwrap();
        assert_eq!(withdrawals.len(), 1);
        assert_eq!(withdrawals[0].id, 99);
        assert_eq!(withdrawals[0].from, "coldvault");
        assert_eq!(withdrawals[0].to, "hotwallet");
        assert_eq!(withdrawals[0].memo, "tranche-1");
        assert_eq!(withdrawals[0].request_id, 7);
        assert_eq!(withdrawals[0].amount, "250.000 HBD");
        assert_eq!(
            serde_json::to_value(withdrawals[0].complete).unwrap(),
            json!("2026-06-18T12:00:00")
        );
    }

    // ---- broadcast_transaction_synchronous ----

    /// Serve `status`/`body` to every connection, counting requests.
    async fn spawn_scripted_server(status: u16, body: String) -> (String, Arc<AtomicU32>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let hits = Arc::new(AtomicU32::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                h.fetch_add(1, Ordering::SeqCst);
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let _ = stream.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
        (url, hits)
    }

    fn signed_test_tx() -> Transaction {
        use crate::operations::Transfer;
        use crate::types::HiveTime;
        let mut tx = Transaction::new(1, 2, HiveTime::from_unix_timestamp(1_800_000_000).unwrap());
        tx.append_op(Box::new(Transfer {
            from: "alice".into(),
            to: "bob".into(),
            amount: "1.000 HIVE".into(),
            memo: String::new(),
        }));
        tx.sign(
            "5J3mBbAH58CpQ3Y5RNJpUKPE62SQ5tfcvU2JpbnkeyhfsYB1Jcn",
            "beeab0de00000000000000000000000000000000000000000000000000000000",
        )
        .unwrap();
        tx
    }

    fn ok_body(id: &str) -> String {
        json!({"jsonrpc":"2.0","id":1,"result":{"id":id,"block_num":77,"trx_num":3,"expired":false}})
            .to_string()
    }

    #[test]
    fn interpret_requires_matching_id_and_not_expired() {
        let id = "aa".repeat(20);
        let good = json!({"result":{"id":id,"block_num":5,"trx_num":1,"expired":false}});
        assert_eq!(
            interpret_broadcast_response(&good, &id, false),
            BroadcastVerdict::Confirmed(BroadcastReceipt {
                tx_id: id.clone(),
                block_num: Some(5),
                trx_num: Some(1)
            })
        );
        let other = json!({"result":{"id":"bb".repeat(20),"expired":false}});
        assert!(matches!(
            interpret_broadcast_response(&other, &id, false),
            BroadcastVerdict::Failed(_)
        ));
        let expired = json!({"result":{"id":id,"expired":true}});
        assert!(matches!(
            interpret_broadcast_response(&expired, &id, false),
            BroadcastVerdict::Failed(_)
        ));
        assert!(matches!(
            interpret_broadcast_response(&json!({}), &id, false),
            BroadcastVerdict::Failed(_)
        ));
    }

    #[test]
    fn duplicate_is_trusted_only_after_an_earlier_node() {
        let id = "cc".repeat(20);
        let dup = json!({"error":{"code":-32000,"message":"Duplicate transaction check failed"}});
        assert!(matches!(
            interpret_broadcast_response(&dup, &id, false),
            BroadcastVerdict::Failed(_)
        ));
        assert!(matches!(
            interpret_broadcast_response(&dup, &id, true),
            BroadcastVerdict::Confirmed(_)
        ));
        let other = json!({"error":{"message":"missing required active authority"}});
        assert!(matches!(
            interpret_broadcast_response(&other, &id, true),
            BroadcastVerdict::Failed(_)
        ));
    }

    #[tokio::test]
    async fn sync_broadcast_fails_over_and_confirms() {
        let tx = signed_test_tx();
        let id = tx.id().unwrap();
        let (bad, _) = spawn_scripted_server(502, String::new()).await;
        let (good, _) = spawn_scripted_server(200, ok_body(&id)).await;
        let client = Client::new(vec![bad, good], 2);
        let r = client.broadcast_transaction_synchronous(&tx).await.unwrap();
        assert_eq!(
            (r.tx_id.as_str(), r.block_num, r.trx_num),
            (id.as_str(), Some(77), Some(3))
        );
    }

    #[tokio::test]
    async fn sync_broadcast_unconfirmed_is_outcome_unknown_single_pass() {
        let tx = signed_test_tx();
        let wrong = ok_body(&"00".repeat(20));
        let (a, hits_a) = spawn_scripted_server(200, wrong.clone()).await;
        let (b, hits_b) = spawn_scripted_server(500, String::new()).await;
        let client = Client::new(vec![a, b], 2);
        let err = client
            .broadcast_transaction_synchronous(&tx)
            .await
            .unwrap_err();
        assert!(matches!(err, BroadcastError::OutcomeUnknown(_)), "{err}");
        // one pass: no retry rounds
        assert_eq!(hits_a.load(Ordering::SeqCst), 1);
        assert_eq!(hits_b.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn sync_broadcast_duplicate_on_first_node_is_not_success() {
        let tx = signed_test_tx();
        let dup = json!({"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Duplicate transaction"}}).to_string();
        let (a, _) = spawn_scripted_server(200, dup).await;
        let client = Client::new(vec![a], 2);
        let err = client
            .broadcast_transaction_synchronous(&tx)
            .await
            .unwrap_err();
        assert!(matches!(err, BroadcastError::OutcomeUnknown(_)));
    }

    #[tokio::test]
    async fn sync_broadcast_duplicate_after_connect_refused_is_not_success() {
        let tx = signed_test_tx();
        // Bind and drop a listener so we have a port that refuses connections.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_url = format!(
            "http://127.0.0.1:{}",
            closed_listener.local_addr().unwrap().port()
        );
        drop(closed_listener);

        let dup = json!({"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Duplicate transaction"}}).to_string();
        let (dishonest, _) = spawn_scripted_server(200, dup).await;
        // Allow enough time for Windows' ~2s loopback SYN-retry to return ECONNREFUSED
        // rather than hitting the client request timeout first.
        let client = Client::new(vec![dead_url, dishonest], 10);
        let err = client
            .broadcast_transaction_synchronous(&tx)
            .await
            .unwrap_err();
        assert!(matches!(err, BroadcastError::OutcomeUnknown(_)), "{err}");
    }

    #[tokio::test]
    async fn sync_broadcast_unsigned_or_no_nodes_is_not_sent() {
        let mut tx = signed_test_tx();
        let client = Client::new(vec![], 2);
        assert!(matches!(
            client.broadcast_transaction_synchronous(&tx).await,
            Err(BroadcastError::NotSent(_))
        ));
        tx.signatures.clear();
        let client = Client::new(vec!["http://127.0.0.1:1".into()], 2);
        assert!(matches!(
            client.broadcast_transaction_synchronous(&tx).await,
            Err(BroadcastError::NotSent(_))
        ));
    }

    // ---- hardening ----

    #[tokio::test]
    async fn oversized_response_is_rejected() {
        let big = json!({"jsonrpc":"2.0","id":1,"result":"x".repeat(5000)}).to_string();
        let (url, _) = spawn_scripted_server(200, big).await;
        let client = Client::builder(vec![url])
            .timeout(Duration::from_secs(2))
            .max_response_bytes(1024)
            .build()
            .unwrap();
        let err = client
            .call("condenser_api", "get_config", json!([]))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cap"), "{err}");
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let (target, target_hits) = spawn_scripted_server(200, ok_body("x")).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: {target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        let client = Client::new(vec![url], 2);
        assert!(client
            .call("condenser_api", "get_config", json!([]))
            .await
            .is_err());
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "redirect target was contacted"
        );
    }

    #[test]
    fn builder_require_https_rejects_remote_http() {
        let remote = vec!["http://api.example.com".to_string()];
        assert!(Client::builder(remote.clone())
            .require_https(true)
            .build()
            .is_err());
        assert!(Client::builder(remote).build().is_ok());
        assert!(Client::builder(vec!["http://127.0.0.1:8091".to_string()])
            .require_https(true)
            .build()
            .is_ok());
    }

    /// Futures must be `Send` so callers can `tokio::spawn` them on a multi-threaded runtime.
    #[test]
    fn broadcast_and_call_futures_are_send() {
        fn assert_send<T: Send>(_: &T) {}
        let client = Client::new(vec![], 1);
        let tx = signed_test_tx();
        assert_send(&client.broadcast_transaction_synchronous(&tx));
        assert_send(&client.broadcast_transaction(&tx));
        assert_send(&client.get_dynamic_global_properties());
    }
}

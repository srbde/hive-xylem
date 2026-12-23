//! Quorum reads: ask several distinct nodes and only act on answers that enough of them agree on.
//!
//! This module is *mechanism*, not policy. [`QuorumClient::collect`] queries distinct nodes
//! (preferred node first, failing or rate-limited ones last), decodes every answer and hands the
//! answers gathered so far to a caller-supplied `done` predicate. What counts as agreement is the
//! caller's rule: [`policy::identical_group`] and [`policy::highest_cluster_by`] cover the two
//! common ones, and [`QuorumClient::call_quorum`] wraps the simplest case (N identical answers).
//! An application with its own consensus rules (a layer-2 indexer, for example) supplies its own.

use crate::errors::XylemError;
use crate::http::{
    build_http_client, read_body_capped, validate_node_urls, BodyError, DEFAULT_MAX_RESPONSE_BYTES,
};
use futures::future::join_all;
use serde::de::{DeserializeOwned, Deserializer};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// `result` member of a JSON-RPC response: absent, or present (including an explicit `null`,
/// which is a legitimate result for `Option` types).
#[derive(Default)]
enum MaybeRaw<'a> {
    #[default]
    Absent,
    Present(&'a RawValue),
}

impl<'de: 'a, 'a> Deserialize<'de> for MaybeRaw<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        <&'a RawValue>::deserialize(d).map(MaybeRaw::Present)
    }
}

#[derive(Deserialize)]
struct Envelope<'a> {
    /// `null` counts as no error.
    #[serde(default, borrow)]
    error: Option<&'a RawValue>,
    #[serde(default, borrow)]
    result: MaybeRaw<'a>,
}

/// How one node failed to give a usable answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// Connection, TLS or read error.
    Transport,
    /// Non-success HTTP status other than 429.
    Http,
    /// HTTP 429: the node is put on a longer cooldown.
    RateLimited,
    /// JSON-RPC `error` member, or no `result`.
    Rpc,
    /// No answer within the all-ready deadline.
    Timeout,
    /// Body over the size cap, or not valid JSON for the expected type. No cooldown.
    Payload,
    /// The caller's `decode` rejected the answer. No cooldown.
    Rejected,
}

#[derive(Debug, Clone)]
pub struct NodeFailure {
    /// Index into [`QuorumClient::nodes`].
    pub node: usize,
    pub url: String,
    pub kind: FailureKind,
    pub message: String,
}

impl fmt::Display for NodeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.url.is_empty() {
            write!(f, "node {} ({:?}): {}", self.node, self.kind, self.message)
        } else {
            write!(f, "{} ({:?}): {}", self.url, self.kind, self.message)
        }
    }
}

impl std::error::Error for NodeFailure {}

/// One decoded answer and the node (index into [`QuorumClient::nodes`]) that gave it.
#[derive(Debug, Clone)]
pub struct Answer<T> {
    pub node: usize,
    pub value: T,
}

/// Everything one [`QuorumClient::collect`] round gathered.
#[derive(Debug)]
pub struct Collected<T> {
    pub answers: Vec<Answer<T>>,
    pub failures: Vec<NodeFailure>,
    /// At least one node returned an oversized or malformed body (as opposed to being down).
    pub saw_payload_failure: bool,
}

/// Why a quorum read produced no result.
#[derive(Debug)]
pub enum QuorumError {
    /// No node produced a usable answer (all unreachable, rate limited or erroring).
    AllNodesFailed(String),
    /// Nodes answered with oversized or malformed payloads and none gave a usable answer.
    Payload(String),
    /// Answers arrived but not enough of them agree. Refuse to act on any of them.
    NotReached(String),
}

impl fmt::Display for QuorumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QuorumError::AllNodesFailed(s) => write!(f, "all nodes failed: {s}"),
            QuorumError::Payload(s) => write!(f, "invalid node payload: {s}"),
            QuorumError::NotReached(s) => write!(f, "quorum not reached: {s}"),
        }
    }
}

impl std::error::Error for QuorumError {}

impl<T> Collected<T> {
    /// The error to report when [`Collected::answers`] is empty.
    pub fn no_answer_error(&self) -> QuorumError {
        let msg = self
            .failures
            .last()
            .map(|f| format!("{}: {}", f.url, f.message))
            .unwrap_or_else(|| "no endpoints configured".to_string());
        if self.saw_payload_failure {
            QuorumError::Payload(msg)
        } else {
            QuorumError::AllNodesFailed(msg)
        }
    }
}

/// How [`QuorumClient::collect`] fans out one round.
#[derive(Debug, Clone, Copy, Default)]
pub struct CollectOptions {
    /// Ask every node that is not in cooldown at once and gather all their answers (each limited
    /// to `all_ready_timeout`), instead of stopping as soon as `done` is satisfied.
    pub all_ready: bool,
    /// Query this many nodes concurrently in the first wave (0 = strictly one after another).
    /// Healthy rounds then finish in one round trip. Ignored when `all_ready` is set.
    pub first_wave: usize,
}

/// Configures a [`QuorumClient`].
#[derive(Debug, Clone)]
pub struct QuorumClientBuilder {
    nodes: Vec<String>,
    quorum: usize,
    timeout: Duration,
    connect_timeout: Duration,
    user_agent: Option<String>,
    max_response_bytes: usize,
    require_https: bool,
    rate_limit_cooldown: Duration,
    error_cooldown: Duration,
    all_ready_timeout: Duration,
}

impl QuorumClientBuilder {
    /// Number of distinct nodes that must agree (default 2). Policies receive it from
    /// [`QuorumClient::quorum`]; the client itself only validates it against the node count.
    pub fn quorum(mut self, quorum: usize) -> Self {
        self.quorum = quorum;
        self
    }
    pub fn timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }
    pub fn connect_timeout(mut self, t: Duration) -> Self {
        self.connect_timeout = t;
        self
    }
    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = Some(ua.into());
        self
    }
    pub fn max_response_bytes(mut self, max: usize) -> Self {
        self.max_response_bytes = max;
        self
    }
    pub fn require_https(mut self, yes: bool) -> Self {
        self.require_https = yes;
        self
    }
    /// Cooldown after HTTP 429 (default 45 s).
    pub fn rate_limit_cooldown(mut self, t: Duration) -> Self {
        self.rate_limit_cooldown = t;
        self
    }
    /// Cooldown after a transport, HTTP or RPC error (default 20 s).
    pub fn error_cooldown(mut self, t: Duration) -> Self {
        self.error_cooldown = t;
        self
    }
    /// Per-node deadline when [`CollectOptions::all_ready`] is set (default 4 s).
    pub fn all_ready_timeout(mut self, t: Duration) -> Self {
        self.all_ready_timeout = t;
        self
    }

    pub fn build(self) -> Result<QuorumClient, XylemError> {
        // Distinct endpoints only: a duplicated URL must not count twice toward quorum.
        let mut nodes: Vec<String> = Vec::new();
        for n in self.nodes {
            let n = n.trim().trim_end_matches('/').to_string();
            if !n.is_empty() && !nodes.iter().any(|o| o.eq_ignore_ascii_case(&n)) {
                nodes.push(n);
            }
        }
        validate_node_urls(&nodes, !self.require_https)?;
        if self.quorum == 0 || self.quorum > nodes.len() {
            return Err(XylemError::ConfigError(format!(
                "quorum {} must be between 1 and the number of distinct nodes ({})",
                self.quorum,
                nodes.len()
            )));
        }
        let http = build_http_client(
            self.timeout,
            Some(self.connect_timeout),
            self.user_agent.as_deref(),
        )?;
        let cooldown_until_ms = (0..nodes.len()).map(|_| AtomicU64::new(0)).collect();
        Ok(QuorumClient {
            nodes,
            quorum: self.quorum,
            http,
            max_response_bytes: self.max_response_bytes,
            rate_limit_cooldown_ms: u64::try_from(self.rate_limit_cooldown.as_millis())
                .unwrap_or(u64::MAX),
            error_cooldown_ms: u64::try_from(self.error_cooldown.as_millis()).unwrap_or(u64::MAX),
            all_ready_timeout: self.all_ready_timeout,
            cursor: AtomicUsize::new(0),
            started_at: Instant::now(),
            cooldown_until_ms,
        })
    }
}

/// JSON-RPC reader over several distinct nodes that never trusts a single one.
pub struct QuorumClient {
    nodes: Vec<String>,
    quorum: usize,
    http: reqwest::Client,
    max_response_bytes: usize,
    rate_limit_cooldown_ms: u64,
    error_cooldown_ms: u64,
    all_ready_timeout: Duration,
    cursor: AtomicUsize,
    started_at: Instant,
    cooldown_until_ms: Vec<AtomicU64>,
}

impl QuorumClient {
    pub fn builder(nodes: Vec<String>) -> QuorumClientBuilder {
        QuorumClientBuilder {
            nodes,
            quorum: 2,
            timeout: Duration::from_secs(15),
            connect_timeout: Duration::from_secs(5),
            user_agent: None,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            require_https: false,
            rate_limit_cooldown: Duration::from_secs(45),
            error_cooldown: Duration::from_secs(20),
            all_ready_timeout: Duration::from_secs(4),
        }
    }

    pub fn quorum(&self) -> usize {
        self.quorum
    }

    /// The distinct, normalized node URLs; [`Answer::node`] indexes into this.
    pub fn nodes(&self) -> &[String] {
        &self.nodes
    }

    /// Make `node` the first one asked in later rounds (typically the one that just agreed).
    pub fn prefer(&self, node: usize) {
        self.cursor.store(node, Ordering::Relaxed);
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    async fn call_endpoint<R: DeserializeOwned>(
        &self,
        url: &str,
        payload: &Value,
    ) -> Result<R, (FailureKind, String)> {
        let mut resp = match self.http.post(url).json(payload).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                let kind = if r.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    FailureKind::RateLimited
                } else {
                    FailureKind::Http
                };
                return Err((kind, format!("HTTP {}", r.status())));
            }
            Err(e) => return Err((FailureKind::Transport, format!("transport error {e}"))),
        };
        let buf = match read_body_capped(&mut resp, self.max_response_bytes).await {
            Ok(b) => b,
            Err(BodyError::TooLarge(max)) => {
                return Err((
                    FailureKind::Payload,
                    format!("response body exceeded {max} byte cap"),
                ))
            }
            Err(BodyError::Read(e)) => {
                return Err((FailureKind::Transport, format!("body read error: {e}")))
            }
        };
        // Decode straight from the body: the envelope only borrows `result`/`error` as raw text, so
        // a large response never becomes a `serde_json::Value` tree (many times its byte size) and
        // `R` may itself hold `Box<RawValue>` fields.
        let env = serde_json::from_slice::<Envelope>(&buf)
            .map_err(|e| (FailureKind::Payload, format!("json decode error: {e}")))?;
        if let Some(err) = env.error {
            return Err((FailureKind::Rpc, format!("rpc error {}", err.get())));
        }
        let MaybeRaw::Present(raw_result) = env.result else {
            return Err((FailureKind::Rpc, "missing result field".to_string()));
        };
        serde_json::from_str::<R>(raw_result.get())
            .map_err(|e| (FailureKind::Payload, format!("json decode error: {e}")))
    }

    #[allow(clippy::too_many_arguments)]
    fn record<R, T, D, S>(
        &self,
        idx: usize,
        res: Result<R, (FailureKind, String)>,
        decode: &D,
        done: &mut S,
        out: &mut Collected<T>,
    ) -> bool
    where
        D: Fn(R) -> Result<T, String>,
        S: FnMut(&[Answer<T>]) -> bool,
    {
        let url = self.nodes[idx].clone();
        let fail = |kind, message: String| NodeFailure {
            node: idx,
            url: url.clone(),
            kind,
            message,
        };
        match res {
            Ok(raw) => match decode(raw) {
                Ok(value) => {
                    self.cooldown_until_ms[idx].store(0, Ordering::Relaxed);
                    out.answers.push(Answer { node: idx, value });
                    return done(&out.answers);
                }
                Err(e) => out.failures.push(fail(FailureKind::Rejected, e)),
            },
            Err((kind, message)) => {
                match kind {
                    FailureKind::Payload => out.saw_payload_failure = true,
                    FailureKind::RateLimited => self.set_cooldown(idx, self.rate_limit_cooldown_ms),
                    _ => self.set_cooldown(idx, self.error_cooldown_ms),
                }
                out.failures.push(fail(kind, message));
            }
        }
        false
    }

    fn set_cooldown(&self, idx: usize, ms: u64) {
        let until = self.now_ms().saturating_add(ms);
        self.cooldown_until_ms[idx].store(until, Ordering::Relaxed);
    }

    /// Query distinct nodes (starting at the preferred one, nodes in cooldown last), decode each
    /// answer with `decode`, and stop as soon as `done` says the answers gathered so far are
    /// enough or every node has been tried. With [`CollectOptions::all_ready`], every node that is
    /// not in cooldown is asked at once and all their answers are gathered before `done` is
    /// consulted for the rest.
    pub async fn collect<R, T, D, S>(
        &self,
        method: &str,
        params: Value,
        opts: CollectOptions,
        decode: D,
        mut done: S,
    ) -> Collected<T>
    where
        R: DeserializeOwned,
        D: Fn(R) -> Result<T, String>,
        S: FnMut(&[Answer<T>]) -> bool,
    {
        let payload = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let n = self.nodes.len();
        let mut out = Collected {
            answers: Vec::new(),
            failures: Vec::new(),
            saw_payload_failure: false,
        };
        let start = self.cursor.load(Ordering::Relaxed) % n;
        let now = self.now_ms();
        let (mut ready, cooled): (Vec<usize>, Vec<usize>) = (0..n)
            .map(|o| (start + o) % n)
            .partition(|&i| self.cooldown_until_ms[i].load(Ordering::Relaxed) <= now);
        let ready_now = ready.len();
        ready.extend(cooled);

        let mut start_pos = if opts.all_ready {
            ready_now
        } else if opts.first_wave > 0 {
            opts.first_wave.min(ready_now)
        } else {
            0
        };
        let payload_ref = &payload;
        let wave = join_all(ready[..start_pos].iter().map(|&idx| async move {
            let call = self.call_endpoint::<R>(&self.nodes[idx], payload_ref);
            if !opts.all_ready {
                return call.await;
            }
            // Asking everyone must not make the caller wait out one slow node.
            tokio::time::timeout(self.all_ready_timeout, call)
                .await
                .unwrap_or_else(|_| Err((FailureKind::Timeout, "no answer in time".to_string())))
        }))
        .await;
        let mut wave_done = false;
        for (&idx, r) in ready[..start_pos].iter().zip(wave) {
            wave_done |= self.record(idx, r, &decode, &mut done, &mut out);
        }
        if wave_done {
            start_pos = ready.len();
        }
        for &idx in &ready[start_pos..] {
            let r = self.call_endpoint::<R>(&self.nodes[idx], &payload).await;
            if self.record(idx, r, &decode, &mut done, &mut out) {
                break;
            }
        }
        out
    }

    /// Ask one specific node (an index into [`QuorumClient::nodes`]) and decode its `result`.
    ///
    /// For reads that must stay on one node, such as a history query that has to be at least as
    /// recent as a head block the same node just reported, or confirming a block against the
    /// node that claims it. Uses the same size cap, redirect rule and failure classification as
    /// [`QuorumClient::collect`], and feeds the same cooldown bookkeeping: a failing node is
    /// deprioritized for later rounds, a success clears its cooldown.
    pub async fn call_node<R: DeserializeOwned>(
        &self,
        node: usize,
        method: &str,
        params: Value,
    ) -> Result<R, NodeFailure> {
        let Some(url) = self.nodes.get(node) else {
            return Err(NodeFailure {
                node,
                url: String::new(),
                kind: FailureKind::Rpc,
                message: format!(
                    "no node with index {node} ({} configured)",
                    self.nodes.len()
                ),
            });
        };
        let payload = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        match self.call_endpoint::<R>(url, &payload).await {
            Ok(v) => {
                self.cooldown_until_ms[node].store(0, Ordering::Relaxed);
                Ok(v)
            }
            Err((kind, message)) => {
                match kind {
                    FailureKind::Payload => {}
                    FailureKind::RateLimited => {
                        self.set_cooldown(node, self.rate_limit_cooldown_ms)
                    }
                    _ => self.set_cooldown(node, self.error_cooldown_ms),
                }
                Err(NodeFailure {
                    node,
                    url: url.clone(),
                    kind,
                    message,
                })
            }
        }
    }

    /// The simplest quorum read: `quorum` distinct nodes must return identical values.
    pub async fn call_quorum<T>(&self, method: &str, params: Value) -> Result<T, QuorumError>
    where
        T: DeserializeOwned + PartialEq,
    {
        let q = self.quorum;
        let mut got = self
            .collect(
                method,
                params,
                CollectOptions {
                    all_ready: false,
                    first_wave: if q <= 2 { q } else { 0 },
                },
                Ok::<T, String>,
                |a| policy::identical_group(a, q).is_some(),
            )
            .await;
        if got.answers.is_empty() {
            return Err(got.no_answer_error());
        }
        match policy::identical_group(&got.answers, q) {
            Some(i) => {
                let a = got.answers.swap_remove(i);
                self.prefer(a.node);
                Ok(a.value)
            }
            None => Err(QuorumError::NotReached(format!(
                "{} node(s) answered, no {q} identical answers",
                got.answers.len()
            ))),
        }
    }
}

/// Ready-made agreement rules for [`QuorumClient::collect`]'s `done` predicate and for picking a
/// winner afterwards. Indices refer to positions in the `answers` slice.
pub mod policy {
    use super::Answer;

    /// Position of an answer equal to at least `quorum - 1` others (so `quorum` in total).
    pub fn identical_group<T: PartialEq>(answers: &[Answer<T>], quorum: usize) -> Option<usize> {
        if quorum == 0 {
            return None;
        }
        (0..answers.len()).find(|&i| {
            answers
                .iter()
                .filter(|a| a.value == answers[i].value)
                .count()
                >= quorum
        })
    }

    /// Positions of the highest group of at least `quorum` answers whose `key` values all lie
    /// within `max_spread` of each other, ordered by `key` ascending (so the `quorum`-th from the
    /// end is a value that `quorum` members have reached). Preferring the highest group means a
    /// lagging cluster cannot stall progress, while fewer than `quorum` nodes can never push the
    /// result ahead.
    pub fn highest_cluster_by<T>(
        answers: &[Answer<T>],
        quorum: usize,
        key: impl Fn(&T) -> u64,
        max_spread: u64,
    ) -> Option<Vec<usize>> {
        if quorum == 0 || answers.len() < quorum {
            return None;
        }
        let mut ordered: Vec<(u64, usize)> = answers
            .iter()
            .enumerate()
            .map(|(pos, a)| (key(&a.value), pos))
            .collect();
        ordered.sort_by_key(|(k, _)| *k);
        let mut right = ordered.len();
        while right >= quorum {
            let hi = ordered[right - 1].0;
            let mut left = right - 1;
            while left > 0 && hi.saturating_sub(ordered[left - 1].0) <= max_spread {
                left -= 1;
            }
            if right - left >= quorum {
                return Some(ordered[left..right].iter().map(|(_, p)| *p).collect());
            }
            right -= 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::policy::{highest_cluster_by, identical_group};
    use super::*;
    use std::sync::atomic::AtomicU32;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn ans<T>(vals: Vec<T>) -> Vec<Answer<T>> {
        vals.into_iter()
            .enumerate()
            .map(|(node, value)| Answer { node, value })
            .collect()
    }

    #[test]
    fn identical_group_needs_quorum_equal_answers() {
        assert_eq!(identical_group(&ans(vec![1, 2, 1]), 2), Some(0));
        assert_eq!(identical_group(&ans(vec![1, 2, 3]), 2), None);
        assert_eq!(identical_group(&ans(vec![7]), 1), Some(0));
        assert_eq!(identical_group(&ans(vec![7, 7]), 0), None);
    }

    #[test]
    fn highest_cluster_prefers_highest_and_respects_spread() {
        let k = |v: &u64| *v;
        // two lagging nodes near 100, two leaders near 1000: leaders win
        let a = ans(vec![100u64, 110, 1000, 1010]);
        let c = highest_cluster_by(&a, 2, k, 200).unwrap();
        assert_eq!(c, vec![2, 3]);
        // a lone leader far ahead cannot form a cluster by itself
        let a = ans(vec![100u64, 110, 5000]);
        let c = highest_cluster_by(&a, 2, k, 200).unwrap();
        assert_eq!(c, vec![0, 1]);
        // nobody within spread of anybody
        assert!(highest_cluster_by(&ans(vec![0u64, 1000, 2000]), 2, k, 200).is_none());
        assert!(highest_cluster_by(&ans(vec![5u64]), 2, k, 200).is_none());
        assert!(highest_cluster_by(&ans(vec![5u64, 6]), 0, k, 200).is_none());
    }

    async fn server(status: u16, body: String) -> (String, Arc<AtomicU32>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let hits = Arc::new(AtomicU32::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                h.fetch_add(1, Ordering::SeqCst);
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = s.read(&mut buf).await;
                    let r = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                });
            }
        });
        (url, hits)
    }

    fn ok(v: Value) -> String {
        json!({"jsonrpc":"2.0","id":1,"result":v}).to_string()
    }

    fn client(nodes: Vec<String>, q: usize) -> QuorumClient {
        QuorumClient::builder(nodes)
            .quorum(q)
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap()
    }

    #[test]
    fn builder_validates_quorum_and_dedups_nodes() {
        let n = |s: &str| s.to_string();
        assert!(QuorumClient::builder(vec![n("http://127.0.0.1:1")])
            .quorum(2)
            .build()
            .is_err());
        assert!(QuorumClient::builder(vec![n("http://127.0.0.1:1")])
            .quorum(0)
            .build()
            .is_err());
        // duplicates (case, trailing slash) must not count twice toward quorum
        let dup = vec![n("http://127.0.0.1:1"), n("HTTP://127.0.0.1:1/")];
        assert!(QuorumClient::builder(dup).quorum(2).build().is_err());
        assert!(
            QuorumClient::builder(vec![n("http://example.com"), n("http://example.org")])
                .require_https(true)
                .build()
                .is_err()
        );
    }

    #[tokio::test]
    async fn call_quorum_returns_value_two_nodes_agree_on() {
        let (a, _) = server(200, ok(json!({"lib": 10}))).await;
        let (b, _) = server(200, ok(json!({"lib": 10}))).await;
        let c = client(vec![a, b], 2);
        let v: Value = c.call_quorum("m", json!([])).await.unwrap();
        assert_eq!(v["lib"], 10);
    }

    #[tokio::test]
    async fn call_quorum_refuses_when_nodes_disagree() {
        let (a, _) = server(200, ok(json!("A"))).await;
        let (b, _) = server(200, ok(json!("B"))).await;
        let c = client(vec![a, b], 2);
        let e = c.call_quorum::<Value>("m", json!([])).await.unwrap_err();
        assert!(matches!(e, QuorumError::NotReached(_)), "{e}");
    }

    #[tokio::test]
    async fn one_dishonest_node_cannot_win_but_a_third_node_breaks_the_tie() {
        let (liar, _) = server(200, ok(json!("forged"))).await;
        let (h1, _) = server(200, ok(json!("real"))).await;
        let (h2, _) = server(200, ok(json!("real"))).await;
        let c = client(vec![liar, h1, h2], 2);
        let v: Value = c.call_quorum("m", json!([])).await.unwrap();
        assert_eq!(v, json!("real"));
    }

    #[tokio::test]
    async fn failing_node_goes_on_cooldown_and_is_skipped_next_round() {
        let (bad, bad_hits) = server(500, String::new()).await;
        let (g1, _) = server(200, ok(json!(1))).await;
        let (g2, _) = server(200, ok(json!(1))).await;
        let c = client(vec![bad, g1, g2], 2);
        // round 1: bad is asked first (preferred index 0) and fails, then quorum from the others
        let v: Value = c.call_quorum("m", json!([])).await.unwrap();
        assert_eq!(v, json!(1));
        let after_first = bad_hits.load(Ordering::SeqCst);
        assert_eq!(after_first, 1);
        c.prefer(0);
        let _: Value = c.call_quorum("m", json!([])).await.unwrap();
        assert_eq!(
            bad_hits.load(Ordering::SeqCst),
            1,
            "node in cooldown was asked again"
        );
    }

    #[tokio::test]
    async fn rate_limited_node_is_classified_and_oversized_payload_flagged() {
        let (rl, _) = server(429, String::new()).await;
        let big = ok(json!("x".repeat(4096)));
        let (huge, _) = server(200, big).await;
        let c = QuorumClient::builder(vec![rl, huge])
            .quorum(1)
            .max_response_bytes(512)
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let got = c
            .collect::<Value, Value, _, _>("m", json!([]), CollectOptions::default(), Ok, |a| {
                !a.is_empty()
            })
            .await;
        assert!(got.answers.is_empty());
        assert!(got.saw_payload_failure);
        assert!(got
            .failures
            .iter()
            .any(|f| f.kind == FailureKind::RateLimited));
        assert!(got.failures.iter().any(|f| f.kind == FailureKind::Payload));
        assert!(matches!(got.no_answer_error(), QuorumError::Payload(_)));
    }

    #[tokio::test]
    async fn all_ready_collects_every_answer_and_rejected_decode_is_recorded() {
        let (a, _) = server(200, ok(json!(5))).await;
        let (b, _) = server(200, ok(json!(-1))).await;
        let (d, _) = server(200, ok(json!(5))).await;
        let c = client(vec![a, b, d], 2);
        let got = c
            .collect::<i64, i64, _, _>(
                "m",
                json!([]),
                CollectOptions {
                    all_ready: true,
                    first_wave: 0,
                },
                |v| {
                    if v >= 0 {
                        Ok(v)
                    } else {
                        Err(format!("negative {v}"))
                    }
                },
                |_| false,
            )
            .await;
        assert_eq!(got.answers.len(), 2);
        assert!(got.failures.iter().any(|f| f.kind == FailureKind::Rejected));
        assert!(!got.saw_payload_failure);
    }

    #[tokio::test]
    async fn null_result_is_valid_for_option_and_error_takes_precedence() {
        let (null_node_1, _) = server(200, ok(Value::Null)).await;
        let (null_node_2, _) = server(200, ok(Value::Null)).await;
        let c = client(vec![null_node_1, null_node_2], 2);
        let v: Option<u64> = c.call_quorum("get_block", json!([999_999])).await.unwrap();
        assert_eq!(v, None);

        // An error response with a mismatched result field must classify as Rpc, not Payload.
        let err_with_result = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": "not-a-number",
            "error": {"code": -32603, "message": "internal error"}
        })
        .to_string();
        let (err_node, _) = server(200, err_with_result).await;
        let c = client(vec![err_node], 1);
        let got = c
            .collect::<u64, u64, _, _>("m", json!([]), CollectOptions::default(), Ok, |a| {
                !a.is_empty()
            })
            .await;
        assert!(got.answers.is_empty());
        assert!(!got.saw_payload_failure);
        assert_eq!(got.failures.len(), 1);
        assert_eq!(got.failures[0].kind, FailureKind::Rpc);
    }

    #[tokio::test]
    async fn first_wave_does_not_hit_cooled_nodes_when_ready_nodes_suffice() {
        let (bad, bad_hits) = server(500, String::new()).await;
        let (good, _) = server(200, ok(json!(42))).await;
        let c = client(vec![bad, good], 1);

        // Round 1 puts `bad` into cooldown, then succeeds via `good`.
        let got = c
            .collect::<u64, u64, _, _>("m", json!([]), CollectOptions::default(), Ok, |a| {
                !a.is_empty()
            })
            .await;
        assert_eq!(got.answers.len(), 1);
        assert_eq!(bad_hits.load(Ordering::SeqCst), 1);

        // Round 2 asks for first_wave = 2, but only 1 node is ready; `bad` must stay untouched.
        c.prefer(0);
        let got = c
            .collect::<u64, u64, _, _>(
                "m",
                json!([]),
                CollectOptions {
                    all_ready: false,
                    first_wave: 2,
                },
                Ok,
                |a| !a.is_empty(),
            )
            .await;
        assert_eq!(got.answers.len(), 1);
        assert_eq!(got.answers[0].value, 42);
        assert_eq!(
            bad_hits.load(Ordering::SeqCst),
            1,
            "cooled node was queried during first_wave"
        );
    }

    /// Types that need the raw response text (like `Box<RawValue>`) must decode through `collect`,
    /// and the body must not be turned into a `serde_json::Value` tree first.
    #[tokio::test]
    async fn collect_decodes_raw_value_fields_directly_from_the_body() {
        use serde::Deserialize;
        use serde_json::value::RawValue;
        #[derive(Deserialize)]
        struct WithRaw {
            ops: Vec<Box<RawValue>>,
        }
        // Literal text on purpose: `json!` would re-order keys and hide whether the raw text survived.
        let body =
            r#"{"jsonrpc":"2.0","id":1,"result":{"ops":[{"type":"x","n":1}, 2]}}"#.to_string();
        let (a, _) = server(200, body).await;
        let c = client(vec![a], 1);
        let got = c
            .collect::<WithRaw, Vec<String>, _, _>(
                "m",
                json!([]),
                CollectOptions::default(),
                |w| Ok(w.ops.iter().map(|r| r.get().to_string()).collect()),
                |a| !a.is_empty(),
            )
            .await;
        assert!(got.failures.is_empty(), "{:?}", got.failures);
        assert_eq!(got.answers[0].value, vec![r#"{"type":"x","n":1}"#, "2"]);
    }

    #[tokio::test]
    async fn call_node_asks_only_that_node_and_decodes_its_result() {
        let (a, hits_a) = server(200, ok(json!("from-a"))).await;
        let (b, hits_b) = server(200, ok(json!("from-b"))).await;
        let c = client(vec![a, b], 2);
        let v: String = c.call_node(1, "m", json!([])).await.unwrap();
        assert_eq!(v, "from-b");
        assert_eq!(hits_a.load(Ordering::SeqCst), 0);
        assert_eq!(hits_b.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn call_node_classifies_failures_and_feeds_the_cooldown() {
        let (bad, bad_hits) = server(500, String::new()).await;
        let (good, _) = server(200, ok(json!(1))).await;
        let c = client(vec![bad, good], 1);
        let e = c.call_node::<Value>(0, "m", json!([])).await.unwrap_err();
        assert_eq!((e.node, e.kind), (0, FailureKind::Http));
        assert_eq!(bad_hits.load(Ordering::SeqCst), 1);
        // The failed node is now behind the healthy one, so a satisfied round never reaches it.
        c.prefer(0);
        let got = c
            .collect::<Value, Value, _, _>("m", json!([]), CollectOptions::default(), Ok, |a| {
                !a.is_empty()
            })
            .await;
        assert_eq!(got.answers[0].node, 1);
        assert_eq!(
            bad_hits.load(Ordering::SeqCst),
            1,
            "cooled node was asked again"
        );
    }

    #[tokio::test]
    async fn call_node_oversized_body_is_payload_without_cooldown_and_bad_index_errors() {
        let big = ok(json!("x".repeat(4096)));
        let (huge, hits) = server(200, big).await;
        let c = QuorumClient::builder(vec![huge])
            .quorum(1)
            .max_response_bytes(512)
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let e = c.call_node::<Value>(0, "m", json!([])).await.unwrap_err();
        assert_eq!(e.kind, FailureKind::Payload);
        // no cooldown: asked again straight away
        let _ = c.call_node::<Value>(0, "m", json!([])).await;
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let e = c.call_node::<Value>(7, "m", json!([])).await.unwrap_err();
        assert!(e.message.contains("no node with index 7"), "{}", e.message);
        let boxed: Box<dyn std::error::Error> = Box::new(e);
        assert!(boxed.to_string().contains("no node with index 7"));
    }
}

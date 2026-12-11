use crate::chain::contracts::{build_public_provider, IPrivacyPool};
use crate::config::{MAINNET_POOLS, PoolConfig};
use crate::crypto::keys::MasterKeys;
use crate::crypto::lean_imt::LeanImt;
use crate::db::{
    CachedDeposit, CachedLeaf, CachedRagequit, CachedWithdrawal, ChainCacheDb,
};
use crate::vault::UnlockedVault;
use alloy::primitives::{Address, B256};
use alloy::providers::Provider;
use alloy::rpc::types::{Filter, Log};
use alloy::sol_types::SolEvent;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;

#[derive(Debug, Clone)]
pub struct SyncProgress {
    pub pool_name: String,
    pub from_block: u64,
    pub current_block: u64,
    pub target_block: u64,
    pub stage: String,
    pub events_found: usize,
}

#[derive(Debug, Clone)]
pub struct RecoverySummary {
    pub pools_scanned: usize,
    pub accounts_found: usize,
    pub spendable_notes: usize,
    pub latest_block: u64,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcLogErrorClass {
    RateLimited,
    AuthOrForbidden,
    RangeTooLarge,
    TransientNetwork,
    Other,
}

/// Coordinates request pacing, concurrency, and cooldown windows across sibling tasks
/// so rate-limited RPCs back off cleanly instead of piling up 429s.
pub struct AdaptivePacer {
    concurrency: AtomicUsize,
    delay_ms: AtomicU64,
    saw_rate_limit: AtomicBool,
    clean_streak: AtomicU64,
    cooldown_until: Mutex<Instant>,
    next_slot: Mutex<Instant>,
}

impl Default for AdaptivePacer {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptivePacer {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            concurrency: AtomicUsize::new(3),
            delay_ms: AtomicU64::new(0),
            saw_rate_limit: AtomicBool::new(false),
            clean_streak: AtomicU64::new(0),
            cooldown_until: Mutex::new(now),
            next_slot: Mutex::new(now),
        }
    }

    pub fn current_concurrency(&self) -> usize {
        self.concurrency.load(Ordering::Relaxed).max(1)
    }

    pub fn current_delay_ms(&self) -> u64 {
        self.delay_ms.load(Ordering::Relaxed)
    }

    pub async fn wait_slot(&self) {
        loop {
            let until = *self.cooldown_until.lock().await;
            let now = Instant::now();
            if until > now {
                tokio::time::sleep_until(until).await;
                continue;
            }
            break;
        }

        let scheduled = {
            let mut slot = self.next_slot.lock().await;
            let delay = std::time::Duration::from_millis(self.delay_ms.load(Ordering::Relaxed));
            let now = Instant::now();
            let scheduled = (*slot).max(now);
            *slot = scheduled + delay;
            scheduled
        };

        let now = Instant::now();
        if scheduled > now {
            tokio::time::sleep_until(scheduled).await;
        }
    }

    pub fn record_rate_limit_state(&self) -> u64 {
        self.saw_rate_limit.store(true, Ordering::Relaxed);
        self.concurrency.store(1, Ordering::Relaxed);
        self.clean_streak.store(0, Ordering::Relaxed);
        let mut prev = self.delay_ms.load(Ordering::Relaxed);
        loop {
            let next = prev.max(150).saturating_mul(2).min(2_500);
            match self.delay_ms.compare_exchange_weak(
                prev,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }

    pub async fn on_rate_limit(&self, backoff_ms: u64) -> u64 {
        let next_delay = self.record_rate_limit_state();
        let target = Instant::now() + std::time::Duration::from_millis(backoff_ms);
        let mut cd = self.cooldown_until.lock().await;
        if target > *cd {
            *cd = target;
        }
        next_delay
    }

    pub fn on_success(&self) {
        let streak = self.clean_streak.fetch_add(1, Ordering::Relaxed) + 1;
        if streak >= 12 {
            self.clean_streak.store(0, Ordering::Relaxed);
            let floor = if self.saw_rate_limit.load(Ordering::Relaxed) {
                50
            } else {
                0
            };
            let mut prev = self.delay_ms.load(Ordering::Relaxed);
            while prev > floor {
                let next = ((prev * 3) / 4).max(floor);
                match self.delay_ms.compare_exchange_weak(
                    prev,
                    next,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => prev = actual,
                }
            }
        }
    }
}

/// Classifies an RPC `eth_getLogs` error string so rate limits and auth rejections
/// never trigger adaptive range splitting.
pub fn classify_rpc_error(err_msg: &str) -> RpcLogErrorClass {
    let msg = err_msg.to_ascii_lowercase();

    // 1. Rate limits FIRST (never split on "over rate limit"!)
    if msg.contains("429")
        || msg.contains("rate limit")
        || msg.contains("too many requests")
        || msg.contains("throttl")
        || msg.contains("compute units")
    {
        return RpcLogErrorClass::RateLimited;
    }

    // 2. Auth / Forbidden / Archive paywall SECOND (fail fast)
    if msg.contains("401")
        || msg.contains("403")
        || msg.contains("personal token")
        || msg.contains("unauthorized")
        || msg.contains("forbidden")
        || msg.contains("api key")
    {
        return RpcLogErrorClass::AuthOrForbidden;
    }

    // 3. Block range / log count / payload size too large THIRD (never match bare "limit")
    if msg.contains("exceeds limit")
        || msg.contains("block range")
        || msg.contains("ranges over")
        || (msg.contains("range ") && msg.contains("exceed"))
        || msg.contains("more than")
        || msg.contains("too many results")
        || msg.contains("log response size")
        || msg.contains("exceeds max")
        || msg.contains("max range")
        || msg.contains("max block")
        || msg.contains("413")
        || msg.contains("payload too large")
        || msg.contains("query returned")
        || msg.contains("10000")
        || msg.contains("50000")
    {
        return RpcLogErrorClass::RangeTooLarge;
    }

    // 4. Transient network / gateway / HTTP/2 / DNS errors FOURTH
    if msg.contains("error sending request")
        || msg.contains("connection closed")
        || msg.contains("incomplete message")
        || msg.contains("unexpected eof")
        || msg.contains("eof")
        || msg.contains("hyper")
        || msg.contains("channel closed")
        || msg.contains("body error")
        || msg.contains("h2")
        || msg.contains("dns")
        || msg.contains("connect")
        || msg.contains("timed out")
        || msg.contains("timeout")
        || msg.contains("connection reset")
        || msg.contains("broken pipe")
        || msg.contains("502")
        || msg.contains("503")
        || msg.contains("504")
    {
        return RpcLogErrorClass::TransientNetwork;
    }

    RpcLogErrorClass::Other
}

/// Extracts an explicit block-range limit hint from common RPC error strings
/// such as `"range 49999 exceeds limit of 10000"` or `"ranges over 100 blocks..."`.
pub fn extract_suggested_range_limit(err_msg: &str) -> Option<u64> {
    let msg = err_msg.to_ascii_lowercase();
    for marker in ["exceeds limit of ", "ranges over "] {
        if let Some(idx) = msg.find(marker) {
            let rest = &msg[idx + marker.len()..];
            let digits: String = rest
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(n) = digits.parse::<u64>() {
                if n > 0 {
                    return Some(n.clamp(100, 500_000));
                }
            }
        }
    }
    None
}

#[derive(Default)]
struct DecodedBatch {
    deposits: Vec<CachedDeposit>,
    withdrawals: Vec<CachedWithdrawal>,
    ragequits: Vec<CachedRagequit>,
    leaves: Vec<CachedLeaf>,
}

fn decode_pool_logs(logs: &[Log]) -> Result<DecodedBatch> {
    let mut batch = DecodedBatch::default();

    for log in logs {
        let Some(topic0) = log.topic0() else {
            continue;
        };
        let tx_hash = log
            .transaction_hash
            .map(|h| format!("{h:#x}"))
            .unwrap_or_default();
        let block_number = log.block_number.unwrap_or(0);
        let log_index = log.log_index.unwrap_or(0);

        if *topic0 == IPrivacyPool::Deposited::SIGNATURE_HASH {
            let decoded = log
                .log_decode::<IPrivacyPool::Deposited>()
                .context("Failed decoding Deposited log")?;
            let ev = decoded.inner.data;
            batch.deposits.push(CachedDeposit {
                tx_hash,
                log_index,
                depositor: format!("{:#x}", ev._depositor),
                commitment: ev._commitment,
                label: ev._label,
                value: ev._value,
                precommitment: ev._precommitmentHash,
                block_number,
            });
        } else if *topic0 == IPrivacyPool::Withdrawn::SIGNATURE_HASH {
            let decoded = log
                .log_decode::<IPrivacyPool::Withdrawn>()
                .context("Failed decoding Withdrawn log")?;
            let ev = decoded.inner.data;
            batch.withdrawals.push(CachedWithdrawal {
                spent_nullifier: ev._spentNullifier,
                new_commitment: ev._newCommitment,
                value: ev._value,
                processooor: format!("{:#x}", ev._processooor),
                block_number,
                tx_hash,
            });
        } else if *topic0 == IPrivacyPool::Ragequit::SIGNATURE_HASH {
            let decoded = log
                .log_decode::<IPrivacyPool::Ragequit>()
                .context("Failed decoding Ragequit log")?;
            let ev = decoded.inner.data;
            batch.ragequits.push(CachedRagequit {
                label: ev._label,
                commitment: ev._commitment,
                value: ev._value,
                ragequitter: format!("{:#x}", ev._ragequitter),
                block_number,
                tx_hash,
            });
        } else if *topic0 == IPrivacyPool::LeafInserted::SIGNATURE_HASH {
            let decoded = log
                .log_decode::<IPrivacyPool::LeafInserted>()
                .context("Failed decoding LeafInserted log")?;
            let ev = decoded.inner.data;
            // State.sol emits LeafInserted(_merkleTree.size, _leaf, _updatedRoot) => 1-based index.
            let raw_idx = ev._index.to::<u64>();
            let zero_based = raw_idx
                .checked_sub(1)
                .ok_or_else(|| anyhow::anyhow!("Invalid 0 LeafInserted._index"))?;
            batch.leaves.push(CachedLeaf {
                leaf_index: zero_based,
                leaf: ev._leaf,
                root: ev._root,
                block_number,
            });
        }
    }

    Ok(batch)
}

#[allow(clippy::too_many_arguments)]
async fn get_logs_with_adaptive_split<P: Provider + Clone>(
    provider: &P,
    addresses: &[Address],
    event_sigs: &[B256],
    from_block: u64,
    to_block: u64,
    depth: u32,
    sem: &Arc<Semaphore>,
    learned_chunk: &Arc<AtomicU64>,
    pacer: &Arc<AdaptivePacer>,
    progress_ctx: Option<(&mpsc::UnboundedSender<SyncProgress>, &str, u64, u64, usize)>,
) -> Result<Vec<Log>> {
    if addresses.is_empty() || from_block > to_block {
        return Ok(Vec::new());
    }

    let filter = Filter::new()
        .address(addresses.to_vec())
        .event_signature(event_sigs.to_vec())
        .from_block(from_block)
        .to_block(to_block);

    let rate_backoffs_ms = [1_500u64, 3_000, 6_000, 10_000, 15_000, 20_000];
    let net_backoffs_ms = [500u64, 1_000, 2_000, 4_000, 6_000];
    let mut rate_attempts = 0usize;
    let mut net_attempts = 0usize;

    loop {
        pacer.wait_slot().await;
        let res = {
            let _permit = sem.acquire().await.expect("semaphore open");
            provider.get_logs(&filter).await
        };

        match res {
            Ok(logs) => {
                pacer.on_success();
                return Ok(logs);
            }
            Err(e) => {
                let raw = format!("{:#}", anyhow::Error::new(e));
                match classify_rpc_error(&raw) {
                    RpcLogErrorClass::RateLimited => {
                        if rate_attempts < rate_backoffs_ms.len() {
                            let delay = rate_backoffs_ms[rate_attempts];
                            rate_attempts += 1;
                            let pacing_ms = pacer.on_rate_limit(delay).await;
                            if let Some((tx, pool_name, scan_from, target, events_so_far)) =
                                progress_ctx
                            {
                                let _ = tx.send(SyncProgress {
                                    pool_name: pool_name.to_string(),
                                    from_block: scan_from,
                                    current_block: from_block,
                                    target_block: target,
                                    stage: format!(
                                        "429 rate-limited — cooling down {:.1}s, pacing {}ms...",
                                        (delay as f64) / 1000.0,
                                        pacing_ms
                                    ),
                                    events_found: events_so_far,
                                });
                            }
                            continue;
                        }
                        bail!(
                            "RPC rate-limited eth_getLogs (HTTP 429 / rate limit). Switch to a log-capable RPC (e.g. Alchemy/Infura/QuickNode/local node) in [2] SETTINGS. Raw: {raw}"
                        );
                    }
                    RpcLogErrorClass::AuthOrForbidden => {
                        bail!(
                            "RPC rejected historical eth_getLogs ({raw}). Switch to a log-capable RPC in [2] SETTINGS."
                        );
                    }
                    RpcLogErrorClass::RangeTooLarge => {
                        if from_block < to_block && depth < 14 {
                            let span = to_block - from_block + 1;
                            let hinted = extract_suggested_range_limit(&raw).filter(|&l| l < span);
                            let shrunk = hinted.unwrap_or_else(|| (span / 2).max(100));
                            learned_chunk.fetch_min(shrunk, Ordering::Relaxed);

                            let mid = match hinted {
                                Some(limit)
                                    if span / limit <= 6
                                        && from_block + limit - 1 < to_block =>
                                {
                                    from_block + limit - 1
                                }
                                _ => from_block + (to_block - from_block) / 2,
                            };
                            // Sequential split so concurrency stays strictly bounded by `sem`.
                            let mut left = Box::pin(get_logs_with_adaptive_split(
                                provider,
                                addresses,
                                event_sigs,
                                from_block,
                                mid,
                                depth + 1,
                                sem,
                                learned_chunk,
                                pacer,
                                progress_ctx,
                            ))
                            .await?;
                            let right = Box::pin(get_logs_with_adaptive_split(
                                provider,
                                addresses,
                                event_sigs,
                                mid + 1,
                                to_block,
                                depth + 1,
                                sem,
                                learned_chunk,
                                pacer,
                                progress_ctx,
                            ))
                            .await?;
                            left.extend(right);
                            return Ok(left);
                        }
                        bail!("eth_getLogs range too large at block {from_block}..={to_block}: {raw}");
                    }
                    RpcLogErrorClass::TransientNetwork => {
                        if net_attempts < net_backoffs_ms.len() {
                            let delay = net_backoffs_ms[net_attempts];
                            net_attempts += 1;
                            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                            continue;
                        }
                        bail!("Network error querying eth_getLogs ({from_block}..={to_block}): {raw}");
                    }
                    RpcLogErrorClass::Other => {
                        bail!("eth_getLogs failed ({from_block}..={to_block}): {raw}");
                    }
                }
            }
        }
    }
}

/// Multi-address adaptive scanner used by both single-pass recovery (all 6 pools)
/// and per-pool delta leaf sync. Flushes every completed window directly into `ChainCacheDb`.
#[allow(clippy::too_many_arguments)]
async fn fetch_multi_pool_range_adaptive<P: Provider + Clone + Send + Sync + 'static>(
    provider: &P,
    pool_starts: &[(&PoolConfig, u64)], // (pool, needed_from_block)
    db: &ChainCacheDb,
    from_block: u64,
    to_block: u64,
    initial_chunk_size: u64,
    event_sigs: &[B256],
    save_synced_cursor: bool,
    save_leaves_cursor: bool,
    label: &str,
    stage: &str,
    cancel: Option<&Arc<AtomicBool>>,
    progress_tx: Option<&mpsc::UnboundedSender<SyncProgress>>,
) -> Result<(usize, bool)> {
    if from_block > to_block || pool_starts.is_empty() {
        return Ok((0, false));
    }

    let pacer = Arc::new(AdaptivePacer::new());
    let learned_chunk = Arc::new(AtomicU64::new(initial_chunk_size.clamp(100, 500_000)));
    let sem = Arc::new(Semaphore::new(3));
    let sigs = event_sigs.to_vec();

    let mut cur = from_block;
    let mut events_found = 0usize;
    let mut cancelled = false;

    while cur <= to_block {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            cancelled = true;
            break;
        }

        let window_count = pacer.current_concurrency();
        let chunk = learned_chunk.load(Ordering::Relaxed).clamp(100, 500_000);
        let mut window_ranges = Vec::with_capacity(window_count);
        let mut w_cur = cur;
        let mut window_end = cur;

        for _ in 0..window_count {
            if w_cur > to_block {
                break;
            }
            let end = w_cur.saturating_add(chunk - 1).min(to_block);
            window_ranges.push((w_cur, end));
            window_end = end;
            if end == u64::MAX {
                break;
            }
            w_cur = end + 1;
        }

        let window_start = cur;
        let mut join_set = JoinSet::new();
        for (start, end) in window_ranges {
            let chunk_addrs: Vec<Address> = pool_starts
                .iter()
                .filter(|(pool, needed_from)| pool.deployment_block <= end && *needed_from <= end)
                .map(|(pool, _)| pool.address)
                .collect();

            if chunk_addrs.is_empty() {
                join_set.spawn(async move { Ok::<(u64, Vec<Log>), anyhow::Error>((end, Vec::new())) });
                continue;
            }

            let p = provider.clone();
            let s = sigs.clone();
            let sem_c = sem.clone();
            let lc = learned_chunk.clone();
            let pacer_c = pacer.clone();
            let ptx = progress_tx.cloned();
            let lbl = label.to_string();
            join_set.spawn(async move {
                let pctx = ptx
                    .as_ref()
                    .map(|tx| (tx, lbl.as_str(), from_block, to_block, events_found));
                let logs = get_logs_with_adaptive_split(
                    &p,
                    &chunk_addrs,
                    &s,
                    start,
                    end,
                    0,
                    &sem_c,
                    &lc,
                    &pacer_c,
                    pctx,
                )
                .await?;
                Ok::<(u64, Vec<Log>), anyhow::Error>((end, logs))
            });
        }

        let mut by_block_order: BTreeMap<u64, Vec<Log>> = BTreeMap::new();
        while let Some(res) = join_set.join_next().await {
            let (end_blk, chunk_logs) = res??;
            by_block_order.insert(end_blk, chunk_logs);
        }

        let mut by_pool: HashMap<Address, Vec<Log>> = HashMap::new();
        for (_blk, logs) in by_block_order {
            events_found += logs.len();
            for log in logs {
                by_pool.entry(log.address()).or_default().push(log);
            }
        }

        // Flush decoded events & advance checkpoint for every pool active in this window
        for (pool, needed_from) in pool_starts {
            if pool.deployment_block > window_end || *needed_from > window_end {
                continue;
            }
            let batch = if let Some(pool_logs) = by_pool.get(&pool.address) {
                decode_pool_logs(pool_logs)?
            } else {
                DecodedBatch::default()
            };
            let synced_arg = if save_synced_cursor {
                Some(window_end)
            } else {
                None
            };
            let leaves_arg = if save_leaves_cursor {
                Some(window_end)
            } else {
                None
            };
            db.upsert_pool_events(
                pool.address,
                &batch.deposits,
                &batch.withdrawals,
                &batch.ragequits,
                &batch.leaves,
                synced_arg,
                leaves_arg,
            )?;
        }

        if let Some(tx) = progress_tx {
            let active_names: Vec<&str> = pool_starts
                .iter()
                .filter(|(p, nf)| p.deployment_block <= window_end && *nf <= window_start.max(window_end))
                .map(|(p, _)| p.name)
                .collect();
            let active_lbl = if active_names.len() == pool_starts.len() || active_names.len() > 2 {
                format!("{label} ({} pools)", active_names.len().max(1))
            } else if active_names.is_empty() {
                label.to_string()
            } else {
                active_names.join("+")
            };
            let _ = tx.send(SyncProgress {
                pool_name: active_lbl,
                from_block,
                current_block: window_end,
                target_block: to_block,
                stage: stage.to_string(),
                events_found,
            });
        }

        if window_end == u64::MAX {
            break;
        }
        cur = window_end + 1;
    }

    Ok((events_found, cancelled))
}

/// Syncs all 6 mainnet pools in a SINGLE multi-address pass into `chain_cache.sqlite`
/// and performs 100% local deterministic note recovery. Zero per-note data ever leaves the machine.
pub async fn recover_notes_from_chain(
    rpc_url: &str,
    vault: &mut UnlockedVault,
    db: &ChainCacheDb,
    force_full: bool,
    cancel: Option<Arc<AtomicBool>>,
    progress_tx: Option<mpsc::UnboundedSender<SyncProgress>>,
) -> Result<RecoverySummary> {
    let socks5 = vault.data.settings.socks5_proxy.clone();
    let provider = build_public_provider(rpc_url, socks5.as_deref())?;
    let latest_block = provider
        .get_block_number()
        .await
        .context("Failed querying eth_blockNumber")?;
    let chunk_size = vault.data.settings.log_chunk_size;

    let all_sigs = [
        IPrivacyPool::Deposited::SIGNATURE_HASH,
        IPrivacyPool::Withdrawn::SIGNATURE_HASH,
        IPrivacyPool::Ragequit::SIGNATURE_HASH,
        IPrivacyPool::LeafInserted::SIGNATURE_HASH,
    ];

    let mut pool_starts: Vec<(&PoolConfig, u64)> = Vec::with_capacity(MAINNET_POOLS.len());
    for pool in &MAINNET_POOLS {
        let cursor = if force_full {
            None
        } else {
            db.get_sync_cursor(pool.address)?
        };
        let needed_start = cursor
            .map(|c| c.last_synced_block.saturating_add(1).max(pool.deployment_block))
            .unwrap_or(pool.deployment_block);
        if needed_start <= latest_block {
            pool_starts.push((pool, needed_start));
        }
    }

    let mut cancelled = false;
    if let Some(global_from) = pool_starts.iter().map(|(_, s)| *s).min() {
        if let Some(ref tx) = progress_tx {
            let _ = tx.send(SyncProgress {
                pool_name: format!("ALL {} POOLS", pool_starts.len()),
                from_block: global_from,
                current_block: global_from,
                target_block: latest_block,
                stage: "Fetching logs (multi-pool pass)".to_string(),
                events_found: 0,
            });
        }

        let (_count, was_cancelled) = fetch_multi_pool_range_adaptive(
            &provider,
            &pool_starts,
            db,
            global_from,
            latest_block,
            chunk_size,
            &all_sigs,
            true,
            true,
            "ALL",
            "Syncing events",
            cancel.as_ref(),
            progress_tx.as_ref(),
        )
        .await?;
        cancelled = was_cancelled;
    }

    let keys: MasterKeys = vault.master_keys.clone();
    for pool in &MAINNET_POOLS {
        if let Some(ref tx) = progress_tx {
            let _ = tx.send(SyncProgress {
                pool_name: pool.name.to_string(),
                from_block: pool.deployment_block,
                current_block: latest_block,
                target_block: latest_block,
                stage: "Matching local notes".to_string(),
                events_found: 0,
            });
        }

        let db_clone = db.clone();
        let keys_clone = keys.clone();
        let pool_copy = *pool;
        let (accounts, next_idx) = tokio::task::spawn_blocking(move || {
            db_clone.recover_pool_accounts_local(&pool_copy, &keys_clone)
        })
        .await??;

        vault
            .data
            .merge_recovered_accounts(pool.scope, accounts, next_idx);
    }

    if !cancelled {
        vault.data.last_recovered_at = Some(chrono::Utc::now().timestamp());
    }
    vault.save()?;

    Ok(RecoverySummary {
        pools_scanned: MAINNET_POOLS.len(),
        accounts_found: vault.data.accounts.len(),
        spendable_notes: vault.data.spendable_notes().len(),
        latest_block,
        cancelled,
    })
}

/// Fast delta sync of `LeafInserted` events across all mainnet pools prior to generating a
/// withdrawal Merkle proof so RPC queries never single out one pool.
pub async fn sync_pool_leaves(
    rpc_url: &str,
    target_pool: &PoolConfig,
    db: &ChainCacheDb,
    chunk_size: u64,
    socks5_proxy: Option<&str>,
    progress_tx: Option<&mpsc::UnboundedSender<SyncProgress>>,
) -> Result<LeanImt> {
    let provider = build_public_provider(rpc_url, socks5_proxy)?;

    // Query tree sizes and roots across ALL pools in parallel + current block number.
    let states_fut = async {
        let mut join_set = JoinSet::new();
        for p in &MAINNET_POOLS {
            let prov = provider.clone();
            join_set.spawn(async move {
                let contract = IPrivacyPool::new(p.address, &prov);
                let (size_u256, root) = tokio::try_join!(
                    async {
                        contract
                            .currentTreeSize()
                            .call()
                            .await
                            .with_context(|| format!("Failed reading {}.currentTreeSize()", p.name))
                    },
                    async {
                        contract
                            .currentRoot()
                            .call()
                            .await
                            .with_context(|| format!("Failed reading {}.currentRoot()", p.name))
                    }
                )?;
                Ok::<(Address, u64, alloy::primitives::U256), anyhow::Error>((
                    p.address,
                    size_u256.to::<u64>(),
                    root,
                ))
            });
        }
        let mut out = HashMap::with_capacity(MAINNET_POOLS.len());
        while let Some(res) = join_set.join_next().await {
            let (addr, sz, root) = res??;
            out.insert(addr, (sz, root));
        }
        Ok::<HashMap<Address, (u64, alloy::primitives::U256)>, anyhow::Error>(out)
    };

    let (pool_states, latest_block) = tokio::try_join!(states_fut, async {
        provider
            .get_block_number()
            .await
            .context("Failed reading latest block number")
    })?;

    let (target_size, target_root) = pool_states
        .get(&target_pool.address)
        .copied()
        .ok_or_else(|| anyhow::anyhow!("Missing on-chain state for {}", target_pool.name))?;

    let target_cached = db.leaf_count(target_pool.address)?;
    if target_cached == target_size {
        if target_size == 0 {
            return Ok(LeanImt::new());
        }
        if let Ok(leaves) = db.load_leaves(target_pool.address) {
            let tree = LeanImt::from_leaves(&leaves);
            if tree.root() == Some(target_root) {
                return Ok(tree);
            }
        }
    }

    // Build delta ranges for ALL stale pools so eth_getLogs never fingerprints the target pool alone.
    let mut stale_starts: Vec<(&PoolConfig, u64)> = Vec::new();
    for p in &MAINNET_POOLS {
        let Some(&(on_chain_size, _)) = pool_states.get(&p.address) else {
            continue;
        };
        let cached_count = db.leaf_count(p.address)?;
        if cached_count == on_chain_size && (cached_count > 0 || on_chain_size == 0) {
            continue;
        }
        if cached_count > on_chain_size {
            db.clear_pool_leaves(p.address)?;
        }
        let cursor = db.get_sync_cursor(p.address)?;
        let from_block = cursor
            .and_then(|c| {
                if c.last_leaves_block > 0 && cached_count > 0 && cached_count <= on_chain_size {
                    Some(c.last_leaves_block.saturating_add(1))
                } else {
                    None
                }
            })
            .unwrap_or(p.deployment_block)
            .max(p.deployment_block);
        if from_block <= latest_block {
            stale_starts.push((p, from_block));
        }
    }

    let leaf_sigs = [IPrivacyPool::LeafInserted::SIGNATURE_HASH];
    if let Some(min_from) = stale_starts.iter().map(|(_, s)| *s).min() {
        fetch_multi_pool_range_adaptive(
            &provider,
            &stale_starts,
            db,
            min_from,
            latest_block,
            chunk_size,
            &leaf_sigs,
            false,
            true,
            "ALL",
            "Syncing Merkle leaves",
            None,
            progress_tx,
        )
        .await?;
    }

    if let Ok(leaves) = db.load_leaves(target_pool.address) {
        if leaves.len() as u64 == target_size {
            let tree = LeanImt::from_leaves(&leaves);
            if target_size == 0 || tree.root() == Some(target_root) {
                return Ok(tree);
            }
        }
    }

    // Fallback: rebuild target pool leaf cache cleanly from deployment block if delta missed a gap/reorg.
    db.clear_pool_leaves(target_pool.address)?;
    let single = [(target_pool, target_pool.deployment_block)];
    fetch_multi_pool_range_adaptive(
        &provider,
        &single,
        db,
        target_pool.deployment_block,
        latest_block,
        chunk_size,
        &leaf_sigs,
        false,
        true,
        target_pool.name,
        "Rebuilding Merkle tree",
        None,
        progress_tx,
    )
    .await?;

    let leaves = db.load_leaves(target_pool.address)?;
    let tree = LeanImt::from_leaves(&leaves);
    if target_size > 0 && tree.root() != Some(target_root) {
        bail!(
            "State tree root mismatch for {} after full sync (expected {target_root:#x}, got {:?})",
            target_pool.name,
            tree.root()
        );
    }

    Ok(tree)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_rpc_error() {
        // Flashbots HTTP 429 / "over rate limit" must NEVER trigger RangeTooLarge
        assert_eq!(
            classify_rpc_error(r#"HTTP 429 Too Many Requests: {"code":-32016,"message":"over rate limit"}"#),
            RpcLogErrorClass::RateLimited
        );
        assert_eq!(
            classify_rpc_error(r#"server returned an error response: error code -32016: over rate limit"#),
            RpcLogErrorClass::RateLimited
        );

        // PublicNode 403 archive paywall
        assert_eq!(
            classify_rpc_error("HTTP 403 Forbidden: Archive requests require a personal token"),
            RpcLogErrorClass::AuthOrForbidden
        );

        // dRPC free-plan block range limit
        assert_eq!(
            classify_rpc_error("ranges over 100 blocks are not supported on free plan"),
            RpcLogErrorClass::RangeTooLarge
        );
        assert_eq!(
            extract_suggested_range_limit("ranges over 100 blocks are not supported on free plan"),
            Some(100)
        );

        // mevblocker / generic exceeds-limit phrasing
        assert_eq!(
            classify_rpc_error("server returned an error response: error code -32602: range 49999 exceeds limit of 10000"),
            RpcLogErrorClass::RangeTooLarge
        );
        assert_eq!(
            extract_suggested_range_limit("range 49999 exceeds limit of 10000"),
            Some(10_000)
        );

        // Alchemy 10k results / log response size exceeded
        assert_eq!(
            classify_rpc_error("Log response size exceeded. You can make eth_getLogs requests with up to a 10K block range"),
            RpcLogErrorClass::RangeTooLarge
        );
        assert_eq!(
            classify_rpc_error("query returned more than 10000 results"),
            RpcLogErrorClass::RangeTooLarge
        );

        // Reqwest transport / DNS / timeout transient errors
        assert_eq!(
            classify_rpc_error("error sending request for url (https://rpc.mevblocker.io/)"),
            RpcLogErrorClass::TransientNetwork
        );
        assert_eq!(
            classify_rpc_error("client error (Connect): dns error: failed to lookup address information: nodename nor servname provided"),
            RpcLogErrorClass::TransientNetwork
        );
        assert_eq!(
            classify_rpc_error("operation timed out"),
            RpcLogErrorClass::TransientNetwork
        );
    }

    #[test]
    fn test_adaptive_pacer_backoff_and_decay() {
        let pacer = AdaptivePacer::new();
        assert_eq!(pacer.current_concurrency(), 3);
        assert_eq!(pacer.current_delay_ms(), 0);

        // First 429 drops concurrency to 1 and bumps delay to 300ms
        let d1 = pacer.record_rate_limit_state();
        assert_eq!(pacer.current_concurrency(), 1);
        assert_eq!(d1, 300);

        // Second 429 bumps delay to 600ms
        let d2 = pacer.record_rate_limit_state();
        assert_eq!(d2, 600);

        // 12 consecutive clean calls decay delay to (600 * 3) / 4 = 450ms
        for _ in 0..11 {
            pacer.on_success();
            assert_eq!(pacer.current_delay_ms(), 600);
        }
        pacer.on_success();
        assert_eq!(pacer.current_delay_ms(), 450);

        // Repeated clean streaks decay down to the 50ms floor (since 429 was seen)
        for _ in 0..200 {
            pacer.on_success();
        }
        assert_eq!(pacer.current_delay_ms(), 50);
    }

    #[tokio::test]
    #[ignore]
    async fn test_live_mevblocker_adaptive_sync() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let db_path = std::env::temp_dir().join(format!("pp_tui_live_mev_{nanos}.sqlite"));
        let db = ChainCacheDb::open(&db_path).unwrap();
        let provider = build_public_provider("https://rpc.mevblocker.io", None).unwrap();
        let sigs = [
            IPrivacyPool::Deposited::SIGNATURE_HASH,
            IPrivacyPool::Withdrawn::SIGNATURE_HASH,
            IPrivacyPool::Ragequit::SIGNATURE_HASH,
            IPrivacyPool::LeafInserted::SIGNATURE_HASH,
        ];
        let pool_starts: Vec<(&PoolConfig, u64)> =
            MAINNET_POOLS.iter().map(|p| (p, 24_500_000)).collect();
        // Start intentionally at 50,000 to verify auto-shrinking to mevblocker's 10,000 limit
        // across all 6 pools in a single pass!
        let (count, cancelled) = fetch_multi_pool_range_adaptive(
            &provider,
            &pool_starts,
            &db,
            24_500_000,
            24_519_999,
            50_000,
            &sigs,
            true,
            true,
            "ALL",
            "Live 6-pool smoke",
            None,
            None,
        )
        .await
        .expect("live mevblocker multi-pool sync should succeed");
        println!("Live mevblocker multi-pool adaptive sync fetched {count} logs");
        assert!(!cancelled);
        assert!(count > 50, "expected > 50 multi-pool logs, got {count}");
        let _ = std::fs::remove_file(&db_path);
    }
}

use crate::chain::asp::fetch_and_verify_asp;
use crate::chain::contracts::{build_http_client, build_public_provider, IEntrypoint, IPrivacyPool};
use crate::chain::sync::sync_pool_leaves;
use crate::config::{ENTRYPOINT_ADDRESS, MAINNET_CHAIN_ID, PoolConfig};
use crate::crypto::context::{calculate_context, decode_relay_data};
use crate::crypto::keys::derive_withdrawal_secrets;
use crate::db::ChainCacheDb;
use crate::prover::{SnarkJsProof, SnarkJsProofBundle, WithdrawCircuitInput, WithdrawProver};
use crate::vault::{NoteView, UnlockedVault};
use alloy::primitives::{Address, U256};
use alloy::providers::Provider;
use alloy::rpc::types::TransactionReceipt;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

#[derive(Debug, Clone, Deserialize)]
pub struct RelayerDetailsRaw {
    #[serde(rename = "feeBPS")]
    pub fee_bps: String,
    #[serde(rename = "feeReceiverAddress")]
    pub fee_receiver_address: Address,
    #[serde(rename = "chainId")]
    pub chain_id: u64,
    #[serde(rename = "assetAddress")]
    pub asset_address: Address,
    #[serde(rename = "minWithdrawAmount")]
    pub min_withdraw_amount: Option<String>,
    #[serde(rename = "maxGasPrice")]
    pub max_gas_price: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RelayerDetails {
    pub fee_bps: u64,
    pub fee_receiver_address: Address,
    pub min_withdraw_amount: U256,
    pub max_gas_price: Option<U256>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeCommitment {
    pub expiration: u64,
    pub asset: Address,
    #[serde(rename = "withdrawalData")]
    pub withdrawal_data: String,
    #[serde(rename = "signedRelayerCommitment")]
    pub signed_relayer_commitment: String,
    #[serde(rename = "extraGas")]
    pub extra_gas: bool,
    pub amount: String,
}

#[derive(Debug, Clone, Deserialize)]
struct QuoteResponseRaw {
    #[serde(rename = "baseFeeBPS")]
    base_fee_bps: String,
    #[serde(rename = "feeBPS")]
    fee_bps: String,
    #[serde(rename = "gasPrice")]
    gas_price: String,
    #[serde(rename = "feeCommitment")]
    fee_commitment: Option<FeeCommitment>,
}

#[derive(Debug, Clone)]
pub struct QuoteResponse {
    pub base_fee_bps: u64,
    pub fee_bps: u64,
    pub gas_price: U256,
    pub fee_commitment: FeeCommitment,
    pub fee_recipient: Address,
    pub recipient: Address,
    pub relay_fee_bps: u64,
    pub withdrawal_data_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
struct QuoteRequestBody {
    #[serde(rename = "chainId")]
    chain_id: String,
    amount: String,
    asset: Address,
    recipient: Address,
    #[serde(rename = "extraGas")]
    extra_gas: bool,
}

#[derive(Debug, Clone, Serialize)]
struct WithdrawalPayloadArg {
    processooor: Address,
    data: String,
}

#[derive(Debug, Clone, Serialize)]
struct RelayRequestBody {
    withdrawal: WithdrawalPayloadArg,
    #[serde(rename = "publicSignals")]
    public_signals: Vec<String>,
    proof: SnarkJsProof,
    scope: String,
    #[serde(rename = "chainId")]
    chain_id: u64,
    #[serde(rename = "feeCommitment")]
    fee_commitment: FeeCommitment,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RelayerResponse {
    pub success: bool,
    #[serde(rename = "txHash")]
    pub tx_hash: Option<String>,
    #[serde(rename = "txSwap")]
    pub tx_swap: Option<String>,
    pub timestamp: Option<u64>,
    #[serde(rename = "requestId")]
    pub request_id: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct WithdrawalResult {
    pub tx_hash: String,
    pub tx_swap: Option<String>,
    pub request_id: String,
    pub withdrawn_amount: U256,
    pub change_amount: U256,
    pub prove_ms: u128,
}

fn normalize_base(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

pub async fn fetch_relayer_details(
    relayer_url: &str,
    asset: Address,
    socks5_proxy: Option<&str>,
) -> Result<RelayerDetails> {
    let client = build_http_client(socks5_proxy, 20)?;
    let url = format!(
        "{}/relayer/details?chainId={MAINNET_CHAIN_ID}&assetAddress={asset:?}",
        normalize_base(relayer_url)
    );
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        bail!("Relayer details error ({status}): {text}");
    }
    let raw: RelayerDetailsRaw =
        serde_json::from_str(&text).context("Failed parsing relayer details JSON")?;

    Ok(RelayerDetails {
        fee_bps: raw.fee_bps.parse::<u64>()?,
        fee_receiver_address: raw.fee_receiver_address,
        min_withdraw_amount: raw
            .min_withdraw_amount
            .as_deref()
            .map(|s| U256::from_str_radix(s, 10))
            .transpose()?
            .unwrap_or(U256::ZERO),
        max_gas_price: raw
            .max_gas_price
            .as_deref()
            .map(|s| U256::from_str_radix(s, 10))
            .transpose()?,
    })
}

pub async fn fetch_relayer_quote(
    relayer_url: &str,
    pool: &PoolConfig,
    amount: U256,
    recipient: Address,
    extra_gas: bool,
    max_relay_fee_bps: Option<u64>,
    socks5_proxy: Option<&str>,
) -> Result<QuoteResponse> {
    let client = build_http_client(socks5_proxy, 20)?;
    let url = format!("{}/relayer/quote", normalize_base(relayer_url));
    let body = QuoteRequestBody {
        chain_id: MAINNET_CHAIN_ID.to_string(),
        amount: amount.to_string(),
        asset: pool.asset,
        recipient,
        extra_gas: if pool.is_native { false } else { extra_gas },
    };

    let resp = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .with_context(|| format!("POST {url} failed"))?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        bail!("Relayer quote error ({status}): {text}");
    }
    let raw: QuoteResponseRaw =
        serde_json::from_str(&text).context("Failed parsing relayer quote JSON")?;
    let fc = raw
        .fee_commitment
        .ok_or_else(|| anyhow::anyhow!("Relayer quote omitted feeCommitment"))?;

    let withdrawal_data_bytes = hex::decode(
        fc.withdrawal_data
            .strip_prefix("0x")
            .unwrap_or(&fc.withdrawal_data),
    )
    .context("Invalid hex in feeCommitment.withdrawalData")?;
    let decoded = decode_relay_data(&withdrawal_data_bytes)?;

    if decoded.recipient != recipient {
        bail!(
            "Relayer tampering detected: quote recipient {:?} != requested {:?}",
            decoded.recipient,
            recipient
        );
    }
    let relay_fee_bps = decoded.relayFeeBPS.to::<u64>();
    if let Some(max_bps) = max_relay_fee_bps {
        if relay_fee_bps > max_bps {
            bail!(
                "Relayer fee {relay_fee_bps} BPS exceeds Entrypoint maxRelayFeeBPS ({max_bps})"
            );
        }
    }
    let quoted_amount = U256::from_str_radix(&fc.amount, 10)
        .context("Invalid decimal amount in feeCommitment")?;
    if quoted_amount > amount {
        bail!("Relayer commitment amount {quoted_amount} > withdrawn amount {amount}");
    }
    if fc.asset != pool.asset {
        bail!(
            "Relayer commitment asset {:?} != pool asset {:?}",
            fc.asset,
            pool.asset
        );
    }

    Ok(QuoteResponse {
        base_fee_bps: raw.base_fee_bps.parse()?,
        fee_bps: raw.fee_bps.parse()?,
        gas_price: U256::from_str_radix(&raw.gas_price, 10)?,
        fee_commitment: fc,
        fee_recipient: decoded.feeRecipient,
        recipient: decoded.recipient,
        relay_fee_bps,
        withdrawal_data_bytes,
    })
}

async fn submit_relay_request(
    relayer_url: &str,
    scope: U256,
    bundle: SnarkJsProofBundle,
    fee_commitment: FeeCommitment,
    socks5_proxy: Option<&str>,
) -> Result<RelayerResponse> {
    let client = build_http_client(socks5_proxy, 45)?;
    let url = format!("{}/relayer/request", normalize_base(relayer_url));
    let withdrawal_data = fee_commitment.withdrawal_data.clone();
    let req = RelayRequestBody {
        withdrawal: WithdrawalPayloadArg {
            processooor: ENTRYPOINT_ADDRESS,
            data: withdrawal_data,
        },
        public_signals: bundle.public_signals,
        proof: bundle.proof,
        scope: scope.to_string(),
        chain_id: MAINNET_CHAIN_ID,
        fee_commitment,
    };

    let resp = client
        .post(&url)
        .json(&req)
        .send()
        .await
        .with_context(|| format!("POST {url} failed"))?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        bail!("Relayer request HTTP {status}: {text}");
    }
    let parsed: RelayerResponse =
        serde_json::from_str(&text).context("Failed parsing relayer request response")?;
    if !parsed.success {
        bail!(
            "Relayer rejected request: {}",
            parsed.error.unwrap_or_else(|| "Unknown error".to_string())
        );
    }
    Ok(parsed)
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_withdrawal(
    rpc_url: &str,
    relayer_url: &str,
    vault: &mut UnlockedVault,
    db: &ChainCacheDb,
    pool: &PoolConfig,
    note: &NoteView,
    withdraw_amount: U256,
    recipient: Address,
    extra_gas: bool,
    progress_tx: Option<mpsc::UnboundedSender<String>>,
) -> Result<WithdrawalResult> {
    let emit = |msg: &str| {
        if let Some(ref tx) = progress_tx {
            let _ = tx.send(msg.to_string());
        }
    };

    if !note.is_spendable {
        bail!("Selected note is not spendable");
    }
    if withdraw_amount.is_zero() || withdraw_amount > note.value {
        bail!("Invalid withdrawal amount");
    }
    if recipient == vault.eoa.address {
        bail!("Refusing to withdraw to embedded deposit EOA (links deposit & withdrawal)");
    }

    let socks5 = vault.data.settings.socks5_proxy.clone();
    let gateways = vault.data.settings.ipfs_gateways.clone();
    let chunk_size = vault.data.settings.log_chunk_size;

    emit("Syncing state tree...");
    let state_tree = sync_pool_leaves(rpc_url, pool, db, chunk_size, None).await?;
    let state_leaf_idx = state_tree.index_of(note.commitment).ok_or_else(|| {
        anyhow::anyhow!(
            "Note commitment {} not found in pool state tree",
            note.commitment
        )
    })?;
    let state_proof = state_tree.generate_proof(state_leaf_idx)?;

    emit("Syncing ASP tree...");
    let asp_state =
        fetch_and_verify_asp(rpc_url, db, &gateways, socks5.as_deref()).await?;
    let asp_leaf_idx = asp_state.tree.index_of(note.label).ok_or_else(|| {
        anyhow::anyhow!(
            "Deposit label is not yet approved in the latest ASP tree (Pending ASP)"
        )
    })?;
    let asp_proof = asp_state.tree.generate_proof(asp_leaf_idx)?;

    emit("Fetching relayer quote...");
    let provider = build_public_provider(rpc_url)?;
    let ep = IEntrypoint::new(ENTRYPOINT_ADDRESS, &provider);
    let cfg = ep
        .assetConfig(pool.asset)
        .call()
        .await
        .context("Failed reading Entrypoint.assetConfig")?;
    let max_relay_bps = cfg.maxRelayFeeBPS.to::<u64>();

    let quote = fetch_relayer_quote(
        relayer_url,
        pool,
        withdraw_amount,
        recipient,
        extra_gas,
        Some(max_relay_bps),
        socks5.as_deref(),
    )
    .await?;

    let now_ms = chrono::Utc::now().timestamp_millis() as u64;
    if quote.fee_commitment.expiration <= now_ms.saturating_add(3_000) {
        bail!("Relayer quote expired too quickly; retry quote");
    }

    let context = calculate_context(ENTRYPOINT_ADDRESS, &quote.withdrawal_data_bytes, pool.scope);
    let (new_nullifier, new_secret) =
        derive_withdrawal_secrets(&vault.master_keys, note.label, note.child_index);

    let circuit_input = WithdrawCircuitInput {
        withdrawn_value: withdraw_amount,
        state_root: state_proof.root,
        state_tree_depth: state_tree.depth() as u64,
        asp_root: asp_proof.root,
        asp_tree_depth: asp_state.tree.depth() as u64,
        context,
        label: note.label,
        existing_value: note.value,
        existing_nullifier: note.nullifier,
        existing_secret: note.secret,
        new_nullifier,
        new_secret,
        state_siblings: state_proof.siblings,
        state_index: state_proof.index,
        asp_siblings: asp_proof.siblings,
        asp_index: asp_proof.index,
    };

    emit("Generating proof...");
    let t0 = std::time::Instant::now();
    let bundle = tokio::task::spawn_blocking(move || -> Result<SnarkJsProofBundle> {
        let prover = WithdrawProver::global()?;
        prover.prove(&circuit_input)
    })
    .await??;
    let prove_ms = t0.elapsed().as_millis();

    let new_commitment = bundle.new_commitment_hash()?;
    let change_amount = note.value - withdraw_amount;

    emit(&format!(
        "Proof ready ({prove_ms}ms). Submitting to relayer..."
    ));
    let rel_resp = submit_relay_request(
        relayer_url,
        pool.scope,
        bundle,
        quote.fee_commitment,
        socks5.as_deref(),
    )
    .await?;

    let tx_hash = rel_resp
        .tx_hash
        .clone()
        .ok_or_else(|| anyhow::anyhow!("Relayer returned success without txHash"))?;

    // Best-effort receipt poll so we capture blockNumber and change leaf_index immediately
    emit(&format!("Relayed {tx_hash}. Waiting briefly for receipt..."));
    let mut block_number = 0u64;
    let mut new_leaf_index: Option<u64> = None;

    if let Ok(parsed_hash) = tx_hash.parse::<alloy::primitives::B256>() {
        for _ in 0..15 {
            if let Ok(Some(receipt)) = provider.get_transaction_receipt(parsed_hash).await {
                let (blk, leaf_idx) = extract_withdrawal_receipt_info(&receipt, pool.address, new_commitment);
                block_number = blk;
                new_leaf_index = leaf_idx;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    }

    emit("Updating vault...");
    vault.data.record_withdrawal(
        pool.scope,
        note.label,
        note.commitment,
        change_amount,
        new_nullifier,
        new_secret,
        new_commitment,
        block_number,
        tx_hash.clone(),
        new_leaf_index,
    )?;
    vault.save()?;

    Ok(WithdrawalResult {
        tx_hash,
        tx_swap: rel_resp.tx_swap,
        request_id: rel_resp.request_id.unwrap_or_default(),
        withdrawn_amount: withdraw_amount,
        change_amount,
        prove_ms,
    })
}

fn extract_withdrawal_receipt_info(
    receipt: &TransactionReceipt,
    pool_address: Address,
    new_commitment: U256,
) -> (u64, Option<u64>) {
    let blk = receipt.block_number.unwrap_or(0);
    let mut leaf_idx = None;
    for log in receipt.inner.logs() {
        if log.address() != pool_address {
            continue;
        }
        if let Ok(decoded) = log.log_decode::<IPrivacyPool::LeafInserted>() {
            let ev = decoded.inner.data;
            if ev._leaf == new_commitment {
                leaf_idx = ev._index.to::<u64>().checked_sub(1);
            }
        }
    }
    (blk, leaf_idx)
}

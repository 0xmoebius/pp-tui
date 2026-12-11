use crate::chain::contracts::{
    build_public_provider, build_wallet_provider, IEntrypoint, IEntrypointDepositErc20,
    IEntrypointDepositNative, IPrivacyPool, IERC20,
};
use crate::config::{ENTRYPOINT_ADDRESS, MAINNET_POOLS, PoolConfig};
use crate::crypto::keys::{derive_deposit_secrets, hash_commitment};
use crate::db::ChainCacheDb;
use crate::vault::UnlockedVault;
use alloy::primitives::{Address, U256};
use alloy::providers::Provider;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

#[derive(Debug, Clone)]
pub struct EoaPoolBalance {
    pub pool: &'static PoolConfig,
    pub eoa_balance: U256,
    pub allowance: U256,
    pub minimum_deposit: U256,
    pub vetting_fee_bps: u64,
    pub max_relay_fee_bps: u64,
}

#[derive(Debug, Clone)]
pub struct DepositReceiptInfo {
    pub pool_name: String,
    pub tx_hash: String,
    pub deposit_index: u64,
    pub commitment: U256,
    pub label: U256,
    pub net_value: U256,
    pub leaf_index: Option<u64>,
    pub block_number: u64,
}

pub async fn fetch_eoa_balances_and_configs(
    rpc_url: &str,
    eoa_address: Address,
    socks5_proxy: Option<&str>,
) -> Result<Vec<EoaPoolBalance>> {
    let provider = build_public_provider(rpc_url, socks5_proxy)?;

    let mut join_set = JoinSet::new();
    for (idx, pool) in MAINNET_POOLS.iter().enumerate() {
        let p = provider.clone();
        join_set.spawn(async move {
            let ep_inst = IEntrypoint::new(ENTRYPOINT_ADDRESS, &p);
            let cfg_fut = async {
                ep_inst
                    .assetConfig(pool.asset)
                    .call()
                    .await
                    .with_context(|| format!("Failed reading assetConfig for {}", pool.name))
            };

            let bal_allow_fut = async {
                if pool.is_native {
                    let bal = p
                        .get_balance(eoa_address)
                        .await
                        .context("Failed reading EOA ETH balance")?;
                    Ok::<(U256, U256), anyhow::Error>((bal, U256::MAX))
                } else {
                    let token = IERC20::new(pool.asset, &p);
                    let (bal, allow) = tokio::try_join!(
                        async {
                            token
                                .balanceOf(eoa_address)
                                .call()
                                .await
                                .with_context(|| format!("balanceOf failed for {}", pool.name))
                        },
                        async {
                            token
                                .allowance(eoa_address, ENTRYPOINT_ADDRESS)
                                .call()
                                .await
                                .with_context(|| format!("allowance failed for {}", pool.name))
                        }
                    )?;
                    Ok((bal, allow))
                }
            };

            let (cfg, (eoa_balance, allowance)) = tokio::try_join!(cfg_fut, bal_allow_fut)?;
            Ok::<(usize, EoaPoolBalance), anyhow::Error>((
                idx,
                EoaPoolBalance {
                    pool,
                    eoa_balance,
                    allowance,
                    minimum_deposit: cfg.minimumDepositAmount,
                    vetting_fee_bps: cfg.vettingFeeBPS.to::<u64>(),
                    max_relay_fee_bps: cfg.maxRelayFeeBPS.to::<u64>(),
                },
            ))
        });
    }

    let mut ordered: Vec<(usize, EoaPoolBalance)> = Vec::with_capacity(MAINNET_POOLS.len());
    while let Some(res) = join_set.join_next().await {
        ordered.push(res??);
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    Ok(ordered.into_iter().map(|(_, b)| b).collect())
}

pub async fn fetch_all_pool_max_relay_fees(
    rpc_url: &str,
    socks5_proxy: Option<&str>,
) -> Result<HashMap<Address, u64>> {
    let provider = build_public_provider(rpc_url, socks5_proxy)?;
    let mut join_set = JoinSet::new();
    for pool in &MAINNET_POOLS {
        let p = provider.clone();
        join_set.spawn(async move {
            let ep = IEntrypoint::new(ENTRYPOINT_ADDRESS, &p);
            let cfg = ep
                .assetConfig(pool.asset)
                .call()
                .await
                .with_context(|| format!("Failed reading assetConfig for {}", pool.name))?;
            Ok::<(Address, u64), anyhow::Error>((pool.address, cfg.maxRelayFeeBPS.to::<u64>()))
        });
    }
    let mut fees = HashMap::with_capacity(MAINNET_POOLS.len());
    while let Some(res) = join_set.join_next().await {
        let (addr, bps) = res??;
        fees.insert(addr, bps);
    }
    Ok(fees)
}

pub fn preview_net_deposit(gross_amount: U256, vetting_fee_bps: u64) -> U256 {
    let fee = (gross_amount * U256::from(vetting_fee_bps)) / U256::from(10_000u64);
    gross_amount.saturating_sub(fee)
}

pub async fn execute_deposit(
    rpc_url: &str,
    vault: &mut UnlockedVault,
    db: &ChainCacheDb,
    pool: &PoolConfig,
    gross_amount: U256,
    progress_tx: Option<mpsc::UnboundedSender<String>>,
) -> Result<DepositReceiptInfo> {
    let emit = |msg: &str| {
        if let Some(ref tx) = progress_tx {
            let _ = tx.send(msg.to_string());
        }
    };

    emit("Checking balance & pool config...");
    let signer = vault.eoa.signer()?;
    let eoa_address = signer.address();
    let socks5 = vault.data.settings.socks5_proxy.clone();
    let provider = build_wallet_provider(rpc_url, signer, socks5.as_deref())?;
    let ep_read = IEntrypoint::new(ENTRYPOINT_ADDRESS, &provider);

    let cfg = ep_read
        .assetConfig(pool.asset)
        .call()
        .await
        .context("Failed reading Entrypoint.assetConfig")?;
    if cfg.pool == Address::ZERO {
        bail!("Pool {} is not registered on Entrypoint", pool.name);
    }
    if gross_amount < cfg.minimumDepositAmount {
        bail!(
            "Amount below minimum deposit ({} base units required)",
            cfg.minimumDepositAmount
        );
    }

    let eth_bal = provider
        .get_balance(eoa_address)
        .await
        .context("Failed reading EOA ETH balance")?;

    if pool.is_native {
        if eth_bal <= gross_amount {
            bail!("Insufficient ETH on embedded EOA (need deposit + gas)");
        }
    } else {
        if eth_bal.is_zero() {
            bail!("Embedded EOA has 0 ETH for transaction gas");
        }
        let token_read = IERC20::new(pool.asset, &provider);
        let token_bal = token_read
            .balanceOf(eoa_address)
            .call()
            .await
            .context("Failed checking ERC20 balance")?;
        if token_bal < gross_amount {
            bail!(
                "Insufficient {} balance on embedded EOA",
                pool.symbol
            );
        }
    }

    // Choose next unused deposit_index strictly locally (zero RPC precommitment checks!)
    let mut deposit_index = vault.data.next_deposit_index_for(pool.scope);
    let mut sec = derive_deposit_secrets(&vault.master_keys, pool.scope, deposit_index);
    while vault.data.has_precommitment(sec.precommitment)
        || db.has_cached_precommitment(pool.address, sec.precommitment)?
    {
        deposit_index += 1;
        sec = derive_deposit_secrets(&vault.master_keys, pool.scope, deposit_index);
    }

    if !pool.is_native {
        let token = IERC20::new(pool.asset, &provider);
        let allowance = token
            .allowance(eoa_address, ENTRYPOINT_ADDRESS)
            .call()
            .await
            .context("Failed checking ERC20 allowance")?;

        if allowance < gross_amount {
            // Mainnet USDT reverts on non-zero -> non-zero approve
            if pool.is_usdt && !allowance.is_zero() {
                emit("Resetting existing USDT allowance to 0...");
                let reset_pending = token
                    .approve(ENTRYPOINT_ADDRESS, U256::ZERO)
                    .send()
                    .await
                    .context("Failed sending USDT approve(0)")?;
                let reset_receipt = reset_pending
                    .get_receipt()
                    .await
                    .context("Failed awaiting USDT approve(0) receipt")?;
                if !reset_receipt.status() {
                    bail!("USDT approve(0) transaction reverted");
                }
            }

            emit(&format!("Approving {}...", pool.symbol));
            let approve_pending = token
                .approve(ENTRYPOINT_ADDRESS, gross_amount)
                .send()
                .await
                .context("Failed sending ERC20 approve")?;
            let approve_receipt = approve_pending
                .get_receipt()
                .await
                .context("Failed awaiting ERC20 approve receipt")?;
            if !approve_receipt.status() {
                bail!("ERC20 approve transaction reverted");
            }
        }
    }

    emit("Sending deposit transaction...");
    let pending_tx = if pool.is_native {
        let ep_native = IEntrypointDepositNative::new(ENTRYPOINT_ADDRESS, &provider);
        ep_native
            .deposit(sec.precommitment)
            .value(gross_amount)
            .send()
            .await
            .context("Failed sending Entrypoint.deposit(ETH)")?
    } else {
        let ep_erc20 = IEntrypointDepositErc20::new(ENTRYPOINT_ADDRESS, &provider);
        ep_erc20
            .deposit(pool.asset, gross_amount, sec.precommitment)
            .send()
            .await
            .context("Failed sending Entrypoint.deposit(ERC20)")?
    };

    emit("Waiting for receipt...");
    let receipt = pending_tx
        .get_receipt()
        .await
        .context("Failed awaiting deposit transaction receipt")?;
    if !receipt.status() {
        bail!("Deposit transaction reverted on-chain");
    }

    let tx_hash = format!("{:#x}", receipt.transaction_hash);
    let block_number = receipt.block_number.unwrap_or(0);

    let mut parsed_dep: Option<(U256, U256, U256)> = None;
    let mut parsed_leaf_idx: Option<u64> = None;

    for log in receipt.inner.logs() {
        if log.address() != pool.address {
            continue;
        }
        if let Ok(decoded) = log.log_decode::<IPrivacyPool::Deposited>() {
            let ev = decoded.inner.data;
            if ev._precommitmentHash == sec.precommitment {
                parsed_dep = Some((ev._commitment, ev._label, ev._value));
            }
        }
    }

    let (commitment, label, net_value) = parsed_dep.ok_or_else(|| {
        anyhow::anyhow!("Deposited event matching precommitment missing from receipt {tx_hash}")
    })?;

    // Cross-check locally derived commitment against emitted event
    let expected_comm = hash_commitment(net_value, label, sec.precommitment);
    if expected_comm != commitment {
        bail!("Emitted deposit commitment mismatch against local Poseidon hash");
    }

    for log in receipt.inner.logs() {
        if log.address() != pool.address {
            continue;
        }
        if let Ok(decoded) = log.log_decode::<IPrivacyPool::LeafInserted>() {
            let ev = decoded.inner.data;
            if ev._leaf == commitment {
                parsed_leaf_idx = ev._index.to::<u64>().checked_sub(1);
            }
        }
    }

    emit("Saving note to vault...");
    vault.data.record_deposit(
        pool.name,
        pool.scope,
        deposit_index,
        label,
        commitment,
        net_value,
        sec.nullifier,
        sec.secret,
        block_number,
        tx_hash.clone(),
        parsed_leaf_idx,
    );
    vault.save()?;

    Ok(DepositReceiptInfo {
        pool_name: pool.name.to_string(),
        tx_hash,
        deposit_index,
        commitment,
        label,
        net_value,
        leaf_index: parsed_leaf_idx,
        block_number,
    })
}

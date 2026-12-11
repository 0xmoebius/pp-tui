use crate::chain::contracts::{build_http_client, build_public_provider, IEntrypoint};
use crate::config::{parse_u256, ENTRYPOINT_ADDRESS};
use crate::crypto::lean_imt::LeanImt;
use crate::db::{CachedAsp, ChainCacheDb};
use alloy::primitives::U256;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct AspState {
    pub set_index: u64,
    pub root: U256,
    pub ipfs_cid: String,
    pub timestamp: u64,
    pub tree: LeanImt,
    pub approved_labels: HashSet<U256>,
}

#[derive(Debug, Clone)]
struct OnChainAspEntry {
    set_index: u64,
    root: U256,
    ipfs_cid: String,
    timestamp: u64,
}

async fn query_association_set<P: alloy::providers::Provider>(
    ep: &IEntrypoint::IEntrypointInstance<P>,
    idx: u64,
) -> Option<OnChainAspEntry> {
    let res = ep.associationSets(U256::from(idx)).call().await.ok()?;
    if res.root.is_zero() || res.ipfsCID.is_empty() {
        return None;
    }
    Some(OnChainAspEntry {
        set_index: idx,
        root: res.root,
        ipfs_cid: res.ipfsCID,
        timestamp: res.timestamp.to::<u64>(),
    })
}

async fn find_latest_association_set(
    rpc_url: &str,
    hint_idx: u64,
    socks5_proxy: Option<&str>,
) -> Result<OnChainAspEntry> {
    let provider = build_public_provider(rpc_url, socks5_proxy)?;
    let ep = IEntrypoint::new(ENTRYPOINT_ADDRESS, &provider);

    // Ensure our lower bound is actually a valid entry
    let mut lo = hint_idx;
    let mut best = query_association_set(&ep, lo).await;
    if best.is_none() {
        lo = 0;
        best = query_association_set(&ep, 0).await;
    }
    let mut best_entry = best.ok_or_else(|| anyhow::anyhow!("No ASP sets published on Entrypoint"))?;

    // Exponential probe forward without eth_getLogs
    let mut step = 1u64;
    let mut right: u64;
    loop {
        let probe = lo.saturating_add(step);
        if let Some(entry) = query_association_set(&ep, probe).await {
            lo = probe;
            best_entry = entry;
            step = step.saturating_mul(2);
        } else {
            right = probe;
            break;
        }
    }

    // Binary search [lo, right)
    while lo + 1 < right {
        let mid = lo + (right - lo) / 2;
        if let Some(entry) = query_association_set(&ep, mid).await {
            lo = mid;
            best_entry = entry;
        } else {
            right = mid;
        }
    }

    let on_chain_latest = ep
        .latestRoot()
        .call()
        .await
        .context("Failed calling Entrypoint.latestRoot()")?;
    if best_entry.root != on_chain_latest {
        bail!(
            "ASP latestRoot mismatch (associationSets({}) = {:#x}, latestRoot() = {:#x})",
            best_entry.set_index,
            best_entry.root,
            on_chain_latest
        );
    }

    Ok(best_entry)
}

#[derive(Deserialize)]
struct AspLabelsObj {
    #[serde(default)]
    labels: Option<Vec<String>>,
    #[serde(default)]
    leaves: Option<Vec<serde_json::Value>>,
}

/// Parses ASP IPFS payloads in live mainnet `LeanIMT.export()` format (`Vec<Vec<String>>`,
/// where index 0 is the list of decimal label strings) as well as `{ labels }` / `{ leaves }` fallbacks.
pub fn parse_asp_labels_json(body: &str) -> Result<Vec<U256>> {
    // 1. Live mainnet format: LeanIMT.export() => [["label0", "label1", ...], [...], [root]]
    if let Ok(levels) = serde_json::from_str::<Vec<Vec<String>>>(body) {
        let first = levels
            .first()
            .ok_or_else(|| anyhow::anyhow!("Empty ASP tree levels array"))?;
        let mut labels = Vec::with_capacity(first.len());
        for s in first {
            labels.push(parse_u256(s)?);
        }
        return Ok(labels);
    }

    // 2. Fallback object formats: { "labels": [...] } or { "leaves": [...] }
    if let Ok(obj) = serde_json::from_str::<AspLabelsObj>(body) {
        if let Some(list) = obj.labels {
            let mut out = Vec::with_capacity(list.len());
            for s in list {
                out.push(parse_u256(&s)?);
            }
            return Ok(out);
        }
        if let Some(leaves) = obj.leaves {
            let mut out = Vec::with_capacity(leaves.len());
            for item in leaves {
                match item {
                    serde_json::Value::String(s) => out.push(parse_u256(&s)?),
                    serde_json::Value::Object(map) => {
                        if let Some(serde_json::Value::String(s)) = map.get("label") {
                            out.push(parse_u256(s)?);
                        } else {
                            bail!("Unsupported leaf object in ASP JSON");
                        }
                    }
                    _ => bail!("Unsupported leaf value in ASP JSON"),
                }
            }
            return Ok(out);
        }
    }

    bail!("Unrecognized ASP IPFS JSON schema")
}

async fn download_cid_from_gateways(
    cid: &str,
    gateways: &[String],
    socks5_proxy: Option<&str>,
) -> Result<String> {
    let client = build_http_client(socks5_proxy, 25)?;
    let mut errors = Vec::new();

    for gw in gateways {
        let base = if gw.ends_with('/') {
            gw.to_string()
        } else {
            format!("{gw}/")
        };
        let url = format!("{base}{cid}");
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.text().await {
                Ok(text) if !text.is_empty() => return Ok(text),
                Ok(_) => errors.push(format!("{gw}: empty body")),
                Err(e) => errors.push(format!("{gw}: body read failed: {e}")),
            },
            Ok(resp) => {
                errors.push(format!("{gw}: HTTP {}", resp.status()));
            }
            Err(e) => {
                errors.push(format!("{gw}: {e}"));
            }
        }
    }

    bail!("All IPFS gateways failed for CID {cid}: {}", errors.join("; "))
}

/// Fetches and cryptographically verifies the latest ASP tree from `Entrypoint` + IPFS.
/// Reuses `asp_cache` in SQLite when `root` matches on-chain `latestRoot()`.
pub async fn fetch_and_verify_asp(
    rpc_url: &str,
    db: &ChainCacheDb,
    gateways: &[String],
    socks5_proxy: Option<&str>,
) -> Result<AspState> {
    let cached = db.get_asp_cache()?;
    let hint_idx = cached.as_ref().map(|c| c.set_index).unwrap_or(0);

    let entry = find_latest_association_set(rpc_url, hint_idx, socks5_proxy).await?;

    if let Some(ref c) = cached {
        if c.root == entry.root && !c.labels.is_empty() {
            let labels = c.labels.clone();
            let tree = tokio::task::spawn_blocking(move || LeanImt::from_leaves(&labels)).await?;
            if tree.root() == Some(entry.root) {
                let approved_labels = c.labels.iter().copied().collect();
                return Ok(AspState {
                    set_index: entry.set_index,
                    root: entry.root,
                    ipfs_cid: entry.ipfs_cid,
                    timestamp: entry.timestamp,
                    tree,
                    approved_labels,
                });
            }
        }
    }

    let body = download_cid_from_gateways(&entry.ipfs_cid, gateways, socks5_proxy).await?;
    let expected_root = entry.root;
    let (labels, tree) = tokio::task::spawn_blocking(move || -> Result<(Vec<U256>, LeanImt)> {
        let labels = parse_asp_labels_json(&body)?;
        let tree = LeanImt::from_leaves(&labels);
        if tree.root() != Some(expected_root) {
            bail!(
                "IPFS ASP tree root mismatch: expected {expected_root:#x}, got {:?}",
                tree.root()
            );
        }
        Ok((labels, tree))
    })
    .await??;

    db.set_asp_cache(&CachedAsp {
        set_index: entry.set_index,
        root: entry.root,
        ipfs_cid: entry.ipfs_cid.clone(),
        timestamp: entry.timestamp,
        labels: labels.clone(),
    })?;

    let approved_labels = labels.into_iter().collect();
    Ok(AspState {
        set_index: entry.set_index,
        root: entry.root,
        ipfs_cid: entry.ipfs_cid,
        timestamp: entry.timestamp,
        tree,
        approved_labels,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::poseidon::poseidon2;

    #[test]
    fn test_parse_asp_live_nested_levels_and_verify_root() {
        let l0 = U256::from(101u64);
        let l1 = U256::from(202u64);
        let l2 = U256::from(303u64);
        let expected_tree = LeanImt::from_leaves(&[l0, l1, l2]);
        let expected_root = expected_tree.root().unwrap();
        let p01 = poseidon2(l0, l1);

        let live_json = serde_json::json!([
            [l0.to_string(), l1.to_string(), l2.to_string()],
            [p01.to_string(), l2.to_string()],
            [expected_root.to_string()]
        ])
        .to_string();

        let parsed = parse_asp_labels_json(&live_json).unwrap();
        assert_eq!(parsed, vec![l0, l1, l2]);
        let tree = LeanImt::from_leaves(&parsed);
        assert_eq!(tree.root(), Some(expected_root));
    }

    #[test]
    fn test_parse_asp_fallback_object_formats() {
        let j1 = r#"{"labels":["10","20","30"]}"#;
        assert_eq!(
            parse_asp_labels_json(j1).unwrap(),
            vec![U256::from(10u64), U256::from(20u64), U256::from(30u64)]
        );

        let j2 = r#"{"leaves":[{"label":"0x0a"},{"label":"20"}]}"#;
        assert_eq!(
            parse_asp_labels_json(j2).unwrap(),
            vec![U256::from(10u64), U256::from(20u64)]
        );
    }
}

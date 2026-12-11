use alloy::network::EthereumWallet;
use alloy::providers::{Provider, ProviderBuilder};
use alloy::signers::local::PrivateKeySigner;
use alloy::sol;
use anyhow::{bail, Context, Result};
use reqwest::{Proxy, Url};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

sol! {
    #[sol(rpc)]
    interface IEntrypoint {
        function assetConfig(address _asset)
            external
            view
            returns (
                address pool,
                uint256 minimumDepositAmount,
                uint256 vettingFeeBPS,
                uint256 maxRelayFeeBPS
            );

        function associationSets(uint256 _index)
            external
            view
            returns (uint256 root, string memory ipfsCID, uint256 timestamp);

        function latestRoot() external view returns (uint256 root);

        event RootUpdated(uint256 _root, string _ipfsCID, uint256 _timestamp);
        event Deposited(address indexed _depositor, address indexed _pool, uint256 _commitment, uint256 _amount);
        event WithdrawalRelayed(
            address indexed _relayer,
            address indexed _recipient,
            address indexed _asset,
            uint256 _amount,
            uint256 _feeAmount
        );
    }

    #[sol(rpc)]
    interface IEntrypointDepositNative {
        function deposit(uint256 _precommitment) external payable returns (uint256 _commitment);
    }

    #[sol(rpc)]
    interface IEntrypointDepositErc20 {
        function deposit(address _asset, uint256 _value, uint256 _precommitment) external returns (uint256 _commitment);
    }

    #[sol(rpc)]
    interface IPrivacyPool {
        function ASSET() external view returns (address);
        function SCOPE() external view returns (uint256);
        function currentRoot() external view returns (uint256);
        function currentTreeDepth() external view returns (uint256);
        function currentTreeSize() external view returns (uint256);

        event Deposited(
            address indexed _depositor,
            uint256 _commitment,
            uint256 _label,
            uint256 _value,
            uint256 _precommitmentHash
        );
        event Withdrawn(
            address indexed _processooor,
            uint256 _value,
            uint256 _spentNullifier,
            uint256 _newCommitment
        );
        event Ragequit(
            address indexed _ragequitter,
            uint256 _commitment,
            uint256 _label,
            uint256 _value
        );
        event LeafInserted(uint256 _index, uint256 _leaf, uint256 _root);
    }

    #[sol(rpc)]
    interface IERC20 {
        function balanceOf(address account) external view returns (uint256);
        function allowance(address owner, address spender) external view returns (uint256);
        // Intentionally no return value for USDT compatibility (void approve).
        function approve(address spender, uint256 value) external;
    }
}

type HttpClientCache = OnceLock<Mutex<HashMap<(Option<String>, u64), reqwest::Client>>>;
static HTTP_CLIENT_CACHE: HttpClientCache = OnceLock::new();

pub fn normalize_socks5_proxy(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 9 && trimmed[..9].eq_ignore_ascii_case("socks5://") {
        format!("socks5h://{}", &trimmed[9..])
    } else {
        trimmed.to_string()
    }
}

pub fn validate_proxy_url(raw: &str) -> Result<String> {
    let normalized = normalize_socks5_proxy(raw);
    if normalized.is_empty() {
        bail!("Proxy URL cannot be empty");
    }
    Proxy::all(&normalized).with_context(|| format!("Invalid proxy URL: {normalized}"))?;
    Ok(normalized)
}

pub fn build_http_client(socks5_proxy: Option<&str>, timeout_secs: u64) -> Result<reqwest::Client> {
    let proxy_key = socks5_proxy
        .map(normalize_socks5_proxy)
        .filter(|s| !s.is_empty());

    let cache = HTTP_CLIENT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(existing) = guard.get(&(proxy_key.clone(), timeout_secs)) {
            return Ok(existing.clone());
        }
    }

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .connect_timeout(Duration::from_secs(15))
        .pool_max_idle_per_host(8)
        .pool_idle_timeout(Duration::from_secs(20))
        .tcp_keepalive(Duration::from_secs(30));

    if let Some(ref proxy_url) = proxy_key {
        let proxy =
            Proxy::all(proxy_url).with_context(|| format!("Invalid proxy URL: {proxy_url}"))?;
        builder = builder.proxy(proxy);
    }

    let client = builder.build().context("Failed building HTTP client")?;
    if let Ok(mut guard) = cache.lock() {
        guard.insert((proxy_key, timeout_secs), client.clone());
    }
    Ok(client)
}

pub fn build_public_provider(
    rpc_url: &str,
    socks5_proxy: Option<&str>,
) -> Result<impl Provider + Clone> {
    let url = Url::parse(rpc_url.trim())
        .with_context(|| format!("Invalid RPC URL: {rpc_url}"))?;
    let client = build_http_client(socks5_proxy, 60)?;
    Ok(ProviderBuilder::new().connect_reqwest(client, url))
}

pub fn build_wallet_provider(
    rpc_url: &str,
    signer: PrivateKeySigner,
    socks5_proxy: Option<&str>,
) -> Result<impl Provider + Clone> {
    let url = Url::parse(rpc_url.trim())
        .with_context(|| format!("Invalid RPC URL: {rpc_url}"))?;
    let wallet = EthereumWallet::from(signer);
    let client = build_http_client(socks5_proxy, 45)?;
    Ok(ProviderBuilder::new()
        .wallet(wallet)
        .connect_reqwest(client, url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_socks5_proxy() {
        assert_eq!(
            normalize_socks5_proxy("  socks5://127.0.0.1:9050  "),
            "socks5h://127.0.0.1:9050"
        );
        assert_eq!(
            normalize_socks5_proxy("SOCKS5://localhost:1080"),
            "socks5h://localhost:1080"
        );
        assert_eq!(
            normalize_socks5_proxy("socks5h://127.0.0.1:9050"),
            "socks5h://127.0.0.1:9050"
        );
        assert_eq!(
            normalize_socks5_proxy("http://127.0.0.1:8080"),
            "http://127.0.0.1:8080"
        );
    }
}

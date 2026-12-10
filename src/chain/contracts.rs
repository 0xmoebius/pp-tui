use alloy::network::EthereumWallet;
use alloy::providers::{Provider, ProviderBuilder};
use alloy::signers::local::PrivateKeySigner;
use alloy::sol;
use anyhow::{Context, Result};
use reqwest::{Proxy, Url};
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

pub fn build_http_client(socks5_proxy: Option<&str>, timeout_secs: u64) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .connect_timeout(Duration::from_secs(15))
        .pool_max_idle_per_host(8)
        .pool_idle_timeout(Duration::from_secs(20))
        .tcp_keepalive(Duration::from_secs(30));

    if let Some(proxy_url) = socks5_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        let proxy = Proxy::all(proxy_url)
            .with_context(|| format!("Invalid proxy URL: {proxy_url}"))?;
        builder = builder.proxy(proxy);
    }

    builder.build().context("Failed building HTTP client")
}

pub fn build_public_provider(rpc_url: &str) -> Result<impl Provider + Clone> {
    let url = Url::parse(rpc_url.trim())
        .with_context(|| format!("Invalid RPC URL: {rpc_url}"))?;
    let client = build_http_client(None, 60)?;
    Ok(ProviderBuilder::new().connect_reqwest(client, url))
}

pub fn build_wallet_provider(
    rpc_url: &str,
    signer: PrivateKeySigner,
) -> Result<impl Provider + Clone> {
    let url = Url::parse(rpc_url.trim())
        .with_context(|| format!("Invalid RPC URL: {rpc_url}"))?;
    let wallet = EthereumWallet::from(signer);
    let client = build_http_client(None, 45)?;
    Ok(ProviderBuilder::new()
        .wallet(wallet)
        .connect_reqwest(client, url))
}

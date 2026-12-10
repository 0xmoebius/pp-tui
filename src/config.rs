use alloy::primitives::{address, uint, Address, U256};
use anyhow::{bail, Result};
use std::path::PathBuf;

pub const MAINNET_CHAIN_ID: u64 = 1;

pub const ENTRYPOINT_ADDRESS: Address = address!("6818809EefCe719E480a7526D76bD3e561526b46");
pub const NATIVE_ASSET: Address = address!("EeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE");

pub const SNARK_SCALAR_FIELD: U256 =
    uint!(21888242871839275222246405745257275088548364400416034343698204186575808495617_U256);

pub const DEFAULT_RPC_URL: &str = "https://rpc.mevblocker.io";

pub const DEFAULT_RELAYERS: &[&str] = &["https://fastrelay.xyz", "https://api.clkd.xyz"];

pub const DEFAULT_IPFS_GATEWAYS: &[&str] = &[
    "https://gateway.pinata.cloud/ipfs/",
    "https://ipfs.io/ipfs/",
    "https://dweb.link/ipfs/",
    "https://w3s.link/ipfs/",
];

pub const DEFAULT_LOG_CHUNK_SIZE: u64 = 50_000;

#[derive(Debug, Clone, Copy)]
pub struct PoolConfig {
    pub name: &'static str,
    pub symbol: &'static str,
    pub address: Address,
    pub asset: Address,
    pub decimals: u8,
    pub scope: U256,
    pub deployment_block: u64,
    pub is_native: bool,
    pub is_usdt: bool,
}

pub const MAINNET_POOLS: [PoolConfig; 6] = [
    PoolConfig {
        name: "ETH",
        symbol: "ETH",
        address: address!("F241d57C6DebAe225c0F2e6eA1529373C9A9C9fB"),
        asset: NATIVE_ASSET,
        decimals: 18,
        scope: uint!(0x0adeaec0e1538a417bf70421cc25c90da5269c128097beb58d8cbc22dadfae43_U256),
        deployment_block: 22_167_294,
        is_native: true,
        is_usdt: false,
    },
    PoolConfig {
        name: "USDC",
        symbol: "USDC",
        address: address!("b419c2867aB3CBc78921660cB95150d95A94ce86"),
        asset: address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
        decimals: 6,
        scope: uint!(0x245f9030186ececa3173fa789283c6e5efe1dffc707d05dfa1bc54ec86664b78_U256),
        deployment_block: 22_989_315,
        is_native: false,
        is_usdt: false,
    },
    PoolConfig {
        name: "USDT",
        symbol: "USDT",
        address: address!("e859C0bD25f260BaEE534Fb52e307D3b64D24572"),
        asset: address!("dAC17F958D2ee523a2206206994597C13D831ec7"),
        decimals: 6,
        scope: uint!(0x2135d24d03713c516c50a210065d0a79fe1ec1732e2ccac0aeb188c2ef0530f5_U256),
        deployment_block: 22_989_052,
        is_native: false,
        is_usdt: true,
    },
    PoolConfig {
        name: "wstETH",
        symbol: "wstETH",
        address: address!("1A604E9DFa0EFDC7FFda378AF16Cb81243b61633"),
        asset: address!("7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0"),
        decimals: 18,
        scope: uint!(0x010b86260c0238bf4e44623ed4235bcb9aeb17e518e558dfb6c5499b82942c49_U256),
        deployment_block: 23_045_324,
        is_native: false,
        is_usdt: false,
    },
    PoolConfig {
        name: "fxUSD",
        symbol: "fxUSD",
        address: address!("D14F4B36E1D1D98c218db782c49149876042BC56"),
        asset: address!("085780639CC2cACd35E474e71f4d000e2405d8f6"),
        decimals: 18,
        scope: uint!(0x296419a7b1a003d9ec9136a08e0b84d777467ae69683b9497810a7282981ecd9_U256),
        deployment_block: 24_067_574,
        is_native: false,
        is_usdt: false,
    },
    PoolConfig {
        name: "BOLD",
        symbol: "BOLD",
        address: address!("b4b5Fd38Fd4788071d7287e3cB52948e0d10b23E"),
        asset: address!("6440f144b7e50D6a8439336510312d2F54beB01D"),
        decimals: 18,
        scope: uint!(0x1bd825974a8956b20b5fa2c9d49ab75b3d7275341880956a86a7a837299490ec_U256),
        deployment_block: 24_441_749,
        is_native: false,
        is_usdt: false,
    },
];

pub fn pool_by_scope(scope: U256) -> Option<&'static PoolConfig> {
    MAINNET_POOLS.iter().find(|p| p.scope == scope)
}

pub fn pool_by_name(name: &str) -> Option<&'static PoolConfig> {
    MAINNET_POOLS
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(name))
}

pub fn resolve_data_dir(override_dir: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = override_dir {
        return dir;
    }
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("pp-tui")
}

/// Formats a base-unit `U256` integer into a decimal string with exact integer math.
pub fn format_units(amount: U256, decimals: u8) -> String {
    if decimals == 0 {
        return amount.to_string();
    }
    let divisor = U256::from(10u64).pow(U256::from(decimals));
    let whole = amount / divisor;
    let rem = amount % divisor;
    if rem.is_zero() {
        return format!("{whole}.0");
    }
    let frac_full = format!("{:0>width$}", rem, width = decimals as usize);
    let trimmed = frac_full.trim_end_matches('0');
    format!("{whole}.{trimmed}")
}

/// Formats a base-unit `U256` amount into a compact display string (up to `max_frac` decimal digits).
pub fn format_units_short(amount: U256, decimals: u8, max_frac: usize) -> String {
    if decimals == 0 {
        return amount.to_string();
    }
    let divisor = U256::from(10u64).pow(U256::from(decimals));
    let whole = amount / divisor;
    let rem = amount % divisor;
    if rem.is_zero() {
        return format!("{whole}.00");
    }
    let frac_full = format!("{:0>width$}", rem, width = decimals as usize);
    let cut = frac_full.len().min(max_frac);
    let slice = &frac_full[..cut];
    let trimmed = slice.trim_end_matches('0');
    if trimmed.is_empty() {
        format!("{whole}.00")
    } else if trimmed.len() == 1 {
        format!("{whole}.{trimmed}0")
    } else {
        format!("{whole}.{trimmed}")
    }
}

/// Parses a human decimal string (e.g. "1.25") into exact base units (`U256`).
pub fn parse_units(input: &str, decimals: u8) -> Result<U256> {
    let s = input.trim();
    if s.is_empty() {
        bail!("Empty amount");
    }
    if s.starts_with('-') {
        bail!("Amount cannot be negative");
    }
    let mut parts = s.split('.');
    let whole_str = parts.next().unwrap_or("");
    let frac_str = parts.next();
    if parts.next().is_some() {
        bail!("Invalid decimal format");
    }

    let whole_clean = if whole_str.is_empty() { "0" } else { whole_str };
    if !whole_clean.bytes().all(|b| b.is_ascii_digit()) {
        bail!("Invalid digits in integer part");
    }
    let whole = U256::from_str_radix(whole_clean, 10)?;

    let scale = U256::from(10u64).pow(U256::from(decimals));
    let mut result = whole
        .checked_mul(scale)
        .ok_or_else(|| anyhow::anyhow!("Amount overflow"))?;

    if let Some(frac) = frac_str {
        if !frac.bytes().all(|b| b.is_ascii_digit()) {
            bail!("Invalid digits in fractional part");
        }
        if frac.len() > decimals as usize {
            bail!("Too many decimal places (max {decimals})");
        }
        if !frac.is_empty() {
            let frac_val = U256::from_str_radix(frac, 10)?;
            let pad = (decimals as usize) - frac.len();
            let mult = U256::from(10u64).pow(U256::from(pad));
            let frac_scaled = frac_val
                .checked_mul(mult)
                .ok_or_else(|| anyhow::anyhow!("Amount overflow"))?;
            result = result
                .checked_add(frac_scaled)
                .ok_or_else(|| anyhow::anyhow!("Amount overflow"))?;
        }
    }

    Ok(result)
}

pub fn short_hex(u: U256) -> String {
    let s = format!("{u:#066x}");
    if s.len() > 14 {
        format!("{}..{}", &s[..8], &s[s.len() - 4..])
    } else {
        s
    }
}

pub fn u256_to_hex(u: U256) -> String {
    format!("{u:#066x}")
}

pub fn parse_u256(s: &str) -> Result<U256> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        Ok(U256::from_str_radix(hex, 16)?)
    } else {
        Ok(U256::from_str_radix(trimmed, 10)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_and_parse_units() {
        assert_eq!(parse_units("1.5", 18).unwrap(), uint!(1_500_000_000_000_000_000_U256));
        assert_eq!(parse_units("0.01", 6).unwrap(), U256::from(10_000u64));
        assert_eq!(parse_units(".25", 6).unwrap(), U256::from(250_000u64));
        assert_eq!(parse_units("42", 6).unwrap(), U256::from(42_000_000u64));
        assert!(parse_units("1.1234567", 6).is_err());
        assert!(parse_units("-1", 18).is_err());

        assert_eq!(format_units(uint!(1_500_000_000_000_000_000_U256), 18), "1.5");
        assert_eq!(format_units(U256::from(10_000u64), 6), "0.01");
        assert_eq!(format_units(U256::ZERO, 18), "0.0");
    }
}

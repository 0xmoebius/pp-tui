use crate::crypto::poseidon::{bytes_be_to_fr_mod, fr_to_u256, poseidon1, poseidon2, poseidon3};
use alloy::primitives::{Address, B256, U256};
use alloy::signers::local::PrivateKeySigner;
use anyhow::{Context, Result};
use bip39::{Language, Mnemonic};
use coins_bip32::ecdsa::SigningKey;
use coins_bip32::prelude::XPriv;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PATH_MASTER_NULLIFIER: &str = "m/44'/60'/0'/0/0";
pub const PATH_MASTER_SECRET: &str = "m/44'/60'/1'/0/0";
pub const PATH_EMBEDDED_EOA: &str = "m/44'/60'/2'/0/0";

pub fn zeroize_u256(val: &mut U256) {
    // SAFETY: U256 is 256 bits = 4 * 64 bits with no unused padding bits; zeroing all limbs is valid.
    unsafe { val.as_limbs_mut() }.zeroize();
}

#[derive(Clone)]
pub struct MasterKeys {
    pub master_nullifier: U256,
    pub master_secret: U256,
}

impl Zeroize for MasterKeys {
    fn zeroize(&mut self) {
        zeroize_u256(&mut self.master_nullifier);
        zeroize_u256(&mut self.master_secret);
    }
}

impl Drop for MasterKeys {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl std::fmt::Debug for MasterKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterKeys")
            .field("master_nullifier", &"[REDACTED]")
            .field("master_secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EmbeddedEoa {
    private_key: [u8; 32],
    #[zeroize(skip)]
    pub address: Address,
}

impl std::fmt::Debug for EmbeddedEoa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddedEoa")
            .field("address", &self.address)
            .finish()
    }
}

impl EmbeddedEoa {
    pub fn from_bytes(private_key: [u8; 32]) -> Result<Self> {
        let signer = PrivateKeySigner::from_bytes(&B256::from(private_key))
            .context("invalid secp256k1 private key")?;
        let address = signer.address();
        Ok(Self {
            private_key,
            address,
        })
    }

    pub fn signer(&self) -> Result<PrivateKeySigner> {
        PrivateKeySigner::from_bytes(&B256::from(self.private_key))
            .context("failed to build PrivateKeySigner")
    }

    /// Exports only the isolated m/44'/60'/2'/0/0 private key as a 0x-prefixed hex string.
    pub fn export_hex(&self) -> String {
        format!("0x{}", hex::encode(self.private_key))
    }
}

pub fn validate_mnemonic(phrase: &str) -> Result<Mnemonic> {
    Mnemonic::parse_in_normalized(Language::English, phrase)
        .context("Invalid BIP-39 English mnemonic phrase")
}

pub fn generate_new_mnemonic() -> Result<String> {
    let mut entropy = [0u8; 16]; // 128-bit = 12 words
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut entropy);
    let m = Mnemonic::from_entropy_in(Language::English, &entropy)?;
    entropy.zeroize();
    Ok(m.words().collect::<Vec<_>>().join(" "))
}

/// Derives PPv1 safe master keys (m/44'/60'/0'/0/0 and m/44'/60'/1'/0/0 using full 256-bit mod-order)
/// plus the isolated embedded deposit EOA at m/44'/60'/2'/0/0.
pub fn derive_from_mnemonic(mnemonic: &str) -> Result<(MasterKeys, EmbeddedEoa)> {
    let parsed = validate_mnemonic(mnemonic)?;
    let mut seed = parsed.to_seed("");

    let root = XPriv::root_from_seed(&seed, None)
        .map_err(|e| anyhow::anyhow!("BIP32 root derivation failed: {e}"))?;
    seed.zeroize();

    let x0 = root
        .derive_path(PATH_MASTER_NULLIFIER)
        .map_err(|e| anyhow::anyhow!("BIP32 derive 0' failed: {e}"))?;
    let mut k0_bytes: [u8; 32] = AsRef::<SigningKey>::as_ref(&x0).to_bytes().into();
    let k0_fr = bytes_be_to_fr_mod(&k0_bytes);
    k0_bytes.zeroize();
    let master_nullifier = poseidon1(fr_to_u256(k0_fr));

    let x1 = root
        .derive_path(PATH_MASTER_SECRET)
        .map_err(|e| anyhow::anyhow!("BIP32 derive 1' failed: {e}"))?;
    let mut k1_bytes: [u8; 32] = AsRef::<SigningKey>::as_ref(&x1).to_bytes().into();
    let k1_fr = bytes_be_to_fr_mod(&k1_bytes);
    k1_bytes.zeroize();
    let master_secret = poseidon1(fr_to_u256(k1_fr));

    let x2 = root
        .derive_path(PATH_EMBEDDED_EOA)
        .map_err(|e| anyhow::anyhow!("BIP32 derive 2' failed: {e}"))?;
    let mut k2_bytes: [u8; 32] = AsRef::<SigningKey>::as_ref(&x2).to_bytes().into();
    let eoa_res = EmbeddedEoa::from_bytes(k2_bytes);
    k2_bytes.zeroize();
    let eoa = eoa_res?;

    Ok((
        MasterKeys {
            master_nullifier,
            master_secret,
        },
        eoa,
    ))
}

#[derive(Debug, Clone, Copy)]
pub struct DepositSecrets {
    pub nullifier: U256,
    pub secret: U256,
    pub precommitment: U256,
}

pub fn derive_deposit_secrets(keys: &MasterKeys, scope: U256, index: u64) -> DepositSecrets {
    let idx = U256::from(index);
    let nullifier = poseidon3(keys.master_nullifier, scope, idx);
    let secret = poseidon3(keys.master_secret, scope, idx);
    let precommitment = poseidon2(nullifier, secret);
    DepositSecrets {
        nullifier,
        secret,
        precommitment,
    }
}

pub fn derive_withdrawal_secrets(keys: &MasterKeys, label: U256, index: u64) -> (U256, U256) {
    let idx = U256::from(index);
    let nullifier = poseidon3(keys.master_nullifier, label, idx);
    let secret = poseidon3(keys.master_secret, label, idx);
    (nullifier, secret)
}

#[inline]
pub fn hash_precommitment(nullifier: U256, secret: U256) -> U256 {
    poseidon2(nullifier, secret)
}

#[inline]
pub fn hash_commitment(value: U256, label: U256, precommitment: U256) -> U256 {
    poseidon3(value, label, precommitment)
}

#[inline]
pub fn hash_nullifier(nullifier: U256) -> U256 {
    poseidon1(nullifier)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{MAINNET_POOLS, parse_u256};
    use alloy::primitives::address;

    #[test]
    fn test_sdk_golden_vectors() {
        let mnemonic = "test test test test test test test test test test test junk";
        let (keys, eoa) = derive_from_mnemonic(mnemonic).unwrap();

        assert_eq!(
            eoa.address,
            address!("98e503f35D0a019cB0a251aD243a4cCFCF371F46")
        );
        assert_eq!(
            keys.master_nullifier,
            parse_u256("20068762160393292801596226195912281868434195939362930533775271887246872084568").unwrap()
        );
        assert_eq!(
            keys.master_secret,
            parse_u256("4263194520628581151689140073493505946870598678660509318310629023735624352890").unwrap()
        );

        let eth_scope = MAINNET_POOLS[0].scope;
        let dep0 = derive_deposit_secrets(&keys, eth_scope, 0);
        assert_eq!(
            dep0.nullifier,
            parse_u256("7988182699578785584449858106857125085312563784197675366970222575111099970926").unwrap()
        );
        assert_eq!(
            dep0.secret,
            parse_u256("9099164110213041710444759503260178117284258009909236881719279726074441691491").unwrap()
        );
        assert_eq!(
            dep0.precommitment,
            parse_u256("16378966504671049941423535372197810286707445432972101696401309058942942105384").unwrap()
        );

        let label = U256::from(12_345_678_901_234_567_890u128);
        let value = U256::from(1_000_000_000_000_000_000u128);
        let comm = hash_commitment(value, label, dep0.precommitment);
        assert_eq!(
            comm,
            parse_u256("20754703347873304372922383162765705024179309682689228176228796097420363039507").unwrap()
        );

        let nh = hash_nullifier(dep0.nullifier);
        assert_eq!(
            nh,
            parse_u256("19577906914448617334797197494973401702905915141471089649792672954827157216200").unwrap()
        );

        let (wnull0, wsec0) = derive_withdrawal_secrets(&keys, label, 0);
        assert_eq!(
            wnull0,
            parse_u256("9379197024183985455013058323370007387056891185577819975517395690126997290266").unwrap()
        );
        assert_eq!(
            wsec0,
            parse_u256("5150172498029748240397054613955895194734258687700970745261336666829740355889").unwrap()
        );
    }

    #[test]
    fn test_master_keys_zeroize() {
        let mut keys = MasterKeys {
            master_nullifier: U256::from(123_456_789u64),
            master_secret: U256::from(987_654_321u64),
        };
        keys.zeroize();
        assert_eq!(keys.master_nullifier, U256::ZERO);
        assert_eq!(keys.master_secret, U256::ZERO);
    }
}

use crate::config::{
    parse_u256, u256_to_hex, DEFAULT_IPFS_GATEWAYS, DEFAULT_LOG_CHUNK_SIZE, DEFAULT_RELAYERS,
    DEFAULT_RPC_URL,
};
use crate::crypto::keys::{
    derive_from_mnemonic, hash_nullifier, hash_precommitment, zeroize_u256, EmbeddedEoa, MasterKeys,
};
use alloy::primitives::U256;
use anyhow::{bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};

const VAULT_MAGIC: &[u8; 8] = b"PPVAULT1";
const VAULT_VERSION: u16 = 1;
const HEADER_LEN: usize = 8 + 2 + 4 + 4 + 4 + 32 + 24; // 78 bytes

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_kib: 65_536, // 64 MiB
            t_cost: 3,
            p_cost: 4,
        }
    }
}

mod u256_hex {
    use super::*;

    pub fn serialize<S>(val: &U256, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&u256_to_hex(*val))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<U256, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        parse_u256(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSettings {
    pub rpc_url: String,
    #[serde(default)]
    pub withdraw_rpc_url: Option<String>,
    pub relayers: Vec<String>,
    pub active_relayer_idx: usize,
    pub ipfs_gateways: Vec<String>,
    pub socks5_proxy: Option<String>,
    pub log_chunk_size: u64,
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            rpc_url: DEFAULT_RPC_URL.to_string(),
            withdraw_rpc_url: None,
            relayers: DEFAULT_RELAYERS.iter().map(|s| (*s).to_string()).collect(),
            active_relayer_idx: 0,
            ipfs_gateways: DEFAULT_IPFS_GATEWAYS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            socks5_proxy: None,
            log_chunk_size: DEFAULT_LOG_CHUNK_SIZE,
        }
    }
}

impl VaultSettings {
    pub fn active_relayer(&self) -> Option<&str> {
        self.relayers
            .get(self.active_relayer_idx)
            .or_else(|| self.relayers.first())
            .map(String::as_str)
    }

    pub fn effective_withdraw_rpc(&self) -> &str {
        self.withdraw_rpc_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.rpc_url)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCommitment {
    #[serde(with = "u256_hex")]
    pub commitment: U256,
    #[serde(with = "u256_hex")]
    pub value: U256,
    #[serde(with = "u256_hex")]
    pub nullifier: U256,
    #[serde(with = "u256_hex")]
    pub secret: U256,
    #[serde(with = "u256_hex")]
    pub nullifier_hash: U256,
    #[serde(with = "u256_hex")]
    pub precommitment: U256,
    pub block_number: u64,
    pub tx_hash: String,
    pub leaf_index: Option<u64>,
    pub is_spent: bool,
    pub spent_tx_hash: Option<String>,
}

impl Zeroize for StoredCommitment {
    fn zeroize(&mut self) {
        zeroize_u256(&mut self.nullifier);
        zeroize_u256(&mut self.secret);
        zeroize_u256(&mut self.nullifier_hash);
        zeroize_u256(&mut self.precommitment);
        zeroize_u256(&mut self.commitment);
        zeroize_u256(&mut self.value);
        self.tx_hash.zeroize();
        self.spent_tx_hash.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RagequitRecord {
    #[serde(with = "u256_hex")]
    pub commitment: U256,
    #[serde(with = "u256_hex")]
    pub value: U256,
    pub block_number: u64,
    pub tx_hash: String,
    pub ragequitter: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolAccount {
    pub pool_name: String,
    #[serde(with = "u256_hex")]
    pub scope: U256,
    pub deposit_index: u64,
    #[serde(with = "u256_hex")]
    pub label: U256,
    pub deposit: StoredCommitment,
    pub children: Vec<StoredCommitment>,
    pub ragequit: Option<RagequitRecord>,
    #[serde(default)]
    pub hidden: bool,
}

impl Zeroize for PoolAccount {
    fn zeroize(&mut self) {
        self.pool_name.zeroize();
        zeroize_u256(&mut self.scope);
        zeroize_u256(&mut self.label);
        self.deposit.zeroize();
        for c in &mut self.children {
            c.zeroize();
        }
        self.hidden = false;
    }
}

impl PoolAccount {
    pub fn current_commitment(&self) -> &StoredCommitment {
        self.children.last().unwrap_or(&self.deposit)
    }

    pub fn current_commitment_mut(&mut self) -> &mut StoredCommitment {
        if let Some(last) = self.children.last_mut() {
            last
        } else {
            &mut self.deposit
        }
    }

    pub fn is_spendable(&self) -> bool {
        let cur = self.current_commitment();
        self.ragequit.is_none() && !cur.is_spent && !cur.value.is_zero()
    }
}

#[derive(Debug, Clone)]
pub struct NoteView {
    pub pool_name: String,
    pub scope: U256,
    pub deposit_index: u64,
    pub label: U256,
    pub commitment: U256,
    pub value: U256,
    pub nullifier: U256,
    pub secret: U256,
    pub nullifier_hash: U256,
    pub child_index: u64,
    pub block_number: u64,
    pub tx_hash: String,
    pub leaf_index: Option<u64>,
    pub is_spendable: bool,
    pub is_ragequit: bool,
    pub is_hidden: bool,
    pub change_count: usize,
}

impl Zeroize for NoteView {
    fn zeroize(&mut self) {
        zeroize_u256(&mut self.nullifier);
        zeroize_u256(&mut self.secret);
        zeroize_u256(&mut self.nullifier_hash);
    }
}

impl Drop for NoteView {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultData {
    pub mnemonic: String,
    pub settings: VaultSettings,
    pub accounts: Vec<PoolAccount>,
    pub next_deposit_index: BTreeMap<String, u64>,
    pub last_recovered_at: Option<i64>,
}

impl Zeroize for VaultData {
    fn zeroize(&mut self) {
        self.mnemonic.zeroize();
        for acc in &mut self.accounts {
            acc.zeroize();
        }
        self.accounts.clear();
    }
}

impl Drop for VaultData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl VaultData {
    pub fn new(mnemonic: String, settings: VaultSettings) -> Self {
        Self {
            mnemonic,
            settings,
            accounts: Vec::new(),
            next_deposit_index: BTreeMap::new(),
            last_recovered_at: None,
        }
    }

    pub fn next_deposit_index_for(&self, scope: U256) -> u64 {
        let key = u256_to_hex(scope);
        let stored = self.next_deposit_index.get(&key).copied().unwrap_or(0);
        let max_existing = self
            .accounts
            .iter()
            .filter(|a| a.scope == scope)
            .map(|a| a.deposit_index + 1)
            .max()
            .unwrap_or(0);
        stored.max(max_existing)
    }

    pub fn bump_deposit_index(&mut self, scope: U256, next_idx: u64) {
        let key = u256_to_hex(scope);
        let entry = self.next_deposit_index.entry(key).or_insert(0);
        if next_idx > *entry {
            *entry = next_idx;
        }
    }

    pub fn has_precommitment(&self, precommitment: U256) -> bool {
        self.accounts.iter().any(|a| {
            a.deposit.precommitment == precommitment
                || a.children.iter().any(|c| c.precommitment == precommitment)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_deposit(
        &mut self,
        pool_name: &str,
        scope: U256,
        deposit_index: u64,
        label: U256,
        commitment: U256,
        value: U256,
        nullifier: U256,
        secret: U256,
        block_number: u64,
        tx_hash: String,
        leaf_index: Option<u64>,
    ) {
        let precommitment = hash_precommitment(nullifier, secret);
        let nullifier_hash = hash_nullifier(nullifier);
        let deposit = StoredCommitment {
            commitment,
            value,
            nullifier,
            secret,
            nullifier_hash,
            precommitment,
            block_number,
            tx_hash,
            leaf_index,
            is_spent: value.is_zero(),
            spent_tx_hash: None,
        };
        if let Some(existing) = self
            .accounts
            .iter_mut()
            .find(|a| a.scope == scope && a.label == label)
        {
            existing.deposit = deposit;
        } else {
            self.accounts.push(PoolAccount {
                pool_name: pool_name.to_string(),
                scope,
                deposit_index,
                label,
                deposit,
                children: Vec::new(),
                ragequit: None,
                hidden: false,
            });
        }
        self.bump_deposit_index(scope, deposit_index + 1);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_withdrawal(
        &mut self,
        scope: U256,
        label: U256,
        spent_commitment: U256,
        child_value: U256,
        new_nullifier: U256,
        new_secret: U256,
        new_commitment: U256,
        block_number: u64,
        tx_hash: String,
        leaf_index: Option<u64>,
    ) -> Result<()> {
        let acc = self
            .accounts
            .iter_mut()
            .find(|a| a.scope == scope && a.label == label)
            .ok_or_else(|| anyhow::anyhow!("Account not found for withdrawal label"))?;

        {
            let parent = acc.current_commitment_mut();
            if parent.commitment != spent_commitment {
                bail!("Parent commitment mismatch while recording withdrawal");
            }
            parent.is_spent = true;
            parent.spent_tx_hash = Some(tx_hash.clone());
        }

        let precommitment = hash_precommitment(new_nullifier, new_secret);
        let nullifier_hash = hash_nullifier(new_nullifier);
        acc.children.push(StoredCommitment {
            commitment: new_commitment,
            value: child_value,
            nullifier: new_nullifier,
            secret: new_secret,
            nullifier_hash,
            precommitment,
            block_number,
            tx_hash,
            leaf_index,
            is_spent: child_value.is_zero(),
            spent_tx_hash: None,
        });

        Ok(())
    }

    pub fn toggle_hide_note(&mut self, scope: U256, label: U256) -> Option<bool> {
        let acc = self
            .accounts
            .iter_mut()
            .find(|a| a.scope == scope && a.label == label)?;
        acc.hidden = !acc.hidden;
        Some(acc.hidden)
    }

    pub fn merge_recovered_accounts(
        &mut self,
        scope: U256,
        mut recovered: Vec<PoolAccount>,
        next_idx: u64,
    ) {
        let hidden_labels: HashSet<U256> = self
            .accounts
            .iter()
            .filter(|a| a.scope == scope && a.hidden)
            .map(|a| a.label)
            .collect();
        self.accounts.retain(|a| a.scope != scope);
        for acc in &mut recovered {
            if hidden_labels.contains(&acc.label) {
                acc.hidden = true;
            }
        }
        self.accounts.extend(recovered);
        self.bump_deposit_index(scope, next_idx);
    }

    pub fn notes(&self, include_spent: bool, include_hidden: bool) -> Vec<NoteView> {
        self.accounts
            .iter()
            .filter(|a| (include_spent || a.is_spendable()) && (include_hidden || !a.hidden))
            .map(|a| {
                let cur = a.current_commitment();
                NoteView {
                    pool_name: a.pool_name.clone(),
                    scope: a.scope,
                    deposit_index: a.deposit_index,
                    label: a.label,
                    commitment: cur.commitment,
                    value: cur.value,
                    nullifier: cur.nullifier,
                    secret: cur.secret,
                    nullifier_hash: cur.nullifier_hash,
                    child_index: a.children.len() as u64,
                    block_number: cur.block_number,
                    tx_hash: cur.tx_hash.clone(),
                    leaf_index: cur.leaf_index,
                    is_spendable: a.is_spendable(),
                    is_ragequit: a.ragequit.is_some(),
                    is_hidden: a.hidden,
                    change_count: a.children.len(),
                }
            })
            .collect()
    }

    pub fn spendable_notes(&self) -> Vec<NoteView> {
        self.notes(false, false)
    }

    pub fn hidden_count(&self, include_spent: bool) -> usize {
        self.accounts
            .iter()
            .filter(|a| a.hidden && (include_spent || a.is_spendable()))
            .count()
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UnlockedVault {
    #[zeroize(skip)]
    pub path: PathBuf,
    salt: [u8; 32],
    enc_key: [u8; 32],
    pub data: VaultData,
    pub master_keys: MasterKeys,
    pub eoa: EmbeddedEoa,
    #[zeroize(skip)]
    kdf_params: KdfParams,
}

impl UnlockedVault {
    pub fn create_and_save(
        path: PathBuf,
        password: &str,
        mnemonic: &str,
        settings: VaultSettings,
    ) -> Result<Self> {
        Self::create_and_save_with_kdf(path, password, mnemonic, settings, KdfParams::default())
    }

    pub fn create_and_save_with_kdf(
        path: PathBuf,
        password: &str,
        mnemonic: &str,
        settings: VaultSettings,
        kdf_params: KdfParams,
    ) -> Result<Self> {
        if password.is_empty() {
            bail!("Vault password cannot be empty");
        }
        let normalized_mnemonic = mnemonic
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let (master_keys, eoa) = derive_from_mnemonic(&normalized_mnemonic)?;
        let mut salt = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let enc_key = derive_key_argon2id(password, &salt, kdf_params)?;
        let data = VaultData::new(normalized_mnemonic, settings);

        let vault = Self {
            path,
            salt,
            enc_key,
            data,
            master_keys,
            eoa,
            kdf_params,
        };
        vault.save()?;
        Ok(vault)
    }

    pub fn unlock(path: PathBuf, password: &str) -> Result<Self> {
        let bytes = fs::read(&path)
            .with_context(|| format!("Failed to read vault file {}", path.display()))?;
        let (data, kdf_params, salt, enc_key) = decrypt_vault_bytes(&bytes, password)?;
        let (master_keys, eoa) = derive_from_mnemonic(&data.mnemonic)?;
        Ok(Self {
            path,
            salt,
            enc_key,
            data,
            master_keys,
            eoa,
            kdf_params,
        })
    }

    pub fn verify_password(&self, candidate: &str) -> bool {
        let Ok(mut candidate_key) = derive_key_argon2id(candidate, &self.salt, self.kdf_params)
        else {
            return false;
        };
        let mut diff = 0u8;
        for (&a, &b) in self.enc_key.iter().zip(candidate_key.iter()) {
            diff |= a ^ b;
        }
        candidate_key.zeroize();
        diff == 0
    }

    pub fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let encrypted =
            encrypt_vault_with_key(&self.data, &self.enc_key, &self.salt, self.kdf_params)?;

        let tmp_path = self.path.with_extension("enc.tmp");
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts
                .open(&tmp_path)
                .with_context(|| format!("Failed creating temp vault {}", tmp_path.display()))?;
            f.write_all(&encrypted)?;
            f.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }
}

pub fn vault_exists(path: &Path) -> bool {
    path.is_file()
}

fn derive_key_argon2id(password: &str, salt: &[u8; 32], kdf: KdfParams) -> Result<[u8; 32]> {
    let params = Params::new(kdf.m_kib, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|e| anyhow::anyhow!("Invalid Argon2id params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow::anyhow!("Argon2id derivation failed: {e}"))?;
    Ok(key)
}

fn encrypt_vault_with_key(
    data: &VaultData,
    key: &[u8; 32],
    salt: &[u8; 32],
    kdf: KdfParams,
) -> Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(VAULT_MAGIC);
    header.extend_from_slice(&VAULT_VERSION.to_le_bytes());
    header.extend_from_slice(&kdf.m_kib.to_le_bytes());
    header.extend_from_slice(&kdf.t_cost.to_le_bytes());
    header.extend_from_slice(&kdf.p_cost.to_le_bytes());
    header.extend_from_slice(salt);
    header.extend_from_slice(&nonce_bytes);
    debug_assert_eq!(header.len(), HEADER_LEN);

    let cipher = XChaCha20Poly1305::new(key.into());
    let mut plaintext = serde_json::to_vec(data)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: &header,
            },
        )
        .map_err(|e| anyhow::anyhow!("Vault encryption failed: {e}"))?;
    plaintext.zeroize();

    let mut out = header;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn decrypt_vault_bytes(bytes: &[u8], password: &str) -> Result<(VaultData, KdfParams, [u8; 32], [u8; 32])> {
    if bytes.len() < HEADER_LEN + 16 {
        bail!("Vault file is truncated or corrupted");
    }
    if &bytes[..8] != VAULT_MAGIC {
        bail!("Invalid vault magic header");
    }
    let version = u16::from_le_bytes(bytes[8..10].try_into()?);
    if version != VAULT_VERSION {
        bail!("Unsupported vault version: {version}");
    }
    let m_kib = u32::from_le_bytes(bytes[10..14].try_into()?);
    let t_cost = u32::from_le_bytes(bytes[14..18].try_into()?);
    let p_cost = u32::from_le_bytes(bytes[18..22].try_into()?);
    let salt: [u8; 32] = bytes[22..54].try_into()?;
    let nonce_bytes: [u8; 24] = bytes[54..78].try_into()?;
    let header = &bytes[..HEADER_LEN];
    let ciphertext = &bytes[HEADER_LEN..];

    let kdf = KdfParams {
        m_kib,
        t_cost,
        p_cost,
    };
    let mut key = derive_key_argon2id(password, &salt, kdf)?;
    let cipher = XChaCha20Poly1305::new((&key).into());

    let res = cipher.decrypt(
        XNonce::from_slice(&nonce_bytes),
        Payload {
            msg: ciphertext,
            aad: header,
        },
    );
    let mut plaintext = match res {
        Ok(pt) => pt,
        Err(_) => {
            key.zeroize();
            bail!("Wrong password or corrupted vault");
        }
    };

    let data_res = serde_json::from_slice::<VaultData>(&plaintext).context("Corrupted vault JSON payload");
    plaintext.zeroize();
    let data = match data_res {
        Ok(d) => d,
        Err(e) => {
            key.zeroize();
            return Err(e);
        }
    };
    let out_key = key;
    key.zeroize();
    Ok((data, kdf, salt, out_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MAINNET_POOLS;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_vault_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("pp_tui_test_{tag}_{nanos}.enc"))
    }

    #[test]
    fn test_vault_roundtrip_tamper_and_notes() {
        let path = temp_vault_path("roundtrip");
        let kdf = KdfParams {
            m_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        };
        let mnemonic = "test test test test test test test test test test test junk";
        let mut vault = UnlockedVault::create_and_save_with_kdf(
            path.clone(),
            "hunter2-cypher",
            mnemonic,
            VaultSettings::default(),
            kdf,
        )
        .unwrap();

        let eth = MAINNET_POOLS[0];
        vault.data.record_deposit(
            eth.name,
            eth.scope,
            0,
            U256::from(111u64),
            U256::from(222u64),
            U256::from(1_000_000_000_000_000_000u128),
            U256::from(333u64),
            U256::from(444u64),
            22_200_000,
            "0xdead".to_string(),
            Some(5),
        );
        vault
            .data
            .record_withdrawal(
                eth.scope,
                U256::from(111u64),
                U256::from(222u64),
                U256::from(400_000_000_000_000_000u128),
                U256::from(555u64),
                U256::from(666u64),
                U256::from(777u64),
                22_200_100,
                "0xbeef".to_string(),
                Some(9),
            )
            .unwrap();
        vault.save().unwrap();
        drop(vault);

        // Wrong password fails
        assert!(UnlockedVault::unlock(path.clone(), "wrong-pass").is_err());

        // Correct password unlocks with exact note state
        let mut reopened = UnlockedVault::unlock(path.clone(), "hunter2-cypher").unwrap();
        assert!(reopened.verify_password("hunter2-cypher"));
        assert!(!reopened.verify_password("wrong"));
        assert_eq!(reopened.data.next_deposit_index_for(eth.scope), 1);
        let notes = reopened.data.spendable_notes();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].value, U256::from(400_000_000_000_000_000u128));
        assert_eq!(notes[0].commitment, U256::from(777u64));
        assert_eq!(notes[0].child_index, 1);
        assert!(!notes[0].is_hidden);

        // Hide note, save, reopen -> stays hidden & excluded from default totals
        assert_eq!(
            reopened.data.toggle_hide_note(eth.scope, U256::from(111u64)),
            Some(true)
        );
        reopened.save().unwrap();
        drop(reopened);

        let mut reopened_hidden = UnlockedVault::unlock(path.clone(), "hunter2-cypher").unwrap();
        assert_eq!(reopened_hidden.data.spendable_notes().len(), 0);
        assert_eq!(reopened_hidden.data.hidden_count(false), 1);
        let all_incl_hidden = reopened_hidden.data.notes(false, true);
        assert_eq!(all_incl_hidden.len(), 1);
        assert!(all_incl_hidden[0].is_hidden);

        // Consecutive saves with cached enc_key rotate random nonce cleanly
        let before_bytes = fs::read(&path).unwrap();
        reopened_hidden.save().unwrap();
        let after_bytes = fs::read(&path).unwrap();
        assert_ne!(before_bytes, after_bytes);
        assert_eq!(reopened_hidden.data.settings.effective_withdraw_rpc(), DEFAULT_RPC_URL);
        reopened_hidden.data.settings.withdraw_rpc_url = Some(" https://priv.rpc ".to_string());
        assert_eq!(reopened_hidden.data.settings.effective_withdraw_rpc(), "https://priv.rpc");

        // Rescan merge preserves hidden flag by (scope, label)
        let mut rescanned = reopened_hidden.data.accounts[0].clone();
        rescanned.hidden = false;
        reopened_hidden
            .data
            .merge_recovered_accounts(eth.scope, vec![rescanned], 1);
        assert!(reopened_hidden.data.accounts[0].hidden);
        drop(reopened_hidden);

        let reopened_after_nonce_rot = UnlockedVault::unlock(path.clone(), "hunter2-cypher").unwrap();
        assert_eq!(reopened_after_nonce_rot.data.notes(false, true).len(), 1);
        drop(reopened_after_nonce_rot);

        // Tampering ciphertext or header fails AEAD verification
        let mut raw = fs::read(&path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&path, &raw).unwrap();
        assert!(UnlockedVault::unlock(path.clone(), "hunter2-cypher").is_err());

        let _ = fs::remove_file(&path);
    }
}

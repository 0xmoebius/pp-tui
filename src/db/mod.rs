use crate::config::{parse_u256, pool_by_scope, u256_to_hex, PoolConfig};
use crate::crypto::keys::{
    derive_deposit_secrets, derive_withdrawal_secrets, hash_commitment, hash_nullifier,
    hash_precommitment, MasterKeys,
};
use crate::vault::{PoolAccount, RagequitRecord, StoredCommitment};
use alloy::primitives::{Address, U256};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

const MAX_CONSECUTIVE_MISSES: u64 = 10;

#[derive(Debug, Clone)]
pub struct CachedDeposit {
    pub tx_hash: String,
    pub log_index: u64,
    pub depositor: String,
    pub commitment: U256,
    pub label: U256,
    pub value: U256,
    pub precommitment: U256,
    pub block_number: u64,
}

#[derive(Debug, Clone)]
pub struct CachedWithdrawal {
    pub spent_nullifier: U256,
    pub new_commitment: U256,
    pub value: U256,
    pub processooor: String,
    pub block_number: u64,
    pub tx_hash: String,
}

#[derive(Debug, Clone)]
pub struct CachedRagequit {
    pub label: U256,
    pub commitment: U256,
    pub value: U256,
    pub ragequitter: String,
    pub block_number: u64,
    pub tx_hash: String,
}

#[derive(Debug, Clone)]
pub struct CachedLeaf {
    pub leaf_index: u64, // 0-based
    pub leaf: U256,
    pub root: U256,
    pub block_number: u64,
}

#[derive(Debug, Clone)]
pub struct CachedAsp {
    pub set_index: u64,
    pub root: U256,
    pub ipfs_cid: String,
    pub timestamp: u64,
    pub labels: Vec<U256>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PoolSyncCursor {
    pub last_synced_block: u64,
    pub last_leaves_block: u64,
}

#[derive(Clone)]
pub struct ChainCacheDb {
    conn: Arc<Mutex<Connection>>,
}

impl ChainCacheDb {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("Failed opening sqlite cache at {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS pool_sync_state (
                pool_address TEXT PRIMARY KEY,
                last_synced_block INTEGER NOT NULL,
                last_leaves_block INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS leaves (
                pool_address TEXT NOT NULL,
                leaf_index INTEGER NOT NULL,
                commitment TEXT NOT NULL,
                root TEXT NOT NULL,
                block_number INTEGER NOT NULL,
                PRIMARY KEY (pool_address, leaf_index)
            );
            CREATE TABLE IF NOT EXISTS deposits (
                pool_address TEXT NOT NULL,
                tx_hash TEXT NOT NULL,
                log_index INTEGER NOT NULL,
                depositor TEXT NOT NULL,
                commitment TEXT NOT NULL,
                label TEXT NOT NULL,
                value TEXT NOT NULL,
                precommitment TEXT NOT NULL,
                block_number INTEGER NOT NULL,
                PRIMARY KEY (pool_address, tx_hash, log_index)
            );
            CREATE INDEX IF NOT EXISTS idx_deposits_precomm ON deposits(pool_address, precommitment);
            CREATE TABLE IF NOT EXISTS withdrawals (
                pool_address TEXT NOT NULL,
                spent_nullifier TEXT NOT NULL,
                new_commitment TEXT NOT NULL,
                value TEXT NOT NULL,
                processooor TEXT NOT NULL,
                block_number INTEGER NOT NULL,
                tx_hash TEXT NOT NULL,
                PRIMARY KEY (pool_address, spent_nullifier)
            );
            CREATE TABLE IF NOT EXISTS ragequits (
                pool_address TEXT NOT NULL,
                label TEXT NOT NULL,
                commitment TEXT NOT NULL,
                value TEXT NOT NULL,
                ragequitter TEXT NOT NULL,
                block_number INTEGER NOT NULL,
                tx_hash TEXT NOT NULL,
                PRIMARY KEY (pool_address, label)
            );
            CREATE TABLE IF NOT EXISTS asp_cache (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                set_index INTEGER NOT NULL,
                root TEXT NOT NULL,
                ipfs_cid TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                labels_json TEXT NOT NULL
            );
            "#,
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn pool_key(pool: Address) -> String {
        format!("{pool:#x}")
    }

    pub fn get_sync_cursor(&self, pool: Address) -> Result<Option<PoolSyncCursor>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT last_synced_block, last_leaves_block FROM pool_sync_state WHERE pool_address = ?1",
                params![Self::pool_key(pool)],
                |r| {
                    Ok(PoolSyncCursor {
                        last_synced_block: r.get::<_, i64>(0)? as u64,
                        last_leaves_block: r.get::<_, i64>(1)? as u64,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn set_sync_cursor(
        &self,
        pool: Address,
        last_synced_block: Option<u64>,
        last_leaves_block: Option<u64>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let cur: (i64, i64) = conn
            .query_row(
                "SELECT last_synced_block, last_leaves_block FROM pool_sync_state WHERE pool_address = ?1",
                params![Self::pool_key(pool)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((0, 0));

        let synced = last_synced_block.map(|v| v as i64).unwrap_or(cur.0);
        let leaves = last_leaves_block.map(|v| v as i64).unwrap_or(cur.1);
        conn.execute(
            "INSERT INTO pool_sync_state (pool_address, last_synced_block, last_leaves_block)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(pool_address) DO UPDATE SET
               last_synced_block = MAX(last_synced_block, excluded.last_synced_block),
               last_leaves_block = MAX(last_leaves_block, excluded.last_leaves_block)",
            params![Self::pool_key(pool), synced, leaves],
        )?;
        Ok(())
    }

    pub fn clear_pool_leaves(&self, pool: Address) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM leaves WHERE pool_address = ?1",
            params![Self::pool_key(pool)],
        )?;
        tx.execute(
            "UPDATE pool_sync_state SET last_leaves_block = 0 WHERE pool_address = ?1",
            params![Self::pool_key(pool)],
        )?;
        tx.commit()?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_pool_events(
        &self,
        pool: Address,
        deposits: &[CachedDeposit],
        withdrawals: &[CachedWithdrawal],
        ragequits: &[CachedRagequit],
        leaves: &[CachedLeaf],
        last_synced_block: Option<u64>,
        last_leaves_block: Option<u64>,
    ) -> Result<()> {
        let key = Self::pool_key(pool);
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        if !deposits.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO deposits
                 (pool_address, tx_hash, log_index, depositor, commitment, label, value, precommitment, block_number)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            for d in deposits {
                stmt.execute(params![
                    &key,
                    &d.tx_hash,
                    d.log_index as i64,
                    &d.depositor,
                    u256_to_hex(d.commitment),
                    u256_to_hex(d.label),
                    u256_to_hex(d.value),
                    u256_to_hex(d.precommitment),
                    d.block_number as i64,
                ])?;
            }
        }

        if !withdrawals.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO withdrawals
                 (pool_address, spent_nullifier, new_commitment, value, processooor, block_number, tx_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for w in withdrawals {
                stmt.execute(params![
                    &key,
                    u256_to_hex(w.spent_nullifier),
                    u256_to_hex(w.new_commitment),
                    u256_to_hex(w.value),
                    &w.processooor,
                    w.block_number as i64,
                    &w.tx_hash,
                ])?;
            }
        }

        if !ragequits.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO ragequits
                 (pool_address, label, commitment, value, ragequitter, block_number, tx_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for r in ragequits {
                stmt.execute(params![
                    &key,
                    u256_to_hex(r.label),
                    u256_to_hex(r.commitment),
                    u256_to_hex(r.value),
                    &r.ragequitter,
                    r.block_number as i64,
                    &r.tx_hash,
                ])?;
            }
        }

        if !leaves.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO leaves
                 (pool_address, leaf_index, commitment, root, block_number)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for l in leaves {
                stmt.execute(params![
                    &key,
                    l.leaf_index as i64,
                    u256_to_hex(l.leaf),
                    u256_to_hex(l.root),
                    l.block_number as i64,
                ])?;
            }
        }

        let cur: (i64, i64) = tx
            .query_row(
                "SELECT last_synced_block, last_leaves_block FROM pool_sync_state WHERE pool_address = ?1",
                params![&key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((0, 0));

        let synced = last_synced_block.map(|v| v as i64).unwrap_or(cur.0);
        let lblock = last_leaves_block.map(|v| v as i64).unwrap_or(cur.1);
        tx.execute(
            "INSERT INTO pool_sync_state (pool_address, last_synced_block, last_leaves_block)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(pool_address) DO UPDATE SET
               last_synced_block = MAX(last_synced_block, excluded.last_synced_block),
               last_leaves_block = MAX(last_leaves_block, excluded.last_leaves_block)",
            params![&key, synced, lblock],
        )?;

        tx.commit()?;
        Ok(())
    }

    pub fn load_leaves(&self, pool: Address) -> Result<Vec<U256>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT leaf_index, commitment FROM leaves WHERE pool_address = ?1 ORDER BY leaf_index ASC",
        )?;
        let rows = stmt.query_map(params![Self::pool_key(pool)], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for (expected_idx, row) in rows.enumerate() {
            let (idx, hex_str) = row?;
            if idx != expected_idx as u64 {
                anyhow::bail!(
                    "Non-contiguous leaf cache for {}: expected index {}, found {}",
                    Self::pool_key(pool),
                    expected_idx,
                    idx
                );
            }
            out.push(parse_u256(&hex_str)?);
        }
        Ok(out)
    }

    pub fn leaf_count(&self, pool: Address) -> Result<u64> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM leaves WHERE pool_address = ?1",
            params![Self::pool_key(pool)],
            |r| r.get(0),
        )?;
        Ok(count as u64)
    }

    pub fn load_leaf_index_map(&self, pool: Address) -> Result<HashMap<U256, u64>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT commitment, leaf_index FROM leaves WHERE pool_address = ?1")?;
        let rows = stmt.query_map(params![Self::pool_key(pool)], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
        })?;
        let mut map = HashMap::new();
        for r in rows {
            let (comm, idx) = r?;
            map.insert(parse_u256(&comm)?, idx);
        }
        Ok(map)
    }

    pub fn has_cached_precommitment(&self, pool: Address, precommitment: U256) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM deposits WHERE pool_address = ?1 AND precommitment = ?2 LIMIT 1",
                params![Self::pool_key(pool), u256_to_hex(precommitment)],
                |r| r.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    pub fn load_deposits_by_precommitment(
        &self,
        pool: Address,
    ) -> Result<HashMap<U256, CachedDeposit>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT tx_hash, log_index, depositor, commitment, label, value, precommitment, block_number
             FROM deposits WHERE pool_address = ?1",
        )?;
        let rows = stmt.query_map(params![Self::pool_key(pool)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)? as u64,
            ))
        })?;

        let mut map: HashMap<U256, CachedDeposit> = HashMap::new();
        for row in rows {
            let (tx_hash, log_index, depositor, commitment, label, value, precommitment, block_number) =
                row?;
            let dep = CachedDeposit {
                tx_hash,
                log_index,
                depositor,
                commitment: parse_u256(&commitment)?,
                label: parse_u256(&label)?,
                value: parse_u256(&value)?,
                precommitment: parse_u256(&precommitment)?,
                block_number,
            };
            match map.get(&dep.precommitment) {
                Some(existing) if existing.block_number <= dep.block_number => {}
                _ => {
                    map.insert(dep.precommitment, dep);
                }
            }
        }
        Ok(map)
    }

    pub fn load_withdrawals_by_nullifier(
        &self,
        pool: Address,
    ) -> Result<HashMap<U256, CachedWithdrawal>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT spent_nullifier, new_commitment, value, processooor, block_number, tx_hash
             FROM withdrawals WHERE pool_address = ?1",
        )?;
        let rows = stmt.query_map(params![Self::pool_key(pool)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)? as u64,
                r.get::<_, String>(5)?,
            ))
        })?;

        let mut map = HashMap::new();
        for row in rows {
            let (spent_nullifier, new_commitment, value, processooor, block_number, tx_hash) =
                row?;
            let w = CachedWithdrawal {
                spent_nullifier: parse_u256(&spent_nullifier)?,
                new_commitment: parse_u256(&new_commitment)?,
                value: parse_u256(&value)?,
                processooor,
                block_number,
                tx_hash,
            };
            map.insert(w.spent_nullifier, w);
        }
        Ok(map)
    }

    pub fn load_ragequits_by_label(&self, pool: Address) -> Result<HashMap<U256, CachedRagequit>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT label, commitment, value, ragequitter, block_number, tx_hash
             FROM ragequits WHERE pool_address = ?1",
        )?;
        let rows = stmt.query_map(params![Self::pool_key(pool)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)? as u64,
                r.get::<_, String>(5)?,
            ))
        })?;

        let mut map = HashMap::new();
        for row in rows {
            let (label, commitment, value, ragequitter, block_number, tx_hash) = row?;
            let rq = CachedRagequit {
                label: parse_u256(&label)?,
                commitment: parse_u256(&commitment)?,
                value: parse_u256(&value)?,
                ragequitter,
                block_number,
                tx_hash,
            };
            map.insert(rq.label, rq);
        }
        Ok(map)
    }

    pub fn get_asp_cache(&self) -> Result<Option<CachedAsp>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT set_index, root, ipfs_cid, timestamp, labels_json FROM asp_cache WHERE id = 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)? as u64,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((set_index, root_str, ipfs_cid, timestamp, labels_json)) = row else {
            return Ok(None);
        };
        let label_strs: Vec<String> = serde_json::from_str(&labels_json)?;
        let mut labels = Vec::with_capacity(label_strs.len());
        for s in label_strs {
            labels.push(parse_u256(&s)?);
        }
        Ok(Some(CachedAsp {
            set_index,
            root: parse_u256(&root_str)?,
            ipfs_cid,
            timestamp,
            labels,
        }))
    }

    pub fn set_asp_cache(&self, asp: &CachedAsp) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let label_strs: Vec<String> = asp.labels.iter().map(|l| u256_to_hex(*l)).collect();
        let labels_json = serde_json::to_string(&label_strs)?;
        conn.execute(
            "INSERT OR REPLACE INTO asp_cache (id, set_index, root, ipfs_cid, timestamp, labels_json)
             VALUES (1, ?1, ?2, ?3, ?4, ?5)",
            params![
                asp.set_index as i64,
                u256_to_hex(asp.root),
                &asp.ipfs_cid,
                asp.timestamp as i64,
                labels_json,
            ],
        )?;
        Ok(())
    }

    /// 100% local recovery matcher (zero RPC leaks) reconstructing all accounts for a pool
    /// from locally cached public events. Returns `(recovered_accounts, next_deposit_index)`.
    pub fn recover_pool_accounts_local(
        &self,
        pool: &PoolConfig,
        keys: &MasterKeys,
    ) -> Result<(Vec<PoolAccount>, u64)> {
        let deposits = self.load_deposits_by_precommitment(pool.address)?;
        let withdrawals = self.load_withdrawals_by_nullifier(pool.address)?;
        let ragequits = self.load_ragequits_by_label(pool.address)?;
        let leaf_map = self.load_leaf_index_map(pool.address)?;

        let pool_name = pool_by_scope(pool.scope)
            .map(|p| p.name)
            .unwrap_or(pool.name)
            .to_string();

        let mut recovered = Vec::new();
        let mut index = 0u64;
        let mut consecutive_misses = 0u64;
        let mut highest_found_next_index = 0u64;

        loop {
            let sec = derive_deposit_secrets(keys, pool.scope, index);
            if let Some(ev) = deposits.get(&sec.precommitment) {
                consecutive_misses = 0;
                highest_found_next_index = index + 1;

                let computed_comm = hash_commitment(ev.value, ev.label, sec.precommitment);
                let deposit_comm_hash = if computed_comm == ev.commitment {
                    computed_comm
                } else {
                    ev.commitment
                };

                let mut deposit_commitment = StoredCommitment {
                    commitment: deposit_comm_hash,
                    value: ev.value,
                    nullifier: sec.nullifier,
                    secret: sec.secret,
                    nullifier_hash: hash_nullifier(sec.nullifier),
                    precommitment: sec.precommitment,
                    block_number: ev.block_number,
                    tx_hash: ev.tx_hash.clone(),
                    leaf_index: leaf_map.get(&deposit_comm_hash).copied(),
                    is_spent: ev.value.is_zero(),
                    spent_tx_hash: None,
                };

                let mut children: Vec<StoredCommitment> = Vec::new();
                let mut child_idx = 0u64;
                let mut cur_value = ev.value;
                let mut cur_nullifier = sec.nullifier;

                loop {
                    let spent_nh = hash_nullifier(cur_nullifier);
                    let Some(w) = withdrawals.get(&spent_nh) else {
                        break;
                    };

                    if let Some(last) = children.last_mut() {
                        last.is_spent = true;
                        last.spent_tx_hash = Some(w.tx_hash.clone());
                    } else {
                        deposit_commitment.is_spent = true;
                        deposit_commitment.spent_tx_hash = Some(w.tx_hash.clone());
                    }

                    let remaining = cur_value.saturating_sub(w.value);
                    let (wnull, wsec) = derive_withdrawal_secrets(keys, ev.label, child_idx);
                    let wpre = hash_precommitment(wnull, wsec);
                    let expected_comm = hash_commitment(remaining, ev.label, wpre);

                    // If hash mismatches on-chain newCommitment (e.g. rotated/external keys), mark unspendable
                    let spent_flag = remaining.is_zero() || expected_comm != w.new_commitment;
                    children.push(StoredCommitment {
                        commitment: w.new_commitment,
                        value: remaining,
                        nullifier: wnull,
                        secret: wsec,
                        nullifier_hash: hash_nullifier(wnull),
                        precommitment: wpre,
                        block_number: w.block_number,
                        tx_hash: w.tx_hash.clone(),
                        leaf_index: leaf_map.get(&w.new_commitment).copied(),
                        is_spent: spent_flag,
                        spent_tx_hash: None,
                    });

                    if expected_comm != w.new_commitment {
                        break;
                    }

                    cur_value = remaining;
                    cur_nullifier = wnull;
                    child_idx += 1;
                }

                let ragequit = ragequits.get(&ev.label).map(|rq| RagequitRecord {
                    commitment: rq.commitment,
                    value: rq.value,
                    block_number: rq.block_number,
                    tx_hash: rq.tx_hash.clone(),
                    ragequitter: rq.ragequitter.clone(),
                });

                recovered.push(PoolAccount {
                    pool_name: pool_name.clone(),
                    scope: pool.scope,
                    deposit_index: index,
                    label: ev.label,
                    deposit: deposit_commitment,
                    children,
                    ragequit,
                    hidden: false,
                });
            } else {
                consecutive_misses += 1;
                if consecutive_misses >= MAX_CONSECUTIVE_MISSES {
                    break;
                }
            }
            index += 1;
        }

        Ok((recovered, highest_found_next_index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MAINNET_POOLS;
    use crate::crypto::keys::derive_from_mnemonic;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_db_path(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("pp_tui_db_{tag}_{nanos}.sqlite"))
    }

    #[test]
    fn test_db_leaves_and_offline_recovery_with_gap() {
        let path = temp_db_path("recovery");
        let db = ChainCacheDb::open(&path).unwrap();
        let eth = MAINNET_POOLS[0];
        let (keys, _) =
            derive_from_mnemonic("test test test test test test test test test test test junk")
                .unwrap();

        // Simulate deposit at index 0 and index 3 (gap at 1, 2 < MAX_CONSECUTIVE_MISSES=10)
        let d0 = derive_deposit_secrets(&keys, eth.scope, 0);
        let d3 = derive_deposit_secrets(&keys, eth.scope, 3);
        let label0 = U256::from(1001u64);
        let label3 = U256::from(1002u64);
        let val0 = U256::from(1_000_000_000_000_000_000u128);
        let val3 = U256::from(2_000_000_000_000_000_000u128);
        let comm0 = hash_commitment(val0, label0, d0.precommitment);
        let comm3 = hash_commitment(val3, label3, d3.precommitment);

        // Partial withdrawal on deposit 0
        let (w0_null, w0_sec) = derive_withdrawal_secrets(&keys, label0, 0);
        let w0_pre = hash_precommitment(w0_null, w0_sec);
        let w0_amt = U256::from(300_000_000_000_000_000u128);
        let w0_rem = val0 - w0_amt;
        let w0_comm = hash_commitment(w0_rem, label0, w0_pre);

        let deposits = vec![
            CachedDeposit {
                tx_hash: "0xdep0".into(),
                log_index: 0,
                depositor: "0x1".into(),
                commitment: comm0,
                label: label0,
                value: val0,
                precommitment: d0.precommitment,
                block_number: 22_200_001,
            },
            CachedDeposit {
                tx_hash: "0xdep3".into(),
                log_index: 1,
                depositor: "0x1".into(),
                commitment: comm3,
                label: label3,
                value: val3,
                precommitment: d3.precommitment,
                block_number: 22_200_002,
            },
        ];
        let withdrawals = vec![CachedWithdrawal {
            spent_nullifier: hash_nullifier(d0.nullifier),
            new_commitment: w0_comm,
            value: w0_amt,
            processooor: "0xep".into(),
            block_number: 22_200_010,
            tx_hash: "0xw0".into(),
        }];
        // Ragequit on deposit 3
        let ragequits = vec![CachedRagequit {
            label: label3,
            commitment: comm3,
            value: val3,
            ragequitter: "0x1".into(),
            block_number: 22_200_020,
            tx_hash: "0xrq3".into(),
        }];
        // Leaves stored with 0-based index (from 1-based LeafInserted._index - 1)
        let leaves = vec![
            CachedLeaf {
                leaf_index: 0,
                leaf: comm0,
                root: U256::from(1u64),
                block_number: 22_200_001,
            },
            CachedLeaf {
                leaf_index: 1,
                leaf: comm3,
                root: U256::from(2u64),
                block_number: 22_200_002,
            },
            CachedLeaf {
                leaf_index: 2,
                leaf: w0_comm,
                root: U256::from(3u64),
                block_number: 22_200_010,
            },
        ];

        db.upsert_pool_events(
            eth.address,
            &deposits,
            &withdrawals,
            &ragequits,
            &leaves,
            Some(22_200_020),
            Some(22_200_010),
        )
        .unwrap();

        assert_eq!(db.leaf_count(eth.address).unwrap(), 3);
        assert_eq!(db.load_leaves(eth.address).unwrap(), vec![comm0, comm3, w0_comm]);

        let (accounts, next_idx) = db.recover_pool_accounts_local(&eth, &keys).unwrap();
        assert_eq!(accounts.len(), 2);
        assert_eq!(next_idx, 4);

        let a0 = &accounts[0];
        assert_eq!(a0.deposit_index, 0);
        assert!(a0.deposit.is_spent);
        assert_eq!(a0.children.len(), 1);
        assert_eq!(a0.children[0].value, w0_rem);
        assert_eq!(a0.children[0].leaf_index, Some(2));
        assert!(a0.is_spendable());

        let a3 = &accounts[1];
        assert_eq!(a3.deposit_index, 3);
        assert!(a3.ragequit.is_some());
        assert!(!a3.is_spendable());

        let _ = std::fs::remove_file(&path);
    }
}

use crate::crypto::poseidon::poseidon2;
use alloy::primitives::U256;
use anyhow::{bail, Result};

pub const MAX_TREE_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeanImtProof {
    pub root: U256,
    pub leaf: U256,
    pub index: u64,
    pub siblings: Vec<U256>, // Padded to 32 for Withdraw(32) circuit
    pub active_siblings_len: usize,
}

#[derive(Debug, Clone)]
pub struct LeanImt {
    nodes: Vec<Vec<U256>>,
}

impl Default for LeanImt {
    fn default() -> Self {
        Self::new()
    }
}

impl LeanImt {
    pub fn new() -> Self {
        Self { nodes: vec![vec![]] }
    }

    pub fn from_leaves(leaves: &[U256]) -> Self {
        let mut tree = Self::new();
        if !leaves.is_empty() {
            tree.insert_many(leaves);
        }
        tree
    }

    pub fn size(&self) -> usize {
        self.nodes[0].len()
    }

    pub fn depth(&self) -> usize {
        self.nodes.len() - 1
    }

    pub fn root(&self) -> Option<U256> {
        self.nodes[self.depth()].first().copied()
    }

    pub fn leaves(&self) -> &[U256] {
        &self.nodes[0]
    }

    pub fn index_of(&self, leaf: U256) -> Option<usize> {
        self.nodes[0].iter().position(|&l| l == leaf)
    }

    pub fn contains(&self, leaf: U256) -> bool {
        self.nodes[0].contains(&leaf)
    }

    pub fn insert(&mut self, leaf: U256) {
        let next_size = self.size() + 1;
        let needed_depth = if next_size <= 1 {
            0
        } else {
            (usize::BITS - (next_size - 1).leading_zeros()) as usize
        };
        if self.depth() < needed_depth {
            self.nodes.push(vec![]);
        }

        let mut node = leaf;
        let mut index = self.size();
        let depth = self.depth();

        for level in 0..depth {
            if index < self.nodes[level].len() {
                self.nodes[level][index] = node;
            } else {
                self.nodes[level].push(node);
            }

            if (index & 1) == 1 {
                let sibling = self.nodes[level][index - 1];
                node = poseidon2(sibling, node);
            }
            index >>= 1;
        }

        if self.nodes[depth].is_empty() {
            self.nodes[depth].push(node);
        } else {
            self.nodes[depth][0] = node;
        }
    }

    pub fn insert_many(&mut self, leaves: &[U256]) {
        if leaves.is_empty() {
            return;
        }
        let mut start_index = self.size() >> 1;
        self.nodes[0].extend_from_slice(leaves);

        let total = self.size();
        let target_depth = if total <= 1 {
            0
        } else {
            (usize::BITS - (total - 1).leading_zeros()) as usize
        };
        while self.depth() < target_depth {
            self.nodes.push(vec![]);
        }

        let depth = self.depth();
        for level in 0..depth {
            let level_len = self.nodes[level].len();
            let parents_needed = level_len.div_ceil(2);
            if self.nodes[level + 1].len() < parents_needed {
                self.nodes[level + 1].resize(parents_needed, U256::ZERO);
            }
            for i in start_index..parents_needed {
                let left = self.nodes[level][2 * i];
                let parent = if let Some(&right) = self.nodes[level].get(2 * i + 1) {
                    poseidon2(left, right)
                } else {
                    left
                };
                self.nodes[level + 1][i] = parent;
            }
            start_index >>= 1;
        }
    }

    /// Generates a LeanIMT inclusion proof matching `@zk-kit/lean-imt` + `LeanIMTInclusionProof(32)`.
    pub fn generate_proof(&self, leaf_index: usize) -> Result<LeanImtProof> {
        if leaf_index >= self.size() {
            bail!(
                "Leaf index {} out of bounds (tree size {})",
                leaf_index,
                self.size()
            );
        }
        let root = self
            .root()
            .ok_or_else(|| anyhow::anyhow!("Cannot generate proof on empty tree"))?;
        let leaf = self.nodes[0][leaf_index];

        let mut idx = leaf_index;
        let mut packed_index: u64 = 0;
        let mut bit_pos: u32 = 0;
        let mut siblings = Vec::with_capacity(MAX_TREE_DEPTH);

        for level in 0..self.depth() {
            let is_right = (idx & 1) == 1;
            let sibling_idx = if is_right { idx - 1 } else { idx + 1 };
            if let Some(&sibling) = self.nodes[level].get(sibling_idx) {
                if is_right {
                    packed_index |= 1u64 << bit_pos;
                }
                siblings.push(sibling);
                bit_pos += 1;
            }
            idx >>= 1;
        }

        let active_siblings_len = siblings.len();
        if siblings.len() < MAX_TREE_DEPTH {
            siblings.resize(MAX_TREE_DEPTH, U256::ZERO);
        }

        Ok(LeanImtProof {
            root,
            leaf,
            index: packed_index,
            siblings,
            active_siblings_len,
        })
    }

    pub fn verify_proof(proof: &LeanImtProof) -> bool {
        let mut node = proof.leaf;
        for (i, &sib) in proof.siblings.iter().enumerate() {
            if sib.is_zero() {
                continue;
            }
            if ((proof.index >> i) & 1) == 1 {
                node = poseidon2(sib, node);
            } else {
                node = poseidon2(node, sib);
            }
        }
        node == proof.root
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_u256;

    #[test]
    fn test_lean_imt_unbalanced_5_leaves_sdk_parity() {
        let leaves: Vec<U256> = [11u64, 22, 33, 44, 55]
            .into_iter()
            .map(U256::from)
            .collect();

        let tree_many = LeanImt::from_leaves(&leaves);
        let mut tree_inc = LeanImt::new();
        for &l in &leaves {
            tree_inc.insert(l);
        }

        assert_eq!(tree_many.root(), tree_inc.root());
        assert_eq!(tree_many.depth(), 3);
        assert_eq!(
            tree_many.root().unwrap(),
            parse_u256("2553022689563442348401073785958495943888626156935476310805509892786491677976")
                .unwrap()
        );

        let p0 = tree_many.generate_proof(0).unwrap();
        assert_eq!(p0.index, 0);
        assert_eq!(p0.active_siblings_len, 3);
        assert_eq!(p0.siblings.len(), 32);
        assert_eq!(p0.siblings[0], U256::from(22u64));
        assert_eq!(
            p0.siblings[1],
            parse_u256("13683324528119310545074226774295886942098363444914598090274826342272953065339")
                .unwrap()
        );
        assert_eq!(p0.siblings[2], U256::from(55u64));
        assert!(p0.siblings[3..].iter().all(|s| s.is_zero()));
        assert!(LeanImt::verify_proof(&p0));

        let p4 = tree_many.generate_proof(4).unwrap();
        assert_eq!(p4.index, 1);
        assert_eq!(p4.active_siblings_len, 1);
        assert_eq!(
            p4.siblings[0],
            parse_u256("10176132445516334790987666302077922526582760177968002646545843271448726138534")
                .unwrap()
        );
        assert!(p4.siblings[1..].iter().all(|s| s.is_zero()));
        assert!(LeanImt::verify_proof(&p4));
    }

    #[test]
    fn test_lean_imt_single_leaf() {
        let tree = LeanImt::from_leaves(&[U256::from(999u64)]);
        assert_eq!(tree.depth(), 0);
        assert_eq!(tree.root(), Some(U256::from(999u64)));
        let p = tree.generate_proof(0).unwrap();
        assert_eq!(p.index, 0);
        assert_eq!(p.active_siblings_len, 0);
        assert!(p.siblings.iter().all(|s| s.is_zero()));
        assert!(LeanImt::verify_proof(&p));
    }
}

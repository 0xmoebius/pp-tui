use crate::config::SNARK_SCALAR_FIELD;
use crate::crypto::keys::zeroize_u256;
use crate::crypto::poseidon::{fr_to_u256, u256_to_fr};
use alloy::primitives::U256;
use anyhow::{bail, Context, Result};
use ark_bn254::{Bn254, Fq, Fr};
use ark_circom::{read_zkey, CircomReduction, WitnessCalculator};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{prepare_verifying_key, Groth16, PreparedVerifyingKey, ProvingKey};
use ark_std::UniformRand;
use num_bigint::{BigInt, Sign};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Cursor;
use std::sync::OnceLock;
use wasmer::{Engine, Module, Store};

pub const WITHDRAW_ZKEY_BYTES: &[u8] = include_bytes!("../../circuits/withdraw.zkey");
pub const WITHDRAW_VKEY_BYTES: &[u8] = include_bytes!("../../circuits/withdraw.vkey");
pub const WITHDRAW_WASM_BYTES: &[u8] = include_bytes!("../../circuits/withdraw.wasm");

pub const EXPECTED_ZKEY_SHA256: &str =
    "2a893b42174c813566e5c40c715a8b90cd49fc4ecf384e3a6024158c3d6de677";
pub const EXPECTED_VKEY_SHA256: &str =
    "666bd0983b20c1611543b04f7712e067fbe8cad69f07ada8a310837ff398d21e";
pub const EXPECTED_WASM_SHA256: &str =
    "36cda22791def3d520a55c0fc808369cd5849532a75fab65686e666ed3d55c10";

type ConstraintMatrix = Vec<Vec<(Fr, usize)>>;

pub struct WithdrawProver {
    params: ProvingKey<Bn254>,
    pvk: PreparedVerifyingKey<Bn254>,
    matrices: [ConstraintMatrix; 3],
    num_inputs: usize,
    num_constraints: usize,
    wasm_engine: Engine,
    wasm_module: Module,
}

static PROVER_INSTANCE: OnceLock<Result<WithdrawProver, String>> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct WithdrawCircuitInput {
    pub withdrawn_value: U256,
    pub state_root: U256,
    pub state_tree_depth: u64,
    pub asp_root: U256,
    pub asp_tree_depth: u64,
    pub context: U256,
    pub label: U256,
    pub existing_value: U256,
    pub existing_nullifier: U256,
    pub existing_secret: U256,
    pub new_nullifier: U256,
    pub new_secret: U256,
    pub state_siblings: Vec<U256>,
    pub state_index: u64,
    pub asp_siblings: Vec<U256>,
    pub asp_index: u64,
}

impl Drop for WithdrawCircuitInput {
    fn drop(&mut self) {
        zeroize_u256(&mut self.withdrawn_value);
        zeroize_u256(&mut self.label);
        zeroize_u256(&mut self.existing_value);
        zeroize_u256(&mut self.existing_nullifier);
        zeroize_u256(&mut self.existing_secret);
        zeroize_u256(&mut self.new_nullifier);
        zeroize_u256(&mut self.new_secret);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnarkJsProof {
    pub protocol: String,
    pub curve: String,
    pub pi_a: [String; 3],
    pub pi_b: [[String; 2]; 3],
    pub pi_c: [String; 3],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnarkJsProofBundle {
    pub proof: SnarkJsProof,
    #[serde(rename = "publicSignals")]
    pub public_signals: Vec<String>,
}

impl SnarkJsProofBundle {
    pub fn new_commitment_hash(&self) -> Result<U256> {
        U256::from_str_radix(&self.public_signals[0], 10)
            .context("invalid newCommitmentHash public signal")
    }

    pub fn existing_nullifier_hash(&self) -> Result<U256> {
        U256::from_str_radix(&self.public_signals[1], 10)
            .context("invalid existingNullifierHash public signal")
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn verify_embedded_artifacts() -> Result<()> {
    let zkey_hash = sha256_hex(WITHDRAW_ZKEY_BYTES);
    if zkey_hash != EXPECTED_ZKEY_SHA256 {
        bail!(
            "withdraw.zkey SHA-256 mismatch: expected {EXPECTED_ZKEY_SHA256}, got {zkey_hash}"
        );
    }
    let vkey_hash = sha256_hex(WITHDRAW_VKEY_BYTES);
    if vkey_hash != EXPECTED_VKEY_SHA256 {
        bail!(
            "withdraw.vkey SHA-256 mismatch: expected {EXPECTED_VKEY_SHA256}, got {vkey_hash}"
        );
    }
    let wasm_hash = sha256_hex(WITHDRAW_WASM_BYTES);
    if wasm_hash != EXPECTED_WASM_SHA256 {
        bail!(
            "withdraw.wasm SHA-256 mismatch: expected {EXPECTED_WASM_SHA256}, got {wasm_hash}"
        );
    }
    Ok(())
}

fn u256_to_bigint(val: U256) -> BigInt {
    BigInt::from_bytes_be(Sign::Plus, &val.to_be_bytes::<32>())
}

fn fq_to_dec(fq: Fq) -> String {
    let bytes = fq.into_bigint().to_bytes_be();
    U256::from_be_slice(&bytes).to_string()
}

impl WithdrawProver {
    pub fn global() -> Result<&'static WithdrawProver> {
        let res = PROVER_INSTANCE.get_or_init(|| {
            Self::init().map_err(|e| format!("{e:#}"))
        });
        match res {
            Ok(p) => Ok(p),
            Err(msg) => bail!("Prover initialization failed: {msg}"),
        }
    }

    fn init() -> Result<Self> {
        verify_embedded_artifacts()?;

        let mut cursor = Cursor::new(WITHDRAW_ZKEY_BYTES);
        let (params, matrices) =
            read_zkey(&mut cursor).context("Failed parsing withdraw.zkey")?;
        if matrices.num_instance_variables != 9 {
            bail!(
                "Unexpected instance variable count in withdraw.zkey: expected 9, got {}",
                matrices.num_instance_variables
            );
        }

        let pvk = prepare_verifying_key(&params.vk);

        let wasm_engine = Engine::default();
        let wasm_module = Module::new(&wasm_engine, WITHDRAW_WASM_BYTES)
            .context("Failed compiling withdraw.wasm module")?;

        Ok(Self {
            params,
            pvk,
            matrices: [matrices.a, matrices.b, matrices.c],
            num_inputs: matrices.num_instance_variables,
            num_constraints: matrices.num_constraints,
            wasm_engine,
            wasm_module,
        })
    }

    pub fn prove(&self, input: &WithdrawCircuitInput) -> Result<SnarkJsProofBundle> {
        if input.state_siblings.len() != 32 {
            bail!(
                "stateSiblings must have length 32, got {}",
                input.state_siblings.len()
            );
        }
        if input.asp_siblings.len() != 32 {
            bail!(
                "ASPSiblings must have length 32, got {}",
                input.asp_siblings.len()
            );
        }
        if input.context >= SNARK_SCALAR_FIELD {
            bail!("context exceeds SNARK_SCALAR_FIELD");
        }

        let mut signals: HashMap<String, Vec<BigInt>> = HashMap::with_capacity(16);
        signals.insert(
            "withdrawnValue".to_string(),
            vec![u256_to_bigint(input.withdrawn_value)],
        );
        signals.insert(
            "stateRoot".to_string(),
            vec![u256_to_bigint(input.state_root)],
        );
        signals.insert(
            "stateTreeDepth".to_string(),
            vec![BigInt::from(input.state_tree_depth)],
        );
        signals.insert("ASPRoot".to_string(), vec![u256_to_bigint(input.asp_root)]);
        signals.insert(
            "ASPTreeDepth".to_string(),
            vec![BigInt::from(input.asp_tree_depth)],
        );
        signals.insert("context".to_string(), vec![u256_to_bigint(input.context)]);

        signals.insert("label".to_string(), vec![u256_to_bigint(input.label)]);
        signals.insert(
            "existingValue".to_string(),
            vec![u256_to_bigint(input.existing_value)],
        );
        signals.insert(
            "existingNullifier".to_string(),
            vec![u256_to_bigint(input.existing_nullifier)],
        );
        signals.insert(
            "existingSecret".to_string(),
            vec![u256_to_bigint(input.existing_secret)],
        );
        signals.insert(
            "newNullifier".to_string(),
            vec![u256_to_bigint(input.new_nullifier)],
        );
        signals.insert(
            "newSecret".to_string(),
            vec![u256_to_bigint(input.new_secret)],
        );
        signals.insert(
            "stateSiblings".to_string(),
            input
                .state_siblings
                .iter()
                .copied()
                .map(u256_to_bigint)
                .collect(),
        );
        signals.insert(
            "stateIndex".to_string(),
            vec![BigInt::from(input.state_index)],
        );
        signals.insert(
            "ASPSiblings".to_string(),
            input
                .asp_siblings
                .iter()
                .copied()
                .map(u256_to_bigint)
                .collect(),
        );
        signals.insert("ASPIndex".to_string(), vec![BigInt::from(input.asp_index)]);

        let mut store = Store::new(self.wasm_engine.clone());
        let mut wtns = WitnessCalculator::from_module(&mut store, self.wasm_module.clone())
            .map_err(|e| anyhow::anyhow!("Failed instantiating witness calculator: {e}"))?;
        let full_assignment = wtns
            .calculate_witness_element::<Fr, _>(&mut store, signals, false)
            .map_err(|e| anyhow::anyhow!("Witness generation failed: {e}"))?;

        let mut rng = rand::rngs::OsRng;
        let r = Fr::rand(&mut rng);
        let s = Fr::rand(&mut rng);

        let proof = Groth16::<Bn254, CircomReduction>::create_proof_with_reduction_and_matrices(
            &self.params,
            r,
            s,
            &self.matrices,
            self.num_inputs,
            self.num_constraints,
            full_assignment.as_slice(),
        )
        .map_err(|e| anyhow::anyhow!("Groth16 proof generation failed: {e}"))?;

        let public_inputs = &full_assignment[1..self.num_inputs];
        if public_inputs.len() != 8 {
            bail!(
                "Expected 8 public signals, got {}",
                public_inputs.len()
            );
        }

        // Sanity check that our context matches public signal[7]
        if public_inputs[7] != u256_to_fr(input.context) {
            bail!("Witness context public signal mismatch");
        }

        let valid = Groth16::<Bn254>::verify_proof(&self.pvk, &proof, public_inputs)
            .map_err(|e| anyhow::anyhow!("Local proof verification error: {e}"))?;
        if !valid {
            bail!("Locally generated Groth16 proof failed verification against withdraw.vkey");
        }

        let public_signals: Vec<String> = public_inputs
            .iter()
            .map(|&fr| fr_to_u256(fr).to_string())
            .collect();

        Ok(SnarkJsProofBundle {
            proof: SnarkJsProof {
                protocol: "groth16".to_string(),
                curve: "bn128".to_string(),
                pi_a: [
                    fq_to_dec(proof.a.x),
                    fq_to_dec(proof.a.y),
                    "1".to_string(),
                ],
                pi_b: [
                    [fq_to_dec(proof.b.x.c0), fq_to_dec(proof.b.x.c1)],
                    [fq_to_dec(proof.b.y.c0), fq_to_dec(proof.b.y.c1)],
                    ["1".to_string(), "0".to_string()],
                ],
                pi_c: [
                    fq_to_dec(proof.c.x),
                    fq_to_dec(proof.c.y),
                    "1".to_string(),
                ],
            },
            public_signals,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ENTRYPOINT_ADDRESS, MAINNET_POOLS};
    use crate::crypto::context::{calculate_context, encode_relay_data};
    use crate::crypto::keys::{
        derive_deposit_secrets, derive_from_mnemonic, derive_withdrawal_secrets, hash_commitment,
        hash_nullifier, hash_precommitment,
    };
    use crate::crypto::lean_imt::LeanImt;
    use alloy::primitives::address;
    use std::time::Instant;

    #[test]
    fn test_real_withdraw_proof() {
        let t_init = Instant::now();
        let prover = WithdrawProver::global().expect("prover should init");
        println!("Prover init (zkey + wasm compile): {:?}", t_init.elapsed());

        let (keys, _) =
            derive_from_mnemonic("test test test test test test test test test test test junk")
                .unwrap();
        let eth = MAINNET_POOLS[0];
        let dep = derive_deposit_secrets(&keys, eth.scope, 0);
        let label = U256::from(9_876_543_210_987_654_321u128);
        let existing_value = U256::from(1_000_000_000_000_000_000u128);
        let withdrawn_value = U256::from(350_000_000_000_000_000u128);
        let commitment = hash_commitment(existing_value, label, dep.precommitment);

        let state_tree = LeanImt::from_leaves(&[
            U256::from(111u64),
            commitment,
            U256::from(333u64),
            U256::from(444u64),
            U256::from(555u64),
        ]);
        let state_proof = state_tree.generate_proof(1).unwrap();

        let asp_tree = LeanImt::from_leaves(&[U256::from(42u64), label, U256::from(99u64)]);
        let asp_proof = asp_tree.generate_proof(1).unwrap();

        let (new_nullifier, new_secret) = derive_withdrawal_secrets(&keys, label, 0);
        let relay_data = encode_relay_data(
            address!("000000000000000000000000000000000000dEaD"),
            address!("EC15c20015e72748F03065ed80c41cb882E3fB66"),
            U256::from(56u64),
        );
        let context = calculate_context(ENTRYPOINT_ADDRESS, &relay_data, eth.scope);

        let input = WithdrawCircuitInput {
            withdrawn_value,
            state_root: state_tree.root().unwrap(),
            state_tree_depth: state_tree.depth() as u64,
            asp_root: asp_tree.root().unwrap(),
            asp_tree_depth: asp_tree.depth() as u64,
            context,
            label,
            existing_value,
            existing_nullifier: dep.nullifier,
            existing_secret: dep.secret,
            new_nullifier,
            new_secret,
            state_siblings: state_proof.siblings,
            state_index: state_proof.index,
            asp_siblings: asp_proof.siblings,
            asp_index: asp_proof.index,
        };

        let t_prove = Instant::now();
        let bundle = prover.prove(&input).expect("real Groth16 proof should succeed");
        println!("Groth16 witness + prove + local verify: {:?}", t_prove.elapsed());

        let expected_new_pre = hash_precommitment(new_nullifier, new_secret);
        let expected_new_comm =
            hash_commitment(existing_value - withdrawn_value, label, expected_new_pre);
        assert_eq!(bundle.new_commitment_hash().unwrap(), expected_new_comm);
        assert_eq!(
            bundle.existing_nullifier_hash().unwrap(),
            hash_nullifier(dep.nullifier)
        );
        assert_eq!(bundle.public_signals.len(), 8);

        // Emit JSON so external verification script can check with snarkjs.groth16.verify
        let out_path = std::env::temp_dir().join("pp_tui_test_proof.json");
        std::fs::write(&out_path, serde_json::to_string_pretty(&bundle).unwrap()).unwrap();
        println!("Wrote test proof JSON to {}", out_path.display());
    }
}

use alloy::primitives::U256;
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use light_poseidon::{Poseidon, PoseidonHasher};

#[inline]
pub fn u256_to_fr(val: U256) -> Fr {
    let bytes: [u8; 32] = val.to_be_bytes();
    Fr::from_be_bytes_mod_order(&bytes)
}

#[inline]
pub fn fr_to_u256(fr: Fr) -> U256 {
    let bytes = fr.into_bigint().to_bytes_be();
    U256::from_be_slice(&bytes)
}

pub fn bytes_be_to_fr_mod(bytes: &[u8]) -> Fr {
    Fr::from_be_bytes_mod_order(bytes)
}

pub fn poseidon1(a: U256) -> U256 {
    let mut hasher = Poseidon::<Fr>::new_circom(1).expect("valid circom poseidon width 1");
    let out = hasher
        .hash(&[u256_to_fr(a)])
        .expect("poseidon1 hash succeeds");
    fr_to_u256(out)
}

pub fn poseidon2(a: U256, b: U256) -> U256 {
    let mut hasher = Poseidon::<Fr>::new_circom(2).expect("valid circom poseidon width 2");
    let out = hasher
        .hash(&[u256_to_fr(a), u256_to_fr(b)])
        .expect("poseidon2 hash succeeds");
    fr_to_u256(out)
}

pub fn poseidon3(a: U256, b: U256, c: U256) -> U256 {
    let mut hasher = Poseidon::<Fr>::new_circom(3).expect("valid circom poseidon width 3");
    let out = hasher
        .hash(&[u256_to_fr(a), u256_to_fr(b), u256_to_fr(c)])
        .expect("poseidon3 hash succeeds");
    fr_to_u256(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SNARK_SCALAR_FIELD;

    #[test]
    fn test_fr_roundtrip_and_mod_reduction() {
        let x = SNARK_SCALAR_FIELD + U256::from(42u64);
        assert_eq!(poseidon1(x), poseidon1(U256::from(42u64)));
    }
}

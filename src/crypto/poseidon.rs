use alloy::primitives::U256;
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use light_poseidon::{Poseidon, PoseidonHasher};
use std::cell::RefCell;

thread_local! {
    static POSEIDON_CACHE: RefCell<[Option<Poseidon<Fr>>; 3]> =
        const { RefCell::new([None, None, None]) };
}

fn poseidon_cached(width: usize, inputs: &[Fr]) -> U256 {
    let out = POSEIDON_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let slot = &mut cache[width - 1];
        let hasher = slot.get_or_insert_with(|| {
            Poseidon::<Fr>::new_circom(width).expect("valid circom poseidon width")
        });
        hasher.hash(inputs).expect("poseidon hash succeeds")
    });
    fr_to_u256(out)
}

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
    poseidon_cached(1, &[u256_to_fr(a)])
}

pub fn poseidon2(a: U256, b: U256) -> U256 {
    poseidon_cached(2, &[u256_to_fr(a), u256_to_fr(b)])
}

pub fn poseidon3(a: U256, b: U256, c: U256) -> U256 {
    poseidon_cached(3, &[u256_to_fr(a), u256_to_fr(b), u256_to_fr(c)])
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

use crate::config::SNARK_SCALAR_FIELD;
use alloy::primitives::{keccak256, Address, Bytes, U256};
use alloy::sol;
use alloy::sol_types::SolValue;
use anyhow::{Context, Result};

sol! {
    #[derive(Debug, PartialEq, Eq)]
    struct RelayData {
        address recipient;
        address feeRecipient;
        uint256 relayFeeBPS;
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Withdrawal {
        address processooor;
        bytes data;
    }
}

pub fn encode_relay_data(recipient: Address, fee_recipient: Address, relay_fee_bps: U256) -> Vec<u8> {
    let rd = RelayData {
        recipient,
        feeRecipient: fee_recipient,
        relayFeeBPS: relay_fee_bps,
    };
    rd.abi_encode()
}

pub fn decode_relay_data(data: &[u8]) -> Result<RelayData> {
    RelayData::abi_decode_validate(data).context("Failed to ABI-decode RelayData")
}

/// Computes `uint256(keccak256(abi.encode(Withdrawal, scope))) % SNARK_SCALAR_FIELD`.
pub fn calculate_context(processooor: Address, data: &[u8], scope: U256) -> U256 {
    let w = Withdrawal {
        processooor,
        data: Bytes::copy_from_slice(data),
    };
    let encoded = (w, scope).abi_encode_params();
    let hash = keccak256(&encoded);
    U256::from_be_bytes(hash.0) % SNARK_SCALAR_FIELD
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{parse_u256, ENTRYPOINT_ADDRESS, MAINNET_POOLS};
    use alloy::primitives::address;

    #[test]
    fn test_sdk_golden_context_and_relay_data() {
        let recipient = address!("000000000000000000000000000000000000dEaD");
        let fee_recipient = address!("EC15c20015e72748F03065ed80c41cb882E3fB66");
        let relay_fee_bps = U256::from(56u64);

        let encoded = encode_relay_data(recipient, fee_recipient, relay_fee_bps);
        let hex_str = format!("0x{}", hex::encode(&encoded));
        assert_eq!(
            hex_str,
            "0x000000000000000000000000000000000000000000000000000000000000dead000000000000000000000000ec15c20015e72748f03065ed80c41cb882e3fb660000000000000000000000000000000000000000000000000000000000000038"
        );

        let decoded = decode_relay_data(&encoded).unwrap();
        assert_eq!(decoded.recipient, recipient);
        assert_eq!(decoded.feeRecipient, fee_recipient);
        assert_eq!(decoded.relayFeeBPS, relay_fee_bps);

        let eth_scope = MAINNET_POOLS[0].scope;
        let ctx = calculate_context(ENTRYPOINT_ADDRESS, &encoded, eth_scope);
        assert_eq!(
            ctx,
            parse_u256("2778527620483035913833341548118494848915972921078412674687444492305148965301")
                .unwrap()
        );
    }
}

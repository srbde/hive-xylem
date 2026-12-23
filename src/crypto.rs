use crate::errors::XylemError;
use ripemd::{Digest as RipeDigest, Ripemd160};
use secp256k1::{Message, Secp256k1, SecretKey};
use sha2::Sha256;

/// Decode WIF private key returning raw 32-byte private key.
pub fn decode_wif(wif: &str) -> Result<Vec<u8>, XylemError> {
    let decoded = bs58::decode(wif)
        .with_check(None)
        .into_vec()
        .map_err(|e| XylemError::WifError(format!("invalid base58check format: {}", e)))?;

    if decoded.is_empty() {
        return Err(XylemError::WifError("empty WIF payload".to_string()));
    }

    if decoded[0] != 0x80 {
        return Err(XylemError::WifError(format!(
            "invalid WIF version byte: expected 0x80, got 0x{:02x}",
            decoded[0]
        )));
    }

    let priv_bytes = if decoded.len() == 33 || (decoded.len() == 34 && decoded[33] == 0x01) {
        decoded[1..33].to_vec()
    } else {
        return Err(XylemError::WifError(format!(
            "invalid private key payload length: {}",
            decoded.len() - 1
        )));
    };

    Ok(priv_bytes)
}

/// Derive Hive public key string ("STM...") from WIF.
pub fn wif_to_public_key(wif: &str) -> Result<String, XylemError> {
    let priv_bytes = decode_wif(wif)?;
    let secp = Secp256k1::new();
    let secret_key = SecretKey::from_slice(&priv_bytes)
        .map_err(|e| XylemError::CryptoError(format!("invalid private key: {}", e)))?;

    let pub_key = secp256k1::PublicKey::from_secret_key(&secp, &secret_key);
    let pub_bytes = pub_key.serialize(); // 33-byte compressed public key

    // RIPEMD160 checksum
    let mut hasher = Ripemd160::new();
    hasher.update(pub_bytes);
    let checksum = hasher.finalize();

    let mut payload = pub_bytes.to_vec();
    payload.extend_from_slice(&checksum[0..4]);

    let base58_str = bs58::encode(payload).into_string();
    Ok(format!("STM{}", base58_str))
}

/// Sign transaction bytes using WIF and chain_id.
pub fn sign_transaction_bytes(
    tx_bytes: &[u8],
    wif: &str,
    chain_id: &str,
) -> Result<String, XylemError> {
    let priv_bytes = decode_wif(wif)?;
    let chain_id_bytes = hex::decode(chain_id)
        .map_err(|e| XylemError::HexError(format!("invalid chain_id hex: {}", e)))?;

    let mut hasher = Sha256::new();
    hasher.update(&chain_id_bytes);
    hasher.update(tx_bytes);
    let digest = hasher.finalize();

    let secp = Secp256k1::new();
    let secret_key = SecretKey::from_slice(&priv_bytes)
        .map_err(|e| XylemError::CryptoError(format!("invalid private key: {}", e)))?;

    let message = Message::from_digest_slice(&digest)
        .map_err(|e| XylemError::CryptoError(format!("invalid digest: {}", e)))?;

    // Hive consensus only accepts "canonical" signatures (see `is_canonical_signature`). A plain
    // RFC6979 signature fails that rule about half the time, so retry with extra nonce data
    // (the same approach as graphene's `sign_compact(require_canonical = true)`).
    for counter in 0u32..10_000 {
        let sig = if counter == 0 {
            secp.sign_ecdsa_recoverable(&message, &secret_key)
        } else {
            let mut nonce = [0u8; 32];
            nonce[..4].copy_from_slice(&counter.to_le_bytes());
            secp.sign_ecdsa_recoverable_with_noncedata(&message, &secret_key, &nonce)
        };
        let (rec_id, compact) = sig.serialize_compact();

        let mut final_sig = [0u8; 65];
        final_sig[0] = 27 + 4 + rec_id.to_i32() as u8;
        final_sig[1..].copy_from_slice(&compact);

        if is_canonical_signature(&final_sig) {
            return Ok(hex::encode(final_sig));
        }
    }
    Err(XylemError::CryptoError(
        "failed to find a canonical signature within 10000 attempts".to_string(),
    ))
}

/// Graphene/Hive canonical signature rule: both `r` and `s` must have the top bit clear and no
/// redundant leading zero byte. Hive nodes reject signatures that violate it.
pub fn is_canonical_signature(sig: &[u8; 65]) -> bool {
    (sig[1] & 0x80) == 0
        && !(sig[1] == 0 && (sig[2] & 0x80) == 0)
        && (sig[33] & 0x80) == 0
        && !(sig[33] == 0 && (sig[34] & 0x80) == 0)
}

/// Recover the Hive public key string ("STM...") from a 65-byte hex-encoded signature
/// and a 32-byte message digest.
pub fn recover_key_from_signature(
    signature_hex: &str,
    digest: &[u8],
) -> Result<String, XylemError> {
    let sig_bytes = hex::decode(signature_hex)
        .map_err(|e| XylemError::HexError(format!("invalid signature hex: {}", e)))?;
    if sig_bytes.len() != 65 {
        return Err(XylemError::CryptoError(format!(
            "invalid signature length: expected 65, got {}",
            sig_bytes.len()
        )));
    }
    let recovery_byte = sig_bytes[0];
    let rec_id_val = if recovery_byte >= 31 {
        recovery_byte - 31
    } else if recovery_byte >= 27 {
        recovery_byte - 27
    } else {
        return Err(XylemError::CryptoError(format!(
            "invalid recovery byte: {}",
            recovery_byte
        )));
    };
    let rec_id = secp256k1::ecdsa::RecoveryId::from_i32(rec_id_val as i32)
        .map_err(|e| XylemError::CryptoError(format!("invalid recovery ID: {}", e)))?;

    let secp = Secp256k1::new();
    let signature = secp256k1::ecdsa::RecoverableSignature::from_compact(&sig_bytes[1..], rec_id)
        .map_err(|e| {
        XylemError::CryptoError(format!("failed to parse recoverable signature: {}", e))
    })?;

    let message = Message::from_digest_slice(digest)
        .map_err(|e| XylemError::CryptoError(format!("invalid digest: {}", e)))?;

    let pub_key = secp
        .recover_ecdsa(&message, &signature)
        .map_err(|e| XylemError::CryptoError(format!("failed to recover public key: {}", e)))?;

    let pub_bytes = pub_key.serialize(); // 33-byte compressed public key

    // RIPEMD160 checksum
    let mut hasher = Ripemd160::new();
    hasher.update(pub_bytes);
    let checksum = hasher.finalize();

    let mut payload = pub_bytes.to_vec();
    payload.extend_from_slice(&checksum[0..4]);

    let base58_str = bs58::encode(payload).into_string();
    Ok(format!("STM{}", base58_str))
}

#[cfg(test)]
mod tests {
    use super::*;

    // A standard test WIF key
    fn test_wif() -> &'static str {
        "5J3mBbAH58CpQ3Y5RNJpUKPE62SQ5tfcvU2JpbnkeyhfsYB1Jcn"
    }

    #[test]
    fn test_decode_wif() {
        let decoded = decode_wif(test_wif()).unwrap();
        assert_eq!(decoded.len(), 32);
    }

    #[test]
    fn test_wif_to_public_key() {
        let pub_key = wif_to_public_key(test_wif()).unwrap();
        assert!(pub_key.starts_with("STM"));
    }

    #[test]
    fn test_signature_recovery() {
        let wif = test_wif();
        let expected_pub = wif_to_public_key(wif).unwrap();

        let tx_bytes = b"hello world";
        let chain_id = "0000000000000000000000000000000000000000000000000000000000000000";
        let sig = sign_transaction_bytes(tx_bytes, wif, chain_id).unwrap();

        let mut hasher = Sha256::new();
        hasher.update(hex::decode(chain_id).unwrap());
        hasher.update(tx_bytes);
        let digest = hasher.finalize();

        let recovered = recover_key_from_signature(&sig, &digest).unwrap();
        assert_eq!(recovered, expected_pub);
    }

    #[test]
    fn test_signatures_are_always_canonical() {
        let wif = test_wif();
        let chain_id = "beeab0de00000000000000000000000000000000000000000000000000000000";
        for i in 0u32..300 {
            let sig = sign_transaction_bytes(&i.to_le_bytes(), wif, chain_id).unwrap();
            let raw: [u8; 65] = hex::decode(sig).unwrap().try_into().unwrap();
            assert!(
                is_canonical_signature(&raw),
                "non-canonical signature at {i}"
            );
        }
    }
}

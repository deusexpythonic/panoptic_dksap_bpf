use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use panoptic_abi::{
    scrub_bytes, EntropySource, PanopticError, Pubkey32, Seed32, StealthMeta, StealthResolver,
};
use sha3::{Digest, Keccak256};
use solana_program::program_error::ProgramError;

/// Derive l'adresse furtive P = S + H(shared_secret) * G.
pub fn derive_stealth_address(
    spend_pubkey: &[u8; 32],
    shared_secret: &[u8; 32],
) -> Result<[u8; 32], ProgramError> {
    let spend_point = CompressedEdwardsY(*spend_pubkey)
        .decompress()
        .ok_or(ProgramError::InvalidInstructionData)?;
    if spend_point.is_small_order() {
        return Err(ProgramError::InvalidInstructionData);
    }

    let mut hash_bytes = [0u8; 32];
    hash_bytes.copy_from_slice(&Keccak256::digest(shared_secret));
    let offset_scalar = Scalar::from_bytes_mod_order(hash_bytes);
    scrub_bytes(&mut hash_bytes);

    let stealth_point = spend_point + (ED25519_BASEPOINT_POINT * offset_scalar);
    Ok(stealth_point.compress().to_bytes())
}

fn compute_view_tag(shared_secret: &[u8; 32]) -> u8 {
    let mut hasher = Keccak256::new();
    hasher.update(b"PANOPTIC_VIEW_TAG_V1");
    hasher.update(shared_secret);
    hasher.finalize()[0]
}

/// Resolveur DKSAP raccorde a `panoptic_abi::StealthResolver`.
#[derive(Copy, Clone, Debug, Default)]
pub struct DksapResolver;

impl StealthResolver for DksapResolver {
    fn derive_stealth<E: EntropySource>(
        &self,
        entropy: &mut E,
        recipient_view: &Pubkey32,
        recipient_spend: &Pubkey32,
    ) -> Result<StealthMeta, PanopticError> {
        let view_point = CompressedEdwardsY(recipient_view.0)
            .decompress()
            .ok_or(PanopticError::StealthTagMismatch)?;
        if view_point.is_small_order() {
            return Err(PanopticError::StealthTagMismatch);
        }

        let mut seed = entropy.next_seed()?;
        let ephemeral_scalar = Scalar::from_bytes_mod_order(seed.0);
        scrub_bytes(&mut seed.0);
        if ephemeral_scalar == Scalar::ZERO {
            return Err(PanopticError::EntropyDepleted);
        }

        let ephemeral_point = ED25519_BASEPOINT_POINT * ephemeral_scalar;
        let mut shared_secret = (view_point * ephemeral_scalar).compress().to_bytes();

        let stealth_bytes = derive_stealth_address(&recipient_spend.0, &shared_secret)
            .map_err(|_| PanopticError::StealthTagMismatch)?;
        let view_tag = compute_view_tag(&shared_secret);
        scrub_bytes(&mut shared_secret);

        Ok(StealthMeta {
            ephemeral_pubkey: Pubkey32(ephemeral_point.compress().to_bytes()),
            stealth_pubkey: Pubkey32(stealth_bytes),
            view_tag,
            reserved: [0u8; 7],
        })
    }

    fn check_view_tag(self, view_secret: &Seed32, meta: &StealthMeta) -> bool {
        let Some(ephemeral_point) = CompressedEdwardsY(meta.ephemeral_pubkey.0).decompress() else {
            return false;
        };
        if ephemeral_point.is_small_order() {
            return false;
        }

        let view_scalar = Scalar::from_bytes_mod_order(view_secret.0);
        let mut shared_secret = (ephemeral_point * view_scalar).compress().to_bytes();
        let expected_tag = compute_view_tag(&shared_secret);
        scrub_bytes(&mut shared_secret);

        expected_tag == meta.view_tag
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ConstEntropy(u8);

    impl EntropySource for ConstEntropy {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), PanopticError> {
            dest.fill(self.0);
            Ok(())
        }
    }

    #[test]
    fn test_stealth_address_derivation_no_panic() {
        let spend_scalar = Scalar::from_bytes_mod_order([1u8; 32]);
        let spend_point = ED25519_BASEPOINT_POINT * spend_scalar;
        let spend_pubkey_bytes = spend_point.compress().to_bytes();
        let shared_secret = [42u8; 32];

        let stealth_address =
            derive_stealth_address(&spend_pubkey_bytes, &shared_secret).expect("derivation ok");
        assert_ne!(stealth_address, spend_pubkey_bytes);
    }

    #[test]
    fn abi_stealth_resolver_rundtrip_and_guards() {
        let resolver = DksapResolver;
        let view_seed = Seed32([0x11u8; 32]);
        let spend_seed = Seed32([0x22u8; 32]);

        let view_pubkey = Pubkey32(
            (ED25519_BASEPOINT_POINT * Scalar::from_bytes_mod_order(view_seed.0))
                .compress()
                .to_bytes(),
        );
        let spend_pubkey = Pubkey32(
            (ED25519_BASEPOINT_POINT * Scalar::from_bytes_mod_order(spend_seed.0))
            .compress()
            .to_bytes(),
        );

        let mut entropy = ConstEntropy(0x5A);
        let meta = resolver
            .derive_stealth(&mut entropy, &view_pubkey, &spend_pubkey)
            .expect("derive ok");

        assert_ne!(meta.stealth_pubkey, spend_pubkey);
        assert_ne!(meta.ephemeral_pubkey, Pubkey32::zeroed());
        assert!(resolver.check_view_tag(&view_seed, &meta));

        let mut tampered = meta;
        tampered.view_tag ^= 0xFF;
        assert!(!resolver.check_view_tag(&view_seed, &tampered));

        // Entropie nulle rejetee
        let mut zero_rng = ConstEntropy(0x00);
        assert!(matches!(
                resolver.derive_stealth(&mut zero_rng, &view_pubkey, &spend_pubkey),
                Err(PanopticError::EntropyDepleted)
        ));

        // Point d'identite (ordre faible) rejete
        let mut identity =[0u8; 32];
        identity[0] = 1;
        assert!(matches!(
                resolver.derive_stealth(&mut entropy, &Pubkey32(identity), &spend_pubkey),
                Err(PanopticError::StealthTagMismatch)
        ));
    }
}

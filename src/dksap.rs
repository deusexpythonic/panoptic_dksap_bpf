#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
    use curve25519_dalek::scalar::Scalar;

    #[test]
    fn test_stealth_address_derivation_no_panic() {
        // 1. Simulation d'une clé de dépense valide (Destinataire)
        let spend_scalar = Scalar::from_bytes_mod_order([1u8; 32]);
        let spend_point = &spend_scalar * &ED25519_BASEPOINT_TABLE;
        let spend_pubkey_bytes = spend_point.compress().to_bytes();

        // 2. Simulation d'un secret partagé généré par ECDH (Expéditeur)
        let shared_secret = [42u8; 32];

        // 3. Exécution de la loi
        let result = derive_stealth_address(&spend_pubkey_bytes, &shared_secret);

        // 4. Vérification de l'absence de panique et de la validité du retour
        assert!(result.is_ok());
        let stealth_address = result.unwrap();
        assert_ne!(stealth_address, spend_pubkey_bytes);
    }
}

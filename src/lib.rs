#![allow(unexpected_cfgs)]
#![no_std]
//! PANOPTIC/NULL x NULL/PATRONAGE
//! Parse the flesh. Encrypt the mind.
//! Operations: Read | Fork | Run | Exit

pub mod dksap;
pub use dksap::{derive_stealth_address, DksapResolver};

use solana_program::{
    account_info::AccountInfo,
    entrypoint,
    entrypoint::ProgramResult,
    program_error::ProgramError,
    pubkey::Pubkey,
};

// Déclaration de l'entrée de la machine virtuelle BPF
entrypoint!(process_instruction);

/// Le Noeud ne négocie pas. Il exige exactement 64 octets de matière brute.
///  [0..32] octets : spend_pubkey (Clé de dépense Ed25519)
///  [32..64] octets : shared_secret (Secret dérivé via X25519 ECDH)
pub fn process_instruction(
    _program_id: &Pubkey,
    _accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {

    // Invariant : Surface minimale. Si l'input n'est pas la loi (64 octets), on rejette.
    if instruction_data.len() != 64{
        return Err(ProgramError::InvalidInstructionData);
    }

    // Extraction chirurgicale de la matière
    let mut spend_pubkey = [0u8; 32];
    let mut shared_secret = [0u8; 32];
    spend_pubkey.copy_from_slice(&instruction_data[0..32]);
    shared_secret.copy_from_slice(&instruction_data[32..64]);

    // Exécution de la primitive (Run).
    //  Si la mathématique est violée (point invalide), la fonctio renvoie une erreur.
    let _stealth_address = dksap::derive_stealth_address(&spend_pubkey, &shared_secret)?;

    // Zéro état. Zéro rétention.Zéro profilage.
    // L'exécution mathématique est validée on-chain et le Noeud s'éteint (Exit).
    Ok(())
}

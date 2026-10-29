use ombrelle_core::{OmbrelleState, verify_umbrella_shield};
use solana_program::pubkey::Pubkey;
use solana_program::hash::hash;
use std::io::{self, Write};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn main() {
    // Le rythme de la forteresse : intervalles calés sur 82 BPM (environ 731ms, on utilise 820ms
    // pour la respiration)
    let tempo =Duration:: from_millis(820);

    // 1. L'appel à l'aventure
    println!("\n[TERMINAL SEEKER] :: INITIATION HORS-LIGNE");
    thread::sleep(tempo);
    println!("> L'identité est une illusion mesurable. Seul l'ancrage demeure.");
    thread::sleep(tempo);
    println!("> Invariant activé : PANOPTIC / NULL.");
    thread::sleep(tempo);

    // 2. Franchissement du Seuil (Saisie du Secret)
    print!("\n[?] Franchissez le seuil. Entrez la pré-image du bouclier : ");
    io::stdout().flush().unwrap();
    let mut provided_secret = String::new();
    io::stdin().read_line(&mut provided_secret).unwrap();
    let secret_bytes = provided_secret.trim().as_bytes();

    // 3. Le Ventre de la Baleine (Simulation du déploiement)
    println!("\n[?] Forge de l'ancre cryptographique en cours...");
    thread::sleep(tempo);

    let salt: u64 = 1718293847; // Sel statique pour la simulation
    let current_timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let deadLine = current_timestamp + 60; //Le Clock In expire dans 60 secondes exactement

    // Hachage originel pour le déploiement de l'Ombrelle
    let mut payload = secret_bytes.to_vec();
    payload.extend_from_slice(&salt.to_le_bytes());
    let expected_hash = hash(&payload).to_bytes();

    let ombrelle = OmbrelleState {
        anchor: Pubkey::new_unique(),
        blind_hash: expected_hash,
        entropy_shield: salt,
        expiration_time: deadLine,
        is_deployed: true,
};

println!("> Ombrelle déployée. Ancrage : {} ", ombrelle.anchor);
println!("> Famine de données confirmée. Aucun traceur en clair.");
thread::sleep(tempo);

// 4. L'Épreuve du Retour (Validation du Clock In)
println!("\n[?] Soumettre l'empreinte pour le Clock In ? (0/n) : ");
io::stdout().flush().unwrap();
let mut confirm = String::new();
io::stdin().read_line(&mut confirm).unwrap();

let validation_time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;

println!("\n[!] Évaluation du couperet...");
thread::sleep(tempo);

let is_valid = verify_umbrella_shield(secret_bytes, &ombrelle.blind_hash, ombrelle.entropy_shield, ombrelle.expiration_time, validation_time);

if is_valid {
    println!("> [SUCCÈS] Clock In validé. Le bouclier est intègre.");
    println!("> Le patronage peut commencer.");
} else {
    println!("> [ÉCHEC] Le bouclier a cédé.");
    if validation_time > ombrelle.expiration_time {
        println!("> Cause : La fenêtre d'opportunité temporelle est refermée.");
    } else {
        println!("> Cause : Distorsion de la pré-image.");
    }
}
println!("");
}

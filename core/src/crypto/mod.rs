pub mod age_engine;
pub mod hardware;
pub mod openpgp_engine;

pub use age_engine::{
    decrypt_with_hardware, decrypt_with_software_identities, encrypt_to_age_recipients,
    encrypt_to_piv_p256, extract_tagpq_mlkem_pubkey, generate_pq_keypair, generate_x25519_keypair,
    inspect_age_header, parse_age_envelope, piv_p256_tag, AgeError, AgeHeaderInspection, AgeStanza,
    Fido2IdentitySpec, PivIdentitySpec,
};
pub use hardware::{enforce_pin_lockout_guard, CardApplet, HardwareError, HardwareTransport};
pub use openpgp_engine::{
    build_ecdh_decipher_cryptogram, build_get_data_apdu, build_pso_decipher_apdu,
    build_select_openpgp_apdu, build_verify_pw1_decrypt_apdu, decrypt_openpgp_message_with_card,
    encrypt_openpgp_message, inspect_openpgp_public_keys, openpgp_card_decipher,
    parse_pw1_retries_from_c4, probe_openpgp_card, transceive_chained, OpenPgpCardSummary,
    OpenPgpError, OpenPgpPublicKeySummary,
};

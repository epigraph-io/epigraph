//! The anchor confirmation of an anchored enrollment (backlog 904b99cb,
//! e4dda9cb): the anchor's assertion admits ONE pending credential, of ONE
//! enrollment.
//!
//! * the challenge is a fixed function of a domain tag, the enrollment id,
//!   the pending credential's id and public key, and the nonce (known answer,
//!   computed independently), and the public key enters in a pinned byte form;
//! * an assertion made for one pending credential, or one enrollment, or one
//!   nonce, admits nothing for another;
//! * only the anchor's key verifies it, its counter must advance, and the
//!   anchor must still anchor (`check_anchor` re-run).
//!
//! Every test names the mutation of `src/` it was run against.

#[path = "support/soft_authenticator.rs"]
mod support;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use epigraph_passkey::{
    act_challenge, anchor_challenge, AaguidAllowlist, ActAnchor, AttestationPolicy, AttestedPolicy,
    PasskeyConfig, PasskeyError, Passkeys, PendingCredential, RegisteredPasskey, StoredPasskey,
    ACT_NONCE_LEN, ANCHOR_NONCE_LEN,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use support::{ClientUv, SoftAuthenticator, TestAttestation, ORIGIN, RP_ID};
use uuid::Uuid;

const MODEL: Uuid = Uuid::from_u128(0x2fc0_579f_8113_47ea_b116_bb5a_8db9_202a);
const SYNCED_MODEL: Uuid = Uuid::from_u128(0xcb69_481e_8ff7_4039_93ec_0a27_29a1_54a8);

fn rp(att: &TestAttestation, anchored: bool) -> Passkeys {
    Passkeys::new(PasskeyConfig {
        rp_id: RP_ID.into(),
        origin: ORIGIN.parse().unwrap(),
        policy: AttestationPolicy::Attested(AttestedPolicy {
            allowlist: Some(AaguidAllowlist {
                ca_pem: att.root_pem(),
                aaguids: [MODEL].into_iter().collect(),
            }),
            android_key_ca_pem: None,
            android_key_status_file: None,
            allow_synced_anchored: anchored,
        }),
    })
    .expect("relying party")
}

/// An allowlisted hardware passkey, registered through the attested ceremony.
async fn hardware(rp: &Passkeys, att: &TestAttestation) -> (SoftAuthenticator, RegisteredPasskey) {
    let (options, state) = rp.start_registration(Uuid::new_v4(), "op", "Op").unwrap();
    let mut auth = SoftAuthenticator::new(MODEL).hardware();
    let created = auth.register(ORIGIN, options, ClientUv::AsRequested).await;
    let reg = rp
        .finish_registration(&att.rewrap(&created), &state)
        .expect("CALIBRATION: the allowlisted key registers");
    (auth, reg)
}

/// An act confirmed by `auth`'s passkey `reg` as the act ceremony confirms
/// one, for an enrollment of `person` (`anchor_trust.rs`' helper): `reg` is
/// a first passkey, so its lineage is empty and complete.
async fn confirmed_anchor(
    rp: &Passkeys,
    auth: &mut SoftAuthenticator,
    reg: &RegisteredPasskey,
    person: Uuid,
) -> ActAnchor {
    let act = Uuid::new_v4();
    let digest = [0x5A_u8; 32];
    let nonce = [0xC3_u8; ACT_NONCE_LEN];
    let challenge = act_challenge(act, &digest, &nonce);
    let stored = StoredPasskey {
        passkey: reg.passkey.clone(),
        sign_count: 0,
    };
    let (options, state) = rp
        .start_authentication_deferring_counter(std::slice::from_ref(&stored), Some(&challenge))
        .unwrap();
    let assertion = rp
        .finish_authentication(&auth.authenticate(ORIGIN, options).await, &state)
        .expect("the confirmation verifies");
    ActAnchor {
        act_id: act,
        act_kind: "passkey.register".into(),
        act_outcome: Some("confirmed".into()),
        args_digest: digest.to_vec(),
        act_challenge_state: Some(json!({
            "v": 1,
            "ceremony": state.to_json(),
            "nonce": URL_SAFE_NO_PAD.encode(nonce),
        })),
        assertion_evidence: Some(assertion.evidence),
        enrollment_person: person,
        anchor_person: person,
        anchor_credential_id: reg.credential_id.clone(),
        anchor_passkey: reg.passkey.clone(),
        anchor_aaguid: reg.aaguid,
        anchor_attestation_format: reg.attestation_format.clone(),
        anchor_backup_eligible: reg.backup_eligible,
        anchor_revoked: false,
        anchor_lineage: vec![],
        anchor_lineage_complete: true,
    }
}

/// A synced passkey registered on the anchored path of `anchor`: what the
/// enrollment holds pending.
async fn pending(rp: &Passkeys, anchor: &ActAnchor) -> PendingCredential {
    let (options, state) = rp
        .start_anchored_registration(anchor.enrollment_person, "op", "Op")
        .expect("the anchored path is on");
    let mut synced = SoftAuthenticator::new(SYNCED_MODEL);
    let reg = rp
        .finish_anchored_registration(
            &synced
                .register(ORIGIN, options, ClientUv::AsRequested)
                .await,
            &state,
            anchor,
        )
        .expect("CALIBRATION: the synced passkey registers on the anchored path");
    PendingCredential {
        credential_id: reg.credential_id,
        passkey: reg.passkey,
    }
}

/// The confirmation's challenge is SHA-256 over the domain tag, the
/// enrollment id, the two digests and the nonce, in that order: a known
/// answer computed outside this crate (Python `hashlib`), so a reordering, a
/// dropped part or a changed tag fails. Each part moves it.
/// Mutations: the tag changed, the key digest dropped from the hash -> the
/// known answer fails.
#[test]
fn the_anchor_challenge_is_a_fixed_function_of_its_parts() {
    let enrollment: Uuid = "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap();
    let c = anchor_challenge(
        enrollment,
        &[0x11; 32],
        &[0x22; 32],
        &[0x33; ANCHOR_NONCE_LEN],
    );
    assert_eq!(
        hex(&c),
        "e98cb52c25156c4fc3f953439927379512abc0e5686b05f2b33a0f5f0870bf79"
    );
    for other in [
        anchor_challenge(Uuid::nil(), &[0x11; 32], &[0x22; 32], &[0x33; 32]),
        anchor_challenge(enrollment, &[0x12; 32], &[0x22; 32], &[0x33; 32]),
        anchor_challenge(enrollment, &[0x11; 32], &[0x23; 32], &[0x33; 32]),
        anchor_challenge(enrollment, &[0x11; 32], &[0x22; 32], &[0x34; 32]),
    ] {
        assert_ne!(other, c);
    }
}

/// The pending credential's commitment is SHA-256 of its credential id and
/// SHA-256 of its public key in the library's COSE key JSON form
/// (`{"type_":..,"key":{"EC_EC2":{"curve":..,"x":..,"y":..}}}`, field order as
/// declared, NOT the sorted order a stored `serde_json::Value` re-serializes
/// to), rebuilt here by hand from the stored credential: a library release
/// that changes that form changes every challenge and fails here first. A
/// pending credential whose stored credential is for another id commits to
/// nothing.
/// Mutation: `commitment` hashing the stored `Value` (sorted keys) -> the
/// key digest differs.
#[tokio::test]
async fn the_commitment_pins_the_public_keys_byte_form() {
    let att = TestAttestation::new("Allowlisted");
    let rp = rp(&att, true);
    let (mut hw, reg) = hardware(&rp, &att).await;
    let anchor = confirmed_anchor(&rp, &mut hw, &reg, Uuid::new_v4()).await;
    let p = pending(&rp, &anchor).await;
    let key = &p.passkey["cred"]["cred"];
    let ec2 = &key["key"]["EC_EC2"];
    let by_hand = format!(
        r#"{{"type_":"{}","key":{{"EC_EC2":{{"curve":"{}","x":"{}","y":"{}"}}}}}}"#,
        key["type_"].as_str().expect("type_"),
        ec2["curve"].as_str().expect("curve"),
        ec2["x"].as_str().expect("x"),
        ec2["y"].as_str().expect("y"),
    );
    let (credential, key_digest) = p.commitment().expect("it commits");
    assert_eq!(
        credential,
        <[u8; 32]>::from(Sha256::digest(&p.credential_id))
    );
    assert_eq!(
        key_digest,
        <[u8; 32]>::from(Sha256::digest(by_hand.as_bytes())),
        "{by_hand}"
    );
    let fp = p.fingerprint().expect("a fingerprint");
    assert_eq!(fp.len(), 24, "{fp}");
    assert_eq!(fp.split('-').count(), 5, "{fp}");

    let mut mismatched = p.clone();
    mismatched.credential_id[0] ^= 0xFF;
    assert!(
        matches!(mismatched.commitment(), Err(PasskeyError::Malformed { .. })),
        "a stored credential for another id commits to nothing"
    );
}

/// The anchor's assertion admits exactly the pending credential it was made
/// for, on exactly that enrollment: the same response, verified against a
/// DIFFERENT pending credential (another device registered on another
/// enrollment), against a different enrollment id, or with a different
/// stored nonce, is refused by the library (the challenge is recomputed and
/// does not match). CALIBRATION: verified as made, it is the anchor's
/// assertion.
/// Mutations: `finish_anchor_confirmation` taking the challenge from the
/// response instead of recomputing it -> all three verify; `anchor_challenge`
/// ignoring `key_digest` and `credential_digest` -> the other-credential case
/// verifies.
#[tokio::test]
async fn the_confirmation_admits_only_the_credential_and_enrollment_it_names() {
    let att = TestAttestation::new("Allowlisted");
    let rp = rp(&att, true);
    let (mut hw, reg) = hardware(&rp, &att).await;
    let person = Uuid::new_v4();
    let anchor = confirmed_anchor(&rp, &mut hw, &reg, person).await;
    let mine = pending(&rp, &anchor).await;
    let theirs = pending(&rp, &anchor).await;
    assert_ne!(mine.credential_id, theirs.credential_id);
    let enrollment = Uuid::new_v4();
    let nonce = [0x42_u8; ANCHOR_NONCE_LEN];

    let (options, state) = rp
        .start_anchor_confirmation(enrollment, &anchor, &mine, &nonce)
        .expect("started");
    assert_eq!(
        options["publicKey"]["allowCredentials"]
            .as_array()
            .map(|a| a
                .iter()
                .map(|c| c["id"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()),
        Some(vec![URL_SAFE_NO_PAD.encode(&reg.credential_id)]),
        "only the anchor is allowed"
    );
    assert_eq!(options["publicKey"]["userVerification"], "required");
    let response = hw.authenticate(ORIGIN, options).await;

    let refused = |r: Result<_, PasskeyError>, what: &str| {
        assert!(
            matches!(r, Err(PasskeyError::Refused(_))),
            "{what}: refused, got {r:?}"
        );
    };
    refused(
        rp.finish_anchor_confirmation(enrollment, &anchor, 0, &theirs, &state, &response),
        "another pending credential",
    );
    refused(
        rp.finish_anchor_confirmation(Uuid::new_v4(), &anchor, 0, &mine, &state, &response),
        "another enrollment",
    );
    let other_nonce = json!({
        "v": 1,
        "kind": "anchor_confirmation",
        "nonce": URL_SAFE_NO_PAD.encode([0x43_u8; ANCHOR_NONCE_LEN]),
    });
    refused(
        rp.finish_anchor_confirmation(enrollment, &anchor, 0, &mine, &other_nonce, &response),
        "a stored state with another nonce",
    );

    let a = rp
        .finish_anchor_confirmation(enrollment, &anchor, 0, &mine, &state, &response)
        .expect("CALIBRATION: the anchor's confirmation of its own credential verifies");
    assert_eq!(a.credential_id, reg.credential_id);
    let (credential, key) = mine.commitment().unwrap();
    assert_eq!(
        epigraph_passkey::evidence_challenge(&a.evidence).unwrap(),
        anchor_challenge(enrollment, &credential, &key, &nonce).to_vec(),
        "the evidence records the committed challenge"
    );
}

/// Only the ANCHOR's key confirms: another hardware passkey of the same
/// person (its own valid assertion over the very same challenge) is refused,
/// because the challenge is verified against the anchor's stored credential
/// only. Its counter must advance past the stored one. A state of another
/// kind is unusable. With the anchored path off, or an anchor that no
/// longer anchors (revoked), nothing is confirmed.
/// Mutations: `finish_anchor_confirmation` building the library state from
/// the served credentials of the stored state -> the other key verifies;
/// `start_authentication_inner(.., false)` -> `true` at the finish -> the
/// replayed counter verifies; the `check_anchor` re-run removed -> the
/// revoked anchor confirms.
#[tokio::test]
async fn only_a_live_anchor_with_an_advancing_counter_confirms() {
    let att = TestAttestation::new("Allowlisted");
    let rp_on = rp(&att, true);
    let (hw, reg) = hardware(&rp_on, &att).await;
    let mut hw = hw.counting();
    let (mut other, other_reg) = hardware(&rp_on, &att).await;
    let person = Uuid::new_v4();
    let anchor = confirmed_anchor(&rp_on, &mut hw, &reg, person).await;
    let other_anchor = confirmed_anchor(&rp_on, &mut other, &other_reg, person).await;
    let p = pending(&rp_on, &anchor).await;
    let enrollment = Uuid::new_v4();
    let nonce = [0x24_u8; ANCHOR_NONCE_LEN];

    // The other key's assertion over the SAME challenge (started as if it
    // were the anchor), verified against the real anchor.
    let (options, state) = rp_on
        .start_anchor_confirmation(enrollment, &other_anchor, &p, &nonce)
        .unwrap();
    let by_other = other.authenticate(ORIGIN, options).await;
    let r = rp_on.finish_anchor_confirmation(enrollment, &anchor, 0, &p, &state, &by_other);
    assert!(matches!(r, Err(PasskeyError::Refused(_))), "{r:?}");

    let (options, state) = rp_on
        .start_anchor_confirmation(enrollment, &anchor, &p, &nonce)
        .unwrap();
    let response = hw.authenticate(ORIGIN, options).await;
    let counter = 2; // the act confirmation asserted 1
    let r = rp_on.finish_anchor_confirmation(enrollment, &anchor, counter, &p, &state, &response);
    assert!(
        matches!(r, Err(PasskeyError::CounterRegressed)),
        "a counter that did not advance: {r:?}"
    );
    let wrong_kind = json!({"v": 1, "kind": "anchored", "nonce": state["nonce"]});
    let r = rp_on.finish_anchor_confirmation(enrollment, &anchor, 1, &p, &wrong_kind, &response);
    assert!(matches!(r, Err(PasskeyError::State(_))), "{r:?}");

    let revoked = ActAnchor {
        anchor_revoked: true,
        ..anchor.clone()
    };
    let r = rp_on.finish_anchor_confirmation(enrollment, &revoked, 1, &p, &state, &response);
    assert!(matches!(r, Err(PasskeyError::Anchor(_))), "{r:?}");
    let rp_off = rp(&att, false);
    let r = rp_off.finish_anchor_confirmation(enrollment, &anchor, 1, &p, &state, &response);
    assert!(matches!(r, Err(PasskeyError::Config(_))), "{r:?}");
    assert!(rp_off
        .start_anchor_confirmation(enrollment, &anchor, &p, &nonce)
        .is_err());

    let a = rp_on
        .finish_anchor_confirmation(enrollment, &anchor, 1, &p, &state, &response)
        .expect("CALIBRATION: the live anchor, its counter past the stored one");
    assert_eq!(a.counter, counter);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

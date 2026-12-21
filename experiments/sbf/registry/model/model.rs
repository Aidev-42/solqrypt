//! Host model of the M5.5 key registry.
//!
//! Compiles the exact `registry_policy.rs` and `registry_lifecycle.rs` used by the SBF
//! program, checks the STATE-MACHINE.md invariants exhaustively over states, operations
//! and proof conditions, and re-encodes the cross-implementation message vectors.
#![forbid(unsafe_code)]

#[path = "../registry_lifecycle.rs"]
pub mod registry_lifecycle;
#[path = "../registry_policy.rs"]
pub mod registry_policy;

#[cfg(test)]
mod tests {
    use super::registry_lifecycle as rl;
    use super::registry_policy::*;

    const STATES: [u8; 7] = [ABSENT, EMPTY, ENROLLING, PENDING_PROOF, ACTIVE, REVOKED, 6];
    const OPS: [u8; 12] = [
        0,
        BEGIN,
        SEAL,
        PRECOMPUTE,
        ACTIVATE,
        CANCEL,
        INCREMENT,
        REVOKE,
        CLOSE_REVOKED,
        ROTATE,
        RECOVER,
        11,
    ];
    const NEEDS_PROOF: [u8; 3] = [ACTIVATE, INCREMENT, REVOKE];

    /// Every combination of state, operation and proof condition.
    fn all_cases(
        mut check: impl FnMut((u8, u64, u64), u8, (bool, u64, u64), u64, u64, Option<(u8, u64, u64)>),
    ) {
        for state in STATES {
            for (generation, sequence) in [
                (0u64, 0u64),
                (3, 7),
                (u64::MAX - 1, u64::MAX - 1),
                (u64::MAX, u64::MAX),
            ] {
                for op in OPS {
                    for verified in [false, true] {
                        for (dg, dn) in [(0u64, 0u64), (1, 0), (0, 1)] {
                            for (slot, expiry) in [(100u64, 100u64), (100, 99), (0, u64::MAX)] {
                                let proof = (
                                    verified,
                                    generation.wrapping_sub(dg),
                                    sequence.wrapping_sub(dn),
                                );
                                let next =
                                    step((state, generation, sequence), op, proof, slot, expiry);
                                check((state, generation, sequence), op, proof, slot, expiry, next);
                            }
                        }
                    }
                }
            }
        }
    }

    fn proof_ok(identity: (u8, u64, u64), proof: (bool, u64, u64), slot: u64, expiry: u64) -> bool {
        proof.0
            && proof.1 == identity.1
            && proof.2 == identity.2
            && slot <= expiry
            && identity.2 < u64::MAX
    }

    #[test]
    fn l1_generation_and_sequence_never_decrease() {
        all_cases(|(_, g, s), _, _, _, _, next| {
            if let Some((_, ng, ns)) = next {
                assert!(ng >= g && ns >= s);
            }
        });
    }

    #[test]
    fn l3_active_and_revoked_are_left_only_through_ml_dsa_proofs() {
        all_cases(|id, op, proof, slot, expiry, next| match id.0 {
            ACTIVE => match next {
                None => {}
                Some((ACTIVE, _, _)) => {
                    assert!(op == INCREMENT && proof_ok(id, proof, slot, expiry))
                }
                Some((REVOKED, _, _)) => assert!(op == REVOKE && proof_ok(id, proof, slot, expiry)),
                Some(other) => panic!("ACTIVE left to {other:?} by op {op}"),
            },
            REVOKED => {
                if let Some(n) = next {
                    assert!(op == CLOSE_REVOKED && n == id, "REVOKED is terminal");
                }
            }
            _ => {}
        });
    }

    #[test]
    fn proof_operations_require_a_valid_unexpired_proof_for_the_current_generation_and_nonce() {
        all_cases(|id, op, proof, slot, expiry, next| {
            if let (true, Some(after)) = (NEEDS_PROOF.contains(&op), next) {
                assert!(proof_ok(id, proof, slot, expiry));
                assert_eq!(after.2, id.2 + 1, "the nonce is consumed exactly once");
            }
        });
    }

    #[test]
    fn exact_transition_table() {
        all_cases(|id, op, proof, slot, expiry, next| {
            let (state, g, s) = id;
            let ok = proof_ok(id, proof, slot, expiry);
            let expected = match (state, op) {
                (ABSENT | EMPTY, BEGIN) => Some((ENROLLING, g, s)),
                (ENROLLING, SEAL) => Some((PENDING_PROOF, g, s)),
                (PENDING_PROOF, PRECOMPUTE) => Some((PENDING_PROOF, g, s)),
                (PENDING_PROOF, ACTIVATE) if ok => Some((ACTIVE, g, s + 1)),
                (ENROLLING | PENDING_PROOF, CANCEL) if g < u64::MAX => Some((EMPTY, g + 1, s)),
                (ACTIVE, INCREMENT) if ok => Some((ACTIVE, g, s + 1)),
                (ACTIVE, REVOKE) if ok => Some((REVOKED, g, s + 1)),
                (REVOKED, CLOSE_REVOKED) => Some((REVOKED, g, s)),
                _ => None,
            };
            assert_eq!(next, expected, "state {state} op {op} proof {proof:?}");
        });
    }

    #[test]
    fn rotation_and_recovery_are_always_rejected() {
        all_cases(|_, op, _, _, _, next| {
            if op == ROTATE || op == RECOVER {
                assert_eq!(next, None);
            }
        });
    }

    #[test]
    fn cancellation_always_advances_the_generation_and_kills_old_proofs() {
        // Enroll, cancel, re-enroll: the proof made for generation 0 cannot activate.
        let id = step((ABSENT, 0, 0), BEGIN, (false, 0, 0), 0, 0).unwrap();
        let id = step(id, SEAL, (false, 0, 0), 0, 0).unwrap();
        let old_proof = (true, 0, 0);
        let id = step(id, CANCEL, (false, 0, 0), 0, 0).unwrap();
        assert_eq!(id, (EMPTY, 1, 0));
        let id = step(id, BEGIN, (false, 0, 0), 0, 0).unwrap();
        let id = step(id, SEAL, (false, 0, 0), 0, 0).unwrap();
        assert_eq!(step(id, ACTIVATE, old_proof, 10, 20), None);
        assert_eq!(
            step(id, ACTIVATE, (true, 1, 0), 10, 20),
            Some((ACTIVE, 1, 1))
        );
    }

    #[test]
    fn complete_lifecycle_and_replay() {
        let mut id = (ABSENT, 0, 0);
        for op in [BEGIN, SEAL, PRECOMPUTE, PRECOMPUTE] {
            id = step(id, op, (false, 0, 0), 0, 0).unwrap();
        }
        assert_eq!(
            step(id, ACTIVATE, (true, 0, 0), 200, 100),
            None,
            "expired proof"
        );
        id = step(id, ACTIVATE, (true, 0, 0), 100, 100).unwrap();
        assert_eq!(id, (ACTIVE, 0, 1));
        assert_eq!(
            step(id, ACTIVATE, (true, 0, 0), 100, 100),
            None,
            "activation replay"
        );
        assert_eq!(
            step(id, BEGIN, (false, 0, 0), 0, 0),
            None,
            "no re-enrollment while active"
        );
        assert_eq!(
            step(id, CANCEL, (false, 0, 0), 0, 0),
            None,
            "no classical cancellation while active"
        );
        for nonce in 1..4 {
            assert_eq!(
                step(id, INCREMENT, (true, 0, nonce - 1), 0, 9),
                None,
                "increment replay"
            );
            id = step(id, INCREMENT, (true, 0, nonce), 0, 9).unwrap();
        }
        assert_eq!(
            step(id, REVOKE, (false, 0, 4), 0, 9),
            None,
            "revocation needs an ML-DSA signature"
        );
        id = step(id, REVOKE, (true, 0, 4), 0, 9).unwrap();
        assert_eq!(id, (REVOKED, 0, 5));
        for op in OPS {
            for proof in [(true, 0, 5), (true, 0, 4)] {
                let next = step(id, op, proof, 0, 9);
                assert!(next.is_none() || (op == CLOSE_REVOKED && next == Some(id)));
            }
        }
    }

    #[test]
    fn message_encoding_layout() {
        let m = rl::encode_message(&rl::MessageFields {
            kind: rl::MSG_REVOCATION,
            network: &[0x11; 32],
            program: &[0x22; 32],
            owner: &[0x33; 32],
            key_digest: &[0x44; 32],
            generation: 0x0102030405060708,
            nonce: 0x1112131415161718,
            expiry: 0x2122232425262728,
        });
        assert_eq!(&m[0..8], b"SolQrypt");
        assert_eq!((m[8], m[9]), (3, 1));
        assert!(m[10..42].iter().all(|b| *b == 0x11) && m[42..74].iter().all(|b| *b == 0x22));
        assert!(m[74..106].iter().all(|b| *b == 0x33) && m[106..138].iter().all(|b| *b == 0x44));
        assert_eq!(&m[138..146], &[8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(
            &m[146..154],
            &[0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]
        );
        assert_eq!(
            &m[154..162],
            &[0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21]
        );
        // Never collides with the M5.x counter intent, which starts "SolQrypt/counter".
        assert_ne!(m[8], b'/');
    }

    fn field<'a>(object: &'a str, name: &str) -> &'a str {
        let key = format!("\"{name}\": ");
        let start = object
            .find(&key)
            .unwrap_or_else(|| panic!("missing {name}"))
            + key.len();
        let rest = &object[start..];
        let rest = rest.strip_prefix('"').unwrap_or(rest);
        let end = rest.find(['"', ',', '\n']).unwrap();
        &rest[..end]
    }

    fn bytes32(text: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn cross_implementation_message_vectors() {
        let doc = include_str!("../vectors/message-vectors.json");
        let objects: Vec<&str> = doc.split("\"name\": ").skip(1).collect();
        assert_eq!(objects.len(), 8);
        for object in objects {
            let encoded = rl::encode_message(&rl::MessageFields {
                kind: field(object, "kind").parse().unwrap(),
                network: &bytes32(field(object, "network")),
                program: &bytes32(field(object, "program")),
                owner: &bytes32(field(object, "owner")),
                key_digest: &bytes32(field(object, "keyDigest")),
                generation: field(object, "generation").parse().unwrap(),
                nonce: field(object, "nonce").parse().unwrap(),
                expiry: field(object, "expiry").parse().unwrap(),
            });
            let hex: String = encoded.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, field(object, "encoded"), "{}", &object[..40]);
        }
    }

    #[test]
    fn account_layouts_round_trip_and_reject_corruption() {
        let mut identity = vec![0u8; rl::IDENTITY_LEN];
        rl::write_identity(&mut identity, 254, &[2; 32], &[9; 32]).unwrap();
        let record = rl::parse_identity(&identity).unwrap();
        assert_eq!(
            (record.state, record.generation, record.sequence),
            (EMPTY, 0, 0)
        );
        assert!(
            rl::write_identity(&mut identity, 254, &[2; 32], &[9; 32]).is_err(),
            "no reinitialization"
        );
        for offset in [0, 8, 10, 11, 14, rl::ID_RESERVED, rl::IDENTITY_LEN - 1] {
            let mut bad = identity.clone();
            bad[offset] ^= 1;
            assert!(
                rl::parse_identity(&bad).is_err(),
                "identity offset {offset}"
            );
        }
        for state in [0u8, 6, 255] {
            let mut bad = identity.clone();
            bad[rl::ID_STATE] = state;
            assert!(rl::parse_identity(&bad).is_err());
        }
        assert!(rl::parse_identity(&identity[..rl::IDENTITY_LEN - 1]).is_err());

        let mut key = vec![0u8; rl::KEY_ACCOUNT_LEN];
        rl::write_key_header(&mut key, 1, &[7; 32], 3).unwrap();
        let header = rl::parse_key(&key).unwrap();
        assert_eq!(
            (header.state, header.received, header.generation),
            (rl::KEY_STATE_UPLOADING, 0, 3)
        );
        assert_eq!(rl::key_upload(&header, 0, rl::KEY_CHUNK), Ok(rl::KEY_CHUNK));
        for (offset, len) in [
            (1, rl::KEY_CHUNK),
            (0, rl::KEY_CHUNK - 1),
            (0, rl::KEY_CHUNK + 1),
            (rl::KEY_CHUNK, rl::KEY_CHUNK),
        ] {
            assert!(
                rl::key_upload(&header, offset, len).is_err(),
                "upload {offset} {len}"
            );
        }
        // A sealed key must have every byte and a digest; it accepts no upload.
        key[rl::KA_STATE] = rl::KEY_STATE_SEALED;
        assert!(rl::parse_key(&key).is_err());
        key[rl::KA_RECEIVED..rl::KA_RECEIVED + 2]
            .copy_from_slice(&(rl::KEY_BYTES as u16).to_le_bytes());
        key[rl::KA_DIGEST] = 1;
        let sealed = rl::parse_key(&key).unwrap();
        assert!(rl::key_upload(&sealed, rl::KEY_BYTES, rl::KEY_CHUNK).is_err());

        let mut stage = vec![0u8; rl::STAGE_LEN];
        rl::write_stage_header(&mut stage, 3, &[4; 32], &[5; 32]).unwrap();
        assert_eq!(rl::parse_stage(&stage).unwrap().used, 0);
        stage[rl::ST_USED..rl::ST_USED + 2].copy_from_slice(&3310u16.to_le_bytes());
        assert!(rl::parse_stage(&stage).is_err());

        let mut counter = vec![0u8; rl::COUNTER_LEN];
        rl::write_counter(&mut counter, 2, &[5; 32]).unwrap();
        assert_eq!(rl::counter_increment(&mut counter, 1), Ok(1));
        assert_eq!(rl::counter_increment(&mut counter, 2), Ok(2));
        assert_eq!(rl::parse_counter(&counter).unwrap().last_nonce, 2);
    }

    #[test]
    fn decode_and_error_codes() {
        assert_eq!(rl::decode(&[0; 19]), None);
        assert_eq!(rl::decode(&[1; 19]), None);
        assert_eq!(
            rl::decode(&[rl::TAG_ROTATE]),
            Some(Ok(rl::Instruction::Unsupported))
        );
        assert_eq!(
            rl::decode(&[rl::TAG_RECOVER, 1, 2, 3]),
            Some(Ok(rl::Instruction::Unsupported))
        );
        assert_eq!(
            rl::decode(&[rl::TAG_ACTIVATE, 0]),
            Some(Err(rl::Error::InvalidInstruction))
        );
        assert_eq!(
            rl::decode(&[2]),
            Some(Err(rl::Error::InvalidInstruction)),
            "the M5.x verify tag is not accepted"
        );
        assert_eq!(
            rl::decode(&[rl::TAG_UPLOAD_KEY, 0xd0, 0x03, 9]),
            Some(Ok(rl::Instruction::UploadKey {
                offset: 976,
                chunk: &[9]
            }))
        );
        let all = [
            rl::Error::InvalidIdentity,
            rl::Error::InvalidKeyAccount,
            rl::Error::InvalidStage,
            rl::Error::InvalidCounter,
            rl::Error::Unauthorized,
            rl::Error::InvalidState,
            rl::Error::InvalidUpload,
            rl::Error::NonceMismatch,
            rl::Error::Expired,
            rl::Error::StageIncomplete,
            rl::Error::AddressMismatch,
            rl::Error::AccountAliasing,
            rl::Error::Unsupported,
            rl::Error::InvalidInstruction,
            rl::Error::PrecomputeMismatch,
        ];
        for (i, a) in all.iter().enumerate() {
            assert!(
                a.code() >= 0x60 && a.code() != 65,
                "disjoint from M5.4.1 (0x50..0x5c) and 65"
            );
            for b in &all[i + 1..] {
                assert_ne!(a.code(), b.code());
            }
        }
    }
}

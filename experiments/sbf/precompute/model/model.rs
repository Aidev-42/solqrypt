//! Host model of the M5.4.1 precomputation lifecycle.
//!
//! Compiles the exact `lifecycle.rs` used by the SBF program and checks the
//! STATE-MACHINE.md invariants exhaustively over every state, length, cursor and
//! instruction argument in range (plus boundary values beyond it).
#![forbid(unsafe_code)]

#[path = "../lifecycle.rs"]
pub mod lifecycle;

#[cfg(test)]
mod tests {
    use super::lifecycle::*;

    const STATES: [u8; 6] = [
        0,
        STATE_INITIALIZING,
        STATE_DERIVING,
        STATE_FINALIZED,
        4,
        255,
    ];
    const LENGTHS: [usize; 9] = [
        0,
        HEADER_LEN + KEY_BYTES - 1,
        ALLOC_STEP,
        2 * ALLOC_STEP,
        3 * ALLOC_STEP,
        ACCOUNT_LEN - 1,
        ACCOUNT_LEN,
        ACCOUNT_LEN + 1,
        4 * ALLOC_STEP,
    ];

    /// A well-formed account in `state` with `cursor`, of the length the state requires.
    fn account(state: u8, cursor: u16) -> Vec<u8> {
        let len = if state == STATE_INITIALIZING {
            ALLOC_STEP
        } else {
            ACCOUNT_LEN
        };
        let mut data = vec![0u8; ALLOC_STEP];
        let key = [7u8; KEY_BYTES];
        let fields = InitFields {
            bump: 254,
            program: &[2; 32],
            authority: &[9; 32],
            key_account: &[3; 32],
            key_digest: &[5; 32],
            recipient: &[6; 32],
            init_slot: 100,
            key: &key,
        };
        write_initial(&mut data, &fields).unwrap();
        data.resize(len, 0);
        data[OFF_STATE] = state;
        data[OFF_CURSOR..OFF_CURSOR + 2].copy_from_slice(&cursor.to_le_bytes());
        if state == STATE_FINALIZED {
            data[OFF_COMMITMENT] = 1;
        }
        data
    }

    #[test]
    fn layout_regions_tile_the_account() {
        let mut covered = vec![false; ACCOUNT_LEN];
        for byte in covered.iter_mut().take(OFF_TR) {
            *byte = true;
        }
        for task in 0..TASKS {
            let (offset, len) = task_region(task).unwrap();
            assert!(offset.is_multiple_of(8) && offset >= OFF_TR && offset + len <= ACCOUNT_LEN);
            for byte in &mut covered[offset..offset + len] {
                assert!(!*byte, "task {task} overlaps another region");
                *byte = true;
            }
        }
        assert!(covered.iter().all(|b| *b), "regions leave a gap");
        assert_eq!(task_region(TASKS), None);
        assert_eq!(task_region(u16::MAX), None);
        assert_eq!(task_region(0), Some((OFF_TR, TR_BYTES)));
        assert_eq!(task_region(1), Some((OFF_T1HAT, POLY_BYTES)));
        assert_eq!(task_region(7), Some((OFF_AHAT, POLY_BYTES)));
        // A hat entry (row 5, column 4) is the last task.
        assert_eq!(
            task_region(7 + 5 * 5 + 4),
            Some((ACCOUNT_LEN - POLY_BYTES, POLY_BYTES))
        );
    }

    #[test]
    fn parse_accepts_only_consistent_headers() {
        for state in STATES {
            for cursor in 0..=TASKS + 2 {
                for len in LENGTHS {
                    let mut data = account(STATE_DERIVING, 0);
                    data.resize(len.max(HEADER_LEN + KEY_BYTES), 0);
                    data.truncate(len);
                    if data.len() < HEADER_LEN + KEY_BYTES {
                        assert_eq!(parse(&data), Err(Error::InvalidAccount));
                        continue;
                    }
                    data[OFF_STATE] = state;
                    data[OFF_CURSOR..OFF_CURSOR + 2].copy_from_slice(&cursor.to_le_bytes());
                    if state == STATE_FINALIZED {
                        data[OFF_COMMITMENT] = 1;
                    }
                    let expected = length_allowed(state, len)
                        && match state {
                            STATE_INITIALIZING => cursor == 0,
                            STATE_DERIVING => cursor <= TASKS,
                            STATE_FINALIZED => cursor == TASKS,
                            _ => false,
                        };
                    assert_eq!(
                        parse(&data).is_ok(),
                        expected,
                        "state {state} cursor {cursor} len {len}"
                    );
                }
            }
        }
    }

    #[test]
    fn parse_rejects_every_constant_field_change() {
        let good = account(STATE_FINALIZED, TASKS);
        assert!(parse(&good).is_ok());
        let fields = [
            OFF_DISCRIMINATOR,
            OFF_DISCRIMINATOR + 7,
            OFF_VERSION,
            OFF_VERSION + 1,
            OFF_ALGORITHM,
            OFF_PARAMETER_SET,
        ];
        for offset in fields.into_iter().chain(OFF_RESERVED..HEADER_LEN) {
            let mut data = good.clone();
            data[offset] ^= 1;
            assert_eq!(parse(&data), Err(Error::InvalidAccount), "offset {offset}");
        }
        // The commitment must be set exactly when FINALIZED.
        let mut data = good.clone();
        data[OFF_COMMITMENT] = 0;
        assert_eq!(parse(&data), Err(Error::InvalidAccount));
        let mut data = account(STATE_DERIVING, TASKS);
        data[OFF_COMMITMENT] = 1;
        assert_eq!(parse(&data), Err(Error::InvalidAccount));
    }

    #[test]
    fn write_initial_requires_a_fresh_zeroed_allocation() {
        let key = [1u8; KEY_BYTES];
        let fields = InitFields {
            bump: 1,
            program: &[0; 32],
            authority: &[0; 32],
            key_account: &[0; 32],
            key_digest: &[0; 32],
            recipient: &[0; 32],
            init_slot: 0,
            key: &key,
        };
        assert!(write_initial(&mut vec![0u8; ALLOC_STEP - 1], &fields).is_err());
        assert!(write_initial(&mut vec![0u8; ACCOUNT_LEN], &fields).is_err());
        let mut dirty = vec![0u8; ALLOC_STEP];
        dirty[ALLOC_STEP - 1] = 1;
        assert!(write_initial(&mut dirty, &fields).is_err());
        let mut data = vec![0u8; ALLOC_STEP];
        write_initial(&mut data, &fields).unwrap();
        let header = parse(&data).unwrap();
        assert_eq!(
            (header.state, header.cursor, header.commitment),
            (STATE_INITIALIZING, 0, [0; 32])
        );
        assert_eq!(&data[OFF_KEY..OFF_KEY + KEY_BYTES], &key[..]);
        // Re-initialization of a written account is impossible.
        assert!(write_initial(&mut data, &fields).is_err());
    }

    #[test]
    fn grow_reaches_exactly_the_final_length_then_stops() {
        let mut len = ALLOC_STEP;
        let mut state = STATE_INITIALIZING;
        let mut steps = 0;
        while state == STATE_INITIALIZING {
            let (next, next_state) = grow(state, len).unwrap();
            assert!(next > len && next - len <= ALLOC_STEP);
            len = next;
            state = next_state;
            steps += 1;
        }
        assert_eq!((len, state, steps), (ACCOUNT_LEN, STATE_DERIVING, 3));
        for state in STATES {
            for len in LENGTHS {
                let allowed = state == STATE_INITIALIZING && length_allowed(state, len);
                assert_eq!(grow(state, len).is_ok(), allowed, "state {state} len {len}");
            }
        }
    }

    #[test]
    fn derive_is_strictly_ordered_and_bounded() {
        for state in STATES {
            for cursor in 0..=TASKS + 1 {
                for start in 0..=TASKS + 1 {
                    for count in [0, 1, 2, 7, 15, 16, 17, u16::MAX] {
                        let result = derive(state, cursor, start, count);
                        let ok = state == STATE_DERIVING
                            && start == cursor
                            && (1..=MAX_TASKS_PER_INSTRUCTION).contains(&count)
                            && u32::from(start) + u32::from(count) <= u32::from(TASKS);
                        assert_eq!(result.is_ok(), ok, "{state} {cursor} {start} {count}");
                        if let Ok(end) = result {
                            assert_eq!(end, start + count);
                            assert!(end > cursor, "cursor must advance");
                        }
                    }
                }
            }
        }
        // Overflow of start + count is rejected, not wrapped.
        assert_eq!(
            derive(STATE_DERIVING, u16::MAX, u16::MAX, 16),
            Err(Error::InvalidTaskRange)
        );
    }

    #[test]
    fn every_ordered_schedule_reaches_all_tasks_exactly_once() {
        for chunk in 1..=MAX_TASKS_PER_INSTRUCTION {
            let mut cursor = 0;
            let mut seen = [0u8; TASKS as usize];
            while cursor < TASKS {
                let count = chunk.min(TASKS - cursor);
                let end = derive(STATE_DERIVING, cursor, cursor, count).unwrap();
                for task in cursor..end {
                    seen[task as usize] += 1;
                }
                // Replaying the same step (stale start) is rejected.
                assert!(derive(STATE_DERIVING, end, cursor, count).is_err());
                cursor = end;
            }
            assert!(seen.iter().all(|n| *n == 1));
            assert!(finalize(STATE_DERIVING, cursor).is_ok());
        }
    }

    #[test]
    fn finalize_close_and_verify_rules() {
        for state in STATES {
            for cursor in 0..=TASKS + 1 {
                assert_eq!(
                    finalize(state, cursor).is_ok(),
                    state == STATE_DERIVING && cursor == TASKS
                );
                assert_eq!(
                    verify(state, cursor).is_ok(),
                    state == STATE_FINALIZED && cursor == TASKS
                );
            }
            let closable = matches!(state, STATE_INITIALIZING | STATE_DERIVING | STATE_FINALIZED);
            assert_eq!(close(state).is_ok(), closable);
        }
    }

    #[test]
    fn decode_separates_lifecycle_tags_from_uploads() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[0; 19]), None);
        assert_eq!(decode(&[1; 19]), None);
        assert_eq!(
            decode(&[2]),
            None,
            "the original verify tag is not a lifecycle instruction"
        );
        assert_eq!(decode(&[TAG_INIT]), Some(Ok(Instruction::Init)));
        assert_eq!(decode(&[TAG_GROW]), Some(Ok(Instruction::Grow)));
        assert_eq!(
            decode(&[TAG_DERIVE, 7, 0, 15, 0]),
            Some(Ok(Instruction::Derive {
                start: 7,
                count: 15
            }))
        );
        assert_eq!(decode(&[TAG_FINALIZE]), Some(Ok(Instruction::Finalize)));
        assert_eq!(decode(&[TAG_CLOSE]), Some(Ok(Instruction::Close)));
        assert_eq!(decode(&[TAG_VERIFY]), Some(Ok(Instruction::Verify)));
        for tag in TAG_INIT..=TAG_VERIFY {
            assert_eq!(
                decode(&[tag, 0, 0, 0, 0, 0, 0]),
                Some(Err(Error::InvalidInstruction))
            );
        }
        assert_eq!(
            decode(&[TAG_DERIVE, 0, 0, 1]),
            Some(Err(Error::InvalidInstruction))
        );
    }

    #[test]
    fn error_codes_are_distinct_and_disjoint_from_the_signature_code() {
        let all = [
            Error::InvalidAccount,
            Error::KeyMismatch,
            Error::AddressMismatch,
            Error::IntegrityMismatch,
            Error::CoefficientRange,
            Error::Unauthorized,
            Error::InvalidTransition,
            Error::InvalidTaskRange,
            Error::AccountAliasing,
            Error::RecipientMismatch,
            Error::AccountNotEmpty,
            Error::InvalidKeyAccount,
            Error::InvalidInstruction,
        ];
        for (i, a) in all.iter().enumerate() {
            assert_ne!(a.code(), 65);
            for b in &all[i + 1..] {
                assert_ne!(a.code(), b.code());
            }
        }
    }
}

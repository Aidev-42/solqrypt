//! M5.6 P3 host check (experimental, no dependencies).
//!
//! Compiles the unchanged M5.5 `registry_lifecycle.rs` and `registry_policy.rs` and checks the
//! fixtures of the TypeScript client (`sdk/registry/test/fixtures/`):
//!
//! - every message vector (M5.5 and M5.6) is re-encoded byte for byte by `encode_message`;
//! - every identity, key, stage and counter account captured from LiteSVM parses with the
//!   program's own parsers, so the TypeScript decoders are compared with the same accepted set.
#![forbid(unsafe_code)]

#[path = "../../registry/registry_lifecycle.rs"]
pub mod registry_lifecycle;
#[path = "../../registry/registry_policy.rs"]
pub mod registry_policy;

#[cfg(test)]
mod tests {
    use super::registry_lifecycle as rl;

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

    fn bytes(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn bytes32(text: &str) -> [u8; 32] {
        bytes(text).try_into().unwrap()
    }

    fn check_messages(doc: &str, expected: usize) -> usize {
        let objects: Vec<&str> = doc.split("\"name\": ").skip(1).collect();
        assert_eq!(objects.len(), expected);
        for object in &objects {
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
        objects.len()
    }

    #[test]
    fn message_vectors_m55_and_m56() {
        let m55 = check_messages(
            include_str!("../../registry/vectors/message-vectors.json"),
            8,
        );
        let m56 = check_messages(
            include_str!("../../../../sdk/registry/test/fixtures/message-vectors-m56.json"),
            8,
        );
        println!("{{\"m55\": {m55}, \"m56\": {m56}}}");
    }

    #[test]
    fn litesvm_account_fixtures_parse_with_the_program_parsers() {
        let doc = include_str!("../../../../sdk/registry/test/fixtures/account-fixtures.json");
        let mut parsed = [0usize; 4];
        for object in doc.split("\"label\": ").skip(1) {
            let label = &object[1..object[1..].find('"').unwrap() + 1];
            if !object.contains("\"data\": ") || field(object, "exists") != "true" {
                continue;
            }
            let data = bytes(field(object, "data"));
            match label {
                "identity" => {
                    rl::parse_identity(&data).unwrap();
                    parsed[0] += 1;
                }
                "key" => {
                    rl::parse_key(&data).unwrap();
                    parsed[1] += 1;
                }
                "stage" => {
                    rl::parse_stage(&data).unwrap();
                    parsed[2] += 1;
                }
                "counter" => {
                    rl::parse_counter(&data).unwrap();
                    parsed[3] += 1;
                }
                _ => {}
            }
        }
        assert!(parsed.iter().all(|n| *n > 0), "{parsed:?}");
        println!(
            "{{\"identity\": {}, \"key\": {}, \"stage\": {}, \"counter\": {}}}",
            parsed[0], parsed[1], parsed[2], parsed[3]
        );
    }
}

//! Result codes of the C interface. The numbers are the contract with src/ssh_ffi.h; the
//! test below reads that header and fails when the two disagree.

pub const PF_SSH_OK: i32 = 0;
pub const PF_SSH_BAD_ARG: i32 = 1;
pub const PF_SSH_TIMEOUT: i32 = 2;
pub const PF_SSH_PROTOCOL: i32 = 3;
pub const PF_SSH_HOSTKEY_UNCONFIRMED: i32 = 4;
pub const PF_SSH_HOSTKEY_MISMATCH: i32 = 5;
pub const PF_SSH_AUTH_FAILED: i32 = 6;
pub const PF_SSH_BAD_KEY: i32 = 7;
pub const PF_SSH_CHANNEL_REFUSED: i32 = 8;
pub const PF_SSH_FORWARD_REFUSED: i32 = 9;
pub const PF_SSH_CLOSED: i32 = 10;
pub const PF_SSH_INTERNAL: i32 = 11;

pub const PF_SSH_AUTH_PASSWORD: i32 = 1;
pub const PF_SSH_AUTH_KEY: i32 = 2;

#[cfg(test)]
const ALL: &[(&str, i32)] = &[
    ("PF_SSH_OK", PF_SSH_OK),
    ("PF_SSH_BAD_ARG", PF_SSH_BAD_ARG),
    ("PF_SSH_TIMEOUT", PF_SSH_TIMEOUT),
    ("PF_SSH_PROTOCOL", PF_SSH_PROTOCOL),
    ("PF_SSH_HOSTKEY_UNCONFIRMED", PF_SSH_HOSTKEY_UNCONFIRMED),
    ("PF_SSH_HOSTKEY_MISMATCH", PF_SSH_HOSTKEY_MISMATCH),
    ("PF_SSH_AUTH_FAILED", PF_SSH_AUTH_FAILED),
    ("PF_SSH_BAD_KEY", PF_SSH_BAD_KEY),
    ("PF_SSH_CHANNEL_REFUSED", PF_SSH_CHANNEL_REFUSED),
    ("PF_SSH_FORWARD_REFUSED", PF_SSH_FORWARD_REFUSED),
    ("PF_SSH_CLOSED", PF_SSH_CLOSED),
    ("PF_SSH_INTERNAL", PF_SSH_INTERNAL),
    ("PF_SSH_AUTH_PASSWORD", PF_SSH_AUTH_PASSWORD),
    ("PF_SSH_AUTH_KEY", PF_SSH_AUTH_KEY),
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    // Every "PF_SSH_NAME = <n>" line of the header, comments stripped.
    fn header_codes() -> BTreeMap<String, i32> {
        let header = include_str!("../../../src/ssh_ffi.h");
        let mut found = BTreeMap::new();
        for line in header.lines() {
            let code = line.split("/*").next().unwrap_or("").trim().trim_end_matches(',');
            if let Some((name, value)) = code.split_once('=') {
                let name = name.trim();
                if name.starts_with("PF_SSH_") {
                    let v: i32 = value.trim().parse().unwrap_or_else(|_| panic!("{name}: not a number"));
                    assert!(found.insert(name.to_string(), v).is_none(), "{name} twice in the header");
                }
            }
        }
        found
    }

    #[test]
    fn header_and_rust_agree() {
        let header = header_codes();
        for (name, value) in super::ALL {
            assert_eq!(header.get(*name), Some(value), "{name}");
        }
        assert_eq!(header.len(), super::ALL.len(), "the header names a code Rust does not: {header:?}");
    }
}

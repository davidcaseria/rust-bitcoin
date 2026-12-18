# Changelog

## [Unreleased]

- Add `ScriptPubKeyBuf::new_p2mr` for pay-to-Merkle-root (P2MR, BIP-0360) script pubkeys. The
  script is a witness version 2 program containing the 32-byte script-tree Merkle root.
- Add P2MR addresses: `Address::p2mr`, `AddressType::P2mr`, and `WitnessProgram::p2mr`. A 32-byte
  witness version 2 program is P2MR. Other version 2 lengths stay untyped.

## 0.0.0 - Initial dummy release

- Empty crate to reserve the name on crates.io

// SPDX-License-Identifier: CC0-1.0

//! Pay-to-Merkle-root (P2MR) script trees and control blocks.
//!
//! A P2MR output commits to the Merkle root of a script tree. The commitment uses the
//! TapLeaf and TapBranch tagged hashes from BIP-0341 and does not tweak an internal key.
//! See [BIP-0360].
//!
//! Verifying a control block checks that commitment. It does not execute the leaf script.
//!
//! [BIP-0360]: <https://github.com/bitcoin-hashcover/bips/blob/master/bip-0360.mediawiki>

use core::borrow::Borrow;

use io::{self, Write};

use super::{
    LeafVersion, NodeInfo, TapNodeHash, TapNodeHashExt as _, TaprootMerkleBranch,
    TaprootMerkleBranchBuf, TAPROOT_CONTROL_MAX_NODE_COUNT, TAPROOT_CONTROL_NODE_SIZE,
    TAPROOT_LEAF_MASK,
};
use crate::prelude::{BTreeMap, BTreeSet, Vec};
use crate::{hex, TaprootLeaf, TaprootLeafBuf};

/// Size of a P2MR control block with an empty Merkle path.
pub const P2MR_CONTROL_BASE_SIZE: usize = 1;

/// Maximum size of a P2MR control block, including the control byte.
///
/// A path may contain at most [`TAPROOT_CONTROL_MAX_NODE_COUNT`] sibling hashes.
pub const P2MR_CONTROL_MAX_SIZE: usize =
    P2MR_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * TAPROOT_CONTROL_MAX_NODE_COUNT;

type ScriptMerkleProofMap =
    BTreeMap<(TaprootLeafBuf, LeafVersion), BTreeSet<TaprootMerkleBranchBuf>>;

/// Spend information for a pay-to-Merkle-root script tree.
///
/// The Merkle root is the witness program. There is no internal key and no Taproot tweak.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2mrSpendInfo {
    merkle_root: TapNodeHash,
    script_map: ScriptMerkleProofMap,
}

impl P2mrSpendInfo {
    /// Returns the Merkle root committed to by the P2MR output.
    #[inline]
    pub fn merkle_root(&self) -> TapNodeHash { self.merkle_root }

    /// Returns a reference to the map of known leaves to their Merkle paths.
    ///
    /// Hidden nodes are omitted. Duplicate leaves keep every distinct path.
    #[inline]
    pub fn script_map(&self) -> &ScriptMerkleProofMap { &self.script_map }

    /// Constructs spend info from a completed script-tree node.
    ///
    /// Hidden leaves contribute to the Merkle root and are omitted from [`Self::script_map`].
    pub fn from_node_info(node: &NodeInfo) -> Self {
        use alloc::borrow::ToOwned;

        let mut script_map: ScriptMerkleProofMap = BTreeMap::new();
        for leaf_node in node.leaf_nodes() {
            let Some((script, version)) = leaf_node.leaf().as_script() else {
                continue;
            };
            let branch = leaf_node.merkle_branch().to_owned();
            script_map.entry((script.to_owned(), version)).or_default().insert(branch);
        }
        Self { merkle_root: node.node_hash(), script_map }
    }

    /// Constructs the control block for `script_ver` using the shortest Merkle path.
    ///
    /// Returns `None` when the script and version are not a known leaf. When the same leaf
    /// appears more than once, every path is available from [`Self::control_blocks`].
    pub fn control_block<K: Borrow<(TaprootLeafBuf, LeafVersion)>>(
        &self,
        script_ver: K,
    ) -> Option<P2mrControlBlock> {
        let script_ver = script_ver.borrow();
        let shortest = self.script_map.get(script_ver)?.iter().min_by_key(|branch| branch.len())?;
        Some(P2mrControlBlock { leaf_version: script_ver.1, merkle_branch: shortest.clone() })
    }

    /// Constructs every control block for `script_ver`.
    ///
    /// Returns an empty set when the script and version are not a known leaf.
    pub fn control_blocks<K: Borrow<(TaprootLeafBuf, LeafVersion)>>(
        &self,
        script_ver: K,
    ) -> BTreeSet<P2mrControlBlock> {
        let script_ver = script_ver.borrow();
        let Some(branches) = self.script_map.get(script_ver) else {
            return BTreeSet::new();
        };
        branches
            .iter()
            .map(|branch| P2mrControlBlock {
                leaf_version: script_ver.1,
                merkle_branch: branch.clone(),
            })
            .collect()
    }

    /// Constructs a control block for every known leaf and path.
    pub fn all_control_blocks(&self) -> impl Iterator<Item = P2mrControlBlock> + '_ {
        self.script_map.iter().flat_map(|((_, version), branches)| {
            branches.iter().map(move |branch| P2mrControlBlock {
                leaf_version: *version,
                merkle_branch: branch.clone(),
            })
        })
    }
}

/// Control block for a P2MR script-path spend.
///
/// The serialized form is `1 + 32*m` bytes: the control byte followed by `m` sibling hashes,
/// with `m` in `0..=128`. The low bit of the control byte is unused and must be 1. The other
/// bits are the leaf version. The block does not contain an internal public key.
///
/// A depth-zero block is one byte. Its Merkle root is the leaf hash, and the leaf script is
/// committed in the ordinary way.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P2mrControlBlock {
    /// The leaf version of the committed script.
    pub leaf_version: LeafVersion,
    /// Sibling hashes from the leaf toward the Merkle root.
    pub merkle_branch: TaprootMerkleBranchBuf,
}

impl P2mrControlBlock {
    /// Decodes a P2MR control block.
    ///
    /// # Errors
    ///
    /// - [`P2mrControlBlockError::InvalidSize`] when the length is not `1 + 32*m` for `m` in
    ///   `0..=128`. An empty slice, a non-multiple of 32 after the control byte, and a path
    ///   deeper than 128 all use this error.
    /// - [`P2mrControlBlockError::InvalidControlByte`] when the low bit of the control byte is 0.
    /// - [`P2mrControlBlockError::InvalidLeafVersion`] when the remaining bits are not a leaf
    ///   version. `0x50` is rejected, matching BIP-0341.
    pub fn decode(sl: &[u8]) -> Result<Self, P2mrControlBlockError> {
        use alloc::borrow::ToOwned;

        let Some((&control_byte, branch_bytes)) = sl.split_first() else {
            return Err(InvalidP2mrControlBlockSizeError(0).into());
        };
        let node_count = branch_bytes.len() / TAPROOT_CONTROL_NODE_SIZE;
        if branch_bytes.len() % TAPROOT_CONTROL_NODE_SIZE != 0
            || node_count > TAPROOT_CONTROL_MAX_NODE_COUNT
        {
            return Err(InvalidP2mrControlBlockSizeError(sl.len()).into());
        }
        if control_byte & 1 == 0 {
            return Err(InvalidP2mrControlByteError(control_byte).into());
        }
        let leaf_version = LeafVersion::from_consensus(control_byte & TAPROOT_LEAF_MASK)?;
        let merkle_branch = TaprootMerkleBranch::decode(branch_bytes)
            .map_err(|_| InvalidP2mrControlBlockSizeError(sl.len()))?
            .to_owned();
        Ok(Self { leaf_version, merkle_branch })
    }

    /// Constructs a [`P2mrControlBlock`] from its hex representation.
    pub fn from_hex(s: &str) -> Result<Self, P2mrControlBlockError> {
        let bytes = hex::decode_to_vec(s)?;
        Self::decode(&bytes)
    }

    /// Serializes this control block as raw bytes.
    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.size());
        self.encode(&mut buf).expect("vec writers don't error");
        buf
    }

    /// Serializes this control block to a writer.
    ///
    /// Returns the number of bytes written.
    pub fn encode<W: Write + ?Sized>(&self, writer: &mut W) -> io::Result<usize> {
        let control_byte = self.leaf_version.to_consensus() | 1;
        writer.write_all(&[control_byte])?;
        let written = self.merkle_branch.encode(writer)?;
        Ok(P2MR_CONTROL_BASE_SIZE + written)
    }

    /// Returns the serialized size of this control block.
    #[inline]
    pub fn size(&self) -> usize {
        P2MR_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * self.merkle_branch.len()
    }

    /// Checks that `script` and this control block commit to `merkle_root`.
    ///
    /// The leaf hash is `TapLeaf(version || compact_size(script) || script)`. Each sibling is
    /// combined with `TapBranch` of the two hashes in lexicographic order. This does not
    /// execute `script`. A depth-zero path succeeds when `merkle_root` equals the leaf hash.
    pub fn verify_commitment(&self, merkle_root: TapNodeHash, script: &TaprootLeaf) -> bool {
        let mut hash = TapNodeHash::from_script(script, self.leaf_version);
        for sibling in self.merkle_branch.iter() {
            hash = TapNodeHash::from_node_hashes(hash, *sibling);
        }
        hash == merkle_root
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for P2mrControlBlock {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        use arbitrary::Arbitrary;

        Ok(Self {
            leaf_version: LeafVersion::arbitrary(u)?,
            merkle_branch: TaprootMerkleBranchBuf::arbitrary(u)?,
        })
    }
}

pub use error::{
    InvalidP2mrControlBlockSizeError, InvalidP2mrControlByteError, P2mrBuilderError,
    P2mrControlBlockError,
};

/// Error types for P2MR script trees and control blocks.
pub mod error {
    use core::convert::Infallible;
    use core::fmt;

    use internals::write_err;

    use super::super::TaprootBuilder;
    use super::TAPROOT_CONTROL_MAX_NODE_COUNT;
    use crate::hex::DecodeVariableLengthBytesError;
    use crate::taproot::InvalidTaprootLeafVersionError;

    /// Error constructing a P2MR script tree from a [`TaprootBuilder`].
    ///
    /// [`TaprootBuilder`]: super::super::TaprootBuilder
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum P2mrBuilderError {
        /// The builder does not form a complete binary tree.
        Incomplete(TaprootBuilder),
        /// P2MR requires a script tree with at least one leaf.
        EmptyTree,
    }

    impl P2mrBuilderError {
        /// Returns the builder when the tree was incomplete.
        pub fn incomplete_builder(self) -> Option<TaprootBuilder> {
            match self {
                Self::Incomplete(builder) => Some(builder),
                Self::EmptyTree => None,
            }
        }
    }

    impl From<Infallible> for P2mrBuilderError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for P2mrBuilderError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Incomplete(_) => write!(f, "incomplete P2MR script tree"),
                Self::EmptyTree => write!(f, "P2MR requires a script tree with at least one leaf"),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for P2mrBuilderError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::Incomplete(_) | Self::EmptyTree => None,
            }
        }
    }

    /// P2MR control block length is not `1 + 32*m` for `m` in `0..=128`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct InvalidP2mrControlBlockSizeError(pub(super) usize);

    impl InvalidP2mrControlBlockSizeError {
        /// Returns the invalid control block length.
        pub fn invalid_control_block_size(&self) -> usize { self.0 }
    }

    impl From<Infallible> for InvalidP2mrControlBlockSizeError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for InvalidP2mrControlBlockSizeError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                f,
                "P2MR control block size {} must be 1 + 32*m for m in 0..={}",
                self.0, TAPROOT_CONTROL_MAX_NODE_COUNT
            )
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for InvalidP2mrControlBlockSizeError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            let Self(_) = self;
            None
        }
    }

    /// The low bit of a P2MR control byte is 0.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct InvalidP2mrControlByteError(pub(super) u8);

    impl InvalidP2mrControlByteError {
        /// Returns the invalid control byte.
        pub fn invalid_control_byte(&self) -> u8 { self.0 }
    }

    impl From<Infallible> for InvalidP2mrControlByteError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl fmt::Display for InvalidP2mrControlByteError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "the low bit of P2MR control byte {:#04x} must be 1", self.0)
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for InvalidP2mrControlByteError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            let Self(_) = self;
            None
        }
    }

    /// Error parsing a P2MR control block.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum P2mrControlBlockError {
        /// Length is not `1 + 32*m` for `m` in `0..=128`.
        InvalidSize(InvalidP2mrControlBlockSizeError),
        /// The low bit of the control byte is 0.
        InvalidControlByte(InvalidP2mrControlByteError),
        /// The leaf version encoded by the control byte is invalid.
        InvalidLeafVersion(InvalidTaprootLeafVersionError),
        /// Hex decoding failed.
        InvalidHex(DecodeVariableLengthBytesError),
    }

    impl From<Infallible> for P2mrControlBlockError {
        fn from(never: Infallible) -> Self { match never {} }
    }

    impl From<InvalidP2mrControlBlockSizeError> for P2mrControlBlockError {
        fn from(error: InvalidP2mrControlBlockSizeError) -> Self { Self::InvalidSize(error) }
    }

    impl From<InvalidP2mrControlByteError> for P2mrControlBlockError {
        fn from(error: InvalidP2mrControlByteError) -> Self { Self::InvalidControlByte(error) }
    }

    impl From<InvalidTaprootLeafVersionError> for P2mrControlBlockError {
        fn from(error: InvalidTaprootLeafVersionError) -> Self { Self::InvalidLeafVersion(error) }
    }

    impl From<DecodeVariableLengthBytesError> for P2mrControlBlockError {
        fn from(error: DecodeVariableLengthBytesError) -> Self { Self::InvalidHex(error) }
    }

    impl fmt::Display for P2mrControlBlockError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::InvalidSize(ref error) =>
                    write_err!(f, "invalid P2MR control block size"; error),
                Self::InvalidControlByte(ref error) =>
                    write_err!(f, "invalid P2MR control byte"; error),
                Self::InvalidLeafVersion(ref error) =>
                    write_err!(f, "invalid P2MR leaf version"; error),
                Self::InvalidHex(ref error) =>
                    write_err!(f, "invalid P2MR control block hex"; error),
            }
        }
    }

    #[cfg(feature = "std")]
    impl std::error::Error for P2mrControlBlockError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::InvalidSize(error) => Some(error),
                Self::InvalidControlByte(error) => Some(error),
                Self::InvalidLeafVersion(error) => Some(error),
                Self::InvalidHex(error) => Some(error),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use hex::DisplayHex;

    use super::super::{LeafVersion, TapNodeHash, TaprootBuilder};
    use super::{TaprootLeafBuf, *};
    use crate::script::{ScriptPubKeyBufExt as _, ScriptPubKeyExt as _};
    use crate::ScriptPubKeyBuf;

    fn script(bytes: &[u8]) -> TaprootLeafBuf { TaprootLeafBuf::from_bytes(bytes.to_vec()) }

    fn key(script: &TaprootLeafBuf, version: LeafVersion) -> (TaprootLeafBuf, LeafVersion) {
        (script.clone(), version)
    }

    #[test]
    fn depth_zero_commits_to_the_leaf_hash() {
        let leaf = script(&[0x51]);
        let info = TaprootBuilder::new()
            .add_leaf_with_ver(0, leaf.clone(), LeafVersion::TapScript)
            .expect("leaf")
            .finalize_p2mr()
            .expect("one leaf");
        let block = info.control_block(&key(&leaf, LeafVersion::TapScript)).expect("control block");

        assert_eq!(block.serialize(), vec![0xc1]);
        assert_eq!(info.merkle_root(), TapNodeHash::from_script(&leaf, LeafVersion::TapScript));
        assert!(block.verify_commitment(info.merkle_root(), &leaf));
        assert!(ScriptPubKeyBuf::new_p2mr(info.merkle_root()).is_p2mr());

        let hex = block.serialize().to_lower_hex_string();
        assert_eq!(P2mrControlBlock::from_hex(&hex).unwrap(), block);
    }

    #[test]
    fn two_leaf_path_round_trips_and_rejects_a_tampered_sibling() {
        let left = script(&[0x51]);
        let right = script(&[0x52]);
        let info = TaprootBuilder::new()
            .add_leaf_with_ver(1, left.clone(), LeafVersion::TapScript)
            .unwrap()
            .add_leaf_with_ver(1, right.clone(), LeafVersion::TapScript)
            .unwrap()
            .finalize_p2mr()
            .unwrap();

        for leaf in [&left, &right] {
            let block = info.control_block(&key(leaf, LeafVersion::TapScript)).unwrap();
            assert_eq!(block.merkle_branch.len(), 1);
            assert_eq!(block.serialize()[0] & 1, 1);
            assert!(block.verify_commitment(info.merkle_root(), leaf));
            assert_eq!(P2mrControlBlock::decode(&block.serialize()).unwrap(), block);
        }

        let mut bytes =
            info.control_block(&key(&left, LeafVersion::TapScript)).unwrap().serialize();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        let tampered = P2mrControlBlock::decode(&bytes).unwrap();
        assert!(!tampered.verify_commitment(info.merkle_root(), &left));
    }

    #[test]
    fn unknown_leaf_version_and_duplicate_leaves() {
        // The repeated leaf is not a sibling of itself, so the two Merkle paths differ.
        let version = LeafVersion::from_consensus(0xfa).expect("even future version");
        let leaf = script(&[0x51]);
        let other = script(&[0x00]);
        let info = TaprootBuilder::new()
            .add_leaf_with_ver(1, leaf.clone(), version)
            .unwrap()
            .add_leaf_with_ver(2, leaf.clone(), version)
            .unwrap()
            .add_leaf_with_ver(2, other, version)
            .unwrap()
            .finalize_p2mr()
            .unwrap();
        let blocks = info.control_blocks(&key(&leaf, version));
        assert_eq!(blocks.len(), 2);
        assert!(blocks.iter().all(|block| {
            block.serialize()[0] == 0xfb && block.verify_commitment(info.merkle_root(), &leaf)
        }));
        assert_eq!(info.all_control_blocks().count(), 3);
    }

    #[test]
    fn hidden_partner_is_omitted_from_the_script_map() {
        let leaf = script(&[0x51]);
        let info = TaprootBuilder::new()
            .add_leaf_with_ver(1, leaf.clone(), LeafVersion::TapScript)
            .unwrap()
            .add_hidden_node(1, TapNodeHash::from_byte_array([0xab; 32]))
            .unwrap()
            .finalize_p2mr()
            .unwrap();
        assert_eq!(info.script_map().len(), 1);
        let block = info.control_block(&key(&leaf, LeafVersion::TapScript)).unwrap();
        assert!(block.verify_commitment(info.merkle_root(), &leaf));
    }

    #[test]
    fn empty_and_incomplete_trees_are_rejected() {
        assert!(matches!(TaprootBuilder::new().finalize_p2mr(), Err(P2mrBuilderError::EmptyTree)));

        let leaf = script(&[0x51]);
        let err = TaprootBuilder::new()
            .add_leaf_with_ver(2, leaf, LeafVersion::TapScript)
            .unwrap()
            .finalize_p2mr()
            .expect_err("depth 2 without a sibling");
        assert!(err.incomplete_builder().is_some());
    }

    #[test]
    fn control_block_parsing_rejects_size_parity_and_annex_version() {
        assert!(matches!(
            P2mrControlBlock::decode(&[]),
            Err(P2mrControlBlockError::InvalidSize(error)) if error.invalid_control_block_size() == 0
        ));
        assert!(matches!(
            P2mrControlBlock::decode(&vec![0xc1; 34]),
            Err(P2mrControlBlockError::InvalidSize(_))
        ));
        assert!(matches!(
            P2mrControlBlock::decode(&vec![
                0xc1;
                P2MR_CONTROL_MAX_SIZE + TAPROOT_CONTROL_NODE_SIZE
            ]),
            Err(P2mrControlBlockError::InvalidSize(_))
        ));
        assert!(matches!(
            P2mrControlBlock::decode(&[0xc0]),
            Err(P2mrControlBlockError::InvalidControlByte(_))
        ));
        // Control byte 0x51 masks to leaf version 0x50, which BIP-0341 reserves for the annex.
        assert!(matches!(
            P2mrControlBlock::decode(&[0x51]),
            Err(P2mrControlBlockError::InvalidLeafVersion(_))
        ));
        assert!(matches!(
            P2mrControlBlock::from_hex("zz"),
            Err(P2mrControlBlockError::InvalidHex(_))
        ));
        assert_eq!(P2mrControlBlock::decode(&[0xc1]).unwrap().size(), P2MR_CONTROL_BASE_SIZE);
    }
}

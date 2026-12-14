//! Public SPV surface: block headers, merkle paths, and transaction verification.

/// 80-byte Bitcoin block header with hashing, PoW and merkle-root checks.
pub const BlockHeader = @import("block_header.zig").BlockHeader;
/// Merkle path (BUMP) proving a transaction's inclusion in a block.
pub const MerklePath = @import("merkle_path.zig").MerklePath;
/// Computes the merkle parent hash of two child hashes.
pub const MerkleTreeParent = @import("merkle_tree_parent.zig").MerkleTreeParent;
/// Verifies a transaction, its scripts and its ancestry against a chain tracker.
pub const verify = @import("verify.zig").verify;
/// Verifies a BEEF envelope starting from a root txid.
pub const verifyBeef = @import("verify.zig").verifyBeef;
/// Verifies only the input scripts of a transaction, without chain proofs.
pub const verifyScripts = @import("verify.zig").verifyScripts;
/// Chain tracker that accepts every root; for tests and offline script checks.
pub const GullibleChainTracker = @import("verify.zig").GullibleChainTracker;

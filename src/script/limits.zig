//! Consensus script limits by coin era (bitcoin-sv consensus/consensus.h).

pub const max_ops_before_genesis: u64 = 500;
pub const max_ops_after_genesis: u64 = 0xffff_ffff;

pub const max_script_size_before_genesis: u64 = 10_000;
pub const max_script_size_after_genesis: u64 = 0xffff_ffff;

pub const max_script_number_length_before_genesis: usize = 4;
pub const max_script_number_length_after_genesis: usize = 750_000;
/// 32 * ONE_MEGABYTE, ONE_MEGABYTE being 1,000,000 in the node.
pub const max_script_number_length_after_chronicle: usize = 32_000_000;

pub const max_pubkeys_per_multisig_before_genesis: u64 = 20;
pub const max_pubkeys_per_multisig_after_genesis: u64 = 0xffff_ffff;

/// MAX_SCRIPT_ELEMENT_SIZE_BEFORE_GENESIS (script/script.h).
pub const max_element_size_before_genesis: usize = 520;
/// MAX_STACK_ELEMENTS_BEFORE_GENESIS (script/script.h).
pub const max_stack_items_before_genesis: usize = 1_000;

// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Offline public identity of a fresh signet generation, without a node or store.
//!
//! The caller must bind the exact protected seed version and empty generation.
//! This function grants no signing, transfer or initialization authority.

use bdk_wallet::template::Bip84;
use bdk_wallet::{KeychainKind, Wallet};
use bitcoin::bip32::Xpriv;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Address, Network};
use lightning::sign::{KeysManager, NodeSigner, Recipient};

use crate::entropy::NodeEntropy;
use crate::BuildError;

pub(crate) fn wallet_master(
	seed: &[u8; 64], network: Network,
) -> Result<Xpriv, bitcoin::bip32::Error> {
	Xpriv::new_master(network, seed)
}

pub(crate) fn wallet_descriptors(master: Xpriv) -> (Bip84<Xpriv>, Bip84<Xpriv>) {
	(Bip84(master, KeychainKind::External), Bip84(master, KeychainKind::Internal))
}

pub(crate) fn signer(seed: &[u8; 32], seconds: u64, nanos: u32) -> KeysManager {
	KeysManager::new(seed, seconds, nanos, true)
}

/// Only public values are returned. The receive index is always external index zero.
pub struct Identity {
	/// Same compressed public node key as the eventual fresh node.
	pub node_id: PublicKey,
	/// BIP84 external receive index zero on signet.
	pub address: Address,
}

/// Derive public identity using the same wallet and signer primitives as node build.
///
/// No file, database, network connection or node runtime is opened. The
/// zero time applies only to an ephemeral signer used to read its static public
/// node ID. No channel signer or random bytes are returned or used.
pub fn signet(entropy: &NodeEntropy) -> Result<Identity, BuildError> {
	let master = wallet_master(&entropy.to_seed_bytes(), Network::Signet)
		.map_err(|_| BuildError::WalletSetupFailed)?;
	let (external, internal) = wallet_descriptors(master);
	let wallet = Wallet::create(external, internal)
		.network(Network::Signet)
		.create_wallet_no_persist()
		.map_err(|_| BuildError::WalletSetupFailed)?;
	let node_id = signer(&master.private_key.secret_bytes(), 0, 0)
		.get_node_id(Recipient::Node)
		.map_err(|_| BuildError::WalletSetupFailed)?;
	Ok(Identity { node_id, address: wallet.peek_address(KeychainKind::External, 0).address })
}

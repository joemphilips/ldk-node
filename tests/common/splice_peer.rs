// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! A peer that accepts the splices this node starts.
//!
//! This node refuses each splice that its counterparty starts. Thus two nodes of this version
//! cannot complete a splice. LDK Node v0.7.0 accepts inbound splices. It does not support RBF of a
//! splice.

use std::time::Duration;

use bitcoin::secp256k1::PublicKey;
use bitcoin::{Network, OutPoint};
use electrsd::ElectrsD;
use ldk_node::lightning::ln::msgs::SocketAddress;
use ldk_node::Event;
use ldk_node_070 as peer;

use super::{
	expect_channel_pending_event, generate_listening_addresses, random_storage_path, wait_for_tx,
	TestChainSource, TestNode, INTEROP_TIMEOUT_SECS,
};

pub(crate) struct SplicePeer {
	node: peer::Node,
	address: SocketAddress,
}

impl SplicePeer {
	/// Starts a peer that accepts splices and 0conf channels from `opener`.
	pub(crate) fn start(
		chain_source: &TestChainSource, opener: PublicKey, allow_0conf: bool,
	) -> Self {
		let address = generate_listening_addresses().remove(0);
		let SocketAddress::TcpIpV4 { addr, port } = address else {
			panic!("unexpected non-IPv4 test address: {:?}", address)
		};

		let mut config = peer::config::Config::default();
		config.network = Network::Regtest;
		config.storage_dir_path = random_storage_path().to_str().unwrap().to_owned();
		config.listening_addresses =
			Some(vec![peer::lightning::ln::msgs::SocketAddress::TcpIpV4 { addr, port }]);
		// The peer has no on-chain funds for an anchor reserve.
		config.anchor_channels_config.as_mut().unwrap().trusted_peers_no_reserve.push(opener);
		if allow_0conf {
			config.trusted_peers_0conf.push(opener);
		}

		let mut builder = peer::Builder::from_config(config);
		match chain_source {
			#[cfg(feature = "chain-esplora")]
			TestChainSource::Esplora(electrsd) => {
				let url = format!("http://{}", electrsd.esplora_url.as_ref().unwrap());
				let sync = peer::config::EsploraSyncConfig { background_sync_config: None };
				builder.set_chain_source_esplora(url, Some(sync));
			},
			#[cfg(feature = "chain-electrum")]
			TestChainSource::Electrum(electrsd) => {
				let url = format!("tcp://{}", electrsd.electrum_url);
				let sync = peer::config::ElectrumSyncConfig { background_sync_config: None };
				builder.set_chain_source_electrum(url, Some(sync));
			},
			// The peer needs the chain only. It can read it over RPC when this node uses REST.
			#[cfg(feature = "chain-bitcoind")]
			TestChainSource::BitcoindRpcSync(bitcoind)
			| TestChainSource::BitcoindRestSync(bitcoind) => {
				let cookie = bitcoind.params.get_cookie_values().unwrap().unwrap();
				let rpc = bitcoind.params.rpc_socket;
				builder.set_chain_source_bitcoind_rpc(
					rpc.ip().to_string(),
					rpc.port(),
					cookie.user,
					cookie.password,
				);
			},
		}
		let node = builder.build().unwrap();
		node.start().unwrap();
		Self { node, address }
	}

	pub(crate) fn node_id(&self) -> PublicKey {
		self.node.node_id()
	}

	pub(crate) fn sync_wallets(&self) {
		self.node.sync_wallets().unwrap();
	}

	pub(crate) fn stop(&self) {
		self.node.stop().unwrap();
	}

	/// Opens an unannounced channel from `opener` and waits for its funding transaction.
	pub(crate) async fn accept_channel(
		&self, opener: &TestNode, funding_amount_sat: u64, electrsd: &ElectrsD,
	) -> OutPoint {
		opener
			.open_channel(self.node_id(), self.address.clone(), funding_amount_sat, None, None)
			.unwrap();
		let funding_txo = expect_channel_pending_event!(opener, self.node_id());
		match self.next_event().await {
			peer::Event::ChannelPending { funding_txo: peer_txo, .. } => {
				assert_eq!(peer_txo, funding_txo)
			},
			event => panic!("splice peer got unexpected event: {:?}", event),
		}
		wait_for_tx(&electrsd.client, funding_txo.txid).await;
		funding_txo
	}

	pub(crate) async fn expect_channel_ready(&self) {
		match self.next_event().await {
			peer::Event::ChannelReady { .. } => {},
			event => panic!("splice peer got unexpected event: {:?}", event),
		}
	}

	pub(crate) async fn expect_splice_pending(&self, splice_txo: OutPoint) {
		match self.next_event().await {
			peer::Event::SplicePending { new_funding_txo, .. } => {
				assert_eq!(new_funding_txo, splice_txo)
			},
			event => panic!("splice peer got unexpected event: {:?}", event),
		}
	}

	pub(crate) async fn expect_payment_received(&self, expected_amount_msat: u64) {
		match self.next_event().await {
			peer::Event::PaymentReceived { amount_msat, .. } => {
				assert_eq!(amount_msat, expected_amount_msat)
			},
			event => panic!("splice peer got unexpected event: {:?}", event),
		}
	}

	async fn next_event(&self) -> peer::Event {
		let event = tokio::time::timeout(
			Duration::from_secs(INTEROP_TIMEOUT_SECS),
			self.node.next_event_async(),
		)
		.await
		.unwrap_or_else(|_| panic!("splice peer timed out waiting for event"));
		self.node.event_handled().unwrap();
		event
	}
}

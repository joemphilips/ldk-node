//! Actual local Bitcoin Core proof for the bounded wallet primitive, not hosted retirement proof.
#![cfg(all(feature = "chain-bitcoind", feature = "storage-sqlite", not(feature = "uniffi")))]

use bitcoin::hashes::Hash;
use bitcoin::{Amount, Network};
use electrsd::corepc_node::{Conf, Node as BitcoinD};
use ldk_node::drain::{DrainError, DrainRequest};
use ldk_node::lightning::ln::channelmanager::PaymentId;
use ldk_node::payment::{ConfirmationStatus, PaymentDirection, PaymentKind, PaymentStatus};
use ldk_node::{entropy::NodeEntropy, Builder};
use std::path::PathBuf;
use std::time::{Duration, Instant};

struct OwnedDir(PathBuf);
impl Drop for OwnedDir {
	fn drop(&mut self) {
		let _ = std::fs::remove_dir_all(&self.0);
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bounded_drain_regtest_rejects_drift_then_confirms_exact_transaction() {
	let exe = std::env::var("BITCOIND_EXE")
		.expect("Set BITCOIND_EXE to the reviewed local Bitcoin Core binary");
	let mut conf = Conf::default();
	conf.network = "regtest";
	conf.args.extend(["-txindex=1", "-dbcache=32", "-fallbackfee=0.00001000"]);
	let mut bitcoind = BitcoinD::with_conf(exe, &conf).unwrap();
	let funder = bitcoind.create_wallet("bounded-drain-funder").unwrap();
	let mining_address = funder.new_address().unwrap();
	bitcoind.client.generate_to_address(101, &mining_address).unwrap();
	let path = std::env::temp_dir().join(format!(
		"ldk-bounded-drain-{}-{:016x}",
		std::process::id(),
		rand::random::<u64>()
	));
	{
		use std::os::unix::fs::DirBuilderExt;
		std::fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
	}
	let directory = OwnedDir(path);
	let mut builder = Builder::new();
	builder
		.set_network(Network::Regtest)
		.set_storage_dir_path(directory.0.to_str().unwrap().to_string());
	let cookie = bitcoind.params.get_cookie_values().unwrap().unwrap();
	builder.set_chain_source_bitcoind_rpc(
		bitcoind.params.rpc_socket.ip().to_string(),
		bitcoind.params.rpc_socket.port(),
		cookie.user,
		cookie.password,
		None,
	);
	let node = builder.build(NodeEntropy::from_seed_bytes([91; 64])).unwrap();
	node.start().unwrap();
	let address = node.onchain_payment().new_address().unwrap();
	funder.send_to_address(&address, Amount::from_sat(100_000)).unwrap();
	bitcoind.client.generate_to_address(6, &mining_address).unwrap();
	node.sync_wallets().unwrap();
	let original = node.drain_inventory().unwrap();
	assert_eq!(original.inputs.len(), 1);
	assert_eq!(original.total_sat, 100_000);
	let destination = funder.new_address().unwrap();
	let mut request = DrainRequest {
		expected_commitment: original.commitment,
		destination,
		fee_rate_sat_per_vb: 1,
		max_fee_rate_sat_per_vb: 10,
		max_total_fee_sat: 10_000,
	};

	// A real chain update arrives after the controller's inventory read.
	funder.send_to_address(&address, Amount::from_sat(20_000)).unwrap();
	bitcoind.client.generate_to_address(6, &mining_address).unwrap();
	node.sync_wallets().unwrap();
	let mempool_before = bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap().0;
	assert_eq!(node.bounded_drain(request.clone()), Err(DrainError::InventoryChanged));
	assert_eq!(bitcoind.client.get_raw_mempool().unwrap().into_model().unwrap().0, mempool_before);
	let current = node.drain_inventory().unwrap();
	assert_eq!(current.inputs.len(), 2);
	assert_eq!(current.total_sat, 120_000);
	request.expected_commitment = current.commitment;
	let mut too_small = request.clone();
	too_small.max_total_fee_sat = 1;
	assert_eq!(node.bounded_drain(too_small), Err(DrainError::FeeLimit));
	assert_eq!(node.drain_inventory().unwrap(), current);

	let result = node.bounded_drain(request.clone()).unwrap();
	let end = Instant::now() + Duration::from_secs(30);
	let tx = loop {
		if let Ok(raw) = bitcoind.client.get_raw_transaction(result.txid) {
			break raw.into_model().unwrap().0;
		}
		assert!(
			Instant::now() < end,
			"Owned drain was not observed by Bitcoin Core before deadline"
		);
		tokio::time::sleep(Duration::from_millis(50)).await;
	};
	assert_eq!(tx.output.len(), 1);
	assert_eq!(tx.output[0].script_pubkey, request.destination.script_pubkey());
	let mut actual: Vec<_> = tx.input.iter().map(|input| input.previous_output).collect();
	actual.sort_unstable();
	assert_eq!(actual, current.inputs.iter().map(|input| input.outpoint).collect::<Vec<_>>());
	assert_eq!(current.total_sat - tx.output[0].value.to_sat(), result.fee_sat);
	assert!(result.fee_sat <= request.max_total_fee_sat);
	assert!(result.fee_sat <= tx.vsize() as u64 * request.max_fee_rate_sat_per_vb);
	bitcoind.client.generate_to_address(6, &mining_address).unwrap();
	node.sync_wallets().unwrap();
	assert!(node.drain_inventory().unwrap().inputs.is_empty());
	let payment = node
		.payment(&PaymentId(result.txid.to_byte_array()))
		.unwrap()
		.expect("Exact on-chain payment record must exist");
	assert_eq!(payment.direction, PaymentDirection::Outbound);
	assert_eq!(payment.status, PaymentStatus::Succeeded);
	assert_eq!(payment.amount_msat, Some(result.output_sat * 1000));
	assert_eq!(payment.fee_paid_msat, Some(result.fee_sat * 1000));
	assert!(
		matches!(payment.kind, PaymentKind::Onchain { txid, status: ConfirmationStatus::Confirmed { .. }, .. } if txid == result.txid)
	);
	node.stop().unwrap();
	drop(node);
	assert!(bitcoind.stop().unwrap().success());
	println!("bounded drain: exact inputs/output/fees confirmed; drift and fee refusals passed");
}

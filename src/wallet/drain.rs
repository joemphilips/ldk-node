use super::*;
use crate::drain::{
	DrainError, DrainInput, DrainInventory, DrainRequest, DrainResult, MAX_DRAIN_INPUTS,
	MAX_DRAIN_INVENTORY_BYTES,
};
use bdk_chain::ChainPosition;
use bitcoin::consensus::serialize;
use bitcoin::hashes::{sha256, HashEngine};

fn inventory(wallet: &bdk_wallet::Wallet) -> Result<DrainInventory, DrainError> {
	let mut inputs = Vec::new();
	let mut bytes = b"LDKNode/BoundedDrainInventory/v1\0".len() + 4;
	let mut total_sat = 0u64;
	for utxo in wallet.list_unspent() {
		if inputs.len() >= MAX_DRAIN_INPUTS {
			return Err(DrainError::InventoryLimit);
		}
		if !utxo.txout.script_pubkey.is_p2wpkh() {
			return Err(DrainError::UnsupportedInput);
		}
		bytes = bytes
			.checked_add(36 + 8 + 4 + utxo.txout.script_pubkey.len())
			.ok_or(DrainError::InventoryLimit)?;
		if bytes > MAX_DRAIN_INVENTORY_BYTES {
			return Err(DrainError::InventoryLimit);
		}
		if wallet.is_outpoint_locked(utxo.outpoint) {
			return Err(DrainError::InputUnavailable);
		}
		let height = match utxo.chain_position {
			ChainPosition::Confirmed { anchor, transitively: None } => anchor.block_id.height,
			_ => return Err(DrainError::InputUnavailable),
		};
		let tx = wallet.get_tx(utxo.outpoint.txid).ok_or(DrainError::InputUnavailable)?;
		if tx.tx_node.tx.is_coinbase()
			&& wallet.local_chain().tip().height().saturating_sub(height) < 99
		{
			return Err(DrainError::InputUnavailable);
		}
		total_sat = total_sat
			.checked_add(utxo.txout.value.to_sat())
			.ok_or(DrainError::InvalidTransaction)?;
		inputs.push(DrainInput {
			outpoint: utxo.outpoint,
			value_sat: utxo.txout.value.to_sat(),
			script_pubkey: utxo.txout.script_pubkey,
		});
	}
	Ok(committed_inventory(inputs, total_sat))
}

fn committed_inventory(mut inputs: Vec<DrainInput>, total_sat: u64) -> DrainInventory {
	inputs.sort_by_key(|input| input.outpoint);
	let mut engine = sha256::Hash::engine();
	engine.input(b"LDKNode/BoundedDrainInventory/v1\0");
	engine.input(&(inputs.len() as u32).to_be_bytes());
	for input in &inputs {
		engine.input(&serialize(&input.outpoint));
		engine.input(&input.value_sat.to_be_bytes());
		engine.input(&(input.script_pubkey.len() as u32).to_be_bytes());
		engine.input(input.script_pubkey.as_bytes());
	}
	DrainInventory {
		inputs,
		total_sat,
		commitment: sha256::Hash::from_engine(engine).to_byte_array(),
	}
}

fn check_candidate(
	tx: &Transaction, inventory: &DrainInventory, request: &DrainRequest,
) -> Result<(u64, u64), DrainError> {
	if tx.input.len() != inventory.inputs.len()
		|| tx.output.len() != 1
		|| tx.output[0].script_pubkey != request.destination.script_pubkey()
		|| tx.output[0].value < tx.output[0].script_pubkey.minimal_non_dust()
	{
		return Err(DrainError::InvalidTransaction);
	}
	let mut actual: Vec<_> = tx.input.iter().map(|input| input.previous_output).collect();
	actual.sort_unstable();
	if !actual.iter().eq(inventory.inputs.iter().map(|input| &input.outpoint)) {
		return Err(DrainError::InventoryChanged);
	}
	let output_sat = tx.output[0].value.to_sat();
	let fee = inventory.total_sat.checked_sub(output_sat).ok_or(DrainError::InvalidTransaction)?;
	// Before signing, the unsigned transaction's weight is a conservative lower bound on the
	// final weight. Thus this stricter ceiling cannot authorize a final fee rate above the cap.
	// Do not use maximum satisfaction weight to prove an UPPER bound on the actual fee rate.
	let unsigned_weight = tx.base_size().checked_mul(4).ok_or(DrainError::FeeLimit)? as u64;
	let capped_fee_times_four =
		request.max_fee_rate_sat_per_vb.checked_mul(unsigned_weight).ok_or(DrainError::FeeLimit)?;
	if fee > request.max_total_fee_sat
		|| fee.checked_mul(4).ok_or(DrainError::FeeLimit)? > capped_fee_times_four
	{
		return Err(DrainError::FeeLimit);
	}
	Ok((fee, output_sat))
}

impl Wallet {
	pub(crate) async fn drain_inventory(
		&self, quiescent: impl Fn() -> Result<(), DrainError>,
	) -> Result<DrainInventory, DrainError> {
		let _persister = self.persister.lock().await;
		quiescent()?;
		let wallet = self.inner.lock().expect("lock");
		inventory(&wallet)
	}

	#[allow(deprecated)]
	pub(crate) async fn bounded_drain(
		&self, request: DrainRequest, quiescent: impl Fn() -> Result<(), DrainError>,
	) -> Result<DrainResult, DrainError> {
		self.parse_and_validate_address(&request.destination).map_err(DrainError::Wallet)?;
		if request.fee_rate_sat_per_vb == 0
			|| request.max_fee_rate_sat_per_vb == 0
			|| request.fee_rate_sat_per_vb > request.max_fee_rate_sat_per_vb
			|| request.max_total_fee_sat == 0
		{
			return Err(DrainError::InvalidRequest);
		}
		let fee_rate = FeeRate::from_sat_per_vb(request.fee_rate_sat_per_vb)
			.ok_or(DrainError::InvalidRequest)?;
		let mut persister = self.persister.lock().await;
		quiescent()?;
		let (psbt, changes, fee_sat, output_sat) = {
			let mut wallet = self.inner.lock().expect("lock");
			let inventory = inventory(&wallet)?;
			if inventory.commitment != request.expected_commitment {
				return Err(DrainError::InventoryChanged);
			}
			if inventory.inputs.is_empty() || wallet.is_mine(request.destination.script_pubkey()) {
				return Err(DrainError::InvalidRequest);
			}
			let outpoints: Vec<_> = inventory.inputs.iter().map(|input| input.outpoint).collect();
			let mut builder = wallet.build_tx();
			builder.add_utxos(&outpoints).map_err(|_| DrainError::InputUnavailable)?;
			builder
				.manually_selected_only()
				.drain_to(request.destination.script_pubkey())
				.fee_rate(fee_rate);
			// Explicit drain_to does not reveal/mark a change address in pinned BDK 3.1.0.
			// Required-input-only selection does not materialize BDK's optional UTXO collection.
			let mut psbt = builder.finish().map_err(|_| DrainError::InvalidTransaction)?;
			let (fee_sat, output_sat) = check_candidate(&psbt.unsigned_tx, &inventory, &request)?;
			let finalized = wallet
				.sign(&mut psbt, SignOptions::default())
				.map_err(|_| DrainError::InvalidTransaction)?;
			if !finalized {
				return Err(DrainError::InvalidTransaction);
			}
			(psbt, wallet.take_staged().unwrap_or_default(), fee_sat, output_sat)
		};
		persister
			.persist_changeset(changes)
			.await
			.map_err(|_| DrainError::Wallet(Error::PersistenceFailed))?;
		let tx = psbt.extract_tx().map_err(|_| DrainError::InvalidTransaction)?;
		let txid = tx.compute_txid();
		// The persister lock stays held through enqueue, as in the ordinary send path.
		// No transaction, script, input or wallet material is logged by this path.
		self.broadcaster
			.try_broadcast_unclassified_transaction(tx)
			.map_err(|_| DrainError::BroadcastUnavailable)?;
		Ok(DrainResult { txid, fee_sat, output_sat })
	}
}

#[cfg(all(test, any(feature = "chain-esplora", feature = "chain-electrum")))]
mod tests {
	use super::*;
	use crate::io::test_utils::InMemoryStore;
	use crate::types::{DynStore, DynStoreWrapper};
	use bdk_chain::{BlockId, CheckPoint, ConfirmationBlockTime, TxUpdate};
	use bitcoin::{BlockHash, Network};
	use std::sync::Arc;

	async fn wallet() -> Arc<Wallet> {
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(InMemoryStore::new()));
		super::super::tests::new_test_wallet(store, false).await
	}

	#[test]
	fn drain_inventory_multi_input_consensus_vector() {
		// Display order differs from internal Txid order. Numeric vout order also
		// differs from lexicographic consensus-byte order for 1 and 256.
		let mut a = [0u8; 32];
		a[0] = 1;
		let mut b = [0u8; 32];
		b[31] = 1;
		let a = Txid::from_byte_array(a);
		let b = Txid::from_byte_array(b);
		let input = |txid, vout, value_sat, byte| {
			let mut script = vec![0, 20];
			script.extend([byte; 20]);
			DrainInput {
				outpoint: OutPoint { txid, vout },
				value_sat,
				script_pubkey: ScriptBuf::from_bytes(script),
			}
		};
		let actual = committed_inventory(
			vec![
				input(a, 2, 100_000, 0x11),
				input(b, 256, 234_567, 0x22),
				input(b, 1, 345_678, 0x33),
			],
			680_245,
		);
		assert!(a.to_string() < b.to_string());
		assert_eq!(
			actual.inputs.iter().map(|i| i.outpoint).collect::<Vec<_>>(),
			vec![
				OutPoint { txid: b, vout: 1 },
				OutPoint { txid: b, vout: 256 },
				OutPoint { txid: a, vout: 2 }
			]
		);
		assert_eq!(actual.total_sat, 680_245);
		// Independently encoded fixture also consumed by the coordinator's Python test.
		assert_eq!(
			sha256::Hash::from_byte_array(actual.commitment).to_string(),
			"74235a0721759cf2c8b406ab62be8d624a1eb0a208390be5f6da1690195fe1e2"
		);
	}

	fn funding_update(wallet: &Wallet, count: usize, confirmed: bool) -> Update {
		let mut locked = wallet.inner.lock().unwrap();
		let script = locked.reveal_next_address(KeychainKind::External).address.script_pubkey();
		let tx = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![bitcoin::TxIn {
				previous_output: OutPoint {
					txid: Txid::from_byte_array(
						[locked.latest_checkpoint().height() as u8 + 1; 32],
					),
					vout: 0,
				},
				..Default::default()
			}],
			output: (0..count)
				.map(|_| TxOut { value: Amount::from_sat(100_000), script_pubkey: script.clone() })
				.collect(),
		};
		let txid = tx.compute_txid();
		let mut update = TxUpdate::default();
		update.txs.push(Arc::new(tx));
		let chain = if confirmed {
			let block_id = BlockId {
				height: locked.latest_checkpoint().height() + 1,
				hash: BlockHash::from_byte_array(
					[locked.latest_checkpoint().height() as u8 + 1; 32],
				),
			};
			update.anchors.insert((ConfirmationBlockTime { block_id, confirmation_time: 1 }, txid));
			Some(
				CheckPoint::from_block_ids([locked.latest_checkpoint().block_id(), block_id])
					.unwrap(),
			)
		} else {
			update.seen_ats.insert((txid, 1));
			None
		};
		Update { tx_update: update, chain, ..Default::default() }
	}

	fn request(inventory: &DrainInventory) -> DrainRequest {
		DrainRequest {
			expected_commitment: inventory.commitment,
			destination: Address::p2wpkh(
				&bitcoin::CompressedPublicKey(
					bitcoin::secp256k1::PublicKey::from_slice(&[
						2, 121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11,
						7, 2, 155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152,
					])
					.unwrap(),
				),
				Network::Regtest,
			),
			fee_rate_sat_per_vb: 1,
			max_fee_rate_sat_per_vb: 10,
			max_total_fee_sat: 10_000,
		}
	}

	async fn assert_no_broadcast(wallet: &Wallet) {
		assert!(matches!(
			wallet.broadcaster.get_broadcast_queue().await.try_recv(),
			Err(tokio::sync::mpsc::error::TryRecvError::Empty)
		));
	}

	#[tokio::test]
	async fn bounded_drain_exact_inputs_and_destination_queue_one_signed_transaction() {
		let wallet = wallet().await;
		wallet.apply_update(funding_update(&wallet, 2, true)).await.unwrap();
		let inventory = wallet.drain_inventory(|| Ok(())).await.unwrap();
		let request = request(&inventory);
		let result = wallet.bounded_drain(request.clone(), || Ok(())).await.unwrap();
		let package = wallet.broadcaster.get_broadcast_queue().await.try_recv().unwrap();
		let transactions = package.into_sorted_transactions().into_inner();
		assert_eq!(transactions.len(), 1);
		let tx = &transactions[0];
		assert_eq!(tx.compute_txid(), result.txid);
		assert_eq!(tx.input.len(), 2);
		assert!(tx.input.iter().all(|input| !input.witness.is_empty()));
		assert_eq!(tx.output.len(), 1);
		assert_eq!(tx.output[0].script_pubkey, request.destination.script_pubkey());
		assert_eq!(inventory.total_sat - tx.output[0].value.to_sat(), result.fee_sat);
		assert!(result.fee_sat <= request.max_total_fee_sat);
		assert!(result.fee_sat <= tx.vsize() as u64 * request.max_fee_rate_sat_per_vb);
		assert_no_broadcast(&wallet).await;
	}

	#[tokio::test]
	async fn bounded_drain_wallet_change_while_waiting_for_persister_refuses_without_effects() {
		let wallet = wallet().await;
		wallet.apply_update(funding_update(&wallet, 1, true)).await.unwrap();
		let before = wallet.drain_inventory(|| Ok(())).await.unwrap();
		let request = request(&before);
		let guard = wallet.persister.lock().await;
		let worker = Arc::clone(&wallet);
		let (started, observed) = tokio::sync::oneshot::channel();
		let task = tokio::spawn(async move {
			started.send(()).unwrap();
			worker.bounded_drain(request, || Ok(())).await
		});
		observed.await.unwrap();
		let update = funding_update(&wallet, 1, true);
		wallet.inner.lock().unwrap().apply_update(update).unwrap();
		let indices = {
			let locked = wallet.inner.lock().unwrap();
			(
				locked.derivation_index(KeychainKind::External),
				locked.derivation_index(KeychainKind::Internal),
			)
		};
		drop(guard);
		assert_eq!(task.await.unwrap(), Err(DrainError::InventoryChanged));
		let current = wallet.drain_inventory(|| Ok(())).await.unwrap();
		assert_eq!(current.inputs.len(), 2);
		assert_ne!(current.commitment, before.commitment);
		let locked = wallet.inner.lock().unwrap();
		assert_eq!(
			(
				locked.derivation_index(KeychainKind::External),
				locked.derivation_index(KeychainKind::Internal)
			),
			indices
		);
		drop(locked);
		assert_no_broadcast(&wallet).await;
	}

	#[tokio::test]
	async fn bounded_drain_fee_caps_and_obligations_refuse_without_wallet_or_queue_changes() {
		let wallet = wallet().await;
		wallet.apply_update(funding_update(&wallet, 1, true)).await.unwrap();
		let before = wallet.drain_inventory(|| Ok(())).await.unwrap();
		let state_before = {
			let locked = wallet.inner.lock().unwrap();
			(
				locked.derivation_index(KeychainKind::External),
				locked.derivation_index(KeychainKind::Internal),
				locked.staged().cloned(),
			)
		};
		let mut absolute = request(&before);
		absolute.max_total_fee_sat = 1;
		assert_eq!(wallet.bounded_drain(absolute, || Ok(())).await, Err(DrainError::FeeLimit));
		let mut rate = request(&before);
		rate.fee_rate_sat_per_vb = 10;
		rate.max_fee_rate_sat_per_vb = 1;
		assert_eq!(wallet.bounded_drain(rate, || Ok(())).await, Err(DrainError::InvalidRequest));
		let mut strict_rate = request(&before);
		strict_rate.max_fee_rate_sat_per_vb = 1;
		assert_eq!(wallet.bounded_drain(strict_rate, || Ok(())).await, Err(DrainError::FeeLimit));
		assert_eq!(
			wallet.bounded_drain(request(&before), || Err(DrainError::Obligations)).await,
			Err(DrainError::Obligations)
		);
		assert_eq!(wallet.drain_inventory(|| Ok(())).await.unwrap(), before);
		let state_after = {
			let locked = wallet.inner.lock().unwrap();
			(
				locked.derivation_index(KeychainKind::External),
				locked.derivation_index(KeychainKind::Internal),
				locked.staged().cloned(),
			)
		};
		assert_eq!(state_before, state_after);
		assert_no_broadcast(&wallet).await;
	}

	#[tokio::test]
	async fn bounded_drain_complete_inventory_refuses_overflow_and_unconfirmed_outputs() {
		let wallet = wallet().await;
		wallet.apply_update(funding_update(&wallet, MAX_DRAIN_INPUTS + 1, true)).await.unwrap();
		assert_eq!(wallet.drain_inventory(|| Ok(())).await, Err(DrainError::InventoryLimit));
		assert_no_broadcast(&wallet).await;
		let other = self::wallet().await;
		other.apply_update(funding_update(&other, 1, false)).await.unwrap();
		assert_eq!(other.drain_inventory(|| Ok(())).await, Err(DrainError::InputUnavailable));
		assert_no_broadcast(&other).await;
	}
	#[tokio::test]
	async fn bounded_drain_full_and_closed_queues_never_report_success() {
		for closed in [false, true] {
			let wallet = wallet().await;
			wallet.apply_update(funding_update(&wallet, 1, true)).await.unwrap();
			let before = wallet.drain_inventory(|| Ok(())).await.unwrap();
			let mut queue = wallet.broadcaster.get_broadcast_queue().await;
			let filler = Transaction {
				version: bitcoin::transaction::Version::TWO,
				lock_time: LockTime::ZERO,
				input: Vec::new(),
				output: Vec::new(),
			};
			let capacity = queue.max_capacity();
			if closed {
				queue.close();
			} else {
				for _ in 0..capacity {
					wallet
						.broadcaster
						.try_broadcast_unclassified_transaction(filler.clone())
						.unwrap();
				}
			}
			assert_eq!(
				wallet.bounded_drain(request(&before), || Ok(())).await,
				Err(DrainError::BroadcastUnavailable)
			);
			assert_eq!(queue.len(), if closed { 0 } else { capacity });
			while let Ok(package) = queue.try_recv() {
				assert_eq!(package.into_sorted_transactions().into_inner(), vec![filler.clone()]);
			}
			// No retry: the caller retains an unresolved operation until external reconciliation.
			assert_eq!(wallet.drain_inventory(|| Ok(())).await.unwrap(), before);
		}
	}

	#[tokio::test]
	async fn bounded_drain_post_sign_persistence_failure_never_enqueues_and_retains_changes() {
		use std::sync::atomic::Ordering;
		let failing = super::super::tests::FailSwitchStore::new();
		let store: Arc<DynStore> = Arc::new(DynStoreWrapper(failing.clone()));
		let wallet = super::super::tests::new_test_wallet(Arc::clone(&store), false).await;
		wallet.apply_update(funding_update(&wallet, 1, true)).await.unwrap();
		// Stage a real derivation change so the post-sign persistence call must write.
		let index = wallet.inner.lock().unwrap().reveal_next_address(KeychainKind::External).index;
		let before = wallet.drain_inventory(|| Ok(())).await.unwrap();
		failing.fail_writes.store(true, Ordering::Release);
		assert_eq!(
			wallet.bounded_drain(request(&before), || Ok(())).await,
			Err(DrainError::Wallet(Error::PersistenceFailed))
		);
		assert_no_broadcast(&wallet).await;
		assert_eq!(wallet.drain_inventory(|| Ok(())).await.unwrap(), before);
		assert!(wallet.inner.lock().unwrap().staged().is_none());
		// Flush retained persister changes only; do not retry the drain or queue a transaction.
		failing.fail_writes.store(false, Ordering::Release);
		wallet.persister.lock().await.persist_changeset(Default::default()).await.unwrap();
		let reloaded = super::super::tests::new_test_wallet(store, true).await;
		assert_eq!(
			reloaded.inner.lock().unwrap().derivation_index(KeychainKind::External),
			Some(index)
		);
		assert_no_broadcast(&wallet).await;
		assert_no_broadcast(&reloaded).await;
	}
}

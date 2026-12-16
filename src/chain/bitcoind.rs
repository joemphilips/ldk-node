// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::prelude::BASE64_STANDARD;
use base64::Engine;
use bitcoin::transaction::Version;
use bitcoin::{BlockHash, FeeRate, Network, OutPoint, Transaction, Txid};
use lightning::chain::chaininterface::ConfirmationTarget as LdkConfirmationTarget;
use lightning::chain::{BlockLocator, Listen};
use lightning::util::ser::Writeable;
use lightning_block_sync::gossip::UtxoSource;
use lightning_block_sync::http::{HttpClientError, JsonResponse};
use lightning_block_sync::init::{synchronize_listeners, validate_best_block_header};
use lightning_block_sync::poll::{ChainPoller, ChainTip, ValidatedBlockHeader};
use lightning_block_sync::rest::RestClient;
use lightning_block_sync::rpc::{RpcClient, RpcClientError};
use lightning_block_sync::{
	BlockData, BlockHeaderData, BlockSource, BlockSourceError, BlockSourceErrorKind, HeaderCache,
	SpvClient,
};
use serde::Serialize;

use super::{SyncRun, WalletSyncGuard, WalletSyncStatus};
use crate::config::{
	BitcoindRestClientConfig, Config, DEFAULT_FEE_RATE_CACHE_UPDATE_TIMEOUT_SECS,
	DEFAULT_TX_BROADCAST_TIMEOUT_SECS,
};
use crate::fee_estimator::{
	apply_post_estimation_adjustments, get_all_conf_targets, get_num_block_defaults_for_target,
	ConfirmationTarget, OnchainFeeEstimator,
};
use crate::io::utils::update_and_persist_node_metrics;
use crate::logger::{log_bytes, log_debug, log_error, log_info, log_trace, LdkLogger, Logger};
use crate::tx_broadcaster::SortedTransactions;
use crate::types::{ChainMonitor, ChannelManager, DynStore, Sweeper, Wallet};
use crate::{Error, PersistedNodeMetrics};

const CHAIN_POLLING_INTERVAL_SECS: u64 = 2;
const CHAIN_POLLING_TIMEOUT_SECS: u64 = 10;

type BitcoindSpvClient =
	SpvClient<ChainPoller<Arc<BitcoindClient>, BitcoindClient>, Arc<ChainListener>>;

// The longest time that `start` waits for the end of a chain sync of an earlier run. A stop of the
// node cannot interrupt `start`, so the wait has a bound.
pub(super) const EARLIER_RUN_SYNC_TIMEOUT_SECS: u64 = 10;

// A sync guard that can move from `begin_run` to the background chain sync.
type OwnedSyncGuard = WalletSyncGuard<Arc<Mutex<WalletSyncStatus>>>;

// Makes the caller the owner of the sync guard. A sync of an earlier run can still own the guard,
// so wait for the end of that sync, but not longer than `timeout`.
async fn own_sync_guard(
	status: &Arc<Mutex<WalletSyncStatus>>, timeout: Duration,
) -> Result<OwnedSyncGuard, tokio::time::error::Elapsed> {
	tokio::time::timeout(timeout, async {
		loop {
			let pending_sync = status.lock().expect("lock").register_or_subscribe_pending_sync();
			let Some(mut pending_sync) = pending_sync else {
				return WalletSyncGuard::new(Arc::clone(status), Error::WalletOperationFailed);
			};
			// Only the end of the earlier sync is necessary, not its result.
			let _ = pending_sync.recv().await;
		}
	})
	.await
}

// The first sync of a run. It owns the sync guard from `begin_run` until it succeeds, so a sync of
// the run waits for it. If it goes before it succeeds, its sync guard releases.
struct FirstSync {
	// Only the background chain sync of this run takes the first sync.
	run: SyncRun,
	// The highest best block of the chain listeners at `start`.
	min_tip_height: u32,
	sync_guard: OwnedSyncGuard,
}

struct Runs {
	// The number of runs that `begin_run` began.
	begun: u64,
	// The active run. The run ends when the shutdown of the node begins.
	active: Option<SyncRun>,
	// The first sync of the active run, until the background chain sync of the run takes it.
	first_sync: Option<FirstSync>,
}

// The highest best block of the chain listeners. A sync to a lower tip disconnects the blocks
// above that tip from a listener, and a rewind below a funding confirmation can close a channel.
fn listeners_best_block_height(
	onchain_wallet: &Wallet, channel_manager: &ChannelManager, chain_monitor: &ChainMonitor,
	output_sweeper: &Sweeper,
) -> u32 {
	let monitor_heights = chain_monitor.list_monitors().into_iter().filter_map(|channel_id| {
		let monitor = chain_monitor.get_monitor(channel_id).ok()?;
		Some(monitor.current_best_block().height)
	});
	[onchain_wallet.current_best_block().height, output_sweeper.current_best_block().height]
		.into_iter()
		.chain(monitor_heights)
		.fold(channel_manager.current_best_block().height, u32::max)
}

#[derive(Debug)]
struct TipBelowBestBlock {
	tip_height: u32,
	best_block_height: u32,
}

impl fmt::Display for TipBelowBestBlock {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(
			f,
			"the bitcoind chain tip at height {} is below the best block height {} of the node. A sync to this tip would disconnect the blocks above it, which can close channels. Bitcoind must be at height {} or higher.",
			self.tip_height, self.best_block_height, self.best_block_height,
		)
	}
}

impl std::error::Error for TipBelowBestBlock {}

fn check_tip_height(tip_height: u32, best_block_height: u32) -> Result<(), TipBelowBestBlock> {
	if tip_height < best_block_height {
		return Err(TipBelowBestBlock { tip_height, best_block_height });
	}
	Ok(())
}

// The block source of a sync that moves the chain listeners to the tip. It refuses a tip below
// `min_tip_height` when the sync fetches the tip, so the sync cannot use a lower tip.
struct TipFloorBlockSource<'a> {
	client: &'a BitcoindClient,
	min_tip_height: u32,
	logger: &'a Logger,
}

impl BlockSource for TipFloorBlockSource<'_> {
	fn get_header<'a>(
		&'a self, header_hash: &'a BlockHash, height_hint: Option<u32>,
	) -> impl Future<Output = Result<BlockHeaderData, BlockSourceError>> + 'a {
		self.client.get_header(header_hash, height_hint)
	}

	fn get_block<'a>(
		&'a self, header_hash: &'a BlockHash,
	) -> impl Future<Output = Result<BlockData, BlockSourceError>> + 'a {
		self.client.get_block(header_hash)
	}

	fn get_best_block<'a>(
		&'a self,
	) -> impl Future<Output = Result<(BlockHash, Option<u32>), BlockSourceError>> + 'a {
		async move {
			let tip = validate_best_block_header(self.client).await?;
			check_tip_height(tip.height, self.min_tip_height).map_err(|e| {
				log_error!(self.logger, "Refusing to sync the chain listeners: {}", e);
				BlockSourceError::transient(e)
			})?;
			Ok((tip.header.block_hash(), Some(tip.height)))
		}
	}
}

pub(super) struct BitcoindChainSource {
	api_client: Arc<BitcoindClient>,
	// The SPV client of the active run. Only a successful first sync of the run creates it.
	spv_client: tokio::sync::Mutex<Option<BitcoindSpvClient>>,
	// Lock `wallet_polling_status` before `runs`, and never the other way.
	runs: Mutex<Runs>,
	wallet_polling_status: Arc<Mutex<WalletSyncStatus>>,
	fee_estimator: Arc<OnchainFeeEstimator>,
	kv_store: Arc<DynStore>,
	config: Arc<Config>,
	logger: Arc<Logger>,
	node_metrics: Arc<PersistedNodeMetrics>,
}

impl BitcoindChainSource {
	pub(crate) fn new_rpc(
		rpc_host: String, rpc_port: u16, rpc_user: String, rpc_password: String,
		fee_estimator: Arc<OnchainFeeEstimator>, kv_store: Arc<DynStore>, config: Arc<Config>,
		logger: Arc<Logger>, node_metrics: Arc<PersistedNodeMetrics>,
	) -> Self {
		let api_client = Arc::new(BitcoindClient::new_rpc(
			rpc_host.clone(),
			rpc_port.clone(),
			rpc_user.clone(),
			rpc_password.clone(),
		));

		let spv_client = tokio::sync::Mutex::new(None);
		let runs = Mutex::new(Runs { begun: 0, active: None, first_sync: None });
		let wallet_polling_status = Arc::new(Mutex::new(WalletSyncStatus::Completed));
		Self {
			api_client,
			spv_client,
			runs,
			wallet_polling_status,
			fee_estimator,
			kv_store,
			config,
			logger: Arc::clone(&logger),
			node_metrics,
		}
	}

	pub(crate) fn new_rest(
		rpc_host: String, rpc_port: u16, rpc_user: String, rpc_password: String,
		fee_estimator: Arc<OnchainFeeEstimator>, kv_store: Arc<DynStore>, config: Arc<Config>,
		rest_client_config: BitcoindRestClientConfig, logger: Arc<Logger>,
		node_metrics: Arc<PersistedNodeMetrics>,
	) -> Self {
		let api_client = Arc::new(BitcoindClient::new_rest(
			rest_client_config.rest_host,
			rest_client_config.rest_port,
			rpc_host,
			rpc_port,
			rpc_user,
			rpc_password,
		));

		let spv_client = tokio::sync::Mutex::new(None);
		let runs = Mutex::new(Runs { begun: 0, active: None, first_sync: None });
		let wallet_polling_status = Arc::new(Mutex::new(WalletSyncStatus::Completed));

		Self {
			api_client,
			spv_client,
			runs,
			wallet_polling_status,
			fee_estimator,
			kv_store,
			config,
			logger: Arc::clone(&logger),
			node_metrics,
		}
	}

	pub(super) fn as_utxo_source(&self) -> UtxoSourceClient {
		self.api_client.utxo_source()
	}

	pub(super) async fn validate_zero_fee_commitments_support(&self) -> Result<(), Error> {
		let node_version_result = tokio::time::timeout(
			Duration::from_secs(CHAIN_POLLING_TIMEOUT_SECS),
			self.api_client.get_node_version(),
		)
		.await
		.map_err(|e| {
			log_error!(self.logger, "Failed to get node version: {:?}", e);
			Error::ConnectionFailed
		})?;

		let node_version = node_version_result.map_err(|e| {
			log_error!(self.logger, "Failed to get node version: {:?}", e);
			Error::ConnectionFailed
		})?;

		// v26 first shipped the `submitpackage` RPC, but we need v29 to relay ephemeral dust
		if node_version < 290000 {
			log_error!(self.logger, "Bitcoin backend MUST be greater than or equal to v29");
			return Err(Error::ChainSourceNotSupported);
		}
		Ok(())
	}

	pub(super) async fn continuously_sync_wallets(
		&self, run: Option<SyncRun>, mut stop_sync_receiver: tokio::sync::watch::Receiver<()>,
		onchain_wallet: Arc<Wallet>, channel_manager: Arc<ChannelManager>,
		chain_monitor: Arc<ChainMonitor>, output_sweeper: Arc<Sweeper>,
	) {
		// `begin_run` made the first sync of `run` the owner of the sync guard, so that a manual
		// sync of the run waits for its result. Take only the first sync of `run`. The stop of a
		// run does not wait for a task in its first poll, so this task can get here after the next
		// start, when the first sync is of the next run. If there is no first sync of `run`, the
		// run ended before this task ran.
		let first_sync = self
			.runs
			.lock()
			.expect("lock")
			.first_sync
			.take_if(|first_sync| Some(first_sync.run) == run);
		let Some(FirstSync { mut min_tip_height, sync_guard, .. }) = first_sync else {
			log_trace!(self.logger, "Stopping initial chain sync.");
			return;
		};

		log_info!(
			self.logger,
			"Starting initial synchronization of chain listeners. This might take a while..",
		);

		let mut backoff = CHAIN_POLLING_INTERVAL_SECS;
		const MAX_BACKOFF_SECS: u64 = 300;

		loop {
			// if the stop_sync_sender has been dropped, we should just exit
			if stop_sync_receiver.has_changed().unwrap_or(true) {
				log_trace!(self.logger, "Stopping initial chain sync.");
				return;
			}

			// The floor of `start` only rises: a failed attempt can disconnect blocks from a chain
			// listener and leave it below the floor.
			min_tip_height = min_tip_height.max(listeners_best_block_height(
				&onchain_wallet,
				&channel_manager,
				&chain_monitor,
				&output_sweeper,
			));

			let now = SystemTime::now();
			match self
				.sync_listeners_to_tip(
					min_tip_height,
					&onchain_wallet,
					&channel_manager,
					&chain_monitor,
					&output_sweeper,
				)
				.await
			{
				Ok(spv_client) => {
					*self.spv_client.lock().await = Some(spv_client);
					{
						let elapsed_ms = now.elapsed().map(|d| d.as_millis()).unwrap_or(0);
						log_info!(
							self.logger,
							"Finished synchronizing listeners in {}ms",
							elapsed_ms,
						);
						let unix_time_secs_opt =
							SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
						update_and_persist_node_metrics(
							&self.node_metrics,
							&*self.kv_store,
							&*self.logger,
							|m| {
								m.latest_lightning_wallet_sync_timestamp = unix_time_secs_opt;
								m.latest_onchain_wallet_sync_timestamp = unix_time_secs_opt;
							},
						)
						.await
						.unwrap_or_else(|e| {
							log_error!(self.logger, "Failed to persist node metrics: {}", e);
						});
					}
					break;
				},

				Err(e) => {
					log_error!(self.logger, "Failed to synchronize chain listeners: {:?}", e);
					if e.kind() == BlockSourceErrorKind::Transient {
						log_info!(
									self.logger,
									"Transient error syncing chain listeners: {:?}. Retrying in {} seconds.",
									e,
									backoff
								);
						// Sleep with stop signal check to allow immediate shutdown
						tokio::select! {
							biased;
							_ = stop_sync_receiver.changed() => {
								log_trace!(
									self.logger,
									"Stopping initial chain sync.",
								);
								return;
							}
							_ = tokio::time::sleep(Duration::from_secs(backoff)) => {}
						}
						backoff = std::cmp::min(backoff * 2, MAX_BACKOFF_SECS);
					} else {
						log_error!(
									self.logger,
									"Persistent error syncing chain listeners: {:?}. Retrying in {} seconds.",
									e,
									MAX_BACKOFF_SECS
								);
						// Sleep with stop signal check to allow immediate shutdown
						tokio::select! {
							biased;
							_ = stop_sync_receiver.changed() => {
								log_trace!(
									self.logger,
									"Stopping initial chain sync during backoff.",
								);
								return;
							}
							_ = tokio::time::sleep(Duration::from_secs(MAX_BACKOFF_SECS)) => {}
						}
					}
				},
			}
		}

		// Now propagate the initial result to unblock waiting subscribers.
		sync_guard.complete(Ok(()));

		let mut chain_polling_interval =
			tokio::time::interval(Duration::from_secs(CHAIN_POLLING_INTERVAL_SECS));
		chain_polling_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

		let mut fee_rate_update_interval =
			tokio::time::interval(Duration::from_secs(CHAIN_POLLING_INTERVAL_SECS));
		// When starting up, we just blocked on updating, so skip the first tick.
		fee_rate_update_interval.reset();
		fee_rate_update_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

		log_info!(self.logger, "Starting continuous polling for chain updates.");

		// Start the polling loop.
		let mut last_best_block_hash = None;
		loop {
			tokio::select! {
				biased;
				_ = stop_sync_receiver.changed() => {
					log_trace!(
						self.logger,
						"Stopping polling for new chain data.",
					);
					return;
				}
				_ = chain_polling_interval.tick() => {
					tokio::select! {
						biased;
						_ = stop_sync_receiver.changed() => {
							log_trace!(
								self.logger,
								"Stopping polling for new chain data.",
							);
							return;
						}
						_ = self.poll_and_update_listeners(
							run,
							Arc::clone(&onchain_wallet),
							Arc::clone(&channel_manager),
						) => {}
					}
				}
				_ = fee_rate_update_interval.tick() => {
					if last_best_block_hash != Some(channel_manager.current_best_block().block_hash) {
						tokio::select! {
							biased;
							_ = stop_sync_receiver.changed() => {
								log_trace!(
									self.logger,
									"Stopping polling for new chain data.",
								);
								return;
							}
							update_res = self.update_fee_rate_estimates() => {
								if update_res.is_ok() {
									last_best_block_hash = Some(channel_manager.current_best_block().block_hash);
								}
							}
						}
					}
				}
			}
		}
	}

	pub(super) async fn poll_best_block(&self) -> Result<BlockLocator, Error> {
		self.poll_chain_tip().await.map(|tip| tip.to_block_locator())
	}

	// Begins a run of the chain sync. `start` calls it before a manual sync of the run can start.
	// First, the first sync of the run becomes the owner of the sync guard. A sync of an earlier run
	// can move the chain listeners until it ends, so the floor of the first sync comes after that.
	// The floor is the highest best block of the chain listeners. The first sync refuses a lower
	// tip, and this check reports that refusal to the caller of `start`. A manual sync of the run
	// waits for the first sync and never syncs the chain listeners itself. Only the first sync of
	// the run creates the SPV client of the run, so the SPV client of an earlier run goes.
	pub(super) async fn begin_run(
		&self, earlier_run_sync_timeout: Duration, onchain_wallet: &Wallet,
		channel_manager: &ChannelManager, chain_monitor: &ChainMonitor, output_sweeper: &Sweeper,
	) -> Result<SyncRun, Error> {
		self.end_run();
		// On each error below, the sync guard goes and releases.
		let sync_guard = own_sync_guard(&self.wallet_polling_status, earlier_run_sync_timeout)
			.await
			.map_err(|_| {
				log_error!(
					self.logger,
					"Refusing to start: a chain sync of an earlier run did not end in {} seconds.",
					earlier_run_sync_timeout.as_secs(),
				);
				Error::TxSyncTimeout
			})?;
		let min_tip_height = listeners_best_block_height(
			onchain_wallet,
			channel_manager,
			chain_monitor,
			output_sweeper,
		);
		let tip_height = self.poll_chain_tip().await?.height;
		check_tip_height(tip_height, min_tip_height).map_err(|e| {
			log_error!(self.logger, "Refusing to start: {}", e);
			Error::TxSyncFailed
		})?;
		*self.spv_client.lock().await = None;

		let mut runs = self.runs.lock().expect("lock");
		runs.begun += 1;
		let run = SyncRun(runs.begun);
		runs.active = Some(run);
		runs.first_sync = Some(FirstSync { run, min_tip_height, sync_guard });
		Ok(run)
	}

	pub(super) fn current_run(&self) -> Option<SyncRun> {
		self.runs.lock().expect("lock").active
	}

	// Ends the active run. After this, no sync of the run gets the sync guard. A first sync that no
	// background chain sync took goes, so its sync guard releases and a manual sync that waits for
	// it ends.
	pub(super) fn end_run(&self) {
		let first_sync = {
			let mut runs = self.runs.lock().expect("lock");
			runs.active = None;
			runs.first_sync.take()
		};
		drop(first_sync);
	}

	// Moves each chain listener to the tip, and returns an SPV client at that tip. Only this
	// function creates the SPV client, so the SPV client never starts at a tip that a chain listener
	// has not reached. The sync refuses a tip below `min_tip_height`.
	async fn sync_listeners_to_tip(
		&self, min_tip_height: u32, onchain_wallet: &Arc<Wallet>,
		channel_manager: &Arc<ChannelManager>, chain_monitor: &Arc<ChainMonitor>,
		output_sweeper: &Arc<Sweeper>,
	) -> Result<BitcoindSpvClient, BlockSourceError> {
		let onchain_wallet_best_block = onchain_wallet.current_best_block();
		let channel_manager_best_block = channel_manager.current_best_block();
		let sweeper_best_block = output_sweeper.current_best_block();

		let mut chain_listeners = vec![
			(onchain_wallet_best_block, &**onchain_wallet as &(dyn Listen + Send + Sync)),
			(channel_manager_best_block, &**channel_manager as &(dyn Listen + Send + Sync)),
			(sweeper_best_block, &**output_sweeper as &(dyn Listen + Send + Sync)),
		];

		// TODO: Eventually we might want to see if we can synchronize `ChannelMonitor`s
		// before giving them to `ChainMonitor` it the first place. However, this isn't
		// trivial as we load them on initialization (in the `Builder`) and only gain
		// network access during `start`. For now, we just make sure we get the worst known
		// block hash and sychronize them via `ChainMonitor`.
		if let Some(worst_channel_monitor_best_block) = chain_monitor
			.list_monitors()
			.iter()
			.flat_map(|channel_id| chain_monitor.get_monitor(*channel_id))
			.map(|m| m.current_best_block())
			.min_by_key(|b| b.height)
		{
			chain_listeners.push((
				worst_channel_monitor_best_block,
				&**chain_monitor as &(dyn Listen + Send + Sync),
			));
		}

		let block_source =
			TipFloorBlockSource { client: &self.api_client, min_tip_height, logger: &self.logger };
		let (header_cache, chain_tip) =
			synchronize_listeners(&block_source, self.config.network, chain_listeners).await?;
		Ok(self.new_spv_client(
			chain_tip,
			header_cache,
			Arc::clone(onchain_wallet),
			Arc::clone(channel_manager),
			Arc::clone(chain_monitor),
			Arc::clone(output_sweeper),
		))
	}

	async fn poll_chain_tip(&self) -> Result<ValidatedBlockHeader, Error> {
		let validate_res = tokio::time::timeout(
			Duration::from_secs(CHAIN_POLLING_TIMEOUT_SECS),
			validate_best_block_header(self.api_client.as_ref()),
		)
		.await
		.map_err(|e| {
			log_error!(self.logger, "Failed to poll for chain data: {:?}", e);
			Error::TxSyncTimeout
		})?;

		validate_res.map_err(|e| {
			log_error!(self.logger, "Failed to poll for chain data: {:?}", e);
			Error::TxSyncFailed
		})
	}

	pub(super) async fn poll_and_update_listeners(
		&self, run: Option<SyncRun>, onchain_wallet: Arc<Wallet>,
		channel_manager: Arc<ChannelManager>,
	) -> Result<(), Error> {
		let admission = {
			let mut status_lock = self.wallet_polling_status.lock().expect("lock");
			// The shutdown can cancel a poll after the poll moved the chain listeners and before it
			// moved the SPV client. So a sync runs only in the active run that admitted it. The run
			// ends before the shutdown can cancel a poll, and this check is under the status lock.
			// So a sync that gets the sync guard from a cancelled poll sees the end of the run.
			let active = run.is_some() && run == self.current_run();
			active.then(|| status_lock.register_or_subscribe_pending_sync())
		};
		// Log only after the release of the status lock. A custom logger can call back into the
		// node and wait for the run lock, which `start` holds while it waits for the status lock.
		let Some(receiver_res) = admission else {
			log_debug!(self.logger, "Refusing a chain sync of a run that ended.");
			return Err(Error::WalletOperationFailed);
		};

		if let Some(mut sync_receiver) = receiver_res {
			log_debug!(self.logger, "Sync in progress, skipping.");
			return sync_receiver.recv().await.map_err(|e| {
				debug_assert!(false, "Failed to receive wallet polling result: {:?}", e);
				log_error!(self.logger, "Failed to receive wallet polling result: {:?}", e);
				Error::WalletOperationFailed
			})?;
		}
		let sync_guard =
			WalletSyncGuard::new(&*self.wallet_polling_status, Error::WalletOperationFailed);

		let res = self.poll_and_update_listeners_inner(onchain_wallet, channel_manager).await;

		sync_guard.complete(res);

		res
	}

	async fn poll_and_update_listeners_inner(
		&self, onchain_wallet: Arc<Wallet>, channel_manager: Arc<ChannelManager>,
	) -> Result<(), Error> {
		let mut spv_client_lock = self.spv_client.lock().await;
		let Some(spv_client) = spv_client_lock.as_mut() else {
			// The first sync of the run owns the sync guard until it creates the SPV client of the
			// run. So a sync gets here only when the first sync went without success while the run
			// stays active, for example in a panic.
			log_error!(
				self.logger,
				"Failed to poll for chain data: the first sync of this run did not complete."
			);
			return Err(Error::TxSyncFailed);
		};

		let now = SystemTime::now();
		match spv_client.poll_best_tip().await {
			Ok((ChainTip::Better(_), true)) => {
				let elapsed_ms = now.elapsed().map(|d| d.as_millis()).unwrap_or(0);
				log_trace!(self.logger, "Finished polling best tip in {}ms", elapsed_ms);
			},
			Ok(_) => {},
			Err(e) => {
				log_error!(self.logger, "Failed to poll for chain data: {:?}", e);
				return Err(Error::TxSyncFailed);
			},
		}
		drop(spv_client_lock);

		let cur_height = channel_manager.current_best_block().height;

		let now = SystemTime::now();
		let bdk_unconfirmed_txids = onchain_wallet.get_unconfirmed_txids();
		match self
			.api_client
			.get_updated_mempool_transactions(cur_height, bdk_unconfirmed_txids)
			.await
		{
			Ok((unconfirmed_txs, evicted_txids)) => {
				let elapsed_ms = now.elapsed().map(|d| d.as_millis()).unwrap_or(0);
				log_trace!(
					self.logger,
					"Finished polling mempool of size {} and {} evicted transactions in {}ms",
					unconfirmed_txs.len(),
					evicted_txids.len(),
					elapsed_ms,
				);
				onchain_wallet
					.apply_mempool_txs(unconfirmed_txs, evicted_txids)
					.await
					.unwrap_or_else(|e| {
						log_error!(self.logger, "Failed to apply mempool transactions: {:?}", e);
					});
			},
			Err(e) => {
				log_error!(self.logger, "Failed to poll for mempool transactions: {:?}", e);
				return Err(Error::TxSyncFailed);
			},
		}

		let unix_time_secs_opt =
			SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
		update_and_persist_node_metrics(&self.node_metrics, &*self.kv_store, &*self.logger, |m| {
			m.latest_lightning_wallet_sync_timestamp = unix_time_secs_opt;
			m.latest_onchain_wallet_sync_timestamp = unix_time_secs_opt;
		})
		.await?;

		Ok(())
	}

	fn new_spv_client(
		&self, chain_tip: ValidatedBlockHeader, header_cache: HeaderCache,
		onchain_wallet: Arc<Wallet>, channel_manager: Arc<ChannelManager>,
		chain_monitor: Arc<ChainMonitor>, output_sweeper: Arc<Sweeper>,
	) -> BitcoindSpvClient {
		let chain_poller = ChainPoller::new(Arc::clone(&self.api_client), self.config.network);
		let chain_listener = Arc::new(ChainListener {
			onchain_wallet: Arc::downgrade(&onchain_wallet),
			channel_manager: Arc::downgrade(&channel_manager),
			chain_monitor: Arc::downgrade(&chain_monitor),
			output_sweeper: Arc::downgrade(&output_sweeper),
		});
		SpvClient::new(chain_tip, chain_poller, header_cache, chain_listener)
	}

	pub(super) async fn update_fee_rate_estimates(&self) -> Result<(), Error> {
		macro_rules! get_fee_rate_update {
			($estimation_fut:expr) => {{
				let update_res = tokio::time::timeout(
					Duration::from_secs(DEFAULT_FEE_RATE_CACHE_UPDATE_TIMEOUT_SECS),
					$estimation_fut,
				)
				.await
				.map_err(|e| {
					log_error!(self.logger, "Updating fee rate estimates timed out: {}", e);
					Error::FeerateEstimationUpdateTimeout
				})?;
				update_res
			}};
		}
		let confirmation_targets = get_all_conf_targets();

		let mut new_fee_rate_cache = HashMap::with_capacity(10);
		let now = Instant::now();
		for target in confirmation_targets {
			let fee_rate_update_res = match target {
				ConfirmationTarget::Lightning(
					LdkConfirmationTarget::MinAllowedAnchorChannelRemoteFee,
				) => {
					let estimation_fut = self.api_client.get_mempool_minimum_fee_rate();
					get_fee_rate_update!(estimation_fut)
				},
				ConfirmationTarget::Lightning(LdkConfirmationTarget::MaximumFeeEstimate) => {
					let num_blocks = get_num_block_defaults_for_target(target);
					let estimation_mode = FeeRateEstimationMode::Conservative;
					let estimation_fut =
						self.api_client.get_fee_estimate_for_target(num_blocks, estimation_mode);
					get_fee_rate_update!(estimation_fut)
				},
				ConfirmationTarget::Lightning(LdkConfirmationTarget::UrgentOnChainSweep) => {
					let num_blocks = get_num_block_defaults_for_target(target);
					let estimation_mode = FeeRateEstimationMode::Conservative;
					let estimation_fut =
						self.api_client.get_fee_estimate_for_target(num_blocks, estimation_mode);
					get_fee_rate_update!(estimation_fut)
				},
				_ => {
					// Otherwise, we default to economical block-target estimate.
					let num_blocks = get_num_block_defaults_for_target(target);
					let estimation_mode = FeeRateEstimationMode::Economical;
					let estimation_fut =
						self.api_client.get_fee_estimate_for_target(num_blocks, estimation_mode);
					get_fee_rate_update!(estimation_fut)
				},
			};

			let fee_rate = match (fee_rate_update_res, self.config.network) {
				(Ok(rate), _) => rate,
				(Err(e), Network::Bitcoin) => {
					// Strictly fail on mainnet.
					log_error!(self.logger, "Failed to retrieve fee rate estimates: {}", e);
					return Err(Error::FeerateEstimationUpdateFailed);
				},
				(Err(e), n) if n == Network::Regtest || n == Network::Signet => {
					// On regtest/signet we just fall back to the usual 1 sat/vb == 250
					// sat/kwu default.
					log_error!(
								self.logger,
								"Failed to retrieve fee rate estimates: {}. Falling back to default of 1 sat/vb.",
								e,
							);
					FeeRate::from_sat_per_kwu(250)
				},
				(Err(e), _) => {
					// On testnet `estimatesmartfee` can be unreliable so we just skip in
					// case of a failure, which will have us falling back to defaults.
					log_error!(
						self.logger,
						"Failed to retrieve fee rate estimates: {}. Falling back to defaults.",
						e,
					);
					return Ok(());
				},
			};

			// LDK 0.0.118 introduced changes to the `ConfirmationTarget` semantics that
			// require some post-estimation adjustments to the fee rates, which we do here.
			let adjusted_fee_rate = apply_post_estimation_adjustments(target, fee_rate);

			new_fee_rate_cache.insert(target, adjusted_fee_rate);

			log_trace!(
				self.logger,
				"Fee rate estimation updated for {:?}: {} sats/kwu",
				target,
				adjusted_fee_rate.to_sat_per_kwu(),
			);
		}

		if self.fee_estimator.set_fee_rate_cache(new_fee_rate_cache) {
			// We only log if the values changed, as it might be very spammy otherwise.
			log_debug!(
				self.logger,
				"Fee rate cache update finished in {}ms.",
				now.elapsed().as_millis()
			);
		}

		let unix_time_secs_opt =
			SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
		update_and_persist_node_metrics(&self.node_metrics, &*self.kv_store, &*self.logger, |m| {
			m.latest_fee_rate_cache_update_timestamp = unix_time_secs_opt
		})
		.await?;

		Ok(())
	}

	fn log_broadcast_error(
		&self, e: impl core::fmt::Display, txids: &[Txid], txs: &SortedTransactions,
	) {
		log_error!(self.logger, "Failed to broadcast transaction(s) {:?}: {}", txids, e);
		log_trace!(self.logger, "Failed broadcast transaction bytes:");
		for tx in txs.iter() {
			log_trace!(self.logger, "{}", log_bytes!(tx.encode()));
		}
	}

	pub(crate) async fn process_transaction_broadcast(&self, txs: SortedTransactions) {
		let all_txs_are_v3 = txs.iter().all(|tx| tx.version == Version::non_standard(3));
		match txs.len() {
			2.. if all_txs_are_v3 => {
				let txids: Vec<_> = txs.iter().map(|tx| tx.compute_txid()).collect();
				let timeout_fut = tokio::time::timeout(
					Duration::from_secs(DEFAULT_TX_BROADCAST_TIMEOUT_SECS),
					self.api_client.submit_package(&txs),
				);
				match timeout_fut.await {
					Ok(res) => match res {
						Ok(result) => {
							log_trace!(self.logger, "Successfully broadcast package {:?}", txids);
							log_trace!(self.logger, "Successfully broadcast package {}", result);
						},
						Err(e) => self.log_broadcast_error(e, &txids, &txs),
					},
					Err(e) => self.log_broadcast_error(e, &txids, &txs),
				}
			},
			_ => {
				for tx in txs.iter() {
					let txid = tx.compute_txid();
					let timeout_fut = tokio::time::timeout(
						Duration::from_secs(DEFAULT_TX_BROADCAST_TIMEOUT_SECS),
						self.api_client.broadcast_transaction(tx),
					);
					match timeout_fut.await {
						Ok(res) => match res {
							Ok(id) => {
								debug_assert_eq!(id, txid);
								log_trace!(
									self.logger,
									"Successfully broadcast transaction {}",
									txid
								);
							},
							Err(e) => self.log_broadcast_error(e, &[txid], &txs),
						},
						Err(e) => self.log_broadcast_error(e, &[txid], &txs),
					}
				}
			},
		}
	}
}

#[derive(Clone)]
pub(crate) enum UtxoSourceClient {
	Rpc(Arc<RpcClient>),
	Rest(Arc<RestClient>),
}

impl BlockSource for UtxoSourceClient {
	fn get_header<'a>(
		&'a self, header_hash: &'a BlockHash, height_hint: Option<u32>,
	) -> impl Future<Output = Result<BlockHeaderData, BlockSourceError>> + 'a {
		async move {
			match self {
				Self::Rpc(client) => client.get_header(header_hash, height_hint).await,
				Self::Rest(client) => client.get_header(header_hash, height_hint).await,
			}
		}
	}

	fn get_block<'a>(
		&'a self, header_hash: &'a BlockHash,
	) -> impl Future<Output = Result<BlockData, BlockSourceError>> + 'a {
		async move {
			match self {
				Self::Rpc(client) => client.get_block(header_hash).await,
				Self::Rest(client) => client.get_block(header_hash).await,
			}
		}
	}

	fn get_best_block<'a>(
		&'a self,
	) -> impl Future<Output = Result<(BlockHash, Option<u32>), BlockSourceError>> + 'a {
		async move {
			match self {
				Self::Rpc(client) => client.get_best_block().await,
				Self::Rest(client) => client.get_best_block().await,
			}
		}
	}
}

impl UtxoSource for UtxoSourceClient {
	fn get_block_hash_by_height<'a>(
		&'a self, block_height: u32,
	) -> impl Future<Output = Result<BlockHash, BlockSourceError>> + 'a {
		async move {
			match self {
				Self::Rpc(client) => client.get_block_hash_by_height(block_height).await,
				Self::Rest(client) => client.get_block_hash_by_height(block_height).await,
			}
		}
	}

	fn is_output_unspent<'a>(
		&'a self, outpoint: OutPoint,
	) -> impl Future<Output = Result<bool, BlockSourceError>> + 'a {
		async move {
			match self {
				Self::Rpc(client) => client.is_output_unspent(outpoint).await,
				Self::Rest(client) => client.is_output_unspent(outpoint).await,
			}
		}
	}
}

pub enum BitcoindClient {
	Rpc {
		rpc_client: Arc<RpcClient>,
		latest_mempool_timestamp: AtomicU64,
		mempool_entries_cache: tokio::sync::Mutex<HashMap<Txid, MempoolEntry>>,
		mempool_txs_cache: tokio::sync::Mutex<HashMap<Txid, (Transaction, u64)>>,
	},
	Rest {
		rest_client: Arc<RestClient>,
		rpc_client: Arc<RpcClient>,
		latest_mempool_timestamp: AtomicU64,
		mempool_entries_cache: tokio::sync::Mutex<HashMap<Txid, MempoolEntry>>,
		mempool_txs_cache: tokio::sync::Mutex<HashMap<Txid, (Transaction, u64)>>,
	},
}

impl BitcoindClient {
	/// Creates a new RPC API client for the chain interactions with Bitcoin Core.
	pub(crate) fn new_rpc(host: String, port: u16, rpc_user: String, rpc_password: String) -> Self {
		let url = base_url(host, port);
		let rpc_credentials = rpc_credentials(rpc_user, rpc_password);

		let rpc_client = Arc::new(RpcClient::new(&rpc_credentials, url));

		let latest_mempool_timestamp = AtomicU64::new(0);

		let mempool_entries_cache = tokio::sync::Mutex::new(HashMap::new());
		let mempool_txs_cache = tokio::sync::Mutex::new(HashMap::new());
		Self::Rpc { rpc_client, latest_mempool_timestamp, mempool_entries_cache, mempool_txs_cache }
	}

	/// Creates a new, primarily REST API client for the chain interactions
	/// with Bitcoin Core.
	///
	/// Aside the required REST host and port, we provide RPC configuration
	/// options for necessary calls not supported by the REST interface.
	pub(crate) fn new_rest(
		rest_host: String, rest_port: u16, rpc_host: String, rpc_port: u16, rpc_user: String,
		rpc_password: String,
	) -> Self {
		let rest_url = format!("{}/rest", base_url(rest_host, rest_port));
		let rest_client = Arc::new(RestClient::new(rest_url));

		let rpc_url = base_url(rpc_host, rpc_port);
		let rpc_credentials = rpc_credentials(rpc_user, rpc_password);
		let rpc_client = Arc::new(RpcClient::new(&rpc_credentials, rpc_url));

		let latest_mempool_timestamp = AtomicU64::new(0);

		let mempool_entries_cache = tokio::sync::Mutex::new(HashMap::new());
		let mempool_txs_cache = tokio::sync::Mutex::new(HashMap::new());

		Self::Rest {
			rest_client,
			rpc_client,
			latest_mempool_timestamp,
			mempool_entries_cache,
			mempool_txs_cache,
		}
	}

	fn utxo_source(&self) -> UtxoSourceClient {
		match self {
			Self::Rpc { rpc_client, .. } => UtxoSourceClient::Rpc(Arc::clone(&rpc_client)),
			Self::Rest { rest_client, .. } => UtxoSourceClient::Rest(Arc::clone(&rest_client)),
		}
	}

	pub(crate) async fn get_node_version(&self) -> Result<u64, BitcoindClientError> {
		match self {
			BitcoindClient::Rpc { rpc_client, .. } => {
				Self::get_node_version_inner(Arc::clone(rpc_client))
					.await
					.map_err(BitcoindClientError::Rpc)
			},
			BitcoindClient::Rest { rpc_client, .. } => {
				// Bitcoin Core's REST interface does not support `getnetworkinfo`
				// so we use the RPC client.
				Self::get_node_version_inner(Arc::clone(rpc_client))
					.await
					.map_err(BitcoindClientError::Rpc)
			},
		}
	}

	async fn get_node_version_inner(rpc_client: Arc<RpcClient>) -> Result<u64, RpcClientError> {
		rpc_client.call_method::<serde_json::Value>("getnetworkinfo", &[]).await.and_then(|value| {
			value["version"].as_u64().ok_or(RpcClientError::InvalidData(String::from(
				"The version field in the `getnetworkinfo` response should be a u64",
			)))
		})
	}

	/// Broadcasts the provided transaction.
	pub(crate) async fn broadcast_transaction(
		&self, tx: &Transaction,
	) -> Result<Txid, BitcoindClientError> {
		match self {
			BitcoindClient::Rpc { rpc_client, .. } => {
				Self::broadcast_transaction_inner(Arc::clone(rpc_client), tx)
					.await
					.map_err(BitcoindClientError::Rpc)
			},
			BitcoindClient::Rest { rpc_client, .. } => {
				// Bitcoin Core's REST interface does not support broadcasting transactions
				// so we use the RPC client.
				Self::broadcast_transaction_inner(Arc::clone(rpc_client), tx)
					.await
					.map_err(BitcoindClientError::Rpc)
			},
		}
	}

	async fn broadcast_transaction_inner(
		rpc_client: Arc<RpcClient>, tx: &Transaction,
	) -> Result<Txid, RpcClientError> {
		let tx_serialized = bitcoin::consensus::encode::serialize_hex(tx);
		let tx_json = serde_json::json!(tx_serialized);
		rpc_client.call_method::<Txid>("sendrawtransaction", &[tx_json]).await
	}

	/// Submits the provided package
	pub(crate) async fn submit_package(
		&self, package: &SortedTransactions,
	) -> Result<String, BitcoindClientError> {
		match self {
			BitcoindClient::Rpc { rpc_client, .. } => {
				Self::submit_package_inner(Arc::clone(rpc_client), package)
					.await
					.map_err(BitcoindClientError::Rpc)
			},
			BitcoindClient::Rest { rpc_client, .. } => {
				// Bitcoin Core's REST interface does not support submitting packages
				// so we use the RPC client.
				Self::submit_package_inner(Arc::clone(rpc_client), package)
					.await
					.map_err(BitcoindClientError::Rpc)
			},
		}
	}

	async fn submit_package_inner(
		rpc_client: Arc<RpcClient>, package: &SortedTransactions,
	) -> Result<String, RpcClientError> {
		let package_serialized: Vec<_> =
			package.iter().map(|tx| bitcoin::consensus::encode::serialize_hex(tx)).collect();
		let package_json = serde_json::json!(package_serialized);
		rpc_client
			.call_method::<SubmitPackageResponse>("submitpackage", &[package_json])
			.await
			.map(|response| response.0)
	}

	/// Retrieve the fee estimate needed for a transaction to begin
	/// confirmation within the provided `num_blocks`.
	pub(crate) async fn get_fee_estimate_for_target(
		&self, num_blocks: usize, estimation_mode: FeeRateEstimationMode,
	) -> Result<FeeRate, BitcoindClientError> {
		match self {
			BitcoindClient::Rpc { rpc_client, .. } => Self::get_fee_estimate_for_target_inner(
				Arc::clone(rpc_client),
				num_blocks,
				estimation_mode,
			)
			.await
			.map_err(BitcoindClientError::Rpc),
			BitcoindClient::Rest { rpc_client, .. } => {
				// We rely on the internal RPC client to make this call, as this
				// operation is not supported by Bitcoin Core's REST interface.
				Self::get_fee_estimate_for_target_inner(
					Arc::clone(rpc_client),
					num_blocks,
					estimation_mode,
				)
				.await
				.map_err(BitcoindClientError::Rpc)
			},
		}
	}

	/// Estimate the fee rate for the provided target number of blocks.
	async fn get_fee_estimate_for_target_inner(
		rpc_client: Arc<RpcClient>, num_blocks: usize, estimation_mode: FeeRateEstimationMode,
	) -> Result<FeeRate, RpcClientError> {
		let num_blocks_json = serde_json::json!(num_blocks);
		let estimation_mode_json = serde_json::json!(estimation_mode);
		rpc_client
			.call_method::<FeeResponse>(
				"estimatesmartfee",
				&[num_blocks_json, estimation_mode_json],
			)
			.await
			.map(|resp| resp.0)
	}

	/// Gets the mempool minimum fee rate.
	pub(crate) async fn get_mempool_minimum_fee_rate(
		&self,
	) -> Result<FeeRate, BitcoindClientError> {
		match self {
			BitcoindClient::Rpc { rpc_client, .. } => {
				Self::get_mempool_minimum_fee_rate_rpc(Arc::clone(rpc_client))
					.await
					.map_err(BitcoindClientError::Rpc)
			},
			BitcoindClient::Rest { rest_client, .. } => {
				Self::get_mempool_minimum_fee_rate_rest(Arc::clone(rest_client))
					.await
					.map_err(BitcoindClientError::Rest)
			},
		}
	}

	/// Get the mempool minimum fee rate via RPC interface.
	async fn get_mempool_minimum_fee_rate_rpc(
		rpc_client: Arc<RpcClient>,
	) -> Result<FeeRate, RpcClientError> {
		rpc_client
			.call_method::<MempoolMinFeeResponse>("getmempoolinfo", &[])
			.await
			.map(|resp| resp.0)
	}

	/// Get the mempool minimum fee rate via REST interface.
	async fn get_mempool_minimum_fee_rate_rest(
		rest_client: Arc<RestClient>,
	) -> Result<FeeRate, HttpClientError> {
		rest_client
			.request_resource::<JsonResponse, MempoolMinFeeResponse>("mempool/info.json")
			.await
			.map(|resp| resp.0)
	}

	/// Gets the raw transaction for the provided transaction ID. Returns `None` if not found.
	pub(crate) async fn get_raw_transaction(
		&self, txid: &Txid,
	) -> Result<Option<Transaction>, BitcoindClientError> {
		match self {
			BitcoindClient::Rpc { rpc_client, .. } => {
				Self::get_raw_transaction_rpc(Arc::clone(rpc_client), txid)
					.await
					.map_err(BitcoindClientError::Rpc)
			},
			BitcoindClient::Rest { rest_client, .. } => {
				Self::get_raw_transaction_rest(Arc::clone(rest_client), txid)
					.await
					.map_err(BitcoindClientError::Rest)
			},
		}
	}

	/// Retrieve raw transaction for provided transaction ID via the RPC interface.
	async fn get_raw_transaction_rpc(
		rpc_client: Arc<RpcClient>, txid: &Txid,
	) -> Result<Option<Transaction>, RpcClientError> {
		let txid_hex = txid.to_string();
		let txid_json = serde_json::json!(txid_hex);
		match rpc_client
			.call_method::<GetRawTransactionResponse>("getrawtransaction", &[txid_json])
			.await
		{
			Ok(resp) => Ok(Some(resp.0)),
			// Check if it's the 'not found' error code.
			Err(RpcClientError::Rpc(rpc_error)) if rpc_error.code == -5 => Ok(None),
			Err(e) => Err(e),
		}
	}

	/// Retrieve raw transaction for provided transaction ID via the REST interface.
	async fn get_raw_transaction_rest(
		rest_client: Arc<RestClient>, txid: &Txid,
	) -> Result<Option<Transaction>, HttpClientError> {
		let txid_hex = txid.to_string();
		let tx_path = format!("tx/{}.json", txid_hex);
		match rest_client
			.request_resource::<JsonResponse, GetRawTransactionResponse>(&tx_path)
			.await
		{
			Ok(resp) => Ok(Some(resp.0)),
			// Check if it's the HTTP NOT_FOUND error code.
			Err(HttpClientError::Http(http_error)) if http_error.status_code == 404 => Ok(None),
			Err(e) => Err(e),
		}
	}

	/// Retrieves the raw mempool.
	pub(crate) async fn get_raw_mempool(&self) -> Result<HashSet<Txid>, BitcoindClientError> {
		match self {
			BitcoindClient::Rpc { rpc_client, .. } => {
				Self::get_raw_mempool_rpc(Arc::clone(rpc_client))
					.await
					.map_err(BitcoindClientError::Rpc)
			},
			BitcoindClient::Rest { rest_client, .. } => {
				Self::get_raw_mempool_rest(Arc::clone(rest_client))
					.await
					.map_err(BitcoindClientError::Rest)
			},
		}
	}

	/// Retrieves the raw mempool via the RPC interface.
	async fn get_raw_mempool_rpc(
		rpc_client: Arc<RpcClient>,
	) -> Result<HashSet<Txid>, RpcClientError> {
		let verbose_flag_json = serde_json::json!(false);
		rpc_client
			.call_method::<GetRawMempoolResponse>("getrawmempool", &[verbose_flag_json])
			.await
			.map(|resp| resp.0)
	}

	/// Retrieves the raw mempool via the REST interface.
	async fn get_raw_mempool_rest(
		rest_client: Arc<RestClient>,
	) -> Result<HashSet<Txid>, HttpClientError> {
		rest_client
			.request_resource::<JsonResponse, GetRawMempoolResponse>(
				"mempool/contents.json?verbose=false",
			)
			.await
			.map(|resp| resp.0)
	}

	/// Retrieves an entry from the mempool if it exists, else return `None`.
	pub(crate) async fn get_mempool_entry(
		&self, txid: Txid,
	) -> Result<Option<MempoolEntry>, BitcoindClientError> {
		match self {
			BitcoindClient::Rpc { rpc_client, .. } => {
				Self::get_mempool_entry_inner(Arc::clone(rpc_client), txid)
					.await
					.map_err(BitcoindClientError::Rpc)
			},
			BitcoindClient::Rest { rpc_client, .. } => {
				Self::get_mempool_entry_inner(Arc::clone(rpc_client), txid)
					.await
					.map_err(BitcoindClientError::Rpc)
			},
		}
	}

	/// Retrieves the mempool entry of the provided transaction ID.
	async fn get_mempool_entry_inner(
		client: Arc<RpcClient>, txid: Txid,
	) -> Result<Option<MempoolEntry>, RpcClientError> {
		let txid_hex = txid.to_string();
		let txid_json = serde_json::json!(txid_hex);

		match client.call_method::<GetMempoolEntryResponse>("getmempoolentry", &[txid_json]).await {
			Ok(resp) => Ok(Some(MempoolEntry { txid, time: resp.time, height: resp.height })),
			// Check if it's the 'not found' error code.
			Err(RpcClientError::Rpc(rpc_error)) if rpc_error.code == -5 => Ok(None),
			Err(e) => Err(e),
		}
	}

	pub(crate) async fn update_mempool_entries_cache(&self) -> Result<(), BitcoindClientError> {
		match self {
			BitcoindClient::Rpc { mempool_entries_cache, .. } => {
				self.update_mempool_entries_cache_inner(mempool_entries_cache).await
			},
			BitcoindClient::Rest { mempool_entries_cache, .. } => {
				self.update_mempool_entries_cache_inner(mempool_entries_cache).await
			},
		}
	}

	async fn update_mempool_entries_cache_inner(
		&self, mempool_entries_cache: &tokio::sync::Mutex<HashMap<Txid, MempoolEntry>>,
	) -> Result<(), BitcoindClientError> {
		let mempool_txids = self.get_raw_mempool().await?;

		let mut mempool_entries_cache = mempool_entries_cache.lock().await;
		mempool_entries_cache.retain(|txid, _| mempool_txids.contains(txid));

		if let Some(difference) = mempool_txids.len().checked_sub(mempool_entries_cache.capacity())
		{
			mempool_entries_cache.reserve(difference)
		}

		for txid in mempool_txids {
			if mempool_entries_cache.contains_key(&txid) {
				continue;
			}

			if let Some(entry) = self.get_mempool_entry(txid).await? {
				mempool_entries_cache.insert(txid, entry.clone());
			}
		}

		mempool_entries_cache.shrink_to_fit();

		Ok(())
	}

	/// Returns two `Vec`s:
	/// - mempool transactions, alongside their first-seen unix timestamps.
	/// - transactions that have been evicted from the mempool, alongside the last time they were seen absent.
	pub(crate) async fn get_updated_mempool_transactions(
		&self, best_processed_height: u32, bdk_unconfirmed_txids: Vec<Txid>,
	) -> Result<(Vec<(Transaction, u64)>, Vec<(Txid, u64)>), BitcoindClientError> {
		let mempool_txs =
			self.get_mempool_transactions_and_timestamp_at_height(best_processed_height).await?;
		let evicted_txids =
			self.get_evicted_mempool_txids_and_timestamp(bdk_unconfirmed_txids).await?;
		Ok((mempool_txs, evicted_txids))
	}

	/// Get mempool transactions, alongside their first-seen unix timestamps.
	///
	/// This method is an adapted version of `bdk_bitcoind_rpc::Emitter::mempool`. It emits each
	/// transaction only once, unless we cannot assume the transaction's ancestors are already
	/// emitted.
	pub(crate) async fn get_mempool_transactions_and_timestamp_at_height(
		&self, best_processed_height: u32,
	) -> Result<Vec<(Transaction, u64)>, BitcoindClientError> {
		match self {
			BitcoindClient::Rpc {
				latest_mempool_timestamp,
				mempool_entries_cache,
				mempool_txs_cache,
				..
			} => {
				self.get_mempool_transactions_and_timestamp_at_height_inner(
					latest_mempool_timestamp,
					mempool_entries_cache,
					mempool_txs_cache,
					best_processed_height,
				)
				.await
			},
			BitcoindClient::Rest {
				latest_mempool_timestamp,
				mempool_entries_cache,
				mempool_txs_cache,
				..
			} => {
				self.get_mempool_transactions_and_timestamp_at_height_inner(
					latest_mempool_timestamp,
					mempool_entries_cache,
					mempool_txs_cache,
					best_processed_height,
				)
				.await
			},
		}
	}

	async fn get_mempool_transactions_and_timestamp_at_height_inner(
		&self, latest_mempool_timestamp: &AtomicU64,
		mempool_entries_cache: &tokio::sync::Mutex<HashMap<Txid, MempoolEntry>>,
		mempool_txs_cache: &tokio::sync::Mutex<HashMap<Txid, (Transaction, u64)>>,
		best_processed_height: u32,
	) -> Result<Vec<(Transaction, u64)>, BitcoindClientError> {
		let prev_mempool_time = latest_mempool_timestamp.load(Ordering::Relaxed);
		let mut latest_time = prev_mempool_time;

		self.update_mempool_entries_cache().await?;

		let mempool_entries_cache = mempool_entries_cache.lock().await;
		let mut mempool_txs_cache = mempool_txs_cache.lock().await;
		mempool_txs_cache.retain(|txid, _| mempool_entries_cache.contains_key(txid));

		if let Some(difference) =
			mempool_entries_cache.len().checked_sub(mempool_txs_cache.capacity())
		{
			mempool_txs_cache.reserve(difference)
		}

		let mut txs_to_emit = Vec::with_capacity(mempool_entries_cache.len());
		for (txid, entry) in mempool_entries_cache.iter() {
			if entry.time > latest_time {
				latest_time = entry.time;
			}

			// Avoid emitting transactions that are already emitted if we can guarantee
			// blocks containing ancestors are already emitted. The bitcoind rpc interface
			// provides us with the block height that the tx is introduced to the mempool.
			// If we have already emitted the block of height, we can assume that all
			// ancestor txs have been processed by the receiver.
			let ancestor_within_height = entry.height <= best_processed_height;
			let is_already_emitted = entry.time <= prev_mempool_time;
			if is_already_emitted && ancestor_within_height {
				continue;
			}

			if let Some((cached_tx, cached_time)) = mempool_txs_cache.get(txid) {
				txs_to_emit.push((cached_tx.clone(), *cached_time));
				continue;
			}

			match self.get_raw_transaction(&entry.txid).await {
				Ok(Some(tx)) => {
					mempool_txs_cache.insert(entry.txid, (tx.clone(), entry.time));
					txs_to_emit.push((tx, entry.time));
				},
				Ok(None) => {
					continue;
				},
				Err(e) => return Err(e),
			};
		}

		if !txs_to_emit.is_empty() {
			latest_mempool_timestamp.store(latest_time, Ordering::Release);
		}
		Ok(txs_to_emit)
	}

	// Retrieve a list of Txids that have been evicted from the mempool.
	//
	// To this end, we first update our local mempool_entries_cache and then return all unconfirmed
	// wallet `Txid`s that don't appear in the mempool still.
	async fn get_evicted_mempool_txids_and_timestamp(
		&self, bdk_unconfirmed_txids: Vec<Txid>,
	) -> Result<Vec<(Txid, u64)>, BitcoindClientError> {
		match self {
			BitcoindClient::Rpc { latest_mempool_timestamp, mempool_entries_cache, .. } => {
				Self::get_evicted_mempool_txids_and_timestamp_inner(
					latest_mempool_timestamp,
					mempool_entries_cache,
					bdk_unconfirmed_txids,
				)
				.await
			},
			BitcoindClient::Rest { latest_mempool_timestamp, mempool_entries_cache, .. } => {
				Self::get_evicted_mempool_txids_and_timestamp_inner(
					latest_mempool_timestamp,
					mempool_entries_cache,
					bdk_unconfirmed_txids,
				)
				.await
			},
		}
	}

	async fn get_evicted_mempool_txids_and_timestamp_inner(
		latest_mempool_timestamp: &AtomicU64,
		mempool_entries_cache: &tokio::sync::Mutex<HashMap<Txid, MempoolEntry>>,
		bdk_unconfirmed_txids: Vec<Txid>,
	) -> Result<Vec<(Txid, u64)>, BitcoindClientError> {
		let latest_mempool_timestamp = latest_mempool_timestamp.load(Ordering::Relaxed);
		let mempool_entries_cache = mempool_entries_cache.lock().await;
		let evicted_txids = bdk_unconfirmed_txids
			.into_iter()
			.filter(|txid| !mempool_entries_cache.contains_key(txid))
			.map(|txid| (txid, latest_mempool_timestamp))
			.collect();
		Ok(evicted_txids)
	}
}

impl BlockSource for BitcoindClient {
	fn get_header<'a>(
		&'a self, header_hash: &'a bitcoin::BlockHash, height_hint: Option<u32>,
	) -> impl Future<Output = Result<BlockHeaderData, BlockSourceError>> + 'a {
		async move {
			match self {
				BitcoindClient::Rpc { rpc_client, .. } => {
					rpc_client.get_header(header_hash, height_hint).await
				},
				BitcoindClient::Rest { rest_client, rpc_client, .. } => {
					match rest_client.get_header(header_hash, height_hint).await {
						Err(e) if e.kind() == BlockSourceErrorKind::Persistent => {
							rpc_client.get_header(header_hash, height_hint).await
						},
						result => result,
					}
				},
			}
		}
	}

	fn get_block<'a>(
		&'a self, header_hash: &'a bitcoin::BlockHash,
	) -> impl Future<Output = Result<BlockData, BlockSourceError>> + 'a {
		async move {
			match self {
				BitcoindClient::Rpc { rpc_client, .. } => rpc_client.get_block(header_hash).await,
				BitcoindClient::Rest { rest_client, .. } => {
					rest_client.get_block(header_hash).await
				},
			}
		}
	}

	fn get_best_block<'a>(
		&'a self,
	) -> impl Future<Output = Result<(bitcoin::BlockHash, Option<u32>), BlockSourceError>> + 'a {
		async move {
			match self {
				BitcoindClient::Rpc { rpc_client, .. } => rpc_client.get_best_block().await,
				BitcoindClient::Rest { rest_client, .. } => rest_client.get_best_block().await,
			}
		}
	}
}

pub(crate) struct FeeResponse(pub FeeRate);

impl TryInto<FeeResponse> for JsonResponse {
	type Error = String;
	fn try_into(self) -> Result<FeeResponse, String> {
		if !self.0["errors"].is_null() {
			return Err(self.0["errors"].to_string());
		}
		let fee_rate_btc_per_kvbyte =
			self.0["feerate"].as_f64().ok_or("Failed to parse fee rate".to_string())?;
		// Bitcoin Core gives us a feerate in BTC/KvB.
		// Thus, we multiply by 25_000_000 (10^8 / 4) to get satoshis/kwu.
		let fee_rate = {
			let fee_rate_sat_per_kwu = (fee_rate_btc_per_kvbyte * 25_000_000.0).round() as u64;
			FeeRate::from_sat_per_kwu(fee_rate_sat_per_kwu)
		};
		Ok(FeeResponse(fee_rate))
	}
}

pub(crate) struct MempoolMinFeeResponse(pub FeeRate);

impl TryInto<MempoolMinFeeResponse> for JsonResponse {
	type Error = String;
	fn try_into(self) -> Result<MempoolMinFeeResponse, String> {
		let fee_rate_btc_per_kvbyte =
			self.0["mempoolminfee"].as_f64().ok_or("Failed to parse fee rate".to_string())?;
		// Bitcoin Core gives us a feerate in BTC/KvB.
		// Thus, we multiply by 25_000_000 (10^8 / 4) to get satoshis/kwu.
		let fee_rate = {
			let fee_rate_sat_per_kwu = (fee_rate_btc_per_kvbyte * 25_000_000.0).round() as u64;
			FeeRate::from_sat_per_kwu(fee_rate_sat_per_kwu)
		};
		Ok(MempoolMinFeeResponse(fee_rate))
	}
}

pub(crate) struct GetRawTransactionResponse(pub Transaction);

impl TryInto<GetRawTransactionResponse> for JsonResponse {
	type Error = String;
	fn try_into(self) -> Result<GetRawTransactionResponse, String> {
		// Accept both the bare hex-encoded TX from RPC, and the REST response
		// of a JSON object with the hex-encoded TX in the 'hex' field.
		let tx = self
			.0
			.as_str()
			.or_else(|| self.0.get("hex").and_then(|v| v.as_str()))
			.ok_or("Failed to parse getrawtransaction response".to_string())
			.and_then(|s| {
				bitcoin::consensus::encode::deserialize_hex(s)
					.map_err(|_| "Failed to parse getrawtransaction response".to_string())
			})?;

		Ok(GetRawTransactionResponse(tx))
	}
}

pub struct GetRawMempoolResponse(HashSet<Txid>);

impl TryInto<GetRawMempoolResponse> for JsonResponse {
	type Error = String;
	fn try_into(self) -> Result<GetRawMempoolResponse, String> {
		let res = self.0.as_array().ok_or("Failed to parse getrawmempool response".to_string())?;

		let mut mempool_transactions = HashSet::with_capacity(res.len());

		for hex in res {
			let txid = if let Some(hex_str) = hex.as_str() {
				match hex_str.parse::<Txid>() {
					Ok(txid) => txid,
					Err(_) => {
						return Err("Failed to parse getrawmempool response".to_string());
					},
				}
			} else {
				return Err("Failed to parse getrawmempool response".to_string());
			};

			mempool_transactions.insert(txid);
		}

		Ok(GetRawMempoolResponse(mempool_transactions))
	}
}

pub struct GetMempoolEntryResponse {
	time: u64,
	height: u32,
}

impl TryInto<GetMempoolEntryResponse> for JsonResponse {
	type Error = String;
	fn try_into(self) -> Result<GetMempoolEntryResponse, String> {
		let res =
			self.0.as_object().ok_or("Failed to parse getmempoolentry response".to_string())?;

		let time = match res["time"].as_u64() {
			Some(time) => time,
			None => {
				return Err("Failed to parse getmempoolentry response".to_string());
			},
		};

		let height = match res["height"].as_u64().and_then(|h| h.try_into().ok()) {
			Some(height) => height,
			None => {
				return Err("Failed to parse getmempoolentry response".to_string());
			},
		};

		Ok(GetMempoolEntryResponse { time, height })
	}
}

pub struct SubmitPackageResponse(String);

impl TryInto<SubmitPackageResponse> for JsonResponse {
	type Error = String;
	fn try_into(self) -> Result<SubmitPackageResponse, String> {
		let response = self.0.to_string();
		let res = self.0.as_object().ok_or("Failed to parse submitpackage response".to_string())?;

		match res["package_msg"].as_str() {
			Some("success") => Ok(SubmitPackageResponse(response)),
			Some(_) | None => {
				return Err(response);
			},
		}
	}
}

#[derive(Debug, Clone)]
pub(crate) struct MempoolEntry {
	/// The transaction id
	txid: Txid,
	/// Local time transaction entered pool in seconds since 1 Jan 1970 GMT
	time: u64,
	/// Block height when transaction entered pool
	height: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum FeeRateEstimationMode {
	Economical,
	Conservative,
}

pub(crate) struct ChainListener {
	pub(crate) onchain_wallet: std::sync::Weak<Wallet>,
	pub(crate) channel_manager: std::sync::Weak<ChannelManager>,
	pub(crate) chain_monitor: std::sync::Weak<ChainMonitor>,
	pub(crate) output_sweeper: std::sync::Weak<Sweeper>,
}

impl ChainListener {
	fn upgrade(
		&self,
	) -> Option<(Arc<Wallet>, Arc<ChannelManager>, Arc<ChainMonitor>, Arc<Sweeper>)> {
		Some((
			self.onchain_wallet.upgrade()?,
			self.channel_manager.upgrade()?,
			self.chain_monitor.upgrade()?,
			self.output_sweeper.upgrade()?,
		))
	}
}

impl Listen for ChainListener {
	fn filtered_block_connected(
		&self, header: &bitcoin::block::Header,
		txdata: &lightning::chain::transaction::TransactionData, height: u32,
	) {
		if let Some((onchain_wallet, channel_manager, chain_monitor, output_sweeper)) =
			self.upgrade()
		{
			onchain_wallet.filtered_block_connected(header, txdata, height);
			channel_manager.filtered_block_connected(header, txdata, height);
			chain_monitor.filtered_block_connected(header, txdata, height);
			output_sweeper.filtered_block_connected(header, txdata, height);
		}
	}
	fn block_connected(&self, block: &bitcoin::Block, height: u32) {
		if let Some((onchain_wallet, channel_manager, chain_monitor, output_sweeper)) =
			self.upgrade()
		{
			onchain_wallet.block_connected(block, height);
			channel_manager.block_connected(block, height);
			chain_monitor.block_connected(block, height);
			output_sweeper.block_connected(block, height);
		}
	}

	fn blocks_disconnected(&self, fork_point_block: lightning::chain::BlockLocator) {
		if let Some((onchain_wallet, channel_manager, chain_monitor, output_sweeper)) =
			self.upgrade()
		{
			onchain_wallet.blocks_disconnected(fork_point_block);
			channel_manager.blocks_disconnected(fork_point_block);
			chain_monitor.blocks_disconnected(fork_point_block);
			output_sweeper.blocks_disconnected(fork_point_block);
		}
	}
}

pub(crate) fn rpc_credentials(rpc_user: String, rpc_password: String) -> String {
	BASE64_STANDARD.encode(format!("{}:{}", rpc_user, rpc_password))
}

pub(crate) fn base_url(host: String, port: u16) -> String {
	format!("http://{}:{}", host, port)
}

#[derive(Debug)]
pub(crate) enum BitcoindClientError {
	Rpc(RpcClientError),
	Rest(HttpClientError),
}

impl fmt::Display for BitcoindClientError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Rpc(e) => write!(f, "bitcoind RPC error: {}", e),
			Self::Rest(e) => write!(f, "bitcoind REST error: {}", e),
		}
	}
}

impl std::error::Error for BitcoindClientError {}

#[cfg(test)]
mod tests {
	use std::collections::HashSet;
	use std::future::Future;
	use std::sync::{Arc, Mutex};
	use std::task::Poll;
	use std::time::Duration;

	use bitcoin::hashes::Hash;
	use bitcoin::{FeeRate, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, Witness};
	use lightning_block_sync::http::JsonResponse;
	use proptest::arbitrary::any;
	use proptest::collection::vec;
	use proptest::{prop_assert_eq, prop_compose, proptest};
	use serde_json::json;

	use crate::chain::bitcoind::{
		own_sync_guard, FeeResponse, GetMempoolEntryResponse, GetRawMempoolResponse,
		GetRawTransactionResponse, MempoolMinFeeResponse,
	};
	use crate::chain::{WalletSyncGuard, WalletSyncStatus};
	use crate::Error;

	#[tokio::test]
	async fn sync_ownership_waits_for_in_progress_sync() {
		let status = Arc::new(Mutex::new(WalletSyncStatus::Completed));
		assert!(status.lock().expect("lock").register_or_subscribe_pending_sync().is_none());
		let in_progress_guard = WalletSyncGuard::new(&*status, Error::WalletOperationFailed);
		// The bound only detects a failed wait.
		let mut ownership = Box::pin(own_sync_guard(&status, Duration::from_secs(60)));

		// The first poll subscribes to the in-progress sync, and then waits for its end.
		let first_poll = std::future::poll_fn(|cx| Poll::Ready(ownership.as_mut().poll(cx))).await;
		assert!(first_poll.is_pending(), "the new owner should wait for the active sync");

		in_progress_guard.complete(Ok(()));
		let sync_guard = ownership.await.expect("the new owner should resume");
		assert!(
			matches!(*status.lock().expect("lock"), WalletSyncStatus::InProgress { .. }),
			"the new owner should own the next sync"
		);
		sync_guard.complete(Ok(()));
	}

	prop_compose! {
		fn arbitrary_witness()(
			witness_elements in vec(vec(any::<u8>(), 0..100), 0..20)
		) -> Witness {
			let mut witness = Witness::new();
			for element in witness_elements {
				witness.push(element);
			}
			witness
		}
	}

	prop_compose! {
		fn arbitrary_txin()(
			outpoint_hash in any::<[u8; 32]>(),
			outpoint_vout in any::<u32>(),
			script_bytes in vec(any::<u8>(), 0..100),
			witness in arbitrary_witness(),
			sequence in any::<u32>()
		) -> TxIn {
			TxIn {
				previous_output: OutPoint {
					txid: Txid::from_byte_array(outpoint_hash),
					vout: outpoint_vout,
				},
				script_sig: ScriptBuf::from_bytes(script_bytes),
				sequence: bitcoin::Sequence::from_consensus(sequence),
				witness,
			}
		}
	}

	prop_compose! {
		fn arbitrary_txout()(
			value in 0u64..21_000_000_00_000_000u64,
			script_bytes in vec(any::<u8>(), 0..100)
		) -> TxOut {
			TxOut {
				value: bitcoin::Amount::from_sat(value),
				script_pubkey: ScriptBuf::from_bytes(script_bytes),
			}
		}
	}

	prop_compose! {
		fn arbitrary_transaction()(
			version in any::<i32>(),
			inputs in vec(arbitrary_txin(), 1..20),
			outputs in vec(arbitrary_txout(), 1..20),
			lock_time in any::<u32>()
		) -> Transaction {
			Transaction {
				version: bitcoin::transaction::Version(version),
				input: inputs,
				output: outputs,
				lock_time: bitcoin::absolute::LockTime::from_consensus(lock_time),
			}
		}
	}

	proptest! {
		#![proptest_config(proptest::test_runner::Config::with_cases(20))]

		#[test]
		fn prop_get_raw_mempool_response_roundtrip(txids in vec(any::<[u8;32]>(), 0..10)) {
			let txid_set: HashSet<Txid> = txids.into_iter().map(Txid::from_byte_array).collect();
			let original = GetRawMempoolResponse(txid_set.clone());

			let json_vec: Vec<String> = txid_set.iter().map(|t| t.to_string()).collect();
			let json_val = serde_json::Value::Array(json_vec.iter().map(|s| json!(s)).collect());

			let resp = JsonResponse(json_val);
			let decoded: GetRawMempoolResponse = resp.try_into().unwrap();

			prop_assert_eq!(original.0.len(), decoded.0.len());

			prop_assert_eq!(original.0, decoded.0);
		}

		#[test]
		fn prop_get_mempool_entry_response_roundtrip(
			time in any::<u64>(),
			height in any::<u32>()
		) {
			let json_val = json!({
				"time": time,
				"height": height
			});

			let resp = JsonResponse(json_val);
			let decoded: GetMempoolEntryResponse = resp.try_into().unwrap();

			prop_assert_eq!(decoded.time, time);
			prop_assert_eq!(decoded.height, height);
		}

		#[test]
		fn prop_get_raw_transaction_response_roundtrip(tx in arbitrary_transaction()) {
			let hex = bitcoin::consensus::encode::serialize_hex(&tx);
			let json_val = serde_json::Value::String(hex.clone());

			let resp = JsonResponse(json_val);
			let decoded: GetRawTransactionResponse = resp.try_into().unwrap();

			prop_assert_eq!(decoded.0.compute_txid(), tx.compute_txid());
			prop_assert_eq!(decoded.0.compute_wtxid(), tx.compute_wtxid());

			prop_assert_eq!(decoded.0, tx);
		}

		#[test]
		fn prop_get_raw_transaction_response_json_object_roundtrip(tx in arbitrary_transaction()) {
			let hex = bitcoin::consensus::encode::serialize_hex(&tx);
			let vsize = tx.vsize();
			let json_val = json!({
				"version": tx.version,
				"vsize": vsize,
				"hex": hex,
			});

			let resp = JsonResponse(json_val);
			let decoded: GetRawTransactionResponse = resp.try_into().unwrap();

			prop_assert_eq!(decoded.0.compute_txid(), tx.compute_txid());
			prop_assert_eq!(decoded.0.compute_wtxid(), tx.compute_wtxid());

			prop_assert_eq!(decoded.0, tx);
		}


		#[test]
		fn prop_fee_response_roundtrip(fee_rate in any::<f64>()) {
			let fee_rate = fee_rate.abs();
			let json_val = json!({
				"feerate": fee_rate,
				"errors": serde_json::Value::Null
			});

			let resp = JsonResponse(json_val);
			let decoded: FeeResponse = resp.try_into().unwrap();

			let expected = {
				let fee_rate_sat_per_kwu = (fee_rate * 25_000_000.0).round() as u64;
				FeeRate::from_sat_per_kwu(fee_rate_sat_per_kwu)
			};
			prop_assert_eq!(decoded.0, expected);
		}

		#[test]
		fn prop_mempool_min_fee_response_roundtrip(fee_rate in any::<f64>()) {
			let fee_rate = fee_rate.abs();
			let json_val = json!({
				"mempoolminfee": fee_rate
			});

			let resp = JsonResponse(json_val);
			let decoded: MempoolMinFeeResponse = resp.try_into().unwrap();

			let expected = {
				let fee_rate_sat_per_kwu = (fee_rate * 25_000_000.0).round() as u64;
				FeeRate::from_sat_per_kwu(fee_rate_sat_per_kwu)
			};
			prop_assert_eq!(decoded.0, expected);
		}

	}
}

#[cfg(test)]
mod tip_floor_tests {
	use std::future::Future;
	use std::sync::{mpsc, Arc, Mutex, OnceLock};
	use std::task::Poll;
	use std::time::{Duration, Instant};

	use bitcoin::{BlockHash, Network};
	use electrsd::corepc_node;
	use lightning::chain::Listen;
	use serde_json::json;

	use super::{BitcoindChainSource, EARLIER_RUN_SYNC_TIMEOUT_SECS};
	use crate::builder::NodeBuilder;
	use crate::chain::{ChainSourceKind, SyncRun, WalletSyncGuard, WalletSyncStatus};
	use crate::entropy::NodeEntropy;
	use crate::io::test_utils::InMemoryStore;
	use crate::logger::{LogRecord, LogWriter};
	use crate::{Error, Node};

	const FINISHED: &str = "Finished synchronizing listeners";
	const REFUSED_RUN: &str = "Refusing a chain sync of a run that ended";

	fn refused_sync(tip_height: u32, best_block_height: u32) -> String {
		format!(
			"Refusing to sync the chain listeners: the bitcoind chain tip at height {} is below the best block height {} of the node",
			tip_height, best_block_height,
		)
	}

	// Sends each log message to a channel, so that a test can wait for a message.
	struct ChannelLogWriter(mpsc::Sender<String>);

	impl LogWriter for ChannelLogWriter {
		fn log(&self, record: LogRecord) {
			// The send fails only after the test dropped the receiver and stopped reading.
			let _ = self.0.send(record.args.to_string());
		}
	}

	// Returns the first new log message that contains one of `messages`.
	fn wait_for_log(logs: &mpsc::Receiver<String>, messages: &[&str]) -> String {
		let deadline = Instant::now() + Duration::from_secs(60);
		loop {
			let timeout = deadline.saturating_duration_since(Instant::now());
			let log = logs.recv_timeout(timeout).expect("the expected log message");
			if messages.iter().any(|message| log.contains(message)) {
				return log;
			}
		}
	}

	fn start_bitcoind() -> corepc_node::Node {
		let exe = std::env::var("BITCOIND_EXE")
			.ok()
			.or_else(|| corepc_node::downloaded_exe_path().ok())
			.expect("set BITCOIND_EXE or enable a bitcoind version feature");
		let mut conf = corepc_node::Conf::default();
		conf.network = "regtest";
		corepc_node::Node::with_conf(exe, &conf).expect("start bitcoind")
	}

	fn mine_block(bitcoind: &corepc_node::Node) -> BlockHash {
		let address = bitcoind.client.new_address().expect("new address");
		bitcoind.client.generate_to_address(1, &address).expect("mine a block");
		bitcoind.client.best_block_hash().expect("best block hash")
	}

	fn reconsider_block(bitcoind: &corepc_node::Node, block_hash: BlockHash) {
		let _: serde_json::Value = bitcoind
			.client
			.call("reconsiderblock", &[json!(block_hash)])
			.expect("reconsider the block");
	}

	fn build_node(bitcoind: &corepc_node::Node) -> (Node, mpsc::Receiver<String>) {
		let (log_sender, logs) = mpsc::channel();
		(build_node_with_log_writer(bitcoind, Arc::new(ChannelLogWriter(log_sender))), logs)
	}

	fn build_node_with_log_writer(
		bitcoind: &corepc_node::Node, log_writer: Arc<dyn LogWriter>,
	) -> Node {
		let rpc_socket = bitcoind.params.rpc_socket;
		let cookie = bitcoind.params.get_cookie_values().expect("read cookie").expect("cookie");
		let mut builder = NodeBuilder::new();
		builder
			.set_network(Network::Regtest)
			.set_chain_source_bitcoind_rpc(
				rpc_socket.ip().to_string(),
				rpc_socket.port(),
				cookie.user,
				cookie.password,
				None,
			)
			.set_custom_logger(log_writer);
		#[cfg(not(feature = "uniffi"))]
		let node_entropy = NodeEntropy::from_seed_bytes([42; 64]);
		#[cfg(feature = "uniffi")]
		let node_entropy = NodeEntropy::from_seed_bytes(vec![42; 64]).expect("entropy");
		builder.build_with_store(node_entropy, InMemoryStore::new()).expect("build")
	}

	fn bitcoind_source(node: &Node) -> &BitcoindChainSource {
		let ChainSourceKind::Bitcoind(source) = &node.chain_source.kind else {
			panic!("the node syncs from bitcoind");
		};
		source
	}

	// The part of `start` that begins the chain sync run.
	fn begin_run(node: &Node) -> Result<SyncRun, Error> {
		let earlier_run_sync_timeout = Duration::from_secs(EARLIER_RUN_SYNC_TIMEOUT_SECS);
		node.runtime.block_on(begin_run_within(node, earlier_run_sync_timeout))
	}

	// A task on the node runtime. Drop aborts the task and waits for its end, also after a failed
	// assertion, so that the task does not outlive the node.
	struct NodeTask<'a, T> {
		node: &'a Node,
		task: Option<tokio::task::JoinHandle<T>>,
	}

	impl<T> NodeTask<'_, T> {
		fn join(mut self) -> T {
			let task = self.task.take().expect("the task is joined once");
			self.node.runtime.block_on(task).expect("the task ends")
		}
	}

	impl<T> Drop for NodeTask<'_, T> {
		fn drop(&mut self) {
			if let Some(task) = self.task.take() {
				task.abort();
				// An aborted task ends with a cancellation error, which tells nothing new.
				let _ = self.node.runtime.block_on(task);
			}
		}
	}

	// The background chain sync of `start`, which gets the active run. It runs until the drop of the
	// task.
	fn spawn_first_sync(node: &Node) -> NodeTask<'_, ()> {
		let run = node.chain_source.current_run();
		let (stop_sender, stop_receiver) = tokio::sync::watch::channel(());
		let chain_source = Arc::clone(&node.chain_source);
		let wallet = Arc::clone(&node.wallet);
		let channel_manager = Arc::clone(&node.channel_manager);
		let chain_monitor = Arc::clone(&node.chain_monitor);
		let output_sweeper = Arc::clone(&node.output_sweeper);
		let task = node.runtime.handle().spawn(async move {
			// The sync stops when its stop channel closes, so keep the channel open.
			let _stop_sender = stop_sender;
			chain_source
				.continuously_sync_wallets(
					run,
					stop_receiver,
					wallet,
					channel_manager,
					chain_monitor,
					output_sweeper,
				)
				.await
		});
		NodeTask { node, task: Some(task) }
	}

	// The background chain sync of `run`, which starts after the stop of `run`. The stop does not
	// wait for a task that is in its first poll, so the task can start after the next start. Returns
	// at the end of the task.
	fn run_late_background_sync(node: &Node, run: SyncRun) {
		let (stop_sender, stop_receiver) = tokio::sync::watch::channel(());
		// The stop of `run` sent the stop signal before the task ran.
		stop_sender.send(()).expect("the receiver is open");
		let sync = node.chain_source.continuously_sync_wallets(
			Some(run),
			stop_receiver,
			Arc::clone(&node.wallet),
			Arc::clone(&node.channel_manager),
			Arc::clone(&node.chain_monitor),
			Arc::clone(&node.output_sweeper),
		);
		// The bound only detects a task that does not end.
		node.runtime
			.block_on(async { tokio::time::timeout(Duration::from_secs(10), sync).await })
			.expect("the background chain sync of a stopped run ends");
	}

	// A manual sync, as `Node::sync_wallets` runs it. Returns after the first poll of the sync, so
	// the sync is at the sync guard before the background chain sync starts.
	fn start_manual_sync(node: &Node) -> NodeTask<'_, Result<(), Error>> {
		let chain_source = Arc::clone(&node.chain_source);
		let wallet = Arc::clone(&node.wallet);
		let channel_manager = Arc::clone(&node.channel_manager);
		let run = chain_source.current_run();
		let mut manual_sync = Box::pin(async move {
			chain_source.poll_and_update_listeners(run, wallet, channel_manager).await
		});
		let first_poll = node
			.runtime
			.block_on(std::future::poll_fn(|cx| Poll::Ready(manual_sync.as_mut().poll(cx))));
		assert!(first_poll.is_pending(), "the manual sync ended before the first sync");
		NodeTask { node, task: Some(node.runtime.handle().spawn(manual_sync)) }
	}

	// Makes the test the owner of the sync guard, as a sync of an earlier run.
	fn own_sync_guard(node: &Node) -> WalletSyncGuard<&Mutex<WalletSyncStatus>> {
		let status = &*bitcoind_source(node).wallet_polling_status;
		let pending_sync = status.lock().expect("lock").register_or_subscribe_pending_sync();
		assert!(pending_sync.is_none(), "no sync owns the sync guard");
		WalletSyncGuard::new(status, Error::WalletOperationFailed)
	}

	// `begin_run` with a bound on the wait for a sync of an earlier run.
	fn begin_run_within(
		node: &Node, earlier_run_sync_timeout: Duration,
	) -> impl Future<Output = Result<SyncRun, Error>> + '_ {
		bitcoind_source(node).begin_run(
			earlier_run_sync_timeout,
			&node.wallet,
			&node.channel_manager,
			&node.chain_monitor,
			&node.output_sweeper,
		)
	}

	// `begin_run` on the node runtime. Returns after the first poll of `begin_run`.
	fn start_begin_run(node: &Node) -> NodeTask<'_, Result<Option<SyncRun>, Error>> {
		let chain_source = Arc::clone(&node.chain_source);
		let wallet = Arc::clone(&node.wallet);
		let channel_manager = Arc::clone(&node.channel_manager);
		let chain_monitor = Arc::clone(&node.chain_monitor);
		let output_sweeper = Arc::clone(&node.output_sweeper);
		let mut begin = Box::pin(async move {
			chain_source.begin_run(&wallet, &channel_manager, &chain_monitor, &output_sweeper).await
		});
		let first_poll =
			node.runtime.block_on(std::future::poll_fn(|cx| Poll::Ready(begin.as_mut().poll(cx))));
		assert!(first_poll.is_pending(), "begin_run ended before the earlier sync");
		NodeTask { node, task: Some(node.runtime.handle().spawn(begin)) }
	}

	// The admission of a manual sync by `Node::sync_wallets`.
	fn admit_manual_sync(node: &Node) -> Option<SyncRun> {
		node.chain_source.current_run()
	}

	// A manual sync that the node admitted before. Returns `None` if the sync does not end in 10
	// seconds.
	fn manual_sync(node: &Node, admission: Option<SyncRun>) -> Option<Result<(), Error>> {
		let sync = node.chain_source.poll_and_update_listeners(
			admission,
			Arc::clone(&node.wallet),
			Arc::clone(&node.channel_manager),
		);
		node.runtime
			.block_on(async { tokio::time::timeout(Duration::from_secs(10), sync).await })
			.ok()
	}

	// The part of the stop of the node that ends the chain sync run.
	fn end_run(node: &Node) {
		node.chain_source.begin_shutdown();
	}

	// The first sync of the active run goes without success, and the run stays active. A panic of
	// the background chain sync does this.
	fn abandon_first_sync(node: &Node) {
		let first_sync = bitcoind_source(node).runs.lock().expect("lock").first_sync.take();
		assert!(first_sync.is_some(), "the run has a first sync");
	}

	fn lock_spv_client(
		node: &Node,
	) -> tokio::sync::MutexGuard<'_, Option<super::BitcoindSpvClient>> {
		node.runtime.block_on(bitcoind_source(node).spv_client.lock())
	}

	// Connects a block to the chain listeners, as a sync does.
	fn connect_block(node: &Node, block: &bitcoin::Block, height: u32) {
		node.wallet.block_connected(block, height);
		node.channel_manager.block_connected(block, height);
		node.output_sweeper.block_connected(block, height);
	}

	// After a crash between two writes, the wallet can lead the channel manager.
	#[test]
	fn start_refuses_a_tip_below_a_leading_wallet() {
		let bitcoind = start_bitcoind();
		mine_block(&bitcoind);
		let (node, logs) = build_node(&bitcoind);
		let manager_height = node.channel_manager.current_best_block().height;
		let block_hash = mine_block(&bitcoind);
		let block = bitcoind.client.get_block(block_hash).expect("block");
		node.wallet.block_connected(&block, manager_height + 1);
		bitcoind.client.invalidate_block(block_hash).expect("invalidate the wallet block");

		assert_eq!(node.start(), Err(Error::TxSyncFailed));
		assert!(!node.status().is_running);
		wait_for_log(
			&logs,
			&[&format!(
				"Refusing to start: the bitcoind chain tip at height {} is below the best block height {} of the node",
				manager_height,
				manager_height + 1,
			)],
		);
	}

	// The tip can fall after the start check. The first sync must refuse that tip by itself.
	#[test]
	fn first_sync_refuses_a_tip_that_fell_after_the_start_check() {
		let bitcoind = start_bitcoind();
		mine_block(&bitcoind);
		mine_block(&bitcoind);
		let (node, logs) = build_node(&bitcoind);
		let best_block = node.channel_manager.current_best_block();
		begin_run(&node).expect("the tip is at the best block");
		bitcoind.client.invalidate_block(best_block.block_hash).expect("invalidate the tip");

		let first_sync = spawn_first_sync(&node);
		let refused = refused_sync(best_block.height - 1, best_block.height);
		let log = wait_for_log(&logs, &[FINISHED, &refused]);
		assert!(log.contains(&refused), "the first sync used a lower tip: {}", log);
		assert_eq!(node.channel_manager.current_best_block().block_hash, best_block.block_hash);
		assert_eq!(node.wallet.current_best_block().block_hash, best_block.block_hash);

		// At the best block again, the retry of the first sync completes. The retry comes after the
		// real backoff of the first sync. The node runtime has many threads, so the test cannot
		// pause its clock.
		reconsider_block(&bitcoind, best_block.block_hash);
		wait_for_log(&logs, &[FINISHED]);
		assert_eq!(node.channel_manager.current_best_block().block_hash, best_block.block_hash);
		drop(first_sync);
	}

	// A failed sync attempt can disconnect blocks from chain listeners and then fail. The floor of
	// the first sync comes from `start`, so the listeners that fell back do not lower it.
	#[test]
	fn first_sync_keeps_the_floor_of_start_when_listeners_fall_back() {
		let bitcoind = start_bitcoind();
		mine_block(&bitcoind);
		let (node, logs) = build_node(&bitcoind);
		let fork_point = node.channel_manager.current_best_block();
		let block_hash = mine_block(&bitcoind);
		let block = bitcoind.client.get_block(block_hash).expect("block");
		// The wallet lags the channel manager and the sweeper by one block.
		node.channel_manager.block_connected(&block, fork_point.height + 1);
		node.output_sweeper.block_connected(&block, fork_point.height + 1);
		begin_run(&node).expect("the tip is at the best block");

		node.channel_manager.blocks_disconnected(fork_point);
		node.output_sweeper.blocks_disconnected(fork_point);
		bitcoind.client.invalidate_block(block_hash).expect("invalidate the tip");
		let first_sync = spawn_first_sync(&node);
		let refused = refused_sync(fork_point.height, fork_point.height + 1);
		let log = wait_for_log(&logs, &[FINISHED, &refused]);
		assert!(log.contains(&refused), "the first sync used a lower floor: {}", log);

		// The real backoff of the first sync comes before the retry, see above.
		reconsider_block(&bitcoind, block_hash);
		wait_for_log(&logs, &[FINISHED]);
		assert_eq!(node.channel_manager.current_best_block().block_hash, block_hash);
		assert_eq!(node.wallet.current_best_block().block_hash, block_hash);
		drop(first_sync);
	}

	// A manual sync can reach the sync guard before the background chain sync of `start` does.
	#[test]
	fn manual_sync_before_the_first_sync_does_not_skip_a_block() {
		let bitcoind = start_bitcoind();
		mine_block(&bitcoind);
		let (node, _logs) = build_node(&bitcoind);
		let tip = mine_block(&bitcoind);
		begin_run(&node).expect("the tip is above the best block");

		let manual_sync = start_manual_sync(&node);
		let first_sync = spawn_first_sync(&node);
		assert_eq!(manual_sync.join(), Ok(()));
		assert_eq!(node.channel_manager.current_best_block().block_hash, tip);
		assert_eq!(node.wallet.current_best_block().block_hash, tip);
		assert_eq!(node.output_sweeper.current_best_block().block_hash, tip);
		drop(first_sync);
	}

	// A manual sync never syncs the chain listeners itself. It waits for the first sync of the run
	// and returns its result.
	#[test]
	fn manual_sync_waits_for_the_first_sync() {
		let bitcoind = start_bitcoind();
		mine_block(&bitcoind);
		mine_block(&bitcoind);
		let (node, logs) = build_node(&bitcoind);
		let best_block = node.channel_manager.current_best_block();
		begin_run(&node).expect("the tip is at the best block");
		bitcoind.client.invalidate_block(best_block.block_hash).expect("invalidate the tip");

		let manual_sync = start_manual_sync(&node);
		let first_sync = spawn_first_sync(&node);
		wait_for_log(&logs, &[&refused_sync(best_block.height - 1, best_block.height)]);
		assert_eq!(node.channel_manager.current_best_block().block_hash, best_block.block_hash);

		// The real backoff of the first sync comes before the retry, see above.
		reconsider_block(&bitcoind, best_block.block_hash);
		assert_eq!(manual_sync.join(), Ok(()));
		assert_eq!(node.channel_manager.current_best_block().block_hash, best_block.block_hash);
		drop(first_sync);
	}

	// The first sync of a run can go without success, for example in a panic, after it moved the
	// chain listeners ahead of the SPV client of an earlier run. A manual sync of the run must not
	// use that SPV client.
	#[test]
	fn restart_does_not_reuse_the_spv_client_of_an_earlier_run() {
		let bitcoind = start_bitcoind();
		mine_block(&bitcoind);
		let (node, logs) = build_node(&bitcoind);
		begin_run(&node).expect("the tip is at the best block");
		let first_sync = spawn_first_sync(&node);
		wait_for_log(&logs, &[FINISHED]);
		drop(first_sync);

		// The first sync of the second run connected two blocks, and then went without success.
		// The channel manager accepts its best block again as a rescan, so one block is not
		// enough.
		begin_run(&node).expect("the tip is at the best block");
		for _ in 0..2 {
			let block = bitcoind.client.get_block(mine_block(&bitcoind)).expect("block");
			connect_block(&node, &block, node.channel_manager.current_best_block().height + 1);
		}
		abandon_first_sync(&node);
		// A manual sync of the second run gets the sync guard after the first sync went.
		assert_eq!(manual_sync(&node, admit_manual_sync(&node)), Some(Err(Error::TxSyncFailed)));

		let tip = mine_block(&bitcoind);
		begin_run(&node).expect("the tip is above the best block");
		let waiting_sync = start_manual_sync(&node);
		let first_sync = spawn_first_sync(&node);
		assert_eq!(waiting_sync.join(), Ok(()));
		assert_eq!(node.channel_manager.current_best_block().block_hash, tip);
		assert_eq!(node.wallet.current_best_block().block_hash, tip);
		assert_eq!(node.output_sweeper.current_best_block().block_hash, tip);
		drop(first_sync);
	}

	// A sync of an earlier run can still move the chain listeners when `start` begins the run.
	// `start` must check the tip against the best block that the listeners have after that sync.
	#[test]
	fn start_checks_the_tip_after_an_earlier_sync_ends() {
		let bitcoind = start_bitcoind();
		mine_block(&bitcoind);
		let (node, logs) = build_node(&bitcoind);
		let best_block = node.channel_manager.current_best_block();
		let block_hash = mine_block(&bitcoind);
		let block = bitcoind.client.get_block(block_hash).expect("block");
		bitcoind.client.invalidate_block(block_hash).expect("invalidate the block");

		let earlier_sync = own_sync_guard(&node);
		let begin = start_begin_run(&node);
		// The earlier sync connects the block that bitcoind no longer has, and then ends.
		connect_block(&node, &block, best_block.height + 1);
		earlier_sync.complete(Ok(()));
		assert_eq!(
			begin.join(),
			Err(Error::TxSyncFailed),
			"start used the best block from before the earlier sync ended"
		);
		wait_for_log(
			&logs,
			&[&format!(
				"Refusing to start: the bitcoind chain tip at height {} is below the best block height {} of the node",
				best_block.height,
				best_block.height + 1,
			)],
		);

		// The refused start released the sync guard, so a retry gets it.
		reconsider_block(&bitcoind, block_hash);
		begin_run(&node).expect("the tip is at the best block");
	}

	// A stop can cancel a poll after the poll moved the chain listeners and before it moved the SPV
	// client. A manual sync that the run admitted before the stop must not use that SPV client.
	#[test]
	fn manual_sync_of_an_ended_run_does_not_use_the_spv_client() {
		let bitcoind = start_bitcoind();
		mine_block(&bitcoind);
		let (node, logs) = build_node(&bitcoind);
		begin_run(&node).expect("the tip is at the best block");
		let first_sync = spawn_first_sync(&node);
		wait_for_log(&logs, &[FINISHED]);
		let admission = admit_manual_sync(&node);

		// The stop cancels a poll that moved the chain listeners two blocks ahead of the SPV
		// client. No block came after the first sync, so the background chain sync stops without a
		// change.
		end_run(&node);
		drop(first_sync);
		for _ in 0..2 {
			let block = bitcoind.client.get_block(mine_block(&bitcoind)).expect("block");
			connect_block(&node, &block, node.channel_manager.current_best_block().height + 1);
		}

		// The manual sync gets to the sync guard after the stop. While the test holds the SPV
		// client, a sync that uses the SPV client cannot end.
		let spv_client = lock_spv_client(&node);
		assert_eq!(
			manual_sync(&node, admission),
			Some(Err(Error::WalletOperationFailed)),
			"the manual sync of the ended run used the SPV client"
		);
		drop(spv_client);

		// The next run has its own SPV client. The manual sync of the earlier run cannot use it.
		begin_run(&node).expect("the tip is at the best block");
		let first_sync = spawn_first_sync(&node);
		wait_for_log(&logs, &[FINISHED]);
		// No block came after the first sync, so the background chain sync stops without a change.
		// The manual syncs below then poll by themselves.
		drop(first_sync);
		assert_eq!(manual_sync(&node, admission), Some(Err(Error::WalletOperationFailed)));
		let tip = mine_block(&bitcoind);
		assert_eq!(manual_sync(&node, admit_manual_sync(&node)), Some(Ok(())));
		assert_eq!(node.channel_manager.current_best_block().block_hash, tip);
		assert_eq!(node.wallet.current_best_block().block_hash, tip);
		assert_eq!(node.output_sweeper.current_best_block().block_hash, tip);
	}

	// A stop of the node cannot interrupt `start`. So `start` waits for a sync of an earlier run
	// only up to a bound, and then fails with an error that a retry can clear.
	#[test]
	fn start_waits_for_an_earlier_sync_only_up_to_a_bound() {
		let bitcoind = start_bitcoind();
		mine_block(&bitcoind);
		let (node, logs) = build_node(&bitcoind);
		let earlier_sync = own_sync_guard(&node);

		// With a bound of zero, the test does not wait in real time. The outer bound only detects
		// a wait without a bound.
		let begin = node.runtime.block_on(async {
			let begin = begin_run_within(&node, Duration::ZERO);
			tokio::time::timeout(Duration::from_secs(10), begin).await
		});
		assert_eq!(
			begin.ok(),
			Some(Err(Error::TxSyncTimeout)),
			"start waited for the earlier sync without a bound"
		);
		wait_for_log(&logs, &["Refusing to start: a chain sync of an earlier run did not end"]);

		// After the earlier sync ends, a retry of `start` succeeds.
		earlier_sync.complete(Ok(()));
		begin_run(&node).expect("no sync owns the sync guard");
	}

	// The stop of a run does not wait for a background chain sync that is in its first poll. That
	// task can look for its first sync after the next start. It must leave the first sync of the
	// next run, so that the next run syncs the chain listeners.
	#[test]
	fn a_late_background_sync_does_not_take_the_first_sync_of_the_next_run() {
		let bitcoind = start_bitcoind();
		mine_block(&bitcoind);
		let (node, _logs) = build_node(&bitcoind);
		// The background chain sync of the first run does not start before the stop.
		let first_run = begin_run(&node).expect("the tip is at the best block");
		end_run(&node);
		let tip = mine_block(&bitcoind);
		begin_run(&node).expect("the tip is above the best block");

		run_late_background_sync(&node, first_run);
		let first_sync = spawn_first_sync(&node);
		assert_eq!(
			manual_sync(&node, admit_manual_sync(&node)),
			Some(Ok(())),
			"the next run lost its first sync"
		);
		assert_eq!(node.channel_manager.current_best_block().block_hash, tip);
		assert_eq!(node.wallet.current_best_block().block_hash, tip);
		assert_eq!(node.output_sweeper.current_best_block().block_hash, tip);
		drop(first_sync);
	}

	// Records, for each refusal of a sync of an ended run, whether the sync status was free when the
	// sync logged the refusal.
	#[derive(Default)]
	struct SyncStatusProbe {
		status: OnceLock<Arc<Mutex<WalletSyncStatus>>>,
		free_at_refusal: Mutex<Vec<bool>>,
	}

	impl LogWriter for SyncStatusProbe {
		fn log(&self, record: LogRecord) {
			if !record.args.to_string().contains(REFUSED_RUN) {
				return;
			}
			let status = self.status.get().expect("the test gives the sync status after the build");
			let free = status.try_lock().is_ok();
			self.free_at_refusal.lock().expect("lock").push(free);
		}
	}

	// A custom logger can call back into the node, for example `Node::status`, and wait for the run
	// lock. `start` holds the run lock while it waits for the sync status, and a timeout cannot end
	// the wait for a lock. So a sync of an ended run must release the sync status before it logs.
	#[test]
	fn refused_sync_logs_after_it_releases_the_sync_status() {
		let bitcoind = start_bitcoind();
		mine_block(&bitcoind);
		let probe = Arc::new(SyncStatusProbe::default());
		let log_writer: Arc<dyn LogWriter> = probe.clone();
		let node = build_node_with_log_writer(&bitcoind, log_writer);
		let status = Arc::clone(&bitcoind_source(&node).wallet_polling_status);
		assert!(probe.status.set(status).is_ok(), "the test gives the sync status once");
		begin_run(&node).expect("the tip is at the best block");
		let admission = admit_manual_sync(&node);
		end_run(&node);

		assert_eq!(manual_sync(&node, admission), Some(Err(Error::WalletOperationFailed)));
		assert_eq!(
			*probe.free_at_refusal.lock().expect("lock"),
			vec![true],
			"the sync logged its refusal while it held the sync status"
		);
	}
}

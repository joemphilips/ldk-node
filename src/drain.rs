//! A narrow, bounded wallet drain for an externally fenced node.
//!
//! The caller must persistently fence Lightning listeners, remembered peers and channel/opening
//! operations, other wallet sends and unresolved broadcasts before use. These APIs serialize wallet inventory, transaction checks and signing;
//! Inventory limits bound admitted results, not traversal of historical BDK graph data or monitor
//! collections. The external coordinator must retain its own original call/runtime budget.
//! They do not acquire an atomic ChannelManager/ChainMonitor lifecycle lock. Observed channel or
//! claim obligations always refuse. A refused inventory or drain never falls back to ordinary send.

use crate::{Error, Node};
use bitcoin::{Address, OutPoint, ScriptBuf, Txid};

/// Maximum complete inventory, including any output which causes refusal.
pub const MAX_DRAIN_INPUTS: usize = 1024;
/// Maximum serialized inventory (all admitted scripts are 22-byte P2WPKH).
pub const MAX_DRAIN_INVENTORY_BYTES: usize = 80 * MAX_DRAIN_INPUTS;

/// One confirmed, unlocked wallet output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrainInput {
	/// Exact transaction output reference.
	pub outpoint: OutPoint,
	/// Output value in satoshis.
	pub value_sat: u64,
	/// Exact P2WPKH locking script.
	pub script_pubkey: ScriptBuf,
}

/// A complete inventory. No truncated result is returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrainInventory {
	/// All admitted outputs sorted by outpoint.
	pub inputs: Vec<DrainInput>,
	/// Domain-separated SHA-256 commitment to the complete sorted inventory.
	pub commitment: [u8; 32],
	/// Checked sum of all input values.
	pub total_sat: u64,
}

/// Explicit one-call authority. The controller must journal this before a single dispatch.
#[derive(Clone, Debug)]
pub struct DrainRequest {
	/// Commitment returned by the prior complete inventory.
	pub expected_commitment: [u8; 32],
	/// Exact destination, checked against the node network.
	pub destination: Address,
	/// Explicit builder rate; no fee estimator fallback.
	pub fee_rate_sat_per_vb: u64,
	/// Upper bound on the final fee rate, checked conservatively before signing.
	pub max_fee_rate_sat_per_vb: u64,
	/// Maximum absolute transaction fee in satoshis.
	pub max_total_fee_sat: u64,
}

/// A queued drain, not proof of broadcast or confirmation. Reconcile an unknown reply; do not retry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrainResult {
	/// ID of the transaction successfully enqueued locally.
	pub txid: Txid,
	/// Exact input sum minus the sole output value.
	pub fee_sat: u64,
	/// Value of the sole destination output.
	pub output_sat: u64,
}

/// Fixed errors contain no wallet material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainError {
	/// The node is not running.
	NotRunning,
	/// A channel, anchor reserve, monitor claim or tracked sweep remains.
	Obligations,
	/// The complete inventory exceeds a fixed admission limit.
	InventoryLimit,
	/// An output has an unsupported script type.
	UnsupportedInput,
	/// An output is locked, immature, unconfirmed or lacks exact chain data.
	InputUnavailable,
	/// The actual complete inputs differ from the expected commitment.
	InventoryChanged,
	/// The request has invalid limits or a destination owned by this wallet.
	InvalidRequest,
	/// The built transaction exceeds an absolute or fee-rate ceiling.
	FeeLimit,
	/// The transaction cannot satisfy the exact output or signing contract.
	InvalidTransaction,
	/// Signing/persistence may have occurred; no successful enqueue was observed.
	BroadcastUnavailable,
	/// A wallet or persistence operation failed; preserve the external operation journal.
	Wallet(Error),
}

impl Node {
	pub(crate) fn require_drain_quiescence(&self) -> Result<(), DrainError> {
		if !self.connection_manager.quiescence().quiescent {
			return Err(DrainError::Obligations);
		}
		if !self.channel_manager.list_channels().is_empty()
			|| crate::total_anchor_channels_reserve_sats(&self.channel_manager, &self.config) != 0
		{
			return Err(DrainError::Obligations);
		}
		// The native monotonic barrier above prevents future peer/public admission; the
		// coordinator must also retain its persistent external and startup fences. Do not use list_balances(): it skips a monitor which cannot be read.
		for id in self.chain_monitor.list_monitors() {
			let monitor =
				self.chain_monitor.get_monitor(id).map_err(|_| DrainError::Obligations)?;
			if !monitor.get_claimable_balances().is_empty() {
				return Err(DrainError::Obligations);
			}
		}
		if !self.output_sweeper.tracked_spendable_outputs().is_empty() {
			return Err(DrainError::Obligations);
		}
		Ok(())
	}

	/// Read all selectable inputs, or refuse. This conservative path also refuses any locked,
	/// unconfirmed, immature, non-P2WPKH or incomplete wallet output rather than hiding it.
	pub fn drain_inventory(&self) -> Result<DrainInventory, DrainError> {
		let running = self.is_running.read().expect("lock");
		if !*running {
			return Err(DrainError::NotRunning);
		}
		self.runtime.block_on(self.wallet.drain_inventory(|| self.require_drain_quiescence()))
	}

	/// Check an exact complete inventory, destination and fee limits before signing or enqueueing.
	/// Preserve the controller's one-dispatch/unknown-response journal even on transport failure.
	pub fn bounded_drain(&self, request: DrainRequest) -> Result<DrainResult, DrainError> {
		let running = self.is_running.read().expect("lock");
		if !*running {
			return Err(DrainError::NotRunning);
		}
		self.runtime
			.block_on(self.wallet.bounded_drain(request, || self.require_drain_quiescence()))
	}
}

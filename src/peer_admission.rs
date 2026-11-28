// This file is licensed under the Apache License, Version 2.0 or the MIT license.

//! Monotonic retirement admission. Transport completion is stronger than an empty peer list:
//! lightning-net-tokio's completion future includes its spawned socket handlers.

use std::sync::{Arc, Mutex};

use crate::Error;

/// Observation of this process's monotonic peer-retirement barrier.
/// This does not establish claims settlement or authority to retire the node database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PeerQuiescence {
	/// Whether this process permanently rejects new peer and public-operation admission.
	pub admission_closed: bool,
	/// Admitted operations whose final guarded effect has not completed.
	pub active_operations: u64,
	/// Socket transports whose complete I/O lifetime has not been observed to finish.
	pub active_transports: u64,
	/// Whether the one disconnect-all callback returned after admitted operations drained.
	pub disconnect_requested: bool,
	/// Whether a transport observer was abandoned; this permanently prevents quiescence.
	pub completion_lost: bool,
	/// Whether admission is closed, disconnect returned, all counts are zero and no observer was lost.
	/// This alone does not prove claims settlement, persistent fencing or retirement authority.
	pub quiescent: bool,
}

#[derive(Default)]
struct State {
	closed: bool,
	operations: u64,
	transports: u64,
	disconnect_started: bool,
	disconnected: bool,
	completion_lost: bool,
}

#[derive(Default)]
pub(crate) struct PeerAdmission(Mutex<State>);

impl PeerAdmission {
	pub(crate) fn enter(self: &Arc<Self>) -> Result<Operation, Error> {
		let mut state = self.0.lock().expect("lock");
		if state.closed || state.completion_lost {
			return Err(Error::ConnectionFailed);
		}
		state.operations = state.operations.checked_add(1).ok_or(Error::ConnectionFailed)?;
		Ok(Operation(Arc::clone(self)))
	}

	pub(crate) fn close(&self) {
		self.0.lock().expect("lock").closed = true;
	}

	pub(crate) fn observe(&self, disconnect: impl FnOnce()) -> PeerQuiescence {
		let disconnect_now = {
			let mut state = self.0.lock().expect("lock");
			if state.closed && state.operations == 0 && !state.disconnect_started {
				state.disconnect_started = true;
				true
			} else {
				false
			}
		};
		// PeerManager may call its handlers: never hold admission's mutex across that call.
		// Concurrent observers see disconnect_started but not disconnected, and remain pending.
		// A panic cannot publish completion or permit a second disconnect invocation.
		if disconnect_now {
			disconnect();
			self.0.lock().expect("lock").disconnected = true;
		}
		self.snapshot()
	}

	pub(crate) fn snapshot(&self) -> PeerQuiescence {
		let state = self.0.lock().expect("lock");
		PeerQuiescence {
			admission_closed: state.closed,
			active_operations: state.operations,
			active_transports: state.transports,
			disconnect_requested: state.disconnected,
			completion_lost: state.completion_lost,
			quiescent: state.closed
				&& state.disconnected
				&& state.operations == 0
				&& state.transports == 0
				&& !state.completion_lost,
		}
	}
}

/// Held through the final public operation/store effect, not just the handshake.
pub(crate) struct Operation(Arc<PeerAdmission>);
impl Operation {
	pub(crate) fn transport(&self) -> Transport {
		let mut state = self.0 .0.lock().expect("lock");
		state.transports = state.transports.checked_add(1).expect("transport count overflow");
		Transport { admission: Arc::clone(&self.0), completed: false }
	}
}
impl Drop for Operation {
	fn drop(&mut self) {
		let mut state = self.0 .0.lock().expect("lock");
		state.operations = state.operations.checked_sub(1).expect("operation count underflow");
	}
}

/// Dropping the observer is not proof that the underlying spawned I/O stopped.
pub(crate) struct Transport {
	admission: Arc<PeerAdmission>,
	completed: bool,
}
impl Transport {
	pub(crate) fn complete(mut self) {
		self.completed = true;
	}
}
impl Drop for Transport {
	fn drop(&mut self) {
		let mut state = self.admission.0.lock().expect("lock");
		state.transports = state.transports.checked_sub(1).expect("transport count underflow");
		state.completion_lost |= !self.completed;
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::sync::atomic::{AtomicUsize, Ordering};

	#[test]
	fn queued_operation_blocks_disconnect_and_no_new_admission_after_close() {
		let gate = Arc::new(PeerAdmission::default());
		let operation = gate.enter().unwrap();
		let disconnected = AtomicUsize::new(0);
		gate.close();
		assert!(gate.enter().is_err());
		assert!(
			!gate
				.observe(|| {
					disconnected.fetch_add(1, Ordering::SeqCst);
				})
				.quiescent
		);
		assert_eq!(disconnected.load(Ordering::SeqCst), 0);
		// A previously admitted connection may finish setup, but its completion must be tracked.
		let transport = operation.transport();
		drop(operation);
		assert!(
			!gate
				.observe(|| {
					disconnected.fetch_add(1, Ordering::SeqCst);
				})
				.quiescent
		);
		assert_eq!(disconnected.load(Ordering::SeqCst), 1);
		transport.complete();
		assert!(gate.observe(|| panic!("disconnect repeated")).quiescent);
		gate.close();
		assert!(gate.enter().is_err());
	}

	#[test]
	fn lost_transport_observer_permanently_refuses_quiescence() {
		let gate = Arc::new(PeerAdmission::default());
		let operation = gate.enter().unwrap();
		let transport = operation.transport();
		drop(operation);
		gate.close();
		drop(transport);
		let status = gate.observe(|| {});
		assert!(status.completion_lost);
		assert!(!status.quiescent);
		assert_eq!(status.active_transports, 0);
	}

	#[test]
	fn transport_completion_barrier_waits_for_owned_task_not_start_signal() {
		let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
		runtime.block_on(async {
			let gate = Arc::new(PeerAdmission::default());
			let operation = gate.enter().unwrap();
			let transport = operation.transport();
			let (release, wait) = tokio::sync::oneshot::channel();
			let task = tokio::spawn(async move {
				wait.await.unwrap();
				transport.complete();
			});
			drop(operation);
			gate.close();
			assert!(!gate.observe(|| {}).quiescent);
			release.send(()).unwrap();
			task.await.unwrap();
			assert!(gate.observe(|| panic!("disconnect repeated")).quiescent);
		});
	}
	#[test]
	fn disconnect_callback_can_reenter_observation_without_deadlock_or_early_success() {
		let gate = Arc::new(PeerAdmission::default());
		gate.close();
		let result = gate.observe(|| {
			let nested = gate.observe(|| panic!("second disconnect"));
			assert!(!nested.disconnect_requested);
			assert!(!nested.quiescent);
			assert!(gate.enter().is_err());
		});
		assert!(result.quiescent);
	}

	#[test]
	fn abandoned_pre_registration_attempt_conservatively_refuses() {
		let gate = Arc::new(PeerAdmission::default());
		let operation = gate.enter().unwrap();
		// We intentionally cannot infer where a cancelled connect future stopped. Even an
		// observer abandoned before its first poll poisons this process's retirement proof.
		let transport = operation.transport();
		drop(transport);
		drop(operation);
		gate.close();
		assert!(gate.observe(|| {}).completion_lost);
		assert!(!gate.observe(|| panic!("repeat")).quiescent);
	}
}

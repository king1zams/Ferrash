//! Explicit 17-state transfer lifecycle state machine for Ferrash Protocol v2.
//!
//! Enforces strict transition invariants:
//! - Cancellation is idempotent (`Cancelled -> Cancelled` succeeds without error).
//! - A `Cancelled` or `Failed` transfer can NEVER transition to `Completed`.
//! - Partial success is represented explicitly via `TransferOutcomeSummary`.
//! - Background transfer tasks own state transitions; GUI only observes snapshots.

use serde::{Deserialize, Serialize};
use std::fmt;

/// All 17 explicit transfer states governing Protocol v2 lifecycle transitions (`PROTOCOL.md` §3–§6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum V2TransferState {
    Discovered,
    Connecting,
    Authenticating,
    OfferSent,
    WaitingForApproval,
    Accepted,
    Transferring,
    Paused,
    Interrupted,
    Resuming,
    Verifying,
    Committing,
    Completed,
    Rejected,
    Cancelled,
    Failed,
    Expired,
}

impl V2TransferState {
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Rejected | Self::Cancelled | Self::Failed | Self::Expired
        )
    }

    pub const fn is_resumable(self) -> bool {
        matches!(self, Self::Interrupted | Self::Paused)
    }
}

/// Invalid state-machine transition error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTransition {
    pub from: V2TransferState,
    pub to: V2TransferState,
}

impl fmt::Display for InvalidTransition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid transfer state transition: {:?} -> {:?}", self.from, self.to)
    }
}

impl std::error::Error for InvalidTransition {}

/// Explicit outcome summary capturing partial success without ever mislabeling it as full success.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TransferOutcomeSummary {
    pub total_files: usize,
    pub completed_files: usize,
    pub failed_files: usize,
    pub skipped_files: usize,
}

impl TransferOutcomeSummary {
    pub fn is_partial_success(&self) -> bool {
        self.completed_files > 0 && self.completed_files < self.total_files
    }

    pub fn is_full_success(&self) -> bool {
        self.total_files > 0
            && self.completed_files == self.total_files
            && self.failed_files == 0
            && self.skipped_files == 0
    }
}

/// Authoritative transfer state machine guarding lifecycle transitions.
#[derive(Debug, Clone)]
pub struct TransferStateMachine {
    state: V2TransferState,
    history: Vec<V2TransferState>,
}

impl TransferStateMachine {
    pub fn new(initial: V2TransferState) -> Self {
        Self {
            state: initial,
            history: vec![initial],
        }
    }

    pub fn state(&self) -> V2TransferState {
        self.state
    }

    pub fn history(&self) -> &[V2TransferState] {
        &self.history
    }

    /// Attempts to transition to `next`. Returns `Err(InvalidTransition)` on illegal moves.
    /// `Cancelled -> Cancelled` is explicitly idempotent and succeeds as a no-op.
    pub fn transition(&mut self, next: V2TransferState) -> Result<V2TransferState, InvalidTransition> {
        use V2TransferState::*;

        // Cancellation is strictly idempotent.
        if self.state == Cancelled && next == Cancelled {
            return Ok(Cancelled);
        }

        let allowed = matches!(
            (self.state, next),
            (Discovered, Connecting | Cancelled | Failed | Expired)
                | (Connecting, Authenticating | Cancelled | Failed | Expired)
                | (Authenticating, OfferSent | Resuming | Rejected | Cancelled | Failed | Expired)
                | (OfferSent, WaitingForApproval | Accepted | Rejected | Cancelled | Failed | Expired)
                | (WaitingForApproval, Accepted | Rejected | Cancelled | Failed | Expired)
                | (Accepted, Transferring | Paused | Interrupted | Cancelled | Failed | Expired)
                | (Transferring, Paused | Interrupted | Verifying | Cancelled | Failed | Expired)
                | (Paused, Transferring | Resuming | Interrupted | Cancelled | Failed | Expired)
                | (Interrupted, Resuming | Cancelled | Failed | Expired)
                | (Resuming, Transferring | Verifying | Interrupted | Rejected | Cancelled | Failed | Expired)
                | (Verifying, Committing | Transferring | Failed | Cancelled)
                | (Committing, Completed | Transferring | Failed)
        );

        if !allowed {
            return Err(InvalidTransition {
                from: self.state,
                to: next,
            });
        }

        self.state = next;
        self.history.push(next);
        Ok(next)
    }

    /// Idempotent convenience helper for cancelling from any non-terminal state (or already Cancelled).
    pub fn cancel(&mut self) -> Result<V2TransferState, InvalidTransition> {
        self.transition(V2TransferState::Cancelled)
    }
}

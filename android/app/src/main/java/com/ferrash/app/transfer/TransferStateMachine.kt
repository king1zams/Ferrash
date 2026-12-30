package com.ferrash.app.transfer

/**
 * Explicit 17-state transfer lifecycle state machine synchronized with
 * `src/network/state_machine.rs` and `PROTOCOL_V2.md` §7.
 */
enum class V2TransferState {
    DISCOVERED,
    CONNECTING,
    AUTHENTICATING,
    OFFER_SENT,
    WAITING_FOR_APPROVAL,
    ACCEPTED,
    TRANSFERRING,
    PAUSED,
    INTERRUPTED,
    RESUMING,
    VERIFYING,
    COMMITTING,
    COMPLETED,
    REJECTED,
    CANCELLED,
    FAILED,
    EXPIRED;

    val isTerminal: Boolean
        get() = this == COMPLETED || this == REJECTED || this == CANCELLED || this == FAILED || this == EXPIRED

    val isResumable: Boolean
        get() = this == INTERRUPTED || this == PAUSED
}

class InvalidTransitionException(
    val from: V2TransferState,
    val to: V2TransferState
) : IllegalStateException("Invalid transfer state transition: $from -> $to")

data class TransferOutcomeSummary(
    val totalFiles: Int,
    val completedFiles: Int,
    val failedFiles: Int,
    val skippedFiles: Int
) {
    val isPartialSuccess: Boolean
        get() = completedFiles in 1 until totalFiles

    val isFullSuccess: Boolean
        get() = totalFiles > 0 && completedFiles == totalFiles && failedFiles == 0 && skippedFiles == 0
}

class TransferStateMachine(initial: V2TransferState) {
    private var currentState: V2TransferState = initial
    private val transitions = mutableListOf(initial)

    val state: V2TransferState
        get() = currentState

    val history: List<V2TransferState>
        get() = transitions.toList()

    /**
     * Enforces legal transitions. `CANCELLED -> CANCELLED` is explicitly idempotent.
     * `CANCELLED` or `FAILED` can NEVER transition to `COMPLETED`.
     */
    fun transition(next: V2TransferState): V2TransferState {
        if (currentState == V2TransferState.CANCELLED && next == V2TransferState.CANCELLED) {
            return V2TransferState.CANCELLED
        }

        val allowed = when (currentState) {
            V2TransferState.DISCOVERED ->
                next in setOf(V2TransferState.CONNECTING, V2TransferState.CANCELLED, V2TransferState.FAILED, V2TransferState.EXPIRED)
            V2TransferState.CONNECTING ->
                next in setOf(V2TransferState.AUTHENTICATING, V2TransferState.CANCELLED, V2TransferState.FAILED, V2TransferState.EXPIRED)
            V2TransferState.AUTHENTICATING ->
                next in setOf(V2TransferState.OFFER_SENT, V2TransferState.RESUMING, V2TransferState.REJECTED, V2TransferState.CANCELLED, V2TransferState.FAILED, V2TransferState.EXPIRED)
            V2TransferState.OFFER_SENT ->
                next in setOf(V2TransferState.WAITING_FOR_APPROVAL, V2TransferState.ACCEPTED, V2TransferState.REJECTED, V2TransferState.CANCELLED, V2TransferState.FAILED, V2TransferState.EXPIRED)
            V2TransferState.WAITING_FOR_APPROVAL ->
                next in setOf(V2TransferState.ACCEPTED, V2TransferState.REJECTED, V2TransferState.CANCELLED, V2TransferState.FAILED, V2TransferState.EXPIRED)
            V2TransferState.ACCEPTED ->
                next in setOf(V2TransferState.TRANSFERRING, V2TransferState.PAUSED, V2TransferState.INTERRUPTED, V2TransferState.CANCELLED, V2TransferState.FAILED, V2TransferState.EXPIRED)
            V2TransferState.TRANSFERRING ->
                next in setOf(V2TransferState.PAUSED, V2TransferState.INTERRUPTED, V2TransferState.VERIFYING, V2TransferState.CANCELLED, V2TransferState.FAILED, V2TransferState.EXPIRED)
            V2TransferState.PAUSED ->
                next in setOf(V2TransferState.TRANSFERRING, V2TransferState.RESUMING, V2TransferState.INTERRUPTED, V2TransferState.CANCELLED, V2TransferState.FAILED, V2TransferState.EXPIRED)
            V2TransferState.INTERRUPTED ->
                next in setOf(V2TransferState.RESUMING, V2TransferState.CANCELLED, V2TransferState.FAILED, V2TransferState.EXPIRED)
            V2TransferState.RESUMING ->
                next in setOf(V2TransferState.TRANSFERRING, V2TransferState.VERIFYING, V2TransferState.INTERRUPTED, V2TransferState.REJECTED, V2TransferState.CANCELLED, V2TransferState.FAILED, V2TransferState.EXPIRED)
            V2TransferState.VERIFYING ->
                next in setOf(V2TransferState.COMMITTING, V2TransferState.TRANSFERRING, V2TransferState.FAILED, V2TransferState.CANCELLED)
            V2TransferState.COMMITTING ->
                next in setOf(V2TransferState.COMPLETED, V2TransferState.TRANSFERRING, V2TransferState.FAILED)
            V2TransferState.COMPLETED,
            V2TransferState.REJECTED,
            V2TransferState.CANCELLED,
            V2TransferState.FAILED,
            V2TransferState.EXPIRED -> false
        }

        if (!allowed) {
            throw InvalidTransitionException(currentState, next)
        }
        currentState = next
        transitions.add(next)
        return next
    }

    fun cancel(): V2TransferState = transition(V2TransferState.CANCELLED)
}

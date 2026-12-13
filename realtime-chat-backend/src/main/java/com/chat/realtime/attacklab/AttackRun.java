package com.chat.realtime.attacklab;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * Observed state of one attack.
 *
 * @param result           null until the state is COMPLETE
 * @param deliveryReceipts DELIVERED receipts the recipient's app sent back during this run
 * @param expectedDefence  what the protocol design should do; not an observation
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record AttackRun(
        long attackId,
        String attack,
        long messageId,
        long recipientId,
        State state,
        Result result,
        int deliveryReceipts,
        String observed,
        String expectedDefence) {

    public enum State { WAITING_FOR_RECIPIENT, VERIFYING, COMPLETE }

    public enum Result { REJECTED, ACCEPTED, INCONCLUSIVE }
}

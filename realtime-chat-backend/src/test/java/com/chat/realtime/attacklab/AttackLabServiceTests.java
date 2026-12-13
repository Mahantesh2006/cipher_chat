package com.chat.realtime.attacklab;

import com.chat.realtime.dto.ChatMessageDto;
import com.chat.realtime.model.ChatMessage;
import com.chat.realtime.model.ChatMessage.MessageStatus;
import com.chat.realtime.repository.ChatMessageRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/** The verdict must follow from the receipts the recipient's app returns, and from nothing else. */
class AttackLabServiceTests {

    private static final String GENUINE = "{\"v\":1,\"header\":{\"n\":0},\"ciphertext\":\"AAECAwQFBgcICQ==\"}";

    private final ChatMessageRepository repository = mock(ChatMessageRepository.class);
    private final SimpMessagingTemplate messaging = mock(SimpMessagingTemplate.class);
    private final AttackLabService service = new AttackLabService(repository, messaging, new ObjectMapper());
    private long now = 1;

    @BeforeEach
    void setUp() {
        service.nanoClock = () -> now;
        when(repository.save(any())).thenAnswer(call -> call.getArgument(0));
    }

    private ChatMessage stored(MessageStatus status) {
        ChatMessage msg = ChatMessage.builder().id(7L).senderId(1L).recipientId(2L).content(GENUINE)
                .clientMessageId("client-7").status(status).messageType(ChatMessage.MessageType.TEXT)
                .createdAt(LocalDateTime.now().minusMinutes(1)).build();
        when(repository.findById(7L)).thenReturn(Optional.of(msg));
        return msg;
    }

    private void pass(Duration time) {
        now += time.toNanos();
    }

    private List<ChatMessageDto> pushed(int count) {
        ArgumentCaptor<ChatMessageDto> sent = ArgumentCaptor.forClass(ChatMessageDto.class);
        verify(messaging, times(count)).convertAndSend(eq("/topic/messages/2"), sent.capture());
        return sent.getAllValues();
    }

    private static void assertConflict(Runnable action) {
        ResponseStatusException e = assertThrows(ResponseStatusException.class, action::run);
        assertEquals(HttpStatus.CONFLICT, e.getStatusCode());
    }

    @Test
    void replaySendsTheSameCiphertextAsANewMessageFollowedByTheGenuineControl() {
        stored(MessageStatus.DELIVERED);
        AttackRun run = service.replay(7);

        assertEquals(AttackRun.State.VERIFYING, run.state());
        assertNull(run.result());
        List<ChatMessageDto> sent = pushed(2);
        assertEquals(GENUINE, sent.get(0).getContent());
        assertNotEquals("client-7", sent.get(0).getClientMessageId());
        assertEquals("client-7", sent.get(1).getClientMessageId());
    }

    @Test
    void oneReceiptMeansRejectedButOnlyAfterTheWindowForASecondOne() {
        stored(MessageStatus.DELIVERED);
        long id = service.replay(7).attackId();
        service.observeReceipt(7L, MessageStatus.DELIVERED);
        assertNull(service.get(id).result());

        pass(AttackLabService.SECOND_RECEIPT_WINDOW);
        assertEquals(AttackRun.Result.REJECTED, service.get(id).result());
    }

    @Test
    void twoReceiptsMeanAccepted() {
        stored(MessageStatus.DELIVERED);
        long id = service.replay(7).attackId();
        service.observeReceipt(7L, MessageStatus.DELIVERED);
        service.observeReceipt(7L, MessageStatus.DELIVERED);
        assertEquals(AttackRun.Result.ACCEPTED, service.get(id).result());
    }

    @Test
    void silenceProvesNothing() {
        stored(MessageStatus.DELIVERED);
        long id = service.replay(7).attackId();
        service.observeReceipt(7L, MessageStatus.READ);
        service.observeReceipt(8L, MessageStatus.DELIVERED);
        pass(AttackLabService.RESPONSE_TIMEOUT);
        AttackRun run = service.get(id);
        assertEquals(AttackRun.Result.INCONCLUSIVE, run.result());
        assertEquals(0, run.deliveryReceipts());
    }

    @Test
    void reconnectingDuringTheTestMakesItInconclusive() {
        stored(MessageStatus.DELIVERED);
        long id = service.replay(7).attackId();
        service.observeReceipt(7L, MessageStatus.DELIVERED);
        service.observeSync(2L, List.of(ChatMessageDto.builder().id(7L).build()));
        assertEquals(AttackRun.Result.INCONCLUSIVE, service.get(id).result());
    }

    @Test
    void tamperingWithADeliveredMessageDoesNotChangeTheDatabase() {
        ChatMessage msg = stored(MessageStatus.READ);
        service.tamper(7);
        List<ChatMessageDto> sent = pushed(2);
        assertNotEquals(GENUINE, sent.get(0).getContent());
        assertEquals(GENUINE, sent.get(1).getContent());
        assertEquals(GENUINE, msg.getContent());
        verify(repository, never()).save(any());
    }

    @Test
    void tamperingWithAnUndeliveredMessageWaitsForTheAppThenRestoresIt() {
        ChatMessage msg = stored(MessageStatus.SENT);
        long id = service.tamper(7).attackId();
        assertNotEquals(GENUINE, msg.getContent());
        pushed(0);

        pass(Duration.ofHours(1));
        assertEquals(AttackRun.State.WAITING_FOR_RECIPIENT, service.get(id).state());

        service.observeSync(2L, List.of(ChatMessageDto.builder().id(7L).build()));
        assertEquals(GENUINE, msg.getContent());
        assertEquals(GENUINE, pushed(1).get(0).getContent());
        assertEquals(AttackRun.State.VERIFYING, service.get(id).state());

        service.observeReceipt(7L, MessageStatus.DELIVERED);
        pass(AttackLabService.SECOND_RECEIPT_WINDOW);
        assertEquals(AttackRun.Result.REJECTED, service.get(id).result());
    }

    @Test
    void attacksThatCouldNotBeMeasuredAreRefused() {
        ChatMessage msg = stored(MessageStatus.SENT);
        assertConflict(() -> service.replay(7));

        msg.setCreatedAt(LocalDateTime.now());
        assertConflict(() -> service.tamper(7));

        msg.setStatus(MessageStatus.DELIVERED);
        msg.setContent("not an envelope");
        assertConflict(() -> service.tamper(7));

        service.replay(7);
        assertConflict(() -> service.replay(7));

        when(repository.findById(9L)).thenReturn(Optional.empty());
        assertEquals(HttpStatus.NOT_FOUND,
                assertThrows(ResponseStatusException.class, () -> service.replay(9)).getStatusCode());
    }
}

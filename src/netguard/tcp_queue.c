#include <stdlib.h>
#include <string.h>

#include "memory.h"
#include "platform.h"
#include "tcp_queue.h"

struct segment {
    uint32_t seq;
    uint16_t len;
    uint16_t sent;
    int psh;
    uint8_t *data;
    struct segment *next;
};

enum tcp_queue_result tcp_queue_add(struct segment **queue, uint32_t ack,
                                    uint32_t seq, const uint8_t *data, uint16_t len, int psh) {
    if (tcp_seq_before(seq, ack))
        return TCP_QUEUE_FORWARDED;

    struct segment *p = NULL;
    struct segment *s = *queue;
    while (s != NULL && tcp_seq_before(s->seq, seq)) {
        p = s;
        s = s->next;
    }

    if (s == NULL || tcp_seq_before(seq, s->seq)) {
        struct segment *n = ng_malloc(sizeof(struct segment), "tcp segment");
        n->seq = seq;
        n->len = len;
        n->sent = 0;
        n->psh = psh;
        n->data = ng_malloc(len, "tcp segment");
        memcpy(n->data, data, len);
        n->next = s;
        if (p == NULL)
            *queue = n;
        else
            p->next = n;
        return TCP_QUEUE_ADDED;
    }

    if (s->len == len)
        return TCP_QUEUE_DUPLICATE;
    // Shortening the segment could leave less data than was sent of it already
    if (s->len > len)
        return TCP_QUEUE_SHORTER;

    // The same bytes, plus more: what was sent of the segment stays sent
    ng_free(s->data, __FILE__, __LINE__);
    s->len = len;
    s->data = ng_malloc(len, "tcp segment");
    memcpy(s->data, data, len);
    return TCP_QUEUE_LONGER;
}

void tcp_queue_add_syn_data(struct segment **queue, uint32_t isn, const uint8_t *data, uint16_t len, int psh) {
    tcp_queue_add(queue, isn + 1, isn + 1, data, len, psh);
}

static void pop(struct segment **queue) {
    struct segment *s = *queue;
    *queue = s->next;
    ng_free(s->data, __FILE__, __LINE__);
    ng_free(s, __FILE__, __LINE__);
}

int tcp_queue_peek(struct segment **queue, uint32_t ack, struct tcp_queue_chunk *chunk) {
    struct segment *s;
    while ((s = *queue) != NULL && tcp_seq_before(s->seq, ack)) {
        if (!tcp_seq_before(ack, s->seq + s->len)) {
            pop(queue);
        } else {
            uint16_t forwarded = (uint16_t) (ack - s->seq);
            memmove(s->data, s->data + forwarded, s->len - forwarded);
            s->seq = ack;
            s->len -= forwarded;
            s->sent = s->sent > forwarded ? s->sent - forwarded : 0;
        }
    }
    if (s == NULL || s->seq != ack)
        return 0;

    chunk->seq = s->seq + s->sent;
    chunk->data = s->data + s->sent;
    chunk->len = s->len - s->sent;
    chunk->psh = s->psh;
    return 1;
}

void tcp_queue_sent(struct segment **queue, uint32_t *ack, uint32_t n) {
    struct segment *s = *queue;
    if (s == NULL) {
        log_print(PLATFORM_LOG_PRIORITY_ERROR, "tcp queue: %u bytes sent from an empty queue", n);
        return;
    }
    uint16_t unsent = s->len - s->sent;
    if (n > unsent) {
        log_print(PLATFORM_LOG_PRIORITY_ERROR, "tcp queue: %u bytes sent of %u", n, unsent);
        n = unsent;
    }

    s->sent += n;
    if (s->sent == s->len) {
        *ack = s->seq + s->len;
        pop(queue);
    }
}

uint32_t tcp_queue_unsent_bytes(struct segment *const *queue, uint32_t ack) {
    (void) ack;
    uint32_t unsent = 0;
    for (const struct segment *s = *queue; s != NULL; s = s->next)
        unsent += s->len - s->sent;
    return unsent;
}

unsigned tcp_queue_count(struct segment *const *queue) {
    unsigned count = 0;
    for (const struct segment *s = *queue; s != NULL; s = s->next)
        count++;
    return count;
}

int tcp_queue_empty(struct segment *const *queue) {
    return *queue == NULL;
}

void tcp_queue_clear(struct segment **queue) {
    while (*queue != NULL)
        pop(queue);
}

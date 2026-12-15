#ifndef TCP_QUEUE_H
#define TCP_QUEUE_H

#include <stdint.h>

/**
 * The forward queue: data an app sent on a TCP connection that hasn't been passed to the server yet, ordered by
 * sequence number. Data is forwarded from the first segment only, and only once it starts at the acknowledged sequence
 * (ack, the session's remote_seq), so that the server receives the app's bytes in order.
 *
 * Segments can overlap: an app retransmits the same bytes in segments of other lengths, eg. a short segment that fit
 * a small window, then a longer one from the same sequence number that also covers the next segment. The queue drops
 * or trims what's already forwarded, so a segment starting before ack never blocks the ones after it.
 *
 * A queue is a struct segment pointer, NULL when empty. Its segments are private to tcp_queue.c.
 */
struct segment;

enum tcp_queue_result {
    TCP_QUEUE_ADDED,
    // Starts before ack, so it was forwarded already
    TCP_QUEUE_FORWARDED,
    // A segment with the same sequence number and length is queued
    TCP_QUEUE_DUPLICATE,
    // A segment with the same sequence number is queued and was shorter: it now holds this one's data
    TCP_QUEUE_LONGER,
    // A segment with the same sequence number is queued and is longer, so it already holds this one's data
    TCP_QUEUE_SHORTER,
};

// The next bytes to forward: what's left to send of the first segment
struct tcp_queue_chunk {
    uint32_t seq; // sequence number of data[0]
    const uint8_t *data;
    uint16_t len;
    int psh;
};

// Whether sequence number a comes before b (RFC 1982)
static inline int tcp_seq_before(uint32_t a, uint32_t b) {
    return (int32_t) (a - b) < 0;
}

enum tcp_queue_result tcp_queue_add(struct segment **queue, uint32_t ack,
                                    uint32_t seq, const uint8_t *data, uint16_t len, int psh);

// Queues data the app sent in its SYN, which starts after the SYN's own sequence number, isn
void tcp_queue_add_syn_data(struct segment **queue, uint32_t isn, const uint8_t *data, uint16_t len, int psh);

/**
 * Fills chunk with the bytes to forward next and returns 1, or returns 0 when the queue is empty or still waits for the
 * app to send the data at ack. Drops the segments holding only forwarded data and trims the one holding some of it.
 * The chunk is valid until the queue next changes.
 */
int tcp_queue_peek(struct segment **queue, uint32_t ack, struct tcp_queue_chunk *chunk);

/**
 * Records that n bytes of the chunk tcp_queue_peek returned were passed to the server. Once the whole first segment
 * is, moves ack to its end and drops it: ack only moves by whole segments. n larger than the chunk is a caller bug:
 * it's logged and clamped.
 */
void tcp_queue_sent(struct segment **queue, uint32_t *ack, uint32_t n);

// Bytes the queue holds that aren't sent yet, which the receive window leaves room for
uint32_t tcp_queue_unsent_bytes(struct segment *const *queue, uint32_t ack);

unsigned tcp_queue_count(struct segment *const *queue);

int tcp_queue_empty(struct segment *const *queue);

void tcp_queue_clear(struct segment **queue);

#endif // TCP_QUEUE_H

/*
 * Checks the queue of data an app sends on a TCP connection: whatever order and shape the app's segments arrive in,
 * including retransmissions that cover the same bytes with different lengths, the server must receive the app's bytes
 * once, in order, and without a stall.
 *
 * Forwarding is done the way tcp.c does it: from the chunk tcp_queue_peek returns, while it fits the socket's free send
 * buffer, telling the queue what was sent with tcp_queue_sent.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "../netguard/include/platform.h"
#include "../netguard/include/tcp_queue.h"

#define STREAM_MAX 65536
// Free space in the socket's send buffer, as on a phone
#define SEND_BUFFER 524288

static int failures = 0;
static int allocations = 0;
static int errors_logged = 0;

void *ng_malloc(size_t size, const char *tag) {
    allocations++;
    return malloc(size);
}

void ng_free(void *ptr, const char *file, int line) {
    allocations--;
    free(ptr);
}

int loglevel = PLATFORM_LOG_PRIORITY_ERROR;

void __platform_log_print(int prio, const char *tag, const char *fmt, ...) {
    if (prio == PLATFORM_LOG_PRIORITY_ERROR)
        errors_logged++;
}

// The connection: what the app sent and what the server received
struct conn {
    uint32_t start; // sequence number of the stream's first byte
    uint32_t ack; // the acknowledged sequence: next byte to forward
    struct segment *queue;
    uint8_t received[STREAM_MAX];
    uint32_t received_len;
};

static uint8_t stream_byte(uint32_t offset) {
    return (uint8_t) (offset * 7 + 3);
}

static void stream_bytes(uint8_t *data, uint32_t offset, uint16_t len) {
    for (uint32_t i = 0; i < len; i++)
        data[i] = stream_byte(offset + i);
}

// The app sends the bytes from offset to offset + len of its stream
static void app_sends(struct conn *c, uint32_t offset, uint16_t len) {
    uint8_t data[STREAM_MAX];
    stream_bytes(data, offset, len);
    tcp_queue_add(&c->queue, c->ack, c->start + offset, data, len, 0);
}

// The app sends the first len bytes of its stream in its SYN, whose sequence number is the one before the stream's
static void app_sends_in_syn(struct conn *c, uint16_t len) {
    uint8_t data[STREAM_MAX];
    stream_bytes(data, 0, len);
    tcp_queue_add_syn_data(&c->queue, c->start - 1, data, len, 0);
}

// Forwards what the queue allows, sending at most max bytes to a socket with buffer bytes free
static void forward(struct conn *c, uint32_t max, uint32_t buffer) {
    struct tcp_queue_chunk next;
    while (max > 0 && tcp_queue_peek(&c->queue, c->ack, &next) && next.len < buffer) {
        uint32_t n = next.len < max ? next.len : max;
        memcpy(c->received + c->received_len, next.data, n);
        c->received_len += n;
        max -= n;
        tcp_queue_sent(&c->queue, &c->ack, n);
    }
}

static void result(const char *name, int ok) {
    printf("  %-72s %s\n", name, ok ? "ok" : "FAIL");
    if (!ok)
        failures++;
}

static void check_no_leak(void) {
    if (allocations != 0) {
        printf("    %d allocation(s) leaked\n", allocations);
        failures++;
        allocations = 0;
    }
}

static void check(const char *name, struct conn *c, uint32_t expected_len) {
    int ok = c->received_len == expected_len && c->ack == c->start + expected_len && tcp_queue_empty(&c->queue);
    for (uint32_t i = 0; ok && i < c->received_len; i++)
        ok = c->received[i] == stream_byte(i);
    result(name, ok);
    if (!ok)
        printf("    server received %u of %u bytes (%s), ack at %u, queue %s\n",
               c->received_len, expected_len, c->received_len == expected_len ? "all" : "stalled",
               c->ack - c->start, tcp_queue_empty(&c->queue) ? "empty" : "not empty");
    tcp_queue_clear(&c->queue);
    check_no_leak();
}

static void init(struct conn *c, uint32_t start) {
    memset(c, 0, sizeof(*c));
    c->start = start;
    c->ack = start;
    errors_logged = 0;
}

int main() {
    static struct conn c;

    init(&c, 1000);
    app_sends(&c, 0, 1000);
    app_sends(&c, 1000, 1000);
    forward(&c, UINT32_MAX, SEND_BUFFER);
    check("In order", &c, 2000);

    init(&c, 1000);
    app_sends(&c, 1000, 1000);
    app_sends(&c, 0, 1000);
    forward(&c, UINT32_MAX, SEND_BUFFER);
    check("Out of order", &c, 2000);

    init(&c, 1000);
    app_sends(&c, 0, 1000);
    app_sends(&c, 0, 1000);
    app_sends(&c, 1000, 1000);
    forward(&c, UINT32_MAX, SEND_BUFFER);
    check("Retransmitted, same length", &c, 2000);

    // What froze uploads: a small segment, the next one, then a retransmission of the first covering part of the next
    init(&c, 1000);
    app_sends(&c, 0, 1024);
    app_sends(&c, 1024, 9216);
    app_sends(&c, 0, 9216);
    forward(&c, UINT32_MAX, SEND_BUFFER);
    check("Retransmitted longer, overlapping the next segment", &c, 10240);

    init(&c, 1000);
    app_sends(&c, 1000, 2000);
    app_sends(&c, 0, 1500);
    forward(&c, UINT32_MAX, SEND_BUFFER);
    check("Overlapping segments with different starts", &c, 3000);

    init(&c, 1000);
    app_sends(&c, 0, 1000);
    app_sends(&c, 200, 300);
    forward(&c, UINT32_MAX, SEND_BUFFER);
    check("Segment inside another", &c, 1000);

    // A partial send, eg. a nearly full socket buffer, then a shorter retransmission of the same segment
    init(&c, 1000);
    app_sends(&c, 0, 9216);
    forward(&c, 5000, SEND_BUFFER);
    app_sends(&c, 0, 1024);
    forward(&c, UINT32_MAX, SEND_BUFFER);
    check("Partly sent, then retransmitted shorter", &c, 9216);

    init(&c, 1000);
    app_sends(&c, 0, 9216);
    forward(&c, 5000, SEND_BUFFER);
    app_sends(&c, 0, 9216);
    app_sends(&c, 9216, 1000);
    forward(&c, UINT32_MAX, SEND_BUFFER);
    check("Partly sent, then retransmitted same length", &c, 10216);

    // Sequence numbers wrap around in the middle of the stream
    init(&c, UINT32_MAX - 500);
    app_sends(&c, 0, 1024);
    app_sends(&c, 1024, 9216);
    app_sends(&c, 0, 9216);
    forward(&c, UINT32_MAX, SEND_BUFFER);
    check("Retransmitted longer, sequence numbers wrapping around", &c, 10240);

    // Data in the SYN (TCP Fast Open) starts after the SYN's sequence number
    init(&c, 1000);
    app_sends_in_syn(&c, 1000);
    app_sends(&c, 1000, 1000);
    forward(&c, UINT32_MAX, SEND_BUFFER);
    check("SYN data, then more data", &c, 2000);

    init(&c, 0); // the SYN's sequence number is UINT32_MAX
    app_sends_in_syn(&c, 1000);
    forward(&c, UINT32_MAX, SEND_BUFFER);
    check("SYN data, the SYN's sequence number wrapping around", &c, 1000);

    // Clearing frees everything, eg. when the server's socket can't be opened
    init(&c, 1000);
    app_sends_in_syn(&c, 1000);
    app_sends(&c, 1000, 9216);
    forward(&c, 1500, SEND_BUFFER);
    tcp_queue_clear(&c.queue);
    result("Cleared with SYN data and a partly sent segment", tcp_queue_empty(&c.queue));
    check_no_leak();

    // The acknowledged sequence moves only once a whole segment is sent
    init(&c, 1000);
    app_sends(&c, 0, 1000);
    forward(&c, 400, SEND_BUFFER);
    int partly = c.ack == 1000;
    forward(&c, 600, SEND_BUFFER);
    result("Partial send keeps the acknowledged sequence, the rest moves it", partly && c.ack == 2000);
    check("  and the server received it all", &c, 1000);

    // Sending more than the chunk is a caller bug: logged, and the stream stays whole
    init(&c, 1000);
    app_sends(&c, 0, 1000);
    app_sends(&c, 1000, 1000);
    struct tcp_queue_chunk chunk;
    tcp_queue_peek(&c.queue, c.ack, &chunk);
    memcpy(c.received, chunk.data, chunk.len);
    c.received_len = chunk.len;
    tcp_queue_sent(&c.queue, &c.ack, chunk.len + 100);
    forward(&c, UINT32_MAX, SEND_BUFFER);
    result("Sent more than the chunk: one error logged", errors_logged == 1);
    check("  and the server received it all", &c, 2000);

    init(&c, 1000);
    app_sends(&c, 1000, 1000);
    result("Nothing to forward while the data at the acknowledged sequence is missing",
           !tcp_queue_peek(&c.queue, c.ack, &chunk) && tcp_queue_count(&c.queue) == 1);
    tcp_queue_clear(&c.queue);
    check_no_leak();

    // Pins today's count: a byte in two overlapping segments counts twice
    init(&c, 1000);
    app_sends(&c, 0, 1024);
    app_sends(&c, 1024, 1024);
    app_sends(&c, 0, 4096);
    app_sends(&c, 4096, 1024);
    result("Unsent bytes count overlapping bytes twice (6 KB queued for 5 KB of data)",
           tcp_queue_unsent_bytes(&c.queue, c.ack) == 6144 && tcp_queue_count(&c.queue) == 3);
    forward(&c, 1024, SEND_BUFFER);
    result("  and leave out what's sent of the first segment",
           tcp_queue_unsent_bytes(&c.queue, c.ack) == 5120);
    forward(&c, UINT32_MAX, SEND_BUFFER);
    check("  and the server received it all", &c, 5120);

    printf("\n%d failure(s)\n", failures);
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

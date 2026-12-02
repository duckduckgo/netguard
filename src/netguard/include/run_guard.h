#ifndef RUN_GUARD_H
#define RUN_GUARD_H

#include <stdint.h>
#include <time.h>

/**
 * Who may free a context: jni_done, or the thread running its event loop in jni_run.
 *
 * The app must stop the loop and wait for jni_run to return before calling jni_done. When it doesn't, eg. two VPN
 * restarts overlapping, jni_done used to free the context, and close its stop pipe, under the running loop: the loop
 * then waited in epoll_wait on freed memory and a pipe nobody could write to, and never exited.
 *
 * Now jni_done stops the loop and waits for it, for a bounded time so that a stuck loop can't block the caller. If
 * the loop is still running after that, jni_done leaves the context alone and the loop frees it when it exits.
 *
 * The guarantee starts once jni_run has called run_guard_enter. A jni_done that frees the context before that, eg.
 * while the tunnel thread is starting, still leaves jni_run with freed memory: the guard lives in the context, so
 * only the app can prevent it, by joining the thread before jni_done.
 *
 * The Android app does this since duckduckgo/Android#10823: it joins the tunnel thread before jni_done, and leaks the
 * context instead if the thread doesn't exit. This guard is a safety net for callers that don't.
 *
 * Only one loop may run on a context at a time: a second jni_run, or one on a context whose abandoned loop hasn't
 * exited yet, is refused and reported to the app through nativeExit. Otherwise the first loop to exit would mark the
 * context idle under the other one. Refusing on an abandoned context is best effort: once its loop exits it frees the
 * context, so a jni_run on a pointer that was passed to jni_done is still the caller's bug.
 *
 * States:
 *   IDLE      no loop is running on the context: jni_done frees it
 *   RUNNING   jni_run's loop is running on it
 *   ABANDONED jni_done gave up waiting: the loop frees the context when it exits
 */
enum run_guard_state {
    RUN_GUARD_IDLE = 0,
    RUN_GUARD_RUNNING = 1,
    RUN_GUARD_ABANDONED = 2,
};

// How long jni_done waits for a running loop to exit before leaving the context to it
#define RUN_GUARD_WAIT_MS 1000
#define RUN_GUARD_POLL_MS 5

struct run_guard {
    int state;
};

// Called by jni_run before its loop starts. Returns 0 if another loop runs on the context, or one that jni_done
// abandoned hasn't exited yet: the caller must not run its loop then.
static inline int run_guard_enter(struct run_guard *guard) {
    int expected = RUN_GUARD_IDLE;
    return __atomic_compare_exchange_n(&guard->state, &expected, RUN_GUARD_RUNNING, 0,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

// Called by jni_run once its loop has exited and no longer touches the context. Returns whether jni_done abandoned
// the context, in which case the caller must free it.
static inline int run_guard_exit(struct run_guard *guard) {
    int expected = RUN_GUARD_RUNNING;
    if (__atomic_compare_exchange_n(&guard->state, &expected, RUN_GUARD_IDLE, 0,
                                    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        return 0;
    return expected == RUN_GUARD_ABANDONED;
}

static inline int run_guard_is_running(struct run_guard *guard) {
    return __atomic_load_n(&guard->state, __ATOMIC_SEQ_CST) == RUN_GUARD_RUNNING;
}

enum run_guard_done_result {
    RUN_GUARD_FREE_IDLE,     // no loop was running: the caller frees the context
    RUN_GUARD_FREE_STOPPED,  // a loop was running, and exited within the wait: the caller frees the context
    RUN_GUARD_LEFT_TO_LOOP,  // the loop is still running and frees the context when it exits
};

// 64-bit, so that it doesn't overflow on 32-bit ABIs once the device has been up for 25 days
static inline int64_t run_guard_now_ms() {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t) now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

// Called by jni_done. Calls stop(ctx) to make a running loop exit, then waits up to wait_ms for it to. Stopping
// first, whatever the state, so that a loop entering right now still sees the stop, unless jni_start clears it in
// between. Whether a loop was running is read before the stop, so the result says whether a loop was running when
// jni_done was called, not how fast it exits after the stop. It only picks jni_done's log line, never who frees the
// context. The wait is measured on the monotonic clock, so oversleeping or a signal cutting a sleep short doesn't
// change how long it waits.
static inline enum run_guard_done_result run_guard_done(struct run_guard *guard, void (*stop)(void *), void *ctx,
                                                        int wait_ms) {
    int was_running = run_guard_is_running(guard);
    stop(ctx);

    int64_t deadline = run_guard_now_ms() + wait_ms;
    struct timespec poll = {0, RUN_GUARD_POLL_MS * 1000000L};
    while (run_guard_is_running(guard) && run_guard_now_ms() < deadline)
        nanosleep(&poll, NULL);

    int expected = RUN_GUARD_RUNNING;
    if (__atomic_compare_exchange_n(&guard->state, &expected, RUN_GUARD_ABANDONED, 0,
                                    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        return RUN_GUARD_LEFT_TO_LOOP;
    return was_running ? RUN_GUARD_FREE_STOPPED : RUN_GUARD_FREE_IDLE;
}

#endif // RUN_GUARD_H

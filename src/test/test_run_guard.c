/*
 * Checks that jni_done never frees a context while jni_run's event loop is still running on it, whatever the order the
 * app calls them in. A fake loop stands in for handle_events: it waits on the context's stop pipe, like epoll_wait,
 * and reads the context on every iteration. Freeing the context under the loop is a use-after-free that ASan reports,
 * or leaves the loop waiting on a closed pipe, which the alarm turns into a failure.
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <time.h>
#include "../netguard/include/run_guard.h"

static int failures = 0;

static void check(const char *name, int actual, int expected) {
    int ok = actual == expected;
    printf("  %-64s %s\n", name, ok ? "ok" : "FAIL");
    if (!ok) {
        printf("    expected %d, got %d\n", expected, actual);
        failures++;
    }
}

// The parts of struct context that jni_run, jni_stop and jni_done use
struct fake_context {
    volatile int stopping;
    int pipefds[2];
    struct run_guard guard;
    int *sessions; // freed with the context, read by the loop on every iteration
};

enum freed_by { FREED_BY_NONE, FREED_BY_DONE, FREED_BY_LOOP };

struct loop_args {
    struct fake_context *ctx;
    int stuck_ms; // how long the loop stays busy after waking up, eg. in a callback into Java
    pthread_mutex_t started_lock;
    pthread_cond_t started;
    int has_started;
    int refused; // run_guard_enter refused the loop
    volatile enum freed_by freed_by;
};

static struct fake_context *fake_init() {
    struct fake_context *ctx = calloc(1, sizeof(struct fake_context));
    if (pipe(ctx->pipefds))
        abort();
    ctx->sessions = calloc(1, sizeof(int));
    return ctx;
}

// What jni_done does once it may free the context
static void fake_destroy(struct fake_context *ctx) {
    close(ctx->pipefds[0]);
    close(ctx->pipefds[1]);
    free(ctx->sessions);
    free(ctx);
}

// jni_stop
static void fake_stop(void *context) {
    struct fake_context *ctx = context;
    ctx->stopping = 1;
    if (write(ctx->pipefds[1], "w", 1) < 0)
        perror("write");
}

static void signal_started(struct loop_args *args) {
    pthread_mutex_lock(&args->started_lock);
    args->has_started = 1;
    pthread_cond_signal(&args->started);
    pthread_mutex_unlock(&args->started_lock);
}

// jni_run: handle_events' loop, then the hand-over
static void *fake_run(void *a) {
    struct loop_args *args = a;
    struct fake_context *ctx = args->ctx;

    args->refused = !run_guard_enter(&ctx->guard);
    if (args->refused) {
        signal_started(args);
        return NULL;
    }

    int first = 1;
    while (!ctx->stopping) {
        // Started once inside the loop: a stop from now on is seen after the wait, like handle_events sees it
        if (first) {
            signal_started(args);
            first = 0;
        }
        (*ctx->sessions)++;
        struct pollfd pfd = {ctx->pipefds[0], POLLIN, 0};
        if (poll(&pfd, 1, 3600 * 1000) > 0) {
            char buffer[1];
            if (read(ctx->pipefds[0], buffer, 1) < 0)
                perror("read");
        }
        if (args->stuck_ms)
            usleep(args->stuck_ms * 1000);
        (*ctx->sessions)++;
    }
    if (first) // stopped before its first wait
        signal_started(args);

    if (run_guard_exit(&ctx->guard)) {
        args->freed_by = FREED_BY_LOOP;
        fake_destroy(ctx);
    }
    return NULL;
}

// jni_done
static enum run_guard_done_result fake_done(struct fake_context *ctx, int wait_ms, struct loop_args *args) {
    enum run_guard_done_result result = run_guard_done(&ctx->guard, fake_stop, ctx, wait_ms);
    if (result != RUN_GUARD_LEFT_TO_LOOP) {
        if (args)
            args->freed_by = FREED_BY_DONE;
        fake_destroy(ctx);
    }
    return result;
}

static int64_t now_ms() {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t) now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void start_loop(pthread_t *thread, struct loop_args *args, struct fake_context *ctx, int stuck_ms) {
    memset(args, 0, sizeof(*args));
    args->ctx = ctx;
    args->stuck_ms = stuck_ms;
    pthread_mutex_init(&args->started_lock, NULL);
    pthread_cond_init(&args->started, NULL);
    pthread_create(thread, NULL, fake_run, args);
    pthread_mutex_lock(&args->started_lock);
    while (!args->has_started)
        pthread_cond_wait(&args->started, &args->started_lock);
    pthread_mutex_unlock(&args->started_lock);
}

// The worst moment for jni_run to start its loop: right after jni_done stopped it
static pthread_t late_thread;
static struct loop_args late_args;

static void stop_then_start_loop(void *ctx) {
    fake_stop(ctx);
    start_loop(&late_thread, &late_args, ctx, 0);
}

int main() {
    pthread_t thread;
    struct loop_args args;

    // A loop orphaned by a freed context waits on its stop pipe for an hour: fail instead of hanging
    setvbuf(stdout, NULL, _IONBF, 0);
    alarm(30);

    printf("The app stops and joins the loop before jni_done\n");
    {
        struct fake_context *ctx = fake_init();
        start_loop(&thread, &args, ctx, 0);
        fake_stop(ctx);
        pthread_join(thread, NULL);
        check("jni_done finds no loop running", fake_done(ctx, RUN_GUARD_WAIT_MS, &args), RUN_GUARD_FREE_IDLE);
        check("jni_done frees the context", args.freed_by, FREED_BY_DONE);
    }

    printf("jni_done without a loop ever running\n");
    {
        struct fake_context *ctx = fake_init();
        memset(&args, 0, sizeof(args));
        check("jni_done finds no loop running", fake_done(ctx, RUN_GUARD_WAIT_MS, &args), RUN_GUARD_FREE_IDLE);
        check("jni_done frees the context", args.freed_by, FREED_BY_DONE);
    }

    printf("The loop starts right after jni_done stopped it\n");
    {
        struct fake_context *ctx = fake_init();
        if (run_guard_done(&ctx->guard, stop_then_start_loop, ctx, RUN_GUARD_WAIT_MS) != RUN_GUARD_LEFT_TO_LOOP) {
            late_args.freed_by = FREED_BY_DONE;
            fake_destroy(ctx);
        }
        pthread_join(late_thread, NULL);
        check("the loop sees the stop and jni_done frees the context", late_args.freed_by, FREED_BY_DONE);
    }

    printf("jni_done while the loop waits for events\n");
    {
        struct fake_context *ctx = fake_init();
        start_loop(&thread, &args, ctx, 0);
        check("jni_done reports it stopped a running loop", fake_done(ctx, RUN_GUARD_WAIT_MS, &args),
              RUN_GUARD_FREE_STOPPED);
        check("jni_done waits for the loop, then frees the context", args.freed_by, FREED_BY_DONE);
        pthread_join(thread, NULL);
    }

    printf("jni_done while the loop is busy for longer than jni_done waits\n");
    {
        struct fake_context *ctx = fake_init();
        start_loop(&thread, &args, ctx, 300);
        int64_t started = now_ms();
        check("jni_done reports the loop still runs", fake_done(ctx, 50, &args), RUN_GUARD_LEFT_TO_LOOP);
        int64_t waited = now_ms() - started;
        check("jni_done waits the whole 50 ms, and not much longer", waited >= 50 && waited < 250, 1);
        check("jni_done leaves the context to the loop", args.freed_by, FREED_BY_NONE);
        pthread_join(thread, NULL);
        check("the loop exits and frees the context", args.freed_by, FREED_BY_LOOP);
    }

    printf("jni_run called again while a loop runs on the context\n");
    {
        struct fake_context *ctx = fake_init();
        struct loop_args second;
        pthread_t second_thread;
        start_loop(&thread, &args, ctx, 0);
        start_loop(&second_thread, &second, ctx, 0);
        pthread_join(second_thread, NULL);
        check("the second loop is refused", second.refused, 1);
        check("the context still counts as running", run_guard_is_running(&ctx->guard), 1);
        check("jni_done stops the first loop", fake_done(ctx, RUN_GUARD_WAIT_MS, &args), RUN_GUARD_FREE_STOPPED);
        pthread_join(thread, NULL);
        check("jni_done frees the context", args.freed_by, FREED_BY_DONE);
    }

    printf("jni_run called on a context whose abandoned loop hasn't exited\n");
    {
        struct fake_context *ctx = fake_init();
        struct loop_args second;
        pthread_t second_thread;
        start_loop(&thread, &args, ctx, 300);
        fake_done(ctx, 10, &args);
        start_loop(&second_thread, &second, ctx, 0);
        pthread_join(second_thread, NULL);
        check("the new loop is refused", second.refused, 1);
        pthread_join(thread, NULL);
        check("the abandoned loop still frees the context", args.freed_by, FREED_BY_LOOP);
    }

    printf("jni_done giving up at once or waiting, many times\n");
    {
        int by_done = 0, by_loop = 0;
        for (int i = 0; i < 200; i++) {
            struct fake_context *ctx = fake_init();
            start_loop(&thread, &args, ctx, i % 3);
            fake_done(ctx, i % 2 ? 1 : 0, &args);
            pthread_join(thread, NULL);
            if (args.freed_by == FREED_BY_DONE)
                by_done++;
            else if (args.freed_by == FREED_BY_LOOP)
                by_loop++;
        }
        check("every context freed exactly once", by_done + by_loop, 200);
        printf("    freed by jni_done %d, by the loop %d\n", by_done, by_loop);
    }

    if (failures) {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    printf("All passed\n");
    return 0;
}

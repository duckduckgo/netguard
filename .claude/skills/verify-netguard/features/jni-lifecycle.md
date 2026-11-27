# JNI lifecycle: starting, stopping and freeing a context

The app drives netguard through the JNI calls in `src/netguard/android.c`: jni_init creates a context, jni_start arms it, `jni_run` runs the event loop on the app's tunnel thread until `jni_stop` wakes it through the context's pipe, and `jni_done` frees the context. `src/netguard/include/run_guard.h` decides who frees it: `jni_done`, or the loop when `jni_done` gave up waiting for it. Since duckduckgo/Android#10823 the app joins the tunnel thread before `jni_done`, so the guard is a safety net that never acts with that app.

## Sub-features

- `restart`: a VPN restart in the same process: `jni_stop`, join, `jni_done`, then jni_init, jni_start and `jni_run` on a new tun.
- `guard`: `jni_done` while the loop still runs (it stops the loop and waits, or leaves the context to it), and a second `jni_run` on a context whose loop still runs (refused and reported to the app through `nativeExit`, best effort on an abandoned context).

## How to get to it

AppTP on, NetP off. Restart the VPN in the app's process through the internal build's `vpn-service` receiver:

```
adb shell su 0 sh -c "'am broadcast -a vpn-service --es action restart >/dev/null & am broadcast -a vpn-service --es action restart >/dev/null & wait'"
```

The receiver registers once the VPN has started (wait a few seconds after `steps.enable_apptp`), and it isn't exported, so the broadcast has to come from root: emulator only. Send several at once (`&`) so the restarts overlap rather than queue behind each broadcast. Read the loop's life from `NetGuard.JNI`: `Start events tun=`, `Stopped events tun=`, `Done`; and the app's side from `NgVpnNetworkStack` (`Joining tunnel thread`, `VPN network destroyed`). Every restart should be one of each, in one process.

## Checks

- **Unit test:** `src/test/test_run_guard.c` (ASan and UBSan): `jni_done` before, during and racing the loop, a loop busy past the wait, a loop starting right after the stop, a second `jni_run` on a running or abandoned context, and 200 runs where `jni_done` either gives up at once or waits. Each context freed exactly once.
- **Device proof** (write it from this recipe): 5 rounds of 5 simultaneous restarts, then a probe: the control is allowed, a tracker is blocked, the tunnel is up, and netguard saw the probe. Count the guard's log lines; with an app from duckduckgo/Android#10823 on, none may appear: `Done called while the loop was running`, `Loop still running when done gave up`, `Freeing context left by jni_done`, `Run called while another loop runs on the context`. Expect `same` against the base. Raise an error if no `Done` was logged: the restarts didn't happen in process, so nothing was exercised.

## Gotchas

- **The `logging` broadcast restarts the process, not the VPN.** Every restart is a new process (a new pid on each `Start events` line) and `jni_done` never runs, so a proof built on it passes without exercising this code.
- **App 5.304.0 serialises these restarts too.** Its tunnel thread handling isn't synchronised, but 25 simultaneous restarts through `vpn-service` still ran one at a time, and the base build passed. duckduckgo/Android#10823 reproduced the overlap with a debug-only receiver in the app that was not merged; nothing in this tool reproduces it.
- **App 5.306.0 merges queued restarts:** 25 requests became 10 restarts. Count restarts from the logs, not from the requests sent.
- **Shown failing:** never on a device; the guard's cases fail only in `test_run_guard` (without the guard, the orphaned-loop cases hang and its alarm fails them). Last driven: 2026-12-02, API 34 arm64 emulator, apps 5.304.0 and 5.306.0.

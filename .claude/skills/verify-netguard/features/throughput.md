# Throughput, stalls and CPU

Changes to TCP queues and windows (`tcp.c`), `tun.c` or the event loop can slow traffic or stall it.

## Sub-features

- `upload`: several parallel uploads through the tunnel.
- `download`: a large download through the tunnel.
- `cpu`: the VPN process's CPU while it forwards traffic.

## How to get to it

AppTP on, NetP off, the same Wi-Fi network for every run. A fixed workload with several parallel connections:

- **Upload:** at least 4 connections, 50 MB or more each.
- **Download:** a large file from a server without a request cap.

At least 5 runs per build, alternating builds, on the `main` build, the branch build and with the VPN off.

`tools/speedprobe/run.sh` runs the upload and download workloads and alternates each run through AppTP with a direct one (see its README). For uploads: `STREAMS=4 DIRECTIONS=up ROUNDS=5 tools/speedprobe/run.sh`, which sends 20 MB per connection by default. Call it from a proof after `steps.enable_apptp`, once with `$V install --base` and once with `$V install`, alternating the two builds a few times.

To check that netguard's forward queue held a backlog, stream `adb logcat NetGuard.JNI:W *:S` while it runs and count the `queued N segments` lines. A dump read at the end misses them, because debug logging fills the log buffer during the transfer. On fast Wi-Fi the queue is usually empty after each send, so it can take several runs to see a backlog.

## Checks

No proof yet: write one from this page. Pass:

- Median throughput within the noise of `main`, or better for a perf fix. Report median and spread for each build, and the VPN-off number as the ceiling.
- No stalls: a transfer that stops for many seconds and then gets reset by the server counts as a failure, and the count of failures per build is part of the result.
- CPU: compare debug with debug only (debug builds log at DEBUG level).

## Gotchas

- **The emulator can't compare tunnels' speed.** On the emulator every tunnel tops out around 25–40 Mbit/s (measured 2026-12 on an Apple-silicon host, where the VPN-off direct speed was about 170 Mbit/s). CPU was not the limit, and several streams gave the same. So comparing tunnel configurations there (NetP against NetP with AppTP, single against multi-hop, a `tun_android.go` change) is inconclusive: use a physical phone. The emulator is still fine for functional checks.
- **Speed-test servers cap or rate-limit.** Some cap the size per request or rate-limit repeated runs; if results drop suddenly, check for that first. `speed.cloudflare.com`, which `tools/speedprobe/run.sh` uses, answers HTTP 429 after repeated runs (its README has the details).
- **Driven by a throwaway proof** on 2026-12-15 (Pixel 8 Pro, Wi-Fi, uploads only), for the forward queue refactor. No committed proof yet.

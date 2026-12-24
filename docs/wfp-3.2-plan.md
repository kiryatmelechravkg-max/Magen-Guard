# 3.2 - Block-filter proof (W1-W4). PLAN ONLY for approval. No code written, nothing compiled or run, no filter created.

Machine: the user's main computer, not a VM. Every Block filter is short-lived, dynamic, scoped to one test EXE, and removed by several independent mechanisms.

## 1. Exact blast radius
- **One test EXE** only: a fresh copy of ProbeApp at a dedicated path `C:\mg-test-wfp-<random>\blocked\ProbeApp.exe` (created by the test, deleted afterwards). Matched by `ALE_APP_ID` (NT path).
- **Local server only:** remote address 127.0.0.1 (v4) or ::1 (v6), AND the NetServer port chosen at run time (free port in the ephemeral range, printed BEFORE anything is created).
- Every filter has all three conditions (app id AND loopback AND port). No filter without all of them; no wildcard, no "all apps", no non-loopback address.
- Action BLOCK, permanent for the test window only; dynamic session; our provider and our sublayer; non-persistent. No callouts, no driver.
- Not touched: Windows Firewall rules/profiles, BFE service or options, audit policy, registry. (`netsh wfp capture` is the one tool that needs separate approval, see section 6.)
- Layers: outbound `ALE_AUTH_CONNECT_V4/V6`; inbound `ALE_AUTH_RECV_ACCEPT_V4/V6` (the blocked EXE listens on a runtime port, a different process connects to it). TCP only.
- Stage 3.2.1 installs ONE filter (v4 outbound). Stage 3.2.2 installs the other three inside one transaction (atomic). Nothing else.

## 2. Isolation: our filter is the only one that should match; foreign filters must not distort the conclusion
The machine has 1494 filters including provider-less ones of unknown origin (seen in 3.1b), so we do not assume.
1. **Pre-filter control (3.2.0, no filter at all):** the same flow (blocked EXE -> server, per cell) must SUCCEED. If something already blocks it, the test stops: nothing foreign may block this flow.
2. **Static scan (read only):** list existing filters at the four ALE layers whose action is block or callout and whose conditions could match loopback. Shown to you, not interpreted away.
3. **Post-removal control:** after our filter is removed the same EXE must connect again. This ties the block to our filter and shows no residue.
4. **Drop attribution:** the drop event's filter id must equal the id returned when we added the filter (section 4). A drop attributed to any other filter id = stop.
5. Cross-sublayer arbitration (does a Block in our sublayer win?) is from documentation knowledge, NOT yet measured here; the measurement is exactly 1-4.

## 3. Positive and negative controls (all run while the filter is installed)
| control | expected |
|---|---|
| C0 before installing: blocked EXE connects | connects |
| blocked EXE, filtered cell | refused (the test) |
| C1 same ProbeApp bytes at another path (`...\control\ProbeApp.exe`) | connects |
| C2 different process (the test host's own TcpClient, different image) | connects |
| C3 blocked EXE, same server, different port (second NetServer) | connects |
| C4 stage 3.2.1 only: blocked EXE over IPv6 while only the v4 filter exists | connects (layer-specific) |
| C5 after removal: blocked EXE | connects |
| W2: restart the blocked EXE (new PID) | refused again |
Controls run one at a time, never concurrently with the blocked attempt, so server logs are unambiguous. A control that does not behave as expected = measurement invalid = stop.

## 4. Independent verification (the program's error alone is NOT proof)
For each blocked cell all three must hold:
1. **Program:** the real error code is recorded (no assumed value); connect did not succeed.
2. **Server:** zero accepted connections during the attempt window (dedicated per-cell port, sequential attempts), and the positive controls on the same server do register.
3. **Drop event:** `netsh wfp capture` window around the attempt contains a drop whose filter id == our filter id, whose layer is the expected one, and whose app path / remote port match the attempt. Any drop for the same flow with a different filter id, or no drop event at all, is not "success".
Plus state views: independent process sees exactly N filters of ours (N = installed), total = baseline + N; after removal, strict clean (hash = baseline).

## 5. Rollback and time limits
- **Dynamic session:** filters vanish if the holder process dies.
- **Short lifetime:** connect attempts have 5 s timeouts; target filter lifetime <= 20 s per stage.
- **External watchdog**, started BEFORE the first filter is created, hard cap 30 s: kills the holder and runs `rollback --execute` (proven in 3.1: both routes work).
- **Emergency command** in a separate window, printed first: `powershell -File .\tools\wfp-rollback.ps1 -Execute`; I will extend it to also run `netsh wfp capture stop` if a capture is left running.
- **Removal is verified two ways:** objects absent + strict hash clean (independent process), AND behaviour: the blocked EXE connects again (C5).
- Transaction for the 3-filter stage: abort proves no partial state; failure after k filters leaves baseline or full set (W5 itself stays in 3.3).
- Final safety rollback and cleanup of `C:\mg-test-wfp-*` always run.

## 6. Stop rules (we do NOT conclude the block worked)
Stop, roll back, report, and do not continue if any of these is true:
- a pre-filter control fails (something already blocks the flow);
- the filter id cannot be identified uniquely (count of ours != installed N);
- no drop event, or the drop is attributed to a different filter, or capture output cannot be parsed;
- any positive control fails (collateral effect) or a negative control unexpectedly passes;
- the independent view or hash after removal is not clean, or the EXE still cannot connect after removal;
- the watchdog fires, or a leftover process/capture is found.

## 7. Steps and what I need from you
- **3.2.0 (no filter):** (a) read-only static scan of existing ALE filters; (b) dual-stack NetServer and listen mode in ProbeApp (new code, tested without any filter); (c) full control matrix C0 with NO filter; (d) `netsh wfp capture` mechanics test: start, stop, parse, confirm nothing stays running; read-only measurement of the engine option "collect net events" before / during / after capture. If that option stays changed after `capture stop`, STOP and report (I would not change it myself).
- **3.2.1:** one Block filter (v4 outbound): W1 cell, controls, drop attribution, W2, removal, W4 for one filter.
- **3.2.2:** remaining three cells, W3 (collateral, plus a before/after ordinary internet connection), W4 for all four.
- After each stage: report and stop for your approval.

Decisions requested:
1. Approve this plan (and then, separately, the writing of the code of 3.2.0 only).
2. Approve use of `netsh wfp capture` (a temporary ETW trace; no audit-policy change; section 7(d) measures whether it leaves any engine setting behind).
3. Confirm TCP only (UDP not part of the POC) and IPv6 loopback in scope.

## 8. Unknowns / risks
- Whether `netsh wfp capture` records drop events with filter ids on this machine: unmeasured (hence 3.2.0(d)); if not, drop attribution is impossible and 3.2.1 will not start.
- IPv6 loopback behaviour and TCP loopback fast path: unmeasured.
- Third-party filters/callouts (provider-less ones exist): their effect is only constrained by the controls above, not understood.
- Code written without a compiler; first runs may fail to build (no filter is created by a build failure).

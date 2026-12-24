# 3.1b run 1 (commit 790818a): printed verdict FAIL, but every case and the final state PASSED. Cause: bug in the verdict check.

## Measured
| case | result |
|---|---|
| B1 create, identify by provider, delete by id from another session | PASS |
| B2a Abort after provider+sublayer+filter | PASS |
| B2b Abort before the filter | PASS |
| B3 hard kill of the holder | PASS |
| B4 idempotence | PASS |
| FINAL (hash = baseline) | PASS |
Printed verdict: **FAIL**.

- Baseline (stable over 5 s) and FINAL: provider=absent sublayer=absent filters=1494 ours=0 keyhash=D1D9F1C6685AFB4C. After every case the independent view returned the same hash.
- While held: filters=1495, ours=1, keyhash F6CCDB78D6239FB2.
- Read-back of the canary (id 464501): action=0x1002 (PERMIT), layer, sublayer, provider, non-persistent, 3 conditions, remote 127.0.0.1, port 1, app id `\device\harddiskvolume3\mg-test-canary-nonexistent\no-such-program.exe`, all ok.
- Deleted by id from another session: `delete filter 464501: 0x00000000`, holder still alive, clean after 0.4 s.
- Abort: filter lookup 0x80320003 (not found) in the creator view and clean independent view.
- `FwpmGetAppIdFromFileName0` returned 0x00000003 (path not found) for the non-existent file, so the manual NT path route was used.

## Why the printed verdict is FAIL
The suite computes `all = results.Count == 4 && ...` but 3.1b has five cases (B1, B2a, B2b, B3, B4). This is a defect in the verdict logic written by me, not a test failure. No fix has been applied yet (stop-before-fix rule).

## Filter count 1030 -> 1494 (measurements only)
- 3.0 dump written 2026-12-23 09:20; approximate last boot from uptime 2026-12-23 20:44 (later than that dump, so a restart happened in between, approximately).
- 1444 filter keys added, 980 removed, 50 unchanged. Per provider the added and removed counts are equal for mpssvc_wf (787/787), mpssvc_wsh (176/176), app_isolation (10/10), b92c1468 (6/6): same number of filters, new keys.
- Net change +464 consists entirely of filters with NO provider key (464 present now, 0 in the 3.0 dump); plus one provider key replaced by another (e1221f4e -1, 6e822871 +1). Sample names of the provider-less filters: "Gesher native network boundary", "Gesher desktop transparent filter redirection".
- Not created by this project: the project created no filter of any kind before B1 of this run, and the 1494 baseline was measured before that (and the same count was already seen at the start of 3.1). Who or what added them is NOT determined.

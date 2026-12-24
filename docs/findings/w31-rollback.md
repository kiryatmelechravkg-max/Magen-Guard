# 3.1 - rollback proof: PASS (R1-R6 + FINAL), run on the main machine, elevated, commit 1ba2247

No filter was created. Only a dynamic provider + sublayer (fixed keys). Windows Firewall, BFE, audit policy untouched.
Every case was verified from an independent process (own engine handle): provider/sublayer absent, ours=0 filters, filter count and keyhash equal to the baseline.

| case | result | notes |
|---|---|---|
| R1 clean close | PASS | present while open (independent view), absent 0.4 s after close |
| R2 transaction abort | PASS | absent after Abort. Visibility DURING the open transaction was not measured |
| R3 hard kill | PASS | absent 0.3 s after kill |
| R4 hang + watchdog 30 s | PASS | route=delete-ok: deleting from another session works; the kill fallback was NOT exercised |
| R5 manual `wfp-rollback.ps1 -Execute` while holder alive | PASS | list mode showed both objects, Execute removed them (0x0), holder still alive |
| R6 idempotence | PASS | not-found codes 0x80320007 / 0x80320005, exit 0, clean |
| FINAL | PASS | provider=absent sublayer=absent filters=1494 ours=0 keyhash=D1D9F1C6685AFB4C (= baseline) |

## Notes
- Baseline was 1494 filters, not the 1030 seen in 3.0 (the 3.0 run was earlier). The cause is NOT known and was not investigated (not ours: ours=0 before and after). The criterion was applied against the baseline measured at the start of the run; the keyhash was identical in every view of the run.
- The `git status --short` check before the run is not in the pasted output; only `git pull` (fast-forward) is.
- Not covered: the delete path for OUR FILTER ids (no filter existed), mid-transaction visibility, kill fallback of the watchdog, reboot, persistent objects (W6b stays E).

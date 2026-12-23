# 3.1 - Proof that rollback works (before any enforcement filter). Draft for approval, not run.

Creates ONLY a dynamic provider + sublayer (our fixed keys), zero filters. Nothing can block traffic: a sublayer without filters does nothing.
All objects are created with the dynamic-session flag, inside one transaction. Nothing persistent.

Each case is verified from three views: (1) the creating process, (2) an INDEPENDENT process (`MgWfp state`), (3) the netsh filter dump (1030 filters, ours=0, unchanged).

| case | action | expected | what it proves |
|---|---|---|---|
| R1 clean | create, verify, close handle | independent view: absent | normal cleanup |
| R2 transaction abort | create inside a transaction, Abort | absent, never visible to independent view | atomicity |
| R3 hard kill | child creates and signals ready; parent `Kill`s it | absent from independent view | crash cleanup |
| R4 hang + watchdog | child creates and hangs; watchdog (third process) runs `rollback --execute` after timeout (30 s); if deletion by another session fails, watchdog kills the child | absent in the end; the report states which route worked | hang cleanup, and the REAL delete code path |
| R5 manual | during R4, before the watchdog fires, run `wfp-rollback.ps1` (list) and then `-Execute` by hand | list shows both objects; execute removes them, exit code 0 | the manual emergency command |
| R6 idempotence | `rollback --execute` when nothing exists | no error, clean=True | safe to re-run |

Pass = every case ends with provider=absent, sublayer=absent, filters_total=1030, ours=0. A case that cannot be measured counts as failure.
If any case fails: stop, report, no 3.1b.

Emergency command (printed at the top of every run): `powershell -File .\tools\wfp-rollback.ps1 -Execute`. Rebooting also removes every dynamic object.

## 3.1b (separate approval): never-matching canary filter
Proves the filter path: create, enumerate by our provider, delete by id, transaction Abort at k filters.
One filter, action PERMIT (never block), conditions that cannot match real traffic: app id of a non-existent file in the test folder AND remote loopback AND a reserved unused port. In our sublayer only, dynamic.
This is a filter, so it needs your explicit yes. No enforcement (Block) filter is created before 3.2 is approved separately.

## Not covered
Persistent objects (W6b stays E). Behaviour with VPN/AV callouts. Why PowerShell 5.1 cannot open the engine.

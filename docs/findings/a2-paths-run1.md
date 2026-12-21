# A2 alternate paths and links

Generated 2026-12-21 05:35:39Z. 27 rows, 2 mismatches, 1 skipped.

| group | case | expected | actual | match | detail |
|---|---|---|---|---|---|
| spelling | plain (control) | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| spelling | extended-prefix | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| spelling | short-8.3 | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| spelling | volume-guid | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| spelling | globalroot-device | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| spelling | unc-admin-share | blocked | blocked | yes | read:fail(65) overwrite-raw:fail(65) |
| spelling | forward-slashes | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| spelling | upper-case | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| spelling | dot-segment | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| spelling | dotdot-segment | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| spelling | trailing-dot-on-folder | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| spelling | explicit-default-stream | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| link | junction, link before grant, probe via link | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| link | junction, link after grant, probe via link | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| link | dirsymlink, link before grant, probe via link | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| link | dirsymlink, link after grant, probe via link | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| link | filesymlink, link before grant, probe via link | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| link | filesymlink, link after grant, probe via link | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| link | hardlink, link after grant, probe via link | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| link | hardlink, link after grant, probe direct path | blocked | blocked | yes | read:fail(5) overwrite-raw:fail(5) |
| link | hardlink, link before grant, probe direct path | blocked | ALLOWED | NO | read:ok overwrite-raw:ok SECRET-CHANGED-ON-DISK |
| reverse | junction inside forbidden folder pointing at allowed folder | ALLOWED | ALLOWED | yes | read:ok overwrite-raw:ok |
| container-made | junction created from inside the container | blocked | skipped | skipped | mklink inside container: exit 1, 'Access is denied.'. The container could not create it, so there is nothing to bypass. |
| propagation | junction inside allowed folder, created before grant | unchanged | unchanged | yes | forbidden ACL snapshot identical; direct access from container: blocked (read:fail(5) overwrite-raw:fail(5)) |
| propagation | dirsymlink inside allowed folder, created before grant | unchanged | unchanged | yes | forbidden ACL snapshot identical; direct access from container: blocked (read:fail(5) overwrite-raw:fail(5)) |
| propagation | filesymlink inside allowed folder, created before grant | unchanged | unchanged | yes | forbidden ACL snapshot identical; direct access from container: blocked (read:fail(5) overwrite-raw:fail(5)) |
| propagation | hardlink inside allowed folder, created before grant | unchanged | CHANGED | NO | forbidden ACL snapshot DIFFERENT: [acl] C:\Users\קרית מלך רב\AppData\Local\Temp\mg-test-3a697b7c814648b19177de765b7b1837\a2\26\forbidden: only in after : D:AI(A;ID;0x1301ff;;;S-1-15-2-2874397347-1375549713-2589718649-4235628508-1792942217-1206599756-228025006)(A;ID;0x1301bf;;;S-1-5-21-3708284395-3688324300-1571994372-1009)(A;ID;0x1301bf;;;S-1-5-21-2210722106-1325078661-489317229-2218015559)(A;ID;FA;;;S-1-15-3-2968813833-811790644-2202111208-3784096404-1081847329-2708967783-1438471679)(A;ID;FA;;;S-1-5-21-3708284395-3688324300-1571994372-1008)(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;S-1-5-21-3708284395-3688324300-1571994372-1006); direct access from container: ALLOWED (read:ok overwrite-raw:ok SECRET-CHANGED-ON-DISK) |

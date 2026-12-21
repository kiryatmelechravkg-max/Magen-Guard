# A2 alternate paths and links

Generated 2026-12-21 05:42:55Z. 27 rows, 0 mismatches, 1 skipped.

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
| link | hardlink, link before grant, probe direct path | blocked | blocked | yes | grant REFUSED (fail closed): 1 finding(s); applying a propagating ACE would also change the ACL of files that have another name outside the tree, or the tree cannot be fully inspected. First: 'C:\Users\קרית מלך רב\AppData\Local\Temp\mg-test-6f80765812214f9e9b5fb6e8c9d49da8\a2\20\allowed\lnk.txt' is also reachable as 'C:\Users\קרית מלך רב\AppData\Local\Temp\mg-test-6f80765812214f9e9b5fb6e8c9d49da8\a2\20\forbidden\secret.txt' (outside the granted tree) read:fail(5) overwrite-raw:fail(5) |
| reverse | junction inside forbidden folder pointing at allowed folder | ALLOWED | ALLOWED | yes | read:ok overwrite-raw:ok |
| container-made | junction created from inside the container | blocked | skipped | skipped | mklink inside container: exit 1, 'Access is denied.'. The container could not create it, so there is nothing to bypass. |
| propagation | junction inside allowed folder, created before grant | unchanged | unchanged | yes | forbidden ACL snapshot identical; direct access from container: blocked (read:fail(5) overwrite-raw:fail(5)) |
| propagation | dirsymlink inside allowed folder, created before grant | unchanged | unchanged | yes | forbidden ACL snapshot identical; direct access from container: blocked (read:fail(5) overwrite-raw:fail(5)) |
| propagation | filesymlink inside allowed folder, created before grant | unchanged | unchanged | yes | forbidden ACL snapshot identical; direct access from container: blocked (read:fail(5) overwrite-raw:fail(5)) |
| propagation | hardlink inside allowed folder, created before grant | unchanged | unchanged | yes | grant REFUSED (fail closed): 1 finding(s); applying a propagating ACE would also change the ACL of files that have another name outside the tree, or the tree cannot be fully inspected. First: 'C:\Users\קרית מלך רב\AppData\Local\Temp\mg-test-6f80765812214f9e9b5fb6e8c9d49da8\a2\26\allowed\lnk.txt' is also reachable as 'C:\Users\קרית מלך רב\AppData\Local\Temp\mg-test-6f80765812214f9e9b5fb6e8c9d49da8\a2\26\forbidden\secret.txt' (outside the granted tree) forbidden ACL snapshot identical; direct access from container: blocked (read:fail(5) overwrite-raw:fail(5)) |

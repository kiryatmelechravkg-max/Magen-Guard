# 1b identity: cache key and path aliases

Generated 2026-12-22 04:43:07Z.

| check | result |
|---|---|
| same size and same last-write time after a one-byte change | stat key equal: True (151552|639335112933744070) |
| SHA-256 after the change | differs: True |
| path through a junction alias resolves to the real file | True (C:\mg-test-b302674fd9dc46dd89edfe79d0bcde62\app\ProbeApp.exe) |

Meaning: an identity cache keyed by size and modification time is not safe against a replacement that preserves both. Re-hash on every launch, or key the cache on something the file system updates itself (for example the NTFS change journal), never on those two values alone.

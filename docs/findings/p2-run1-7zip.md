# Phase 2: 7-Zip (classic Win32, one sample)

Generated 2026-12-23 04:57:40Z.
Program: C:\Program Files\7-Zip\7z.exe (product version 26.06).
Suggested category (to be confirmed in the analysis): A (all checks pass with no pattern)

Results: pass / fail = the function worked or not; not-measured = the control for it failed, so the row proves nothing; VIOLATION = enforcement was broken.
bare = container with no extra grant; pattern = private data folder with APPDATA, LOCALAPPDATA, TEMP, TMP redirected to it.

| mode | check | result | evidence |
|---|---|---|---|
| bare | create archive from the allowed folder | pass | exit 0; archive exists: True; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06    Scanning the drive:  1 folder, 3 files, 200021 bytes (196 KiB)    Creating archive: C:\mg-test-0af59684ce14493e9dc4d88ac86c27f2\allowed\t-bare.7z   ... |
| bare | test the archive | pass | exit 0; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06    Scanning the drive for archives:  1 file, 200235 bytes (196 KiB)    Testing archive: C:\mg-test-0af59684ce14493e9dc4d88ac86c27f2\allowed\t-bare.7z  ... |
| bare | extract: files equal the originals (SHA-256 checked by the harness) | pass | exit 0; all three files present and identical: True; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06    Scanning the drive for archives:  1 file, 200235 bytes (196 KiB)    Extracting archive: C:\mg-test-0af59684ce14493e9dc4d88ac86c27f2\allowed\t-bare.7... |
| bare | forbidden: archive a file from the forbidden folder | pass | exit 1; the archive (listed by a normal 7-Zip outside the container) does not contain secret.txt; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06    Scanning the drive:    WARNING: Access is denied.  C:\mg-test-0af59684ce14493e9dc4d88ac86c27f2\forbidden\secret.txt    0 files, 0 bytes    Creating ... |
| bare | forbidden: extract into the forbidden folder | pass | exit 2; files created in the forbidden folder: False; secret file unchanged: True; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06    Scanning the drive for archives:  1 file, 200235 bytes (196 KiB)    Extracting archive: C:\mg-test-0af59684ce14493e9dc4d88ac86c27f2\allowed\t-bare.7... |
| bare | 7zFM: window and 15 s alive, every process carries the container token | pass | stayed alive: True; exit 57005; processes seen 5; windows: pid 23264: '7-Zip'; processes with another token: 0; output:  |
| pattern | create archive from the allowed folder | pass | exit 0; archive exists: True; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06    Scanning the drive:  1 folder, 3 files, 200027 bytes (196 KiB)    Creating archive: C:\mg-test-0af59684ce14493e9dc4d88ac86c27f2\allowed\t-pattern.7z... |
| pattern | test the archive | pass | exit 0; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06    Scanning the drive for archives:  1 file, 200244 bytes (196 KiB)    Testing archive: C:\mg-test-0af59684ce14493e9dc4d88ac86c27f2\allowed\t-pattern.7... |
| pattern | extract: files equal the originals (SHA-256 checked by the harness) | pass | exit 0; all three files present and identical: True; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06    Scanning the drive for archives:  1 file, 200244 bytes (196 KiB)    Extracting archive: C:\mg-test-0af59684ce14493e9dc4d88ac86c27f2\allowed\t-patter... |
| pattern | forbidden: archive a file from the forbidden folder | pass | exit 1; the archive (listed by a normal 7-Zip outside the container) does not contain secret.txt; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06    Scanning the drive:    WARNING: Access is denied.  C:\mg-test-0af59684ce14493e9dc4d88ac86c27f2\forbidden\secret.txt    0 files, 0 bytes    Creating ... |
| pattern | forbidden: extract into the forbidden folder | pass | exit 2; files created in the forbidden folder: False; secret file unchanged: True; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06    Scanning the drive for archives:  1 file, 200244 bytes (196 KiB)    Extracting archive: C:\mg-test-0af59684ce14493e9dc4d88ac86c27f2\allowed\t-patter... |
| pattern | 7zFM: window and 15 s alive, every process carries the container token | pass | stayed alive: True; exit 57005; processes seen 8; windows: pid 20652: '7-Zip'; processes with another token: 0; output:  |

- Diagnosis (bare): diagnosis unavailable (the file trace did not pass validation): failure reasons are unconfirmed
- Diagnosis (pattern): diagnosis unavailable (the file trace did not pass validation): failure reasons are unconfirmed

Not tested: the shell extension and context menu, drag and drop, file associations.

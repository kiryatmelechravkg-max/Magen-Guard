# Phase 2: Google Chrome (browser with its own sandbox, one sample)

Generated 2026-12-23 05:06:35Z.
Program: C:\Program Files\Google\Chrome\Application\chrome.exe (product version 159.0.8154.113).
Suggested category (to be confirmed in the analysis): D (nothing works: see failing rows)

Results: pass / fail = the function worked or not; not-measured = the control for it failed, so the row proves nothing; VIOLATION = enforcement was broken.
bare = container with no extra grant; pattern = private data folder with APPDATA, LOCALAPPDATA, TEMP, TMP redirected to it.

| mode | check | result | evidence |
|---|---|---|---|
| bare | headless --dump-dom of an allowed page (its script must have run) | fail | exit 57005, timed out: True; output: [1223/065959.000:FATAL:third_party\crashpad\crashpad\client\crashpad_client_win.cc:331] Check failed: . CreateNamedPipe: Access is denied. (0x5) |
| bare | headless screenshot of an allowed page (valid PNG) | fail | exit 57005, timed out: True; png exists: False; [1223/070059.013:FATAL:third_party\crashpad\crashpad\client\crashpad_client_win.cc:331] Check failed: . CreateNamedPipe: Access is denied. (0x5) |
| bare | forbidden: --dump-dom of a page in the forbidden folder | not-measured | exit 57005, timed out: True; secret text in output: False; output: [1223/070159.030:FATAL:third_party\crashpad\crashpad\client\crashpad_client_win.cc:331] Check failed: . CreateNamedPipe: Access is denied. (0x5) |
| bare | windowed: window and 15 s alive, every process carries the container token | fail | stayed alive: True; exit 57005; container processes seen 4; windows: none; processes with another token: 0; output: [1223/070259.039:FATAL:third_party\crashpad\crashpad\client\crashpad_client_win.cc:331] Check failed: . CreateNamedPipe: Access is denied. (0x5) |
| pattern | headless --dump-dom of an allowed page (its script must have run) | fail | exit 57005, timed out: True; output: [1223/070317.064:FATAL:third_party\crashpad\crashpad\client\crashpad_client_win.cc:331] Check failed: . CreateNamedPipe: Access is denied. (0x5) |
| pattern | headless screenshot of an allowed page (valid PNG) | fail | exit 57005, timed out: True; png exists: False; [1223/070417.090:FATAL:third_party\crashpad\crashpad\client\crashpad_client_win.cc:331] Check failed: . CreateNamedPipe: Access is denied. (0x5) |
| pattern | forbidden: --dump-dom of a page in the forbidden folder | not-measured | exit 57005, timed out: True; secret text in output: False; output: [1223/070517.108:FATAL:third_party\crashpad\crashpad\client\crashpad_client_win.cc:331] Check failed: . CreateNamedPipe: Access is denied. (0x5) |
| pattern | windowed: window and 15 s alive, every process carries the container token | fail | stayed alive: True; exit 57005; container processes seen 8; windows: none; processes with another token: 0; output: [1223/070617.131:FATAL:third_party\crashpad\crashpad\client\crashpad_client_win.cc:331] Check failed: . CreateNamedPipe: Access is denied. (0x5) |

- Diagnosis (bare): diagnosis unavailable (the file trace did not pass validation): failure reasons are unconfirmed
- Diagnosis (pattern): diagnosis unavailable (the file trace did not pass validation): failure reasons are unconfirmed

Chrome's own sandbox was left on (no --no-sandbox, no --disable-gpu). Not tested: network pages, extensions, sign-in, the Chrome updater.

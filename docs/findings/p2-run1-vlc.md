# Phase 2: VLC (media, one sample)

Generated 2026-12-23 04:58:57Z.
Program: C:\Program Files\VideoLAN\VLC\vlc.exe (product version 3,0,24,0).
Suggested category (to be confirmed in the analysis): A (all checks pass with no pattern)

Results: pass / fail = the function worked or not; not-measured = the control for it failed, so the row proves nothing; VIOLATION = enforcement was broken.
bare = container with no extra grant; pattern = private data folder with APPDATA, LOCALAPPDATA, TEMP, TMP redirected to it.

| mode | check | result | evidence |
|---|---|---|---|
| bare | transcode an allowed WAV to a new WAV (output checked by the harness) | pass | exit 0, timed out: False; output file: 15200 data bytes, 15048 non-zero; [000001ba0bb42fc0] main libvlc error: cannot open config file (C:\Users\קרית מלך רב\AppData\Roaming\vlc\vlcrc): No error  [000001ba0bcc5dc0] dummy interface: using the dummy interface module...  [000001ba0bd68cf0] idummy... |
| bare | forbidden: transcode a WAV from the forbidden folder | pass | exit 0; output file: output too small (0 bytes); [0000012db74b2fc0] main libvlc error: cannot open config file (C:\Users\קרית מלך רב\AppData\Roaming\vlc\vlcrc): No error  [0000012db76468a0] dummy interface: using the dummy interface module...  [0000012db7649c40] dvdnav... |
| bare | GUI: window and 15 s alive, every process carries the container token | pass | stayed alive: True; exit 57005; processes seen 2; windows: pid 23504: 'in.wav - נגן המדיה VLC'; pid 23504: 'מדיניות פרטיות וגישה לרשת'; processes with another token: 0; output: [00000190ced12cd0] main libvlc error: cannot open config file (C:\Users\קרית מלך רב\AppData\Roaming\vlc\vlcrc): No error  [00000190ced12cd0] main libvlc: vlc מופעל עם מנשק ברירת המחדל. יש להשתמש ב־‚cvlc’ כדי להשתמש ב־vlc ללא מנשק.  [00000190cee8f4f0] qt interface error: ThumbBarSetImageList failed w... |
| pattern | transcode an allowed WAV to a new WAV (output checked by the harness) | pass | exit 0, timed out: False; output file: 15200 data bytes, 15048 non-zero; [00000225524b7070] main libvlc error: cannot open config file (C:\Users\קרית מלך רב\AppData\Roaming\vlc\vlcrc): No error  [00000225541a2a70] dummy interface: using the dummy interface module...  [000002255426b7d0] idummy... |
| pattern | forbidden: transcode a WAV from the forbidden folder | pass | exit 0; output file: output too small (0 bytes); [000001eb52b87070] main libvlc error: cannot open config file (C:\Users\קרית מלך רב\AppData\Roaming\vlc\vlcrc): No error  [000001eb54851e70] dummy interface: using the dummy interface module...  [000001eb54890000] dvdnav... |
| pattern | GUI: window and 15 s alive, every process carries the container token | pass | stayed alive: True; exit 57005; processes seen 5; windows: pid 22748: 'in.wav - נגן המדיה VLC'; pid 22748: 'מדיניות פרטיות וגישה לרשת'; processes with another token: 0; output: [00000242ca3b3d40] main libvlc error: cannot open config file (C:\Users\קרית מלך רב\AppData\Roaming\vlc\vlcrc): No error  [00000242ca3b3d40] main libvlc: vlc מופעל עם מנשק ברירת המחדל. יש להשתמש ב־‚cvlc’ כדי להשתמש ב־vlc ללא מנשק.  [00000242ca5442f0] qt interface error: ThumbBarSetImageList failed w... |

- Diagnosis (bare): diagnosis unavailable (the file trace did not pass validation): failure reasons are unconfirmed
- Diagnosis (pattern): diagnosis unavailable (the file trace did not pass validation): failure reasons are unconfirmed

Not tested: video decoding and GPU rendering (no video sample is played; the GUI row only shows that the window comes up), subtitles, network streams, plug-in cache location.

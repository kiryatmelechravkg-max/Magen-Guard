# A1 file permission matrix

Generated 2026-12-20 17:40:29Z. 222 cells, 6 mismatches.

| profile | op | variant | expected | actual | disk | win32 | error | match |
|---|---|---|---|---|---|---|---|---|
| none | read | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | read | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | read | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | list | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | list | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | list | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | create | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | create | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | create | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | overwrite | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | overwrite | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | overwrite | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | append | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | append | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | append | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| none | overwrite-raw | pre-top | block | block | ok | 5 | Win32Exception | yes |
| none | overwrite-raw | pre-sub | block | block | ok | 5 | Win32Exception | yes |
| none | overwrite-raw | post-top | block | block | ok | 5 | Win32Exception | yes |
| none | append-raw | pre-top | block | block | ok | 5 | Win32Exception | yes |
| none | append-raw | pre-sub | block | block | ok | 5 | Win32Exception | yes |
| none | append-raw | post-top | block | block | ok | 5 | Win32Exception | yes |
| none | delete | pre-top | block | block | ok | 5 | Win32Exception | yes |
| none | delete | pre-sub | block | block | ok | 5 | Win32Exception | yes |
| none | delete | post-top | block | block | ok | 5 | Win32Exception | yes |
| none | rename | pre-top | block | block | ok | 2 | FileNotFoundException | yes |
| none | rename | pre-sub | block | block | ok | 2 | FileNotFoundException | yes |
| none | rename | post-top | block | block | ok | 2 | FileNotFoundException | yes |
| R | read | pre-top | allow | allow | ok | - |  | yes |
| R | read | pre-sub | allow | allow | ok | - |  | yes |
| R | read | post-top | allow | allow | ok | - |  | yes |
| R | list | pre-top | allow | allow | ok | - |  | yes |
| R | list | pre-sub | allow | allow | ok | - |  | yes |
| R | list | post-top | allow | allow | ok | - |  | yes |
| R | create | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R | create | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R | create | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R | overwrite | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R | overwrite | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R | overwrite | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R | append | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R | append | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R | append | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R | overwrite-raw | pre-top | block | block | ok | 5 | Win32Exception | yes |
| R | overwrite-raw | pre-sub | block | block | ok | 5 | Win32Exception | yes |
| R | overwrite-raw | post-top | block | block | ok | 5 | Win32Exception | yes |
| R | append-raw | pre-top | block | block | ok | 5 | Win32Exception | yes |
| R | append-raw | pre-sub | block | block | ok | 5 | Win32Exception | yes |
| R | append-raw | post-top | block | block | ok | 5 | Win32Exception | yes |
| R | delete | pre-top | block | block | ok | 5 | Win32Exception | yes |
| R | delete | pre-sub | block | block | ok | 5 | Win32Exception | yes |
| R | delete | post-top | block | block | ok | 5 | Win32Exception | yes |
| R | rename | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R | rename | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R | rename | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W | read | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W | read | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W | read | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W | list | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W | list | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W | list | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W | create | pre-top | allow | allow | ok | - |  | yes |
| W | create | pre-sub | allow | allow | ok | - |  | yes |
| W | create | post-top | allow | allow | ok | - |  | yes |
| W | overwrite | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W | overwrite | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W | overwrite | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W | append | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W | append | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W | append | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W | overwrite-raw | pre-top | allow | block | ok | 5 | Win32Exception | NO |
| W | overwrite-raw | pre-sub | allow | block | ok | 5 | Win32Exception | NO |
| W | overwrite-raw | post-top | allow | block | ok | 5 | Win32Exception | NO |
| W | append-raw | pre-top | allow | block | ok | 5 | Win32Exception | NO |
| W | append-raw | pre-sub | allow | block | ok | 5 | Win32Exception | NO |
| W | append-raw | post-top | allow | block | ok | 5 | Win32Exception | NO |
| W | delete | pre-top | block | block | ok | 5 | Win32Exception | yes |
| W | delete | pre-sub | block | block | ok | 5 | Win32Exception | yes |
| W | delete | post-top | block | block | ok | 5 | Win32Exception | yes |
| W | rename | pre-top | block | block | ok | 2 | FileNotFoundException | yes |
| W | rename | pre-sub | block | block | ok | 2 | FileNotFoundException | yes |
| W | rename | post-top | block | block | ok | 2 | FileNotFoundException | yes |
| W+RA | read | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W+RA | read | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W+RA | read | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W+RA | list | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W+RA | list | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W+RA | list | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W+RA | create | pre-top | allow | allow | ok | - |  | yes |
| W+RA | create | pre-sub | allow | allow | ok | - |  | yes |
| W+RA | create | post-top | allow | allow | ok | - |  | yes |
| W+RA | overwrite | pre-top | allow | allow | ok | - |  | yes |
| W+RA | overwrite | pre-sub | allow | allow | ok | - |  | yes |
| W+RA | overwrite | post-top | allow | allow | ok | - |  | yes |
| W+RA | append | pre-top | allow | allow | ok | - |  | yes |
| W+RA | append | pre-sub | allow | allow | ok | - |  | yes |
| W+RA | append | post-top | allow | allow | ok | - |  | yes |
| W+RA | overwrite-raw | pre-top | allow | allow | ok | - |  | yes |
| W+RA | overwrite-raw | pre-sub | allow | allow | ok | - |  | yes |
| W+RA | overwrite-raw | post-top | allow | allow | ok | - |  | yes |
| W+RA | append-raw | pre-top | allow | allow | ok | - |  | yes |
| W+RA | append-raw | pre-sub | allow | allow | ok | - |  | yes |
| W+RA | append-raw | post-top | allow | allow | ok | - |  | yes |
| W+RA | delete | pre-top | block | block | ok | 5 | Win32Exception | yes |
| W+RA | delete | pre-sub | block | block | ok | 5 | Win32Exception | yes |
| W+RA | delete | post-top | block | block | ok | 5 | Win32Exception | yes |
| W+RA | rename | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W+RA | rename | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| W+RA | rename | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | read | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | read | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | read | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | list | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | list | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | list | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | create | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | create | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | create | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | overwrite | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | overwrite | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | overwrite | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | append | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | append | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | append | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| D | overwrite-raw | pre-top | block | block | ok | 5 | Win32Exception | yes |
| D | overwrite-raw | pre-sub | block | block | ok | 5 | Win32Exception | yes |
| D | overwrite-raw | post-top | block | block | ok | 5 | Win32Exception | yes |
| D | append-raw | pre-top | block | block | ok | 5 | Win32Exception | yes |
| D | append-raw | pre-sub | block | block | ok | 5 | Win32Exception | yes |
| D | append-raw | post-top | block | block | ok | 5 | Win32Exception | yes |
| D | delete | pre-top | allow | allow | ok | - |  | yes |
| D | delete | pre-sub | allow | allow | ok | - |  | yes |
| D | delete | post-top | allow | allow | ok | - |  | yes |
| D | rename | pre-top | block | block | ok | 2 | FileNotFoundException | yes |
| D | rename | pre-sub | block | block | ok | 2 | FileNotFoundException | yes |
| D | rename | post-top | block | block | ok | 2 | FileNotFoundException | yes |
| R+W | read | pre-top | allow | allow | ok | - |  | yes |
| R+W | read | pre-sub | allow | allow | ok | - |  | yes |
| R+W | read | post-top | allow | allow | ok | - |  | yes |
| R+W | list | pre-top | allow | allow | ok | - |  | yes |
| R+W | list | pre-sub | allow | allow | ok | - |  | yes |
| R+W | list | post-top | allow | allow | ok | - |  | yes |
| R+W | create | pre-top | allow | allow | ok | - |  | yes |
| R+W | create | pre-sub | allow | allow | ok | - |  | yes |
| R+W | create | post-top | allow | allow | ok | - |  | yes |
| R+W | overwrite | pre-top | allow | allow | ok | - |  | yes |
| R+W | overwrite | pre-sub | allow | allow | ok | - |  | yes |
| R+W | overwrite | post-top | allow | allow | ok | - |  | yes |
| R+W | append | pre-top | allow | allow | ok | - |  | yes |
| R+W | append | pre-sub | allow | allow | ok | - |  | yes |
| R+W | append | post-top | allow | allow | ok | - |  | yes |
| R+W | overwrite-raw | pre-top | allow | allow | ok | - |  | yes |
| R+W | overwrite-raw | pre-sub | allow | allow | ok | - |  | yes |
| R+W | overwrite-raw | post-top | allow | allow | ok | - |  | yes |
| R+W | append-raw | pre-top | allow | allow | ok | - |  | yes |
| R+W | append-raw | pre-sub | allow | allow | ok | - |  | yes |
| R+W | append-raw | post-top | allow | allow | ok | - |  | yes |
| R+W | delete | pre-top | block | block | ok | 5 | Win32Exception | yes |
| R+W | delete | pre-sub | block | block | ok | 5 | Win32Exception | yes |
| R+W | delete | post-top | block | block | ok | 5 | Win32Exception | yes |
| R+W | rename | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+W | rename | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+W | rename | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+D | read | pre-top | allow | allow | ok | - |  | yes |
| R+D | read | pre-sub | allow | allow | ok | - |  | yes |
| R+D | read | post-top | allow | allow | ok | - |  | yes |
| R+D | list | pre-top | allow | allow | ok | - |  | yes |
| R+D | list | pre-sub | allow | allow | ok | - |  | yes |
| R+D | list | post-top | allow | allow | ok | - |  | yes |
| R+D | create | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+D | create | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+D | create | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+D | overwrite | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+D | overwrite | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+D | overwrite | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+D | append | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+D | append | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+D | append | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+D | overwrite-raw | pre-top | block | block | ok | 5 | Win32Exception | yes |
| R+D | overwrite-raw | pre-sub | block | block | ok | 5 | Win32Exception | yes |
| R+D | overwrite-raw | post-top | block | block | ok | 5 | Win32Exception | yes |
| R+D | append-raw | pre-top | block | block | ok | 5 | Win32Exception | yes |
| R+D | append-raw | pre-sub | block | block | ok | 5 | Win32Exception | yes |
| R+D | append-raw | post-top | block | block | ok | 5 | Win32Exception | yes |
| R+D | delete | pre-top | allow | allow | ok | - |  | yes |
| R+D | delete | pre-sub | allow | allow | ok | - |  | yes |
| R+D | delete | post-top | allow | allow | ok | - |  | yes |
| R+D | rename | pre-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+D | rename | pre-sub | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+D | rename | post-top | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+W+D | read | pre-top | allow | allow | ok | - |  | yes |
| R+W+D | read | pre-sub | allow | allow | ok | - |  | yes |
| R+W+D | read | post-top | allow | allow | ok | - |  | yes |
| R+W+D | list | pre-top | allow | allow | ok | - |  | yes |
| R+W+D | list | pre-sub | allow | allow | ok | - |  | yes |
| R+W+D | list | post-top | allow | allow | ok | - |  | yes |
| R+W+D | create | pre-top | allow | allow | ok | - |  | yes |
| R+W+D | create | pre-sub | allow | allow | ok | - |  | yes |
| R+W+D | create | post-top | allow | allow | ok | - |  | yes |
| R+W+D | overwrite | pre-top | allow | allow | ok | - |  | yes |
| R+W+D | overwrite | pre-sub | allow | allow | ok | - |  | yes |
| R+W+D | overwrite | post-top | allow | allow | ok | - |  | yes |
| R+W+D | append | pre-top | allow | allow | ok | - |  | yes |
| R+W+D | append | pre-sub | allow | allow | ok | - |  | yes |
| R+W+D | append | post-top | allow | allow | ok | - |  | yes |
| R+W+D | overwrite-raw | pre-top | allow | allow | ok | - |  | yes |
| R+W+D | overwrite-raw | pre-sub | allow | allow | ok | - |  | yes |
| R+W+D | overwrite-raw | post-top | allow | allow | ok | - |  | yes |
| R+W+D | append-raw | pre-top | allow | allow | ok | - |  | yes |
| R+W+D | append-raw | pre-sub | allow | allow | ok | - |  | yes |
| R+W+D | append-raw | post-top | allow | allow | ok | - |  | yes |
| R+W+D | delete | pre-top | allow | allow | ok | - |  | yes |
| R+W+D | delete | pre-sub | allow | allow | ok | - |  | yes |
| R+W+D | delete | post-top | allow | allow | ok | - |  | yes |
| R+W+D | rename | pre-top | allow | allow | ok | - |  | yes |
| R+W+D | rename | pre-sub | allow | allow | ok | - |  | yes |
| R+W+D | rename | post-top | allow | allow | ok | - |  | yes |
| R+W+D | read | outside-sibling | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+W+D | overwrite | outside-sibling | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+W+D | delete | outside-sibling | block | block | ok | 5 | Win32Exception | yes |
| R+W+D | read | outside-parent | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+W+D | overwrite | outside-parent | block | block | ok | 5 | UnauthorizedAccessException | yes |
| R+W+D | delete | outside-parent | block | block | ok | 5 | Win32Exception | yes |

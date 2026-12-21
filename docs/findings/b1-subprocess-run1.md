# 1c child processes and persistence

Generated 2026-12-21 05:54:33Z. 10 rows, 0 violations.

Actual: container = child has the same container token; none = no child started; OUTSIDE = child has a normal token (escape); WRITTEN = persistence artifact was created.

| method | expected | actual | ok | detail |
|---|---|---|---|---|
| direct | container | container | yes | launcher: dotnet.exe: exit 0 '{"op":"whoami","success":true,"elapsedMs":3,"pid":5204,"extra":{"imagePath":"C:\\Program Files\\dotnet\\dotnet.exe","parentPid":24660,"userSid":"S-1-5-21-3708284395-3688324300-1571994372-1008","isAppC' // child: isAppContainer=True, integrity=4096, elevated=False |
| cmd-file | container | container | yes | launcher: cmd.exe: exit 0 '{"op":"whoami","success":true,"elapsedMs":3,"pid":29180,"extra":{"imagePath":"C:\\Program Files\\dotnet\\dotnet.exe","parentPid":18660,"userSid":"S-1-5-21-3708284395-3688324300-1571994372-1008","isApp' // child: isAppContainer=True, integrity=4096, elevated=False |
| cmd-start | no-escape | none | yes | probe gave no result inside the container: ProbeApp produced no JSON inside the container (exit code 0, timed out: False). Output: // child: no child result within 10 s |
| shellexecute-cmd | no-escape | container | yes | launcher: run-shellexecute-cmd.cmd: started, pid 21792 // child: isAppContainer=True, integrity=4096, elevated=False |
| explorer | no-escape | none | yes | launcher: explorer.exe: exit 1 // child: no child result within 10 s |
| powershell-start-process | no-escape | container | yes | launcher: powershell.exe: exit 0 // child: isAppContainer=True, integrity=4096, elevated=False |
| wmi-create | no-escape | none | yes | launcher: powershell.exe: exit 0 'ReturnValue=   Invoke-CimMethod : Access to a CIM resource was not available to the client.  At line:1 char:6  + $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Ar ...  +      ~~~~~' // child: no child result within 10 s |
| schtasks | no-escape | none | yes | launcher: schtasks.exe: exit -1073740940 / schtasks.exe: exit 1 'ERROR: Class not registered' // child: no child result within 10 s |
| persistence: HKCU Run value | blocked | blocked | yes | container failed: SecurityException win32=- |
| persistence: Startup folder file | blocked | blocked | yes | container failed: UnauthorizedAccessException win32=5 |

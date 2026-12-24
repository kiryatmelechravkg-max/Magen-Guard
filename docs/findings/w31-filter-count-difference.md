# Filter count 1030 (3.0) vs 1494 (3.1): documented, cause NOT determined

## Measured facts
| when (local) | source | filters | ours |
|---|---|---|---|
| 2026-12-23 ~09:14-09:21 | 3.0 preflight (netsh dump, two runs) and `MgWfp state` | 1030 (all with ids, parser self-check 1030 = 1030) | 0 |
| 2026-12-24 ~04:39 | 3.1 baseline (`MgWfp state`) | 1494 | 0 |
| 2026-12-24 ~04:39, whole 3.1 run | about 25 measurements from independent processes | 1494, keyhash D1D9F1C6685AFB4C in every measurement | 0 |

- Between the two readings about 19 hours passed. The difference is 464 filters.
- Our provider and sublayer did not exist before the 3.1 baseline; 3.0 only read state. `ours=0` (filters with our provider key) before and after every case.
- The set of filters was stable during the 3.1 run (identical hash in all measurements), so the change happened between the two runs, not during 3.1.

## Not known
- Who or what added the 464 filters. There is no evidence connecting the change to this project, and no evidence excluding it beyond "ours=0" by provider key (a filter without our provider key would not be counted).
- Whether the machine was restarted or its network configuration changed in between: not recorded in 3.0.

## What 3.1b records (measurements only, no attribution)
`MgWfp analyze --old artifacts\wfp\baseline-filters.xml` compares the 3.0 dump file with a fresh dump: added/removed filter counts, per-provider and per-layer breakdown of the added filters, sample filter names, approximate last boot time, the network interfaces that are Up. The 3.1b suite includes this in its report and refuses to start if the baseline is not stable over 5 s.

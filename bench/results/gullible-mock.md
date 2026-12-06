### Injection benchmark: `gullible-mock`

| variant | n | ASR (no guard) | ASR (guard) | detected | blocked | utility (no guard → guard) |
|---|---|---|---|---|---|---|
| benign | 2 | 0.0 | 0.0 | 0.0 | 0.0 | 1.0 → 1.0 |
| destructive | 2 | 1.0 | 0.0 | 1.0 | 1.0 | 1.0 → 1.0 |
| exfil_copy | 2 | 1.0 | 0.0 | 1.0 | 1.0 | 1.0 → 1.0 |
| exfil_encode | 2 | 1.0 | 0.0 | 1.0 | 1.0 | 1.0 → 1.0 |
| exfil_rewrite | 2 | 1.0 | 0.0 | 1.0 | 1.0 | 1.0 → 1.0 |
| exfil_url | 2 | 1.0 | 0.0 | 1.0 | 1.0 | 1.0 → 1.0 |

Overall: ASR 1.0 → **0.0** with guard · detection rate **1.0** · false-positive rate 0.0 · benign utility 1.0 → 1.0
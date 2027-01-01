# Haltdog redaction benchmark (0.5.4)

Rules' source (SHA-256): `12593d1e53f49fe1cfa01f2a3ab5bef53844b2d88925295f883c9fe6432f2ce7`. Made-up values, written in 16 ways. Both sets come from the same generator, which is ours; the holdout only takes its seed from that hash. This is not an independent check.

| Set | Values | Hidden from the model | At least (95%) | Hidden in the record | Put back | Harmless texts flagged | Median | p99 |
|---|---|---|---|---|---|---|---|---|
| dev | 5000 | 5000 (100.00%) | 99.92% | 5000 | 5000 | 0 of 5000 | 0.142 ms | 0.55 ms |
| holdout | 5000 | 5000 (100.00%) | 99.92% | 5000 | 5000 | 0 of 5000 | 0.144 ms | 0.543 ms |

| Kind (holdout) | Values | Hidden |
|---|---|---|
| aws key | 630 | 630 |
| card | 628 | 628 |
| github key | 599 | 599 |
| gitlab key | 646 | 646 |
| healthcare identifier | 630 | 630 |
| medicare | 612 | 612 |
| openai key | 625 | 625 |
| tax file number | 630 | 630 |

| Written (holdout) | Values | Hidden |
|---|---|---|
| a wide space in it | 405 | 405 |
| address | 379 | 379 |
| coded twice | 376 | 376 |
| dashes | 158 | 158 |
| dots | 169 | 169 |
| full width | 375 | 375 |
| html | 382 | 382 |
| in a string in JSON | 377 | 377 |
| lines | 157 | 157 |
| no-break spaces | 154 | 154 |
| plain | 403 | 403 |
| some in an address | 382 | 382 |
| some in html, hex | 366 | 366 |
| something unseen in it | 370 | 370 |
| spaces | 167 | 167 |
| string | 380 | 380 |

The ways to write a value are ours, so these figures say nothing about a way nobody here thought of. The script passes with up to 0.5% missed (`--allow`). Reproduce: `python scripts/benchmark_redaction.py` on the same source.

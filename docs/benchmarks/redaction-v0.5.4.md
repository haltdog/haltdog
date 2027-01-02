# Haltdog redaction benchmark (0.5.4)

Rules' source (SHA-256): `ba45e3a463ca7434f8fc779cedc07e0b1f20ccd3ee1e447859052b793ab8cc43`. Made-up values, written in 16 ways. Both sets come from the same generator, which is ours; the holdout only takes its seed from that hash. This is not an independent check.

| Set | Values | Hidden from the model | At least (95%) | Hidden in the record | Put back | Harmless texts flagged | Median | p99 |
|---|---|---|---|---|---|---|---|---|
| dev | 5000 | 5000 (100.00%) | 99.92% | 5000 | 5000 | 0 of 5000 | 0.138 ms | 0.505 ms |
| holdout | 5000 | 5000 (100.00%) | 99.92% | 5000 | 5000 | 0 of 5000 | 0.137 ms | 0.502 ms |

| Kind (holdout) | Values | Hidden |
|---|---|---|
| aws key | 611 | 611 |
| card | 579 | 579 |
| github key | 590 | 590 |
| gitlab key | 652 | 652 |
| healthcare identifier | 681 | 681 |
| medicare | 604 | 604 |
| openai key | 647 | 647 |
| tax file number | 636 | 636 |

| Written (holdout) | Values | Hidden |
|---|---|---|
| a wide space in it | 345 | 345 |
| address | 388 | 388 |
| coded twice | 403 | 403 |
| dashes | 160 | 160 |
| dots | 157 | 157 |
| full width | 379 | 379 |
| html | 380 | 380 |
| in a string in JSON | 373 | 373 |
| lines | 152 | 152 |
| no-break spaces | 170 | 170 |
| plain | 381 | 381 |
| some in an address | 412 | 412 |
| some in html, hex | 386 | 386 |
| something unseen in it | 393 | 393 |
| spaces | 165 | 165 |
| string | 356 | 356 |

The ways to write a value are ours, so these figures say nothing about a way nobody here thought of. The script passes with up to 0.5% missed (`--allow`). Reproduce: `python scripts/benchmark_redaction.py` on the same source.

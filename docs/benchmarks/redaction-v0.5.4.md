# Haltdog redaction benchmark (0.5.4)

Rules' source (SHA-256): `50e8b2532e7366782334589b971b0ba5ee7978c4fe84935b6fc32f6f6ea5c0af`. Made-up values, written in 16 ways. Both sets come from the same generator, which is ours; the holdout only takes its seed from that hash. This is not an independent check.

| Set | Values | Hidden from the model | At least (95%) | Hidden in the record | Put back | Harmless texts flagged | Median | p99 |
|---|---|---|---|---|---|---|---|---|
| dev | 5000 | 5000 (100.00%) | 99.92% | 5000 | 5000 | 0 of 5000 | 0.123 ms | 0.442 ms |
| holdout | 5000 | 5000 (100.00%) | 99.92% | 5000 | 5000 | 0 of 5000 | 0.121 ms | 0.422 ms |

| Kind (holdout) | Values | Hidden |
|---|---|---|
| aws key | 628 | 628 |
| card | 624 | 624 |
| github key | 635 | 635 |
| gitlab key | 633 | 633 |
| healthcare identifier | 599 | 599 |
| medicare | 639 | 639 |
| openai key | 604 | 604 |
| tax file number | 638 | 638 |

| Written (holdout) | Values | Hidden |
|---|---|---|
| a wide space in it | 407 | 407 |
| address | 404 | 404 |
| coded twice | 378 | 378 |
| dashes | 159 | 159 |
| dots | 170 | 170 |
| full width | 381 | 381 |
| html | 395 | 395 |
| in a string in JSON | 378 | 378 |
| lines | 135 | 135 |
| no-break spaces | 147 | 147 |
| plain | 374 | 374 |
| some in an address | 378 | 378 |
| some in html, hex | 372 | 372 |
| something unseen in it | 380 | 380 |
| spaces | 147 | 147 |
| string | 395 | 395 |

The ways to write a value are ours, so these figures say nothing about a way nobody here thought of. The script passes with up to 0.5% missed (`--allow`). Reproduce: `python scripts/benchmark_redaction.py` on the same source.

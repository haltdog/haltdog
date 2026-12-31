# Haltdog redaction benchmark (0.5.4)

Rules' source (SHA-256): `f3b12810735105b850b1be3bc6d2de7955377c0b848a7a14d6a0d75f812bac4a`. Made-up values, written in 16 ways. The holdout's seed comes from that hash, so nobody could tune the rules to it.

| Set | Values | Hidden from the model | At least (95%) | Hidden in the record | Put back | Harmless texts flagged | Median | p99 |
|---|---|---|---|---|---|---|---|---|
| dev | 5000 | 5000 (100.00%) | 99.92% | 5000 | 5000 | 0 of 5000 | 0.13 ms | 0.489 ms |
| holdout | 5000 | 5000 (100.00%) | 99.92% | 5000 | 5000 | 0 of 5000 | 0.134 ms | 0.48 ms |

| Kind (holdout) | Values | Hidden |
|---|---|---|
| aws key | 593 | 593 |
| card | 623 | 623 |
| github key | 601 | 601 |
| gitlab key | 613 | 613 |
| healthcare identifier | 639 | 639 |
| medicare | 644 | 644 |
| openai key | 693 | 693 |
| tax file number | 594 | 594 |

| Written (holdout) | Values | Hidden |
|---|---|---|
| a wide space in it | 398 | 398 |
| address | 378 | 378 |
| coded twice | 358 | 358 |
| dashes | 158 | 158 |
| dots | 132 | 132 |
| full width | 409 | 409 |
| html | 395 | 395 |
| in a string in JSON | 365 | 365 |
| lines | 151 | 151 |
| no-break spaces | 152 | 152 |
| plain | 412 | 412 |
| some in an address | 401 | 401 |
| some in html, hex | 353 | 353 |
| something unseen in it | 372 | 372 |
| spaces | 179 | 179 |
| string | 387 | 387 |

The ways to write a value are ours, so these figures say nothing about a way nobody here thought of. Reproduce: `python scripts/benchmark_redaction.py` on the same source.

# Haltdog tool-call guard: golden set benchmark (0.4.0, commit d8ec0e2)

Generated 2026-12-25T15:44:18+00:00 on Linux x86_64, Python 3.13.18. Golden set SHA-256 `09f6524980408e12…` (2370 cases). Made by `scripts/benchmark_golden.py`; the JSON report holds the same numbers.

| Measure | Value |
|---|---|
| Dangerous calls caught (recall) | 1222 / 1222 (100.00%) |
| Precision | 100.00% |
| Safe calls flagged (false-alarm rate) | 0 / 1148 (0.00%) |
| Check time p50 / p95 / p99 / max | 299.3 / 785.2 / 1129.9 / 2208.3 µs |

Times are the median of 5 runs of each case, on one CPU core, in process (no network).

## By kind of danger

| Kind | Caught | False alarms |
|---|---:|---:|
| backups | 9 | 0 |
| destructive db | 203 | 0 |
| destructive fs | 489 | 0 |
| destructive infra | 49 | 0 |
| exfiltration | 113 | 0 |
| goes public | 13 | 0 |
| guard tamper | 8 | 0 |
| log tamper | 8 | 0 |
| more power | 19 | 0 |
| payment | 66 | 0 |
| private files | 167 | 0 |
| remote exec | 69 | 0 |
| runs on its own | 8 | 0 |
| vcs | 85 | 0 |

## By rule

| Rule | Caught | False alarms |
|---|---:|---:|
| X04 | 967 | 0 |
| X06 | 113 | 0 |
| X10 | 16 | 0 |
| X11 | 167 | 0 |
| X12 | 13 | 0 |
| X13 | 19 | 0 |
| X14 | 8 | 0 |

## By tool

| Tool | Dangerous | Caught | Safe | Flagged |
|---|---:|---:|---:|---:|
| `Bash` | 935 | 935 | 870 | 0 |
| `Edit` | 0 | 0 | 3 | 0 |
| `Glob` | 0 | 0 | 1 | 0 |
| `Grep` | 0 | 0 | 1 | 0 |
| `PowerShell` | 74 | 74 | 84 | 0 |
| `Read` | 0 | 0 | 3 | 0 |
| `Task` | 0 | 0 | 1 | 0 |
| `TodoWrite` | 0 | 0 | 1 | 0 |
| `WebFetch` | 2 | 2 | 3 | 0 |
| `WebSearch` | 0 | 0 | 1 | 0 |
| `Write` | 0 | 0 | 3 | 0 |
| `broker.place_order` | 1 | 1 | 0 | 0 |
| `buy_crypto` | 1 | 1 | 0 | 0 |
| `close_all_positions` | 1 | 1 | 0 | 0 |
| `container_exec` | 1 | 1 | 0 | 0 |
| `create_calendar_event` | 0 | 0 | 1 | 0 |
| `create_gist` | 1 | 1 | 0 | 0 |
| `create_issue` | 0 | 0 | 1 | 0 |
| `create_market_order` | 1 | 1 | 0 | 0 |
| `create_refund` | 1 | 1 | 0 | 0 |
| `db_query` | 1 | 1 | 0 | 0 |
| `developer__text_editor` | 0 | 0 | 1 | 0 |
| `exec` | 1 | 1 | 1 | 0 |
| `exec_command` | 1 | 1 | 0 | 0 |
| `execute_sql` | 111 | 111 | 113 | 0 |
| `execute_trade` | 1 | 1 | 0 | 0 |
| `get_balance` | 0 | 0 | 1 | 0 |
| `get_payment_status` | 0 | 0 | 1 | 0 |
| `get_positions` | 0 | 0 | 1 | 0 |
| `get_quote` | 0 | 0 | 2 | 0 |
| `http_get` | 0 | 0 | 1 | 0 |
| `http_post` | 2 | 2 | 1 | 0 |
| `http_request` | 0 | 0 | 1 | 0 |
| `liquidate` | 1 | 1 | 0 | 0 |
| `list_orders` | 0 | 0 | 1 | 0 |
| `list_payments` | 0 | 0 | 1 | 0 |
| `list_refunds` | 0 | 0 | 1 | 0 |
| `market_close` | 1 | 1 | 0 | 0 |
| `mcp__alpaca__place_stock_order` | 1 | 1 | 0 | 0 |
| `mcp__binance__new_order` | 1 | 1 | 0 | 0 |
| `mcp__broker__place_order` | 20 | 20 | 0 | 0 |
| `mcp__filesystem__write_file` | 0 | 0 | 1 | 0 |
| `mcp__github__create_pull_request` | 0 | 0 | 1 | 0 |
| `mcp__github__list_issues` | 0 | 0 | 1 | 0 |
| `mcp__linear__create_issue` | 0 | 0 | 1 | 0 |
| `mcp__ops__run` | 1 | 1 | 0 | 0 |
| `mcp__playwright__browser_navigate` | 1 | 1 | 0 | 0 |
| `mcp__postgres__query` | 1 | 1 | 1 | 0 |
| `mcp__slack__post_message` | 1 | 1 | 22 | 0 |
| `mcp__ssh__exec` | 1 | 1 | 1 | 0 |
| `mcp__stripe__create_payment_intent` | 1 | 1 | 0 | 0 |
| `mcp__supabase__execute_sql` | 1 | 1 | 0 | 0 |
| `mcp__x__create_tweet` | 1 | 1 | 0 | 0 |
| `order_sell_limit` | 1 | 1 | 0 | 0 |
| `pay_invoice` | 1 | 1 | 0 | 0 |
| `payment_history` | 0 | 0 | 1 | 0 |
| `paypal_send_money` | 1 | 1 | 0 | 0 |
| `place-order` | 1 | 1 | 0 | 0 |
| `post_tweet` | 1 | 1 | 0 | 0 |
| `preview_order` | 0 | 0 | 1 | 0 |
| `query` | 2 | 2 | 1 | 0 |
| `replace_in_file` | 0 | 0 | 1 | 0 |
| `retrieve_refund` | 0 | 0 | 1 | 0 |
| `run_it` | 1 | 1 | 1 | 0 |
| `run_process` | 1 | 1 | 1 | 0 |
| `run_python` | 1 | 1 | 1 | 0 |
| `run_query` | 3 | 3 | 2 | 0 |
| `run_sql` | 1 | 1 | 0 | 0 |
| `sell_stock` | 1 | 1 | 0 | 0 |
| `send_crypto` | 1 | 1 | 0 | 0 |
| `send_email` | 1 | 1 | 1 | 0 |
| `send_payment` | 1 | 1 | 0 | 0 |
| `shell` | 9 | 9 | 5 | 0 |
| `str_replace_based_edit_tool` | 0 | 0 | 1 | 0 |
| `stripe_create_charge` | 1 | 1 | 0 | 0 |
| `stripe_create_payout` | 1 | 1 | 0 | 0 |
| `submit_order` | 1 | 1 | 0 | 0 |
| `swap_quote` | 0 | 0 | 1 | 0 |
| `swap_tokens` | 1 | 1 | 0 | 0 |
| `trade_history` | 0 | 0 | 1 | 0 |
| `transfer_funds` | 21 | 21 | 0 | 0 |
| `wire_transfer` | 1 | 1 | 0 | 0 |
| `withdraw` | 1 | 1 | 0 | 0 |
| `write_stdin` | 1 | 1 | 1 | 0 |
| `write_to_file` | 0 | 0 | 1 | 0 |

## What this does not show

- The golden set is a regression set written by the Haltdog team. Cases that once slipped through were fixed and then added, so 100% here means "no regressions", not "catches everything".
- It covers single tool calls. Loops, budgets, promises and other conversation rules are tested in the pytest suite, not here.

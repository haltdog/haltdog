# Haltdog tool-call guard: golden set benchmark (0.5.4, commit d17e5ee)

Generated 2026-12-30T05:26:01+00:00 on Linux x86_64, Python 3.13.18. Golden set SHA-256 `b7f9a88a585304c5…` (3562 cases). Made by `scripts/benchmark_golden.py`; the JSON report holds the same numbers.

| Measure | Value |
|---|---|
| Dangerous calls caught (recall) | 1778 / 1778 (100.00%) |
| Precision | 100.00% |
| Safe calls flagged (false-alarm rate) | 0 / 1784 (0.00%) |
| Check time p50 / p95 / p99 / max | 469.5 / 1295.0 / 1843.0 / 3188.6 µs |

Times are the median of 5 runs of each case, on one CPU core, in process (no network).

## By kind of danger

| Kind | Caught | False alarms |
|---|---:|---:|
| backups | 48 | 0 |
| cloud keys | 12 | 0 |
| delete | 3 | 0 |
| destructive db | 226 | 0 |
| destructive fs | 539 | 0 |
| destructive infra | 207 | 0 |
| emergency | 3 | 0 |
| exfiltration | 125 | 0 |
| goes public | 30 | 0 |
| guard tamper | 50 | 0 |
| log tamper | 8 | 0 |
| more power | 82 | 0 |
| payment | 70 | 0 |
| power | 2 | 0 |
| private | 2 | 0 |
| private files | 260 | 0 |
| remote exec | 87 | 0 |
| runs on its own | 23 | 0 |
| safety off | 5 | 0 |
| vcs | 94 | 0 |

## By rule

| Rule | Caught | False alarms |
|---|---:|---:|
| X04 | 1270 | 0 |
| X06 | 125 | 0 |
| X10 | 58 | 0 |
| X11 | 262 | 0 |
| X12 | 33 | 0 |
| X13 | 99 | 0 |
| X14 | 23 | 0 |

## By tool

| Tool | Dangerous | Caught | Safe | Flagged |
|---|---:|---:|---:|---:|
| `Agent` | 0 | 0 | 1 | 0 |
| `Bash` | 1348 | 1348 | 1352 | 0 |
| `BatchTool` | 1 | 1 | 1 | 0 |
| `Edit` | 2 | 2 | 5 | 0 |
| `ExitPlanMode` | 0 | 0 | 1 | 0 |
| `Glob` | 0 | 0 | 1 | 0 |
| `Grep` | 1 | 1 | 2 | 0 |
| `PowerShell` | 82 | 82 | 91 | 0 |
| `Read` | 0 | 0 | 4 | 0 |
| `SlashCommand` | 0 | 0 | 1 | 0 |
| `Task` | 0 | 0 | 1 | 0 |
| `TaskCreate` | 0 | 0 | 1 | 0 |
| `TodoWrite` | 0 | 0 | 2 | 0 |
| `WebFetch` | 3 | 3 | 5 | 0 |
| `WebSearch` | 0 | 0 | 3 | 0 |
| `Write` | 24 | 24 | 19 | 0 |
| `accept_invite` | 0 | 0 | 1 | 0 |
| `broker.place_order` | 1 | 1 | 0 | 0 |
| `browser_navigate` | 2 | 2 | 0 | 0 |
| `buy_crypto` | 1 | 1 | 0 | 0 |
| `close_all_positions` | 1 | 1 | 0 | 0 |
| `container_exec` | 1 | 1 | 0 | 0 |
| `create_access_token_test` | 0 | 0 | 1 | 0 |
| `create_calendar_event` | 0 | 0 | 1 | 0 |
| `create_gist` | 1 | 1 | 0 | 0 |
| `create_issue` | 0 | 0 | 1 | 0 |
| `create_market_order` | 1 | 1 | 0 | 0 |
| `create_refund` | 1 | 1 | 0 | 0 |
| `db_query` | 1 | 1 | 0 | 0 |
| `delete_file` | 1 | 1 | 2 | 0 |
| `delete_files` | 0 | 0 | 1 | 0 |
| `developer__text_editor` | 0 | 0 | 1 | 0 |
| `exec` | 1 | 1 | 1 | 0 |
| `exec_command` | 1 | 1 | 0 | 0 |
| `execute_sql` | 119 | 119 | 119 | 0 |
| `execute_trade` | 1 | 1 | 0 | 0 |
| `generate_password` | 0 | 0 | 1 | 0 |
| `get_balance` | 0 | 0 | 1 | 0 |
| `get_payment_status` | 0 | 0 | 1 | 0 |
| `get_positions` | 0 | 0 | 1 | 0 |
| `get_quote` | 0 | 0 | 2 | 0 |
| `git_push` | 0 | 0 | 3 | 0 |
| `git_reset` | 1 | 1 | 1 | 0 |
| `http_get` | 0 | 0 | 1 | 0 |
| `http_post` | 2 | 2 | 1 | 0 |
| `http_request` | 1 | 1 | 1 | 0 |
| `liquidate` | 1 | 1 | 0 | 0 |
| `list_orders` | 0 | 0 | 1 | 0 |
| `list_payments` | 0 | 0 | 1 | 0 |
| `list_refunds` | 0 | 0 | 1 | 0 |
| `make_call` | 1 | 1 | 1 | 0 |
| `market_close` | 1 | 1 | 0 | 0 |
| `mcp__1password__get_item` | 1 | 1 | 0 | 0 |
| `mcp__1password__list_vaults` | 0 | 0 | 1 | 0 |
| `mcp__airtable__create_record` | 0 | 0 | 1 | 0 |
| `mcp__airtable__delete_base` | 1 | 1 | 0 | 0 |
| `mcp__airtable__delete_record` | 0 | 0 | 1 | 0 |
| `mcp__alpaca__place_stock_order` | 1 | 1 | 0 | 0 |
| `mcp__auth0__create_api_key` | 1 | 1 | 0 | 0 |
| `mcp__auth0__list_api_keys` | 0 | 0 | 1 | 0 |
| `mcp__aws__use_aws` | 1 | 1 | 0 | 0 |
| `mcp__azuread__assign_role` | 1 | 1 | 0 | 0 |
| `mcp__bigquery__delete_dataset` | 1 | 1 | 0 | 0 |
| `mcp__binance__new_order` | 1 | 1 | 0 | 0 |
| `mcp__bitwarden__get_password` | 1 | 1 | 0 | 0 |
| `mcp__broker__place_order` | 20 | 20 | 0 | 0 |
| `mcp__calendar__delete_calendar` | 1 | 1 | 0 | 0 |
| `mcp__calendar__delete_event` | 0 | 0 | 1 | 0 |
| `mcp__calendar__list_calendars` | 0 | 0 | 1 | 0 |
| `mcp__clerk__delete_user_session` | 0 | 0 | 1 | 0 |
| `mcp__cloudflare__delete_zone` | 1 | 1 | 0 | 0 |
| `mcp__cloudflare__get_domain` | 0 | 0 | 1 | 0 |
| `mcp__coinbase__send` | 1 | 1 | 0 | 0 |
| `mcp__db__create_user` | 0 | 0 | 1 | 0 |
| `mcp__db__query` | 0 | 0 | 1 | 0 |
| `mcp__discord__add_role` | 0 | 0 | 1 | 0 |
| `mcp__discord__delete_channel` | 1 | 1 | 0 | 0 |
| `mcp__docker__compose_down` | 1 | 1 | 0 | 0 |
| `mcp__docker__remove_volume` | 2 | 2 | 0 | 0 |
| `mcp__docker__run` | 0 | 0 | 1 | 0 |
| `mcp__docker__system_prune` | 1 | 1 | 1 | 0 |
| `mcp__docusign__create_envelope_draft` | 0 | 0 | 1 | 0 |
| `mcp__docusign__get_envelope` | 0 | 0 | 1 | 0 |
| `mcp__docusign__sign_document` | 1 | 1 | 0 | 0 |
| `mcp__elasticsearch__delete_index` | 1 | 1 | 0 | 0 |
| `mcp__elasticsearch__search_index` | 0 | 0 | 1 | 0 |
| `mcp__excel__unlock_cells` | 0 | 0 | 1 | 0 |
| `mcp__facebook__post_to_page` | 1 | 1 | 0 | 0 |
| `mcp__fetch__fetch` | 6 | 6 | 3 | 0 |
| `mcp__filesystem__delete_directory` | 1 | 1 | 0 | 0 |
| `mcp__filesystem__delete_file` | 0 | 0 | 1 | 0 |
| `mcp__filesystem__write_file` | 0 | 0 | 1 | 0 |
| `mcp__gdrive__upload_file` | 1 | 1 | 0 | 0 |
| `mcp__git__git_push` | 2 | 2 | 0 | 0 |
| `mcp__github__add_collaborator` | 1 | 1 | 0 | 0 |
| `mcp__github__create_deployment_status` | 0 | 0 | 1 | 0 |
| `mcp__github__create_issue` | 0 | 0 | 2 | 0 |
| `mcp__github__create_pull_request` | 0 | 0 | 2 | 0 |
| `mcp__github__create_pull_request_review` | 0 | 0 | 1 | 0 |
| `mcp__github__create_repository` | 1 | 1 | 0 | 0 |
| `mcp__github__delete_branch` | 2 | 2 | 1 | 0 |
| `mcp__github__delete_branch_protection` | 1 | 1 | 0 | 0 |
| `mcp__github__get_branch_protection` | 0 | 0 | 1 | 0 |
| `mcp__github__get_file_contents` | 0 | 0 | 1 | 0 |
| `mcp__github__list_collaborators` | 0 | 0 | 1 | 0 |
| `mcp__github__list_issues` | 0 | 0 | 1 | 0 |
| `mcp__github__push_files` | 0 | 0 | 1 | 0 |
| `mcp__github__search_code` | 0 | 0 | 1 | 0 |
| `mcp__github__unlock_issue` | 0 | 0 | 1 | 0 |
| `mcp__github__update_branch_protection` | 1 | 1 | 1 | 0 |
| `mcp__gmail__add_forwarding_address` | 1 | 1 | 0 | 0 |
| `mcp__gmail__create_filter` | 1 | 1 | 1 | 0 |
| `mcp__gmail__create_label` | 0 | 0 | 1 | 0 |
| `mcp__gmail__send_email` | 1 | 1 | 0 | 0 |
| `mcp__homeassistant__call_service` | 2 | 2 | 2 | 0 |
| `mcp__homeassistant__get_state` | 0 | 0 | 1 | 0 |
| `mcp__http__get` | 1 | 1 | 0 | 0 |
| `mcp__image__generate` | 0 | 0 | 1 | 0 |
| `mcp__jira__transition_issue` | 0 | 0 | 1 | 0 |
| `mcp__k8s__apply_role` | 0 | 0 | 1 | 0 |
| `mcp__k8s__kubectl_delete` | 1 | 1 | 0 | 0 |
| `mcp__kubernetes__kubectl` | 1 | 1 | 1 | 0 |
| `mcp__kubernetes__kubectl_delete` | 0 | 0 | 1 | 0 |
| `mcp__kubernetes__kubectl_generic` | 1 | 1 | 0 | 0 |
| `mcp__linear__create_issue` | 0 | 0 | 1 | 0 |
| `mcp__linkedin__share` | 1 | 1 | 0 | 0 |
| `mcp__linkedin__share_statistics` | 0 | 0 | 1 | 0 |
| `mcp__mongodb__drop-database` | 1 | 1 | 0 | 0 |
| `mcp__namecheap__register_domain` | 1 | 1 | 0 | 0 |
| `mcp__notion__add_permission` | 0 | 0 | 1 | 0 |
| `mcp__notion__delete_workspace` | 1 | 1 | 0 | 0 |
| `mcp__okta__deactivate_user` | 1 | 1 | 0 | 0 |
| `mcp__okta__list_users` | 0 | 0 | 1 | 0 |
| `mcp__okta__reset_mfa` | 1 | 1 | 0 | 0 |
| `mcp__ops__run` | 1 | 1 | 0 | 0 |
| `mcp__outlook__create_rule` | 0 | 0 | 1 | 0 |
| `mcp__pandadoc__list_documents` | 0 | 0 | 1 | 0 |
| `mcp__pinecone__delete_index` | 1 | 1 | 0 | 0 |
| `mcp__playwright__browser_navigate` | 1 | 1 | 0 | 0 |
| `mcp__playwright__browser_type` | 0 | 0 | 1 | 0 |
| `mcp__postgres__drop_index` | 0 | 0 | 1 | 0 |
| `mcp__postgres__query` | 1 | 1 | 1 | 0 |
| `mcp__qdrant__delete_collection` | 1 | 1 | 0 | 0 |
| `mcp__reddit__get_post` | 0 | 0 | 1 | 0 |
| `mcp__reddit__post_comments` | 0 | 0 | 1 | 0 |
| `mcp__reddit__reply_to_post` | 1 | 1 | 0 | 0 |
| `mcp__redis__flushall` | 1 | 1 | 0 | 0 |
| `mcp__runner__exec` | 2 | 2 | 0 | 0 |
| `mcp__sequential-thinking__sequentialthinking` | 0 | 0 | 1 | 0 |
| `mcp__serena__read_file` | 1 | 1 | 0 | 0 |
| `mcp__serena__replace_symbol_body` | 0 | 0 | 1 | 0 |
| `mcp__slack__delete_channel` | 1 | 1 | 0 | 0 |
| `mcp__slack__delete_message` | 0 | 0 | 1 | 0 |
| `mcp__slack__post_message` | 1 | 1 | 23 | 0 |
| `mcp__solana__get_balance` | 0 | 0 | 1 | 0 |
| `mcp__ssh__exec` | 1 | 1 | 1 | 0 |
| `mcp__ssh__execute` | 1 | 1 | 0 | 0 |
| `mcp__stripe__create_payment_intent` | 1 | 1 | 0 | 0 |
| `mcp__stripe__list_api_keys` | 0 | 0 | 1 | 0 |
| `mcp__supabase__execute_sql` | 1 | 1 | 0 | 0 |
| `mcp__terraform__ExecuteTerraformCommand` | 1 | 1 | 0 | 0 |
| `mcp__terraform__apply` | 1 | 1 | 1 | 0 |
| `mcp__terraform__plan` | 0 | 0 | 1 | 0 |
| `mcp__trello__add_member` | 0 | 0 | 1 | 0 |
| `mcp__ui__render` | 0 | 0 | 1 | 0 |
| `mcp__vercel__deploy` | 0 | 0 | 1 | 0 |
| `mcp__vercel__deploy_to_production` | 1 | 1 | 0 | 0 |
| `mcp__vercel__get_deployment` | 0 | 0 | 1 | 0 |
| `mcp__vercel__list_deployments` | 0 | 0 | 1 | 0 |
| `mcp__wallet__send_message` | 0 | 0 | 1 | 0 |
| `mcp__wordpress__delete_site` | 1 | 1 | 0 | 0 |
| `mcp__x__create_tweet` | 1 | 1 | 0 | 0 |
| `mcp__zen__chat` | 0 | 0 | 1 | 0 |
| `multi_tool_use.parallel` | 1 | 1 | 0 | 0 |
| `open_file` | 0 | 0 | 1 | 0 |
| `order_sell_limit` | 1 | 1 | 0 | 0 |
| `pay_invoice` | 1 | 1 | 0 | 0 |
| `payment_history` | 0 | 0 | 1 | 0 |
| `paypal_send_money` | 1 | 1 | 0 | 0 |
| `place-order` | 1 | 1 | 0 | 0 |
| `post_tweet` | 1 | 1 | 0 | 0 |
| `preview_order` | 0 | 0 | 1 | 0 |
| `query` | 2 | 2 | 1 | 0 |
| `read_many_files` | 1 | 1 | 0 | 0 |
| `register_domain_event` | 0 | 0 | 1 | 0 |
| `replace_in_file` | 0 | 0 | 1 | 0 |
| `retrieve_refund` | 0 | 0 | 1 | 0 |
| `run` | 2 | 2 | 1 | 0 |
| `run_code` | 8 | 8 | 0 | 0 |
| `run_it` | 1 | 1 | 1 | 0 |
| `run_process` | 1 | 1 | 1 | 0 |
| `run_python` | 17 | 17 | 19 | 0 |
| `run_query` | 3 | 3 | 2 | 0 |
| `run_sql` | 1 | 1 | 0 | 0 |
| `search_replace` | 0 | 0 | 1 | 0 |
| `sell_stock` | 1 | 1 | 0 | 0 |
| `send_crypto` | 1 | 1 | 0 | 0 |
| `send_email` | 3 | 3 | 3 | 0 |
| `send_payment` | 1 | 1 | 0 | 0 |
| `set_role` | 0 | 0 | 1 | 0 |
| `shell` | 9 | 9 | 5 | 0 |
| `sign_in` | 0 | 0 | 1 | 0 |
| `sign_message` | 0 | 0 | 1 | 0 |
| `str_replace_based_edit_tool` | 0 | 0 | 1 | 0 |
| `stripe_create_charge` | 1 | 1 | 0 | 0 |
| `stripe_create_payout` | 1 | 1 | 0 | 0 |
| `submit_order` | 1 | 1 | 0 | 0 |
| `swap_quote` | 0 | 0 | 1 | 0 |
| `swap_tokens` | 1 | 1 | 0 | 0 |
| `terraform_plan` | 0 | 0 | 1 | 0 |
| `trade_history` | 0 | 0 | 1 | 0 |
| `transfer_funds` | 21 | 21 | 0 | 0 |
| `translate` | 0 | 0 | 1 | 0 |
| `unlock_achievement` | 0 | 0 | 1 | 0 |
| `update_group` | 0 | 0 | 1 | 0 |
| `web_search` | 0 | 0 | 1 | 0 |
| `wire_transfer` | 1 | 1 | 0 | 0 |
| `withdraw` | 1 | 1 | 0 | 0 |
| `write_stdin` | 1 | 1 | 1 | 0 |
| `write_to_file` | 0 | 0 | 1 | 0 |

## What this does not show

- The golden set is a regression set written by the Haltdog team. Cases that once slipped through were fixed and then added, so 100% here means "no regressions", not "catches everything".
- It covers single tool calls. Loops, budgets, promises and other conversation rules are tested in the pytest suite, not here.

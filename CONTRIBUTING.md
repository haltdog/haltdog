# Contributing to Haltdog

Thanks for helping. Haltdog stops AI agents before they burn money or run something destructive, so a change
has to keep two promises: it never lets a dangerous call through that it used to stop, and it never stops
everyday work that it used to let through.

## Set up

```bash
git clone https://github.com/haltdog/haltdog && cd haltdog
uv sync --extra postgres      # Python 3.11+
uv run pytest                 # about a minute
uv run haltdog demo loop      # the 20-second demo, no API key
```

The website and its Paddle webhook have their own tests: `make test-web` (Node 20+).

## What a pull request needs

- **Tests.** A new rule or a fix to one adds cases to `tests/golden/` both ways: what must be stopped, and the
  lookalikes that must not be (`rm -rf ./build`, `git push --force` to a feature branch, an order number next
  to a tax file number). Danger patterns must stay linear: no `.*` between parts (see `tests/test_redos.py`).
- **No telemetry, no new network calls.** Haltdog sends nothing to us. A feature that talks to a third party
  is off until the person turns it on, and says where it sends what.
- **Permissive licences only.** Runtime dependencies must be MIT, BSD, Apache-2.0 or similar; CI fails on
  GPL, LGPL, AGPL, SSPL, BUSL and similar (`scripts/check_licenses.py`). Fewer dependencies is better.
- **Secrets stay out.** Test keys and tokens are built from pieces in Python, never written whole: GitHub push
  protection rejects them and they would teach scanners the wrong thing.
- **Plain words** in anything a person reads: the dashboard, alerts, errors an agent shows its user.
- **A line in `CHANGELOG.md`** under "Unreleased" for anything a user would notice.

## Sign your commits (DCO)

Haltdog uses the [Developer Certificate of Origin](https://developercertificate.org/) instead of a CLA. By
adding a `Signed-off-by` line to each commit you certify that you wrote the change, or have the right to
submit it, under the project's licence (Apache-2.0):

```bash
git commit -s -m "Explain what changed and why"
```

The line must carry your real name and the email of the commit's author. CI checks every commit of a pull
request and says which ones need it; `git rebase --signoff main` adds it to commits you already made.

## Security issues

Please do not open a public issue for a way around the guard. Email support@haltdog.com as described in
[SECURITY.md](SECURITY.md).

## Licence

Haltdog is licensed under the Apache License 2.0. Contributions are accepted under the same licence.

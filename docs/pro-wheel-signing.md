# Signing the Haltdog Pro package offline (plan, D4B1-P1-10)

Status: code ready, nothing changed on haltdog.com. No key has been made, rotated or deployed.

## Why

Haltdog installs the Pro package it downloads from haltdog.com only when the package carries a signature it
trusts (`proinstall.signed_by_haltdog`). Until now one key did two jobs:

- it signs license keys at purchase, online, inside the website's Worker (`PRO_SIGNING_KEY`, a Cloudflare secret);
- it signs the Pro package, also online, each time it is downloaded.

A license key unlocks features. A package signature makes Haltdog run code. If the online secret leaked, whoever
holds it could ship a package that every Haltdog turning Pro on would install. The package should be signed by a
key that never sits on a server.

## What the code does now

- `proinstall.LICENSE_PUBLIC_KEYS` (k1, online) and `proinstall.WHEEL_PUBLIC_KEYS` (offline, empty for now) are
  separate lists. `wheel_keys()` is what a download must be signed by: the offline keys once one is listed,
  otherwise the license key (how 0.3.x works, so turning Pro on keeps working until the offline key exists).
- The package signature covers `haltdog-pro-wheel:v1\n<file name>\n<sha256>`, so a license signature can never be
  passed off as a package signature, and the reverse.
- Pro is installed with `pip install --no-deps` (or `uv pip install --no-deps`). What Pro needs and Haltdog does not
  bring is installed by name from `PRO_DEPENDENCIES` (today `cryptography>=42`), wheels only, and only when it is
  missing. Nothing the package's own metadata names is fetched on its say-so.
- The Worker (`functions/api/pro.js`) serves a stored signature when KV holds `pro-wheel-sig` (`w1.<signature>`),
  and signs with the online key only while none is stored. Built into `_worker.js`, not deployed.

## Steps, in order (each is the owner's; an AI agent never sees a private key)

1. **Make the offline key** on the owner's own computer, not on a server and not in a browser tab of haltdog.com: a new
   Ed25519 key `w1`. The private half goes to the password manager and one offline backup. Only the public half
   (43 base64url characters) is shared.
2. **Put the public half in the code**: `WHEEL_PUBLIC_KEYS = {"w1": "<public half>"}` in `proinstall.py`, with a
   test pinning it, in a release of Haltdog (0.3.3 or 0.4.0).
3. **Sign each Pro package when it is built**, on the owner's computer: the signature over
   `haltdog-pro-wheel:v1\n<file name>\n<sha256 hex>`, written as `w1.<base64url signature>`. A small script can
   do it reading the private half from the password manager's CLI, never printing it.
4. **Upload the package and its signature** to KV: `pro-wheel`, `pro-wheel-name`, `pro-wheel-sig` (the way the
   package is uploaded today; check the SHA-256 in the page before saving).
5. **Deploy the Worker** with the pre-signed path (already in the code). From then on a download carries the `w1`
   signature. Older Haltdog versions, which only know k1, cannot turn Pro on with it, so do this after most
   installs have the release from step 2, or keep serving k1-signed packages to them (by `haltdog` version in the
   download request) for a while.
6. **Later**, stop signing packages with the online key at all: drop `signWheel` from the Worker.

## Not in this change

- No key was rotated, and the live k1 key is unchanged.
- Nothing was deployed to Cloudflare.
- Pro still verifies license keys with the `cryptography` package; Pro could use Haltdog's own Ed25519 check
  (`haltdog.ed25519.verify`) instead, which would make `PRO_DEPENDENCIES` empty.

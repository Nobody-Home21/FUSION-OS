# Fusion OS Native Application SDK — experimental, host-side v1

## Current capability

* `include/defender_native_abi.h` describes **two source-verified binary data layouts** from `NativeApplicationServices.cs`; this is not a complete cross-process API.
* `tools/defender_app_sdk.py` packages regular files into a canonical `.dapp` ZIP bundle, with SHA-256 per-file checks and an Ed25519 signature over a canonical manifest.
* `verify` requires an explicitly supplied trusted Ed25519 public key and rejects duplicate entries, unknown content, traversal, symlinks, file overflow, missing entry points, and altered payload.
* `install` verifies and extracts into an *offline host directory*, moving an existing version to `.previous` when `--replace` is requested. It does not execute payloads.

## Critical security and integration boundary

`.dapp` is **not the existing kernel package format**. Fusion OS kernel DPK2 verification currently uses **HMAC-SHA256 with a machine-local shared secret**. It does **not** accept or validate these Ed25519 `.dapp` signatures today. The `.dapp` `requested_capabilities` field documents requested permissions but is **not an enforced sandbox policy**. `NativeApplicationServices` is not yet a stable, public, versioned app ABI across all methods.

Do **not** load untrusted `.dapp` application binaries into Fusion OS, or use this SDK to bypass system package verification. Integration requires a kernel/isolated service DPK3 verifier with pinned trust anchors, signed grants bound to user identity, user-mode process boundaries, IPC, secure storage and rollback.

## Example

1. Generate a dedicated signing identity using `python tools/defender_recovery.py generate-keys --private publisher.pem --public publisher.pub`.
2. Prepare a directory named `app/` containing `app.bin` (this example does not build a binary).
3. Pack: `python tools/defender_app_sdk.py pack --source app --output editor.dapp --id com.example.editor --version 1.0.0 --entrypoint app.bin --capability filesystem.read --sign-key publisher.pem`.
4. Verify: `python tools/defender_app_sdk.py verify editor.dapp --trusted-key publisher.pub`.
5. Offline extract: `mkdir app-installs` followed by `python tools/defender_app_sdk.py install editor.dapp --trusted-key publisher.pub --root app-installs`.

**Trust note:** The operator must distribute `publisher.pub` over a separately authenticated channel and pin its fingerprint; supplying the publisher's key directly from the same untrusted bundle defeats publisher authentication.

## Phase 3: administrator-pinned publisher policy (offline host)

`tools/defender_managed_app_install.py` adds an administrator-controlled signing-key
allow-list, per-application-ID pinning, approved capability ceilings, a private
staging copy for verified bundles, and a flushed JSONL install audit trail. The
policy and public keys **must be provisioned out-of-band by the administrator**;
do not accept them from a downloaded `.dapp`.

Example `publisher-policy.json` (replace the placeholder with the SHA-256 of the
trusted Ed25519 **raw public key bytes**, not a PEM-file digest):

```json
{
  "schema": 1,
  "publishers": [
    {
      "key_id": "<64-lowercase-hex-raw-public-key-fingerprint>",
      "apps": {
        "com.example.editor": ["filesystem.read"]
      }
    }
  ]
}
```

Then run from the repository root, with a pre-created, admin-owned offline
installation directory:

```sh
python tools/defender_managed_app_install.py editor.dapp \
  --trusted-key publisher.pub \
  --policy publisher-policy.json \
  --root app-installs --audit app-installs/install-audit.jsonl --dry-run

python tools/defender_managed_app_install.py editor.dapp \
  --trusted-key publisher.pub \
  --policy publisher-policy.json \
  --root app-installs --audit app-installs/install-audit.jsonl
```

The manager rejects world/group-writable or symlinked policy files, signer
impersonation, unsigned data, unapproved capabilities, and app IDs the signer
is not permitted to publish. The policy should be stored on a protected host
filesystem, and installations should be performed by an administrator in an
exclusively controlled destination. Audit output is append-only, not a
cryptographically signed transparency log.

The installed application is **not runnable as a protected Fusion OS user
process**; no guest capability enforcement, isolation, update signing bridge,
or native GUI ABI is provided by this host installer. See
`DEFENDEROS_V062_PHASE3_IMPLEMENTATION.md` for integration prerequisites.

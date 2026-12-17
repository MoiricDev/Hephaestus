# ADR 0001: Private Knowledge & Code VCS CLI, Standalone LTX1 Replication, and Model Lineage DAG

- **Status:** Accepted
- **Date:** 2026-12-17

## Context

Hephaestus already provides an authoritative Jujutsu (`jj-lib`) backend, BLAKE3 FastCDC + `GRNB0002` Zstd content-addressed storage, Litestream `"LTX1"` SQLite snapshot framing, and an IPv6 mTLS QUIC server. To serve as the primary private version control system for private knowledge vaults, `Realms` `private.sqlite3` and `HexCore` session ledgers, and cryptographic model lineage (`Clotho`, `Lachesis`, `Atropos`), operators and automated agents need a composable local CLI (`hephaestus`) and declarative NixOS module with hardened input boundaries.

## Decision

### 1. Composable `hephaestus` CLI Crate (`crates/bin/hephaestus-cli`)

Add a composition-root binary crate `crates/bin/hephaestus-cli` producing the `hephaestus` binary with four subcommand groups:

1. **`hephaestus repo {init, status, commit, log, diff, branch, checkout}`**
   - Backed by `hephaestus-jj` (`HephaestusBackend`) and `PackedCasEngine` (`GRNB0002` FastCDC+Zstd CAS with BLAKE3 digests).
   - Enforces a pure `#![no_std]` pre-commit secret-scrubbing gate (`hephaestus_core::secret_scrub`) that rejects commits containing raw private keys, age secret keys, OAuth/PAT tokens, or high-entropy credential assignments before any commit or blob is written. Findings report file, line, rule ID, and a redacted tag only.
2. **`hephaestus db {snapshot, replicate, restore, verify}`**
   - Uses `hephaestus-store-sqlite` standalone `"LTX1"` Zstd snapshot/restore supporting any valid SQLite power-of-two page size (`512..=65536`), CRC-64/ISO file and `post_apply_checksum` validation, SHA-256 round-trip integrity checks, atomic temp-file + `fsync` + rename replacement, and `PRAGMA quick_check`.
3. **`hephaestus lineage {record, show, verify}`**
   - Pure `#![no_std]` cryptographic lineage DAG (`hephaestus_core::lineage`) tracking `(species: clotho|lachesis|atropos, architecture_family, signet_bundle_sha256, parent_sha256, ratchet_receipt_sha256, recorded_at_ms)`.
   - Rejects marketing version strings inside `architecture_family` and verifies SHA-256 node integrity, parent existence, and acyclicity across the full DAG.
4. **`hephaestus capabilities --format json`**
   - Emits a deterministic, machine-readable JSON capability manifest describing supported subcommands, storage formats, security gates, and lineage species.

### 2. Hostile CLI Input Contract

Every CLI entry point enforces strict, deterministic boundary checks before allocating or starting an async runtime:

- **Bounded input & silent size-limit exit (`exit 2`, `0 B` stderr):** File inputs are stat-checked before reading and stdin is read in fixed `64 KiB` chunks up to a hard byte ceiling (`16 MiB` for JSON/text CLI payloads, `256 MiB` for binary LTX1 streams). Oversized sparse files (`600 MB`) and oversized streams (`450 MB`) under `ulimit -v 524288` terminate cleanly with exit code `2` and zero bytes on stderr.
- **Writerless FIFO protection (`exit 1`):** File arguments are checked via `symlink_metadata` before opening; FIFOs (`S_ISFIFO`) are rejected immediately with exit code `1` without blocking.
- **Flag smuggling rejection (`exit 1`):** Flag values beginning with `--` (such as `--input=--smuggled`) are rejected with exit code `1`.
- **Strict JSON & lossless `u64` (`exit 3`):** Pure `#![no_std]` `hephaestus_core::strict_json` rejects `-0`, subnormal/extreme exponents (`-1e-60`, `1e39`), and forbidden `null` values, and parses `u64` fields directly from decimal digits with zero `f64` precision loss.
- **Single-threaded runtime:** Async commands run on a `current_thread` Tokio runtime created only after CLI validation succeeds, keeping virtual memory minimal under strict `RLIMIT_AS`.

### 3. Organization Metadata & Declarative Nix Vault Module

- Update `Cargo.toml` and `flake.nix` metadata from `kmosoti/Hephaestus` to `MoiricDev/Hephaestus`.
- Add `nix/modules/hephaestus-vault.nix` (exported as `nixosModules.hephaestus-vault`) to declaratively wire a private vault VCS directory (derived from the configured service user's home directory or an explicit runtime path) and periodic `"LTX1"` replication timers for `Realms` `private.sqlite3` and `HexCore` session ledgers.

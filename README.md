# IDEA-X128

IDEA-X128 is an experimental Rust implementation of a 128-bit block cipher built from the original 64-bit IDEA primitive. The project explores a wider 128-bit block construction, a custom key schedule based on HKDF-SHA-512 and SHAKE256, file-mode experiments, CTR processing, and cryptanalysis-oriented test reports.

This repository is primarily a research and learning project. It is not audited and should not be used to protect real-world sensitive data.

## Highlights

- 128-bit block primitive implemented in Rust.
- 12 internal IDEA executions per block.
- Supported user-key sizes: 128, 256, 384, and 512 bits.
- Message-specific 256-bit nonce incorporated before key expansion.
- HKDF-SHA-512 and SHAKE256 based operational material derivation.
- Initial 128-bit XOR key, final 128-bit SUM key, and derived CTR counter.
- ECB, CBC, and CTR file-mode experiments for arbitrary file sizes.
- Parallel block and CTR processing paths.
- Cryptanalysis tests for diffusion, avalanche behavior, key schedule diffusion, and differential summaries.
- Professional HTML documentation for the algorithm and the test catalog.

## Online Documentation

- [Manual home page](https://congress-articles.github.io/IDEA-X128/) - Project documentation landing page.
- [Algorithm description](https://congress-articles.github.io/IDEA-X128/algoritmo-idea-x128/) - IDEA-X128 algorithm reference.
- [Algorithm tests](https://congress-articles.github.io/IDEA-X128/teste-manual/) - Test catalog and execution commands.

## Repository Layout

```text
src/main.rs              Minimal executable entry point.
src/idea_128.rs          IDEA-X128 implementation, file modes, and core unit tests.
src/cryptanalysis.rs     Diffusion, avalanche, and differential analysis tests.
ALGORITMO_IDEA_X128.md   Algorithm reference in Markdown.
ALGORITMO_IDEA_X128.html Modern bilingual algorithm reference.
TESTES.md                Test documentation in Portuguese.
IDEA-X128-test-manual.html
                          Modern bilingual test manual with commands.
Cargo.toml               Rust package manifest.
```

## Algorithm Overview

For each 128-bit block:

```text
P = A || B || C || D
P0 = P XOR K_xor

Phase 1:
    IDEA[0..5] are applied over all pairs among A, B, C, D.

Phase 2:
    IDEA[6..11] are applied in three sequential AB/CD bridge cycles.

C = (AB || CD) + K_sum mod 2^128
```

The key schedule derives 1296 bytes of operational material:

```text
1248 bytes  subkeys for 12 IDEA instances
16 bytes    initial XOR key
16 bytes    final SUM key
16 bytes    initial CTR counter
```

The full algorithm description is available in:

- `ALGORITMO_IDEA_X128.md`
- `ALGORITMO_IDEA_X128.html`

## Requirements

- Rust toolchain with Cargo.
- The crate uses Rust edition `2024`.

## Build and Run

```bash
cargo build
cargo run
```

The current executable prints a readiness message:

```text
IDEA-128 pronto.
```

## Tests

List all tests:

```bash
cargo test -- --list
```

Run the normal test suite:

```bash
cargo test
```

Run the normal suite in release mode:

```bash
cargo test --release
```

Run a specific test:

```bash
cargo test --release idea_128::tests::encrypts_and_decrypts_128_bit_blocks_for_all_key_sizes
```

Run ignored heavy tests explicitly:

```bash
cargo test --release -- --ignored --nocapture
```

The complete bilingual test catalog, including what each test does and the full command to run it, is available in:

```text
IDEA-X128-test-manual.html
```

## Cryptanalysis Reports

The `src/cryptanalysis.rs` module includes tests that generate or print:

- phase 1 diffusion walks;
- phase 1 and phase 2 avalanche summaries;
- configurable large-scale avalanche reports;
- key schedule diffusion summaries;
- position-bias summaries;
- differential summaries for all single-bit input deltas.

Several of these tests are marked `#[ignore]` because they can process one million plaintexts, generate large HTML reports, or create large temporary files.

## File Modes

The project includes experimental ECB, CBC, and CTR file-mode helpers used by tests.

The uniform test header is:

```text
magic || mode || padding_count || N_msg || IV || ciphertext
```

Header fields are public. In a real file format, the header and ciphertext must be authenticated together. CTR mode must never reuse the same `(user_key, N_msg)` pair.

## Security Notice

IDEA-X128 is experimental cryptographic code. It is intended for study, documentation, testing, and cryptanalysis experiments. It has not been reviewed by independent cryptographers, has no security proof, and should not be treated as production-ready encryption.

For real systems, use well-reviewed authenticated encryption schemes from established cryptographic libraries.

## License

No license file is currently included. Add a license before publishing or accepting external contributions.

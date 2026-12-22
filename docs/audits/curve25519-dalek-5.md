# Audit: curve25519-dalek 4 and RUSTSEC-2026-0620 (AVX-512 backend)

**Status:** point-in-time audit, written 2026-12-22: exposure, options and a
recommendation. Decided the same day (operator ruling): option 1 of section 4,
accept with an ignore entry and a stable toolchain pin. The upgrade (option 2)
is not done.

## 1. The advisory

[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html):
scalar multiplication of an Edwards or Ristretto point in curve25519-dalek's
AVX-512 IFMA backend returns a wrong point for certain valid inputs. Fixed only
in 5.1.0; there is no 4.x backport. The `serial`, `fiat` and AVX2 backends are
not affected. By the advisory's own assessment `x25519-dalek` is not affected
(x-only multiplication), and the worst case for `ed25519-dalek` is that a valid
signature under an attacker-chosen public key is rejected. It does not describe
an invalid signature being accepted.

## 2. Exposure here: none on a stable toolchain

`Cargo.lock` resolves curve25519-dalek 4.1.3. In 4.0.0 to 4.1.3 the AVX-512
code is behind `cfg(nightly)`, which the crate's `build.rs` sets from the
compiler's release channel. It is then chosen at run time when the CPU has
`avx512ifma` and `avx512vl`. No feature, `target-cpu` or `target-feature` turns
it on with a stable compiler.

Measured with a small program that signs and verifies through the locked
versions (curve25519-dalek 4.1.3, ed25519-dalek 2.2.0), on a CPU that has both
features:

| Toolchain | `avx512ifma` symbols (`nm -C`) | AVX2 symbols |
|---|---|---|
| stable 1.97.0 | **0** | 95 |
| nightly 1.103.0 (2026-12-21) | 38 | 112 |

What this repository builds with:

- every CI workflow uses `stable` or the declared MSRV (1.88);
- no file in the repository names a nightly toolchain or sets
  `curve25519_dalek_backend`, `target-cpu` or `target-feature`;
- `docs/deploy.md` builds release binaries on the host. Before this audit no
  `rust-toolchain.toml` existed, so **a host whose default toolchain was
  nightly, on an AVX-512 IFMA CPU, would have run the affected code.** The pin
  closes that for a rustup-managed `cargo`. `cargo +nightly`, `RUSTUP_TOOLCHAIN`
  and a `cargo` that rustup does not manage still bypass it, so check
  `rustc --version` in the checkout on the build host.

## 3. The upgrade: possible, not straightforward

All the releases it needs exist: ed25519-dalek 3.0.0 and x25519-dalek 3.0.0
(both 2026-07-06, on curve25519-dalek `^5`), and jsonwebtoken 12.0.0
(2026-11-13, on ed25519-dalek `^3`). The last one decides the size of the work:
jsonwebtoken's `rust_crypto` backend depends on ed25519-dalek, and releases 10
and 11 require `^2`. Moving only the three dalek pins would leave
curve25519-dalek 4.1.3 in the lockfile beside 5.1.0, and the advisory with it.

A trial of all four bumps together (throwaway worktree, not committed) resolved
and left one curve25519-dalek, 5.1.0. Each of the four declares a
`rust-version` at or below the workspace's 1.88; the trial did not build on it.
`cargo check` of `epigraph-crypto` and `epigraph-auth` then failed at:

- **rand 0.8 against rand_core 0.10.** `SigningKey::generate` no longer accepts
  rand 0.8's `OsRng`: one library call (`epigraph-crypto/src/signer.rs`) and
  12 test calls in that crate. Seven files in the workspace name `OsRng`.
- **jsonwebtoken's key constructors now return `Result`:** four library errors
  in `epigraph-auth/src/lib.rs` (`JwtConfig::from_secret`,
  `EdVerifyingKey::from_public`, the JWK thumbprint) and three in its tests.

Crates that depend on those two were not reached, so the full count is higher.
The compile errors are mechanical. These changes need a review instead:

- jsonwebtoken 12 refuses empty HMAC keys and unknown critical header
  extensions, and tightens the types of `sub`, `iss` and `aud`. These change
  which tokens the kernel accepts.
- `JwtConfig` constructors either become fallible or have to justify a panic.
- x25519-dalek 3 drops the `Zeroize` impl on `StaticSecret` (it is still wiped
  on drop); `epigraph-crypto` holds its X25519 secrets in that type.
- Stored signatures, wrapped keys and issued tokens must still verify, so the
  change needs fixed vectors generated on the current versions.

The same change would remove crypto-bigint 0.5 (RUSTSEC-2026-0387, ignored in
`.cargo/audit.toml` until "a jsonwebtoken release moves to elliptic-curve
0.14", which 12.0.0 does). It would also take the production graph to rsa
0.10.0, the release that fixes RUSTSEC-2023-0071. rsa 0.9 would remain only as
`epigraph-api`'s own dev-dependency until that pin moves too.

## 4. Options

1. **Accept for now, with an ignore entry** in `.cargo/audit.toml` that states
   the condition in section 2, as RUSTSEC-2026-0459 and -0387 are handled. The
   audit job goes green. Pair it with a stable `rust-toolchain.toml`, because
   `cargo audit` cannot see the toolchain and would no longer warn. **Taken:**
   `crates/epigraph-auth/tests/stable_toolchain_pin.rs` blocks a merge that
   drops the pin or locks a release exposed on stable (5.0.0 is one).
2. **Upgrade** the four crates in one reviewed change, with the vectors above.
   Clears this advisory and -0387, and most of RUSTSEC-2023-0071.
3. **Force the serial backend** (`--cfg curve25519_dalek_backend="serial"`).
   Safe on any toolchain, but `RUSTFLAGS` in the environment silently replaces
   the setting, it gives up AVX2 on every build, and `cargo audit` still
   reports the advisory. Not recommended.

## 5. Recommendation

Option 1 now and option 2 as its own change. There is no exposure on the
toolchains this repository uses, so the upgrade is not urgent on this
advisory's account; it is worth doing because it also removes the
reason for the -0387 ignore and most of the reason for the rsa one.

# Changelog

## 1.0.0 — 2026-12-26

- Promoted the tested release candidate to 1.0.0 stable.
- Added the MIT License.
- The project owner confirmed the nine-category unit suite, all eight full CLI tests,
  ASan/UBSan checks, and all 27 category checks in three stress rounds.
- No algorithmic or test-source changes since 1.0.0-rc1.

## 1.0.0-rc1

- Added --clean, restricted to ten known challenge filenames in the current
  directory; preserves unrelated files, directories, symlinks, and special files.
- Added --version and --rand-offline.
- Added category progress to --all.
- Added cross-category independence verification for the current --all batch
  before export or FactorDB submission.
- Added independent mathematical checks, negative controls, cleanup tests,
  stress generation, and offline ASan/UBSan test targets.
- Preserved the nine previously implemented category definitions and the
  public-only TXT format.
- Local compilation and test execution pending for this release candidate.

## 0.2.2

- Accepted structured stored FactorDB identifiers with kind and fid in the
  submission acknowledgement, while requiring FF confirmation.
- Added acknowledgement parser diagnostics and tests.
- The project owner confirmed live FactorDB submission and --all generation.

## 0.2.1

- Added FactorDB-specific failure diagnostics, transfer timing, optional API
  token, and a shorter random-mode network timeout.

## 0.2

- Completed all nine synthetic challenge categories, cross-validation,
  public-only TXT output, random selection and fallback, and offline tests.

## 0.1

- Established CLI and build infrastructure and implemented close primes.

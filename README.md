# FlawRSA 1.0.0

**Educational RSA-2048 cryptanalysis challenge generator for Linux, written in C++23.**

FlawRSA generates disposable, self-contained RSA challenges for studying why
correct key generation matters. Each challenge has an exactly 2048-bit
modulus and is constructed for one of nine defined categories, with
mathematical checks applied before export. TXT challenge files contain public
parameters only. The application has no key import, solver, or private-key
recovery interface and does not analyze third-party keys.

Built with Clang++ and LLD, using OpenSSL, libsodium, and libcurl. Licensed
under the MIT License.

## 📘 Technical manual — 50 pages

### [Read the FlawRSA Technical Manual (PDF)](FlawRSA-Technical-Manual-v1.0.0.pdf)

**[Download the English PDF directly](https://raw.githubusercontent.com/victormeloasm/FlawRSA/main/FlawRSA-Technical-Manual-v1.0.0.pdf)**

The accompanying manual covers RSA foundations, all nine challenge
categories, the relevant number-theoretic methods, worked examples with
synthetic keys, diagrams, laboratory exercises and answers, implementation
details, validation methodology, references, and a glossary. It includes two
complete, previously solved disposable RSA-2048 specimens.

> [!WARNING]
> **FlawRSA keys are deliberately unsuitable for real-world security.**
> Use this project only for education and experiments with disposable
> synthetic material. Category 9 publishes its prime factors to a public
> database. Both `--rand` (including its `-rand` alias) and `--all` can
> attempt publication. Use `--rand-offline` when no network operation or
> publication is desired.

## Contents

- [Download and build](#download-and-build)
- [Usage and output](#usage)
- [Challenge categories and validation](#category-definitions-and-measured-validation)
- [Random selection and FactorDB](#random-selection-and-factordb)
- [Memory management](#memory-management)
- [Automated tests](#tests)
- [Source layout](#source-layout)
- [Release validation](#release-validation)
- [License](#license)

## Download and build

### 1. Install dependencies (Ubuntu / Debian)

On a recent Linux distribution, install the compiler, linker, build tools,
and development headers:

```sh
sudo apt update
sudo apt install git clang lld make pkg-config libssl-dev libsodium-dev libcurl4-openssl-dev python3
```

| Required component | Purpose |
|---|---|
| Clang++ with C++23 support | C++ compiler |
| LLD | Linker |
| GNU Make and pkg-config | Build automation and dependency discovery |
| OpenSSL 3.0 or later | Arbitrary-precision arithmetic, prime generation, CSPRNG, and RSA key generation |
| libsodium | Uniform random category selection |
| libcurl 7.85 or later | HTTPS factor submission |
| Python 3 | Optional; CLI test harness using the standard library |

Package versions depend on the distribution release. Check that the installed
compiler supports C++23 and that pkg-config finds the required libraries:

```sh
clang++ --version
ld.lld --version
pkg-config --modversion openssl libsodium libcurl
```

### 2. Download the source

Clone the official repository:

```sh
git clone https://github.com/victormeloasm/FlawRSA.git
cd FlawRSA
```

Alternatively, [download the source ZIP](https://github.com/victormeloasm/FlawRSA/archive/refs/heads/main.zip),
extract it, and enter the extracted project directory. The manual is
included in the repository.

### 3. Compile

From the directory containing the Makefile:

```sh
make
```

The release target produces the executable `FlawRSA`. The Makefile uses
`clang++`, `-std=c++23`, `-O3`, `-fuse-ld=lld`, and the warning flags
`-Wall -Wextra -Wpedantic -Wconversion -Wshadow`. It obtains compiler and
linker options for OpenSSL, libsodium, and libcurl from pkg-config.

No CMake, Conan, vcpkg, or separate configuration step is required. No root privileges are needed to compile or run FlawRSA.

### 4. Verify the executable

```sh
./FlawRSA --version
./FlawRSA --help
./FlawRSA --list
```

To build a separate debug binary or remove generated executables:

```sh
make debug
make clean
```

The debug target produces `FlawRSA-debug` with `-O0 -g3`.
See [Tests](#tests) for the automated test targets.

## Usage

```sh
./FlawRSA --help
./FlawRSA --list
./FlawRSA --flaw 1
./FlawRSA --rand
./FlawRSA -rand
./FlawRSA --rand-offline
./FlawRSA --all
./FlawRSA --clean
./FlawRSA --version
```

| Command | Behaviour |
|---|---|
| `--help` | Show command-line help |
| `--list` | List the nine challenge categories and their IDs |
| `--flaw ID` | Generate one challenge in the selected category (IDs 1–9) |
| `--rand`, `-rand` | Randomly choose a category, without printing its ID |
| `--rand-offline` | Randomly choose one of the eight offline categories |
| `--all` | Attempt all nine categories, writing separate named TXT files |
| `--clean` | Remove reserved challenge TXT files from the current directory |
| `--version` | Print the program version |

For a first offline exercise, run `./FlawRSA --rand-offline` and open the
resulting `challenge.txt`. For a specific exercise, select the category
listed in the technical manual. Run challenges from a dedicated working
directory; exported files are written relative to the current directory.

### Output format and file handling

Explicit and random selection both write challenge.txt. Every successfully
exported key has exactly a 2048-bit modulus. The output is plain text:

```text
n = <decimal modulus>
e = <decimal public exponent>
```

Shared-factor challenges contain two such blocks separated by a blank line.
No labels, solutions, private parameters, or seeds are included. Files
are atomically replaced after successful generation and writing; an older
file is not removed on generation failure. Check the exit status.

The --clean command deletes only the ten reserved challenge filenames in
the current directory: challenge.txt and the nine category filenames in
the table below. It does not use globbing or recurse. It preserves links,
directories, special files, and every other filename, and treats missing
challenge files as success. It reports any file it cannot remove and
returns nonzero in that case. **A regular file with a reserved name is
considered a challenge file regardless of its content.** Use the command
in a directory reserved for FlawRSA challenges. This does not remove
entries already published to FactorDB. Unlike --clean, the Makefile's
clean target removes generated binaries and leaves challenge TXT files
alone.

## Category definitions and measured validation

| ID | Category | Filename with --all | Concrete definition |
|---:|---|---|---|
| 1 | Excessively close primes | close_primes.txt | Two 1024-bit primes, 256-bit absolute gap |
| 2 | Unbalanced primes | unbalanced_primes.txt | 64-bit and 1984-bit factors |
| 3 | Shared prime factors | shared_prime.txt | Two distinct RSA-2048 moduli, one common 1024-bit prime |
| 4 | Weak PRNG | weak_prng.txt | C library srand((unsigned int)time(NULL)) / rand() candidate bytes |
| 5 | Small private exponent | small_private_exponent.txt | 128-bit odd private exponent, inverse relation modulo Euler's totient |
| 6 | p-1 smoothness | p_minus_1.txt | One 1024-bit prime with B-power-smooth predecessor, B = 65536 |
| 7 | p+1 smoothness | p_plus_1.txt | One 1024-bit prime with B-power-smooth successor, B = 65536 |
| 8 | Predictable algebraic prime structure | algebraic_primes.txt | Two distinct 1024-bit primes with a fixed linear relationship in a common parameter |
| 9 | FactorDB | factordb.txt | Ordinary EVP-generated RSA key with e = 65537, confirmed public factor submission |

Every synthetic candidate is checked before export: positive distinct
OpenSSL probable primes, multiplication, 2048-bit modulus, exponent
range, gcd(e, lambda(n)), and the inverse congruence. The shared category
also checks both moduli, their distinctness, and the size of their common
factor. Except for the unbalanced category, both factors must have 1024
bits. Except for small d, e must be 65537.

The classifier flags a gap of at most 512 bits, minimum factor length at
most 256 bits, a least positive inverse of e modulo lambda(n) of at most
256 bits, B-smooth predecessor or successor of either factor (complete
trial division by primes up to 65536), the fixed algebraic relationship,
weak-PRNG generation provenance, and the intended shared factor within
the generated pair. It rejects extra flags and rejects intermediate d
sizes (257 through 1024 bits). For the intended smoothness categories
it also verifies that the prime-power divisors are each at most B.
For small d the actual least positive inverse must have 128 bits and
satisfy the inverse relation modulo phi(n).

Only checked predicates are claimed; this is not a proof that any RSA
challenge has exactly one possible attack. In particular, the weak PRNG
is verified by generation provenance, not by an exhaustive seed search;
the algebraic check covers the implemented relationship, not arbitrary
algebraic structure; smoothness is tested at the stated finite bound,
not every possible larger bound. Independent challenge generation uses
fresh CSPRNG material except for the intentional weak-PRNG category.
A weak-PRNG challenge may repeat across processes seeded in the same
second. OpenSSL probable-prime tests may use CSPRNG witnesses; this does
not supply entropy to the weak generator's candidate bytes.

In --all mode, each new category is also checked against every public
modulus from earlier categories generated in that run. A nontrivial GCD
causes regeneration before export or FactorDB submission. The intentional
shared pair is checked only within its category. This check does not
inspect external files, other runs, or the user's existing keys.

Failed mathematical validation regenerates a candidate within bounded
retry limits. Structured-prime searches have their own bounded budgets
and may take noticeably longer than simple categories; reaching a limit
is reported as generation failure. No timings are claimed.

## Random selection and FactorDB

Category selection exclusively uses libsodium randombytes_uniform().
The first draw is uniform over all nine categories. If a FactorDB
submission fails or is unconfirmed, it is discarded and exactly one new
draw is made uniformly over the eight offline categories. The random
mode emits no category ID, diagnostic details, or fallback messages.
The optional --rand-offline selects uniformly among the eight offline
categories from the start and never attempts FactorDB.
Every successful explicit or random selection prints "Challenge saved."
and uses the same filename. This is output-message privacy, not
side-channel resistance: file structure and elapsed runtime may differ.

The FactorDB category generates a conventional RSA key through OpenSSL
EVP, verifies its pairwise consistency and applies the same cross-category
checks before submission. It uses the documented JSON-RPC report_factors
write method at https://factordb.com/rpc. It posts both factors in one HTTPS
request, requires TLS certificate and host verification, bounded timeouts,
HTTP 2xx, a matching successful RPC acknowledgement, a positive server ID
(either a numeric scalar or a structured stored ID containing a positive
fid), and fully-factored status FF. Literal or unstored expression IDs
are rejected. No lookup request is made. There are no
automatic network retries.

The submission timeouts are 2 seconds for connection and 5 seconds for
the entire transfer in random mode; explicit and all-category mode use
5 seconds for connection and 20 seconds total. These network limits
exclude local RSA generation. An explicit or all-category failure now
reports the libcurl error number and static description, HTTP status,
JSON-RPC error code, missing FF confirmation, or invalid acknowledgement,
plus measured network transfer time when available. Invalid replies are
identified by the field or local parser error without printing response
values or private material. Random mode suppresses
every category-specific message. Neither request factors nor remote error
messages or credentials are logged.

Authentication is optional. If FactorDB provides an account token, set the
FACTORDB_API_TOKEN environment variable locally; FlawRSA uses the documented
X-Fdb-User-Token header without embedding it in source or output. For example,
in Bash, enter it without echoing it or putting its value in command history:

```sh
read -rsp 'FactorDB API token: ' FACTORDB_API_TOKEN; echo
export FACTORDB_API_TOKEN
./FlawRSA --flaw 9
unset FACTORDB_API_TOKEN
```

Token authentication can affect quotas, but cannot guarantee lower network
latency. Environment values and library-internal copies are not guaranteed
to be securely erased.

A connection or response failure can happen after the service has
already committed the submission. Discarding a local challenge does not
delete any published factors. Explicit --flaw 9 reports a submission
failure; --all reports progress for each category, attempts all nine, and
returns nonzero if any fail. Older output files remain unchanged when a
category fails. The automated suites do not test the live service; the owner reported a successful live
submission in version 0.2.2. Future network and service behavior are not
guaranteed.

API reference: https://factordb.com/api.php (report_factors).

## Memory management

Directly owned BIGNUM objects use BN_secure_new and BN_clear_free,
with BN_CTX_secure_new for computations. Temporary weak-generator byte
buffers, smooth-product factor markers, and FactorDB factor strings and
request/response buffers are explicitly cleansed. The EVP key is released
with EVP_PKEY_free. The weak generator resets libc PRNG state on exit.
Private values are never converted to ordinary strings except for the
controlled FactorDB publication, whose temporary conversion buffers
are wiped. No explicit OpenSSL secure-heap initialization is required
for this application; this is not a guarantee of memory locking,
physical erasure, or erasure of every OpenSSL/libcurl/libc internal copy.

## Tests

All default and full suites are offline. The CLI tests use a separately
linked mock executable that always rejects FactorDB submission; the
real CLI binary is never called by the test scripts.

```sh
make test-unit    # all nine synthetic material categories, negative controls,
                  # mocked FactorDB acceptance/rejection, reply parser,
                  # deterministic random-selection/fallback tests
make test-cli     # CLI smoke tests, format, ID validation, shared output,
                  # explicit failed submission and preservation of old output
make test         # both suites above
make test-full    # additional CLI --all and random modes, no network
make stress       # repeat independent generation tests three times
make stress STRESS_ROUNDS=10
make sanitize     # build and run offline unit and CLI tests with ASan + UBSan
```

To rebuild and run the complete local validation sequence:

```sh
make clean && make && make test && make test-full && make sanitize && make stress
```

The tests also independently check the intended mathematical predicates,
global cross-category coprimality, cleanup of exactly the reserved files,
and preservation of unrelated files, symlinks, and directories.

The normal, debug, unit-test, mock CLI, and sanitizer binaries are separate.
The tests do not attempt to recover unknown keys or look up any factors.
Only synthetic factors held by the generator are checked in unit tests.

## Source layout

| Path | Purpose |
|---|---|
| `main.cpp` | CLI, file export, and cleanup |
| `rsa.cpp` | Synthetic RSA parameter generation and validation |
| `challenge.hpp` | Shared challenge types and interfaces |
| `selection.hpp` | Category selection logic |
| `factordb.cpp` | HTTPS submission and response confirmation |
| `tests/unit.cpp` | Mathematical and unit tests |
| `tests/test_cli.py` | Integration tests for the CLI |
| `tests/mock_factordb.cpp` | Offline FactorDB test substitute |
| `Makefile` | Release, debug, testing, sanitizer, and cleanup targets |
| [Technical manual](FlawRSA-Technical-Manual-v1.0.0.pdf) | 50-page English PDF |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
| [LICENSE](LICENSE) | MIT License |

## Release validation

The project owner compiled and tested the 1.0.0 release candidate on
Ubuntu using Clang++ and LLD, with no compiler warnings reported.
All nine generator categories passed the unit tests; all eight full
CLI tests passed; the ASan/UBSan suites reported no errors; and three
stress rounds completed successfully (27 category checks).
FactorDB tests used the offline mock; the real service was successfully
exercised in version 0.2.2. The stable package changes only the version
string, documentation, and license; the generator and tests are otherwise
identical to the tested release candidate. No additional build or
runtime tests were performed during release packaging.

See [CHANGELOG.md](CHANGELOG.md) for changes.

## License

FlawRSA is distributed under the [MIT License](LICENSE).

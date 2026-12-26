#pragma once

#include <openssl/bn.h>

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace flawrsa {

enum class Flaw : std::uint32_t {
    close_primes, unbalanced, shared_prime, weak_prng, small_d,
    p_minus_1, p_plus_1, algebraic, factordb
};

constexpr std::uint32_t offline_count = 8;
constexpr std::uint32_t category_count = 9;

struct PublicKey {
    std::string n;
    std::string e;
};
using Challenge = std::vector<PublicKey>;

// Internal, synthetic key material. Never serialized to challenge files.
using BigNum = std::unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
using Context = std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)>;
[[nodiscard]] BigNum bn();
[[nodiscard]] Context context();

struct Material {
    BigNum p = bn();
    BigNum q = bn();
    BigNum n = bn();
    BigNum e = bn();
    bool weak_rng = false;
};
using Materials = std::vector<Material>;

struct SubmissionError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

using Submitter = bool (*)(const Material&);
[[nodiscard]] bool submit_factors(const Material& key);
[[nodiscard]] bool submit_factors_quick(const Material& key);

// Internal interface used by the synthetic-only test suite.
[[nodiscard]] Materials generate_material(Flaw flaw);
[[nodiscard]] bool validate_material(const Materials& keys, Flaw intended);
// Compare only challenges generated locally in the current batch.
[[nodiscard]] bool independent_of(const Challenge& generated,
                                  std::span<const PublicKey> previous);
[[nodiscard]] Challenge generate(Flaw flaw, Submitter submit = submit_factors,
                                 std::span<const PublicKey> previous = {});
[[nodiscard]] bool valid_submission_reply(std::string_view response);

} // namespace flawrsa

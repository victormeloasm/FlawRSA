#include "challenge.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <ctime>
#include <limits>
#include <utility>

namespace flawrsa {
namespace {

constexpr int modulus_bits = 2048;
constexpr int prime_bits = 1024;
constexpr int close_gap_bits = 256;
constexpr int close_limit_bits = 512;
constexpr int small_factor_bits = 64;
constexpr int small_d_bits = 128;
constexpr BN_ULONG exponent = 65537;
constexpr unsigned smooth_bound = 65536;

void require(bool ok, const char* message)
{
    if (!ok) {
        throw std::runtime_error(message);
    }
}

void copy(BIGNUM* dest, const BIGNUM* src)
{
    require(BN_copy(dest, src) != nullptr, "BIGNUM copy failed");
}

// Random numeric parameters, never category selection.
std::uint32_t uniform(std::uint32_t bound)
{
    require(bound != 0U, "Empty CSPRNG range");
    const std::uint32_t threshold = (0U - bound) % bound;
    std::uint32_t value = 0;
    do {
        require(RAND_priv_bytes(reinterpret_cast<unsigned char*>(&value),
                                static_cast<int>(sizeof(value))) == 1,
                "OpenSSL CSPRNG failed");
    } while (value < threshold);
    const auto result = value % bound;
    OPENSSL_cleanse(&value, sizeof(value));
    return result;
}

bool prime(const BIGNUM* value, BN_CTX* ctx)
{
    const int result = BN_check_prime(value, ctx, nullptr);
    require(result >= 0, "Primality check failed");
    return result == 1;
}

void random_prime(BIGNUM* out, int bits, BN_CTX* ctx,
                  const BIGNUM* add = nullptr, const BIGNUM* rem = nullptr)
{
    require(BN_generate_prime_ex2(out, bits, 0, add, rem, nullptr, ctx) == 1,
            "Prime generation failed");
}

void set_public(Material& key, BN_CTX* ctx)
{
    require(BN_mul(key.n.get(), key.p.get(), key.q.get(), ctx) == 1,
            "RSA multiplication failed");
    require(BN_set_word(key.e.get(), exponent) == 1,
            "Exponent initialization failed");
}

void standard_pair(Material& key, BN_CTX* ctx)
{
    random_prime(key.p.get(), prime_bits, ctx);
    do {
        random_prime(key.q.get(), prime_bits, ctx);
    } while (BN_cmp(key.p.get(), key.q.get()) == 0);
    set_public(key, ctx);
}

bool close_pair(Material& key, BN_CTX* ctx)
{
    random_prime(key.p.get(), prime_bits, ctx);
    auto offset = bn();
    require(BN_priv_rand(offset.get(), close_gap_bits, BN_RAND_TOP_ONE,
                         BN_RAND_BOTTOM_ANY) == 1 &&
            BN_clear_bit(offset.get(), 0) == 1 &&
            BN_add(key.q.get(), key.p.get(), offset.get()) == 1,
            "Close-prime offset failed");
    for (unsigned i = 0; i < 8192; ++i) {
        if (BN_num_bits(key.q.get()) != prime_bits) {
            return false;
        }
        if (prime(key.q.get(), ctx)) {
            set_public(key, ctx);
            return true;
        }
        require(BN_add_word(key.q.get(), 2) == 1, "Prime search failed");
    }
    return false;
}

// Only the synthetic weak-PRNG generator uses libc rand().
struct WeakSeed {
    WeakSeed() { std::srand(static_cast<unsigned int>(std::time(nullptr))); }
    ~WeakSeed() { std::srand(0U); }
    WeakSeed(const WeakSeed&) = delete;
    WeakSeed& operator=(const WeakSeed&) = delete;
};

bool weak_prime(BIGNUM* out, BN_CTX* ctx)
{
    struct Buffer {
        std::array<unsigned char, 128> bytes{};
        ~Buffer() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
    } buffer;

    for (unsigned i = 0; i < 65536; ++i) {
        for (auto& byte : buffer.bytes) {
            byte = static_cast<unsigned char>(std::rand() & 0xff);
        }
        buffer.bytes.front() |= 0xc0U;
        buffer.bytes.back() |= 1U;
        require(BN_bin2bn(buffer.bytes.data(), static_cast<int>(buffer.bytes.size()),
                          out) != nullptr, "Weak candidate conversion failed");
        if (prime(out, ctx)) {
            return true;
        }
    }
    return false;
}

bool small_exponent(Material& key, BN_CTX* ctx)
{
    standard_pair(key, ctx);
    auto a = bn();
    auto b = bn();
    auto phi = bn();
    auto d = bn();
    auto gcd = bn();
    copy(a.get(), key.p.get());
    copy(b.get(), key.q.get());
    require(BN_sub_word(a.get(), 1) == 1 &&
            BN_sub_word(b.get(), 1) == 1 &&
            BN_mul(phi.get(), a.get(), b.get(), ctx) == 1,
            "Euler totient failed");

    for (unsigned i = 0; i < 128; ++i) {
        require(BN_priv_rand(d.get(), small_d_bits, BN_RAND_TOP_ONE,
                             BN_RAND_BOTTOM_ODD) == 1 &&
                BN_gcd(gcd.get(), d.get(), phi.get(), ctx) == 1,
                "Private exponent candidate failed");
        if (!BN_is_one(gcd.get())) {
            continue;
        }
        // Use phi, not lambda, to establish the ordinary RSA relation.
        require(BN_mod_inverse(key.e.get(), d.get(), phi.get(), ctx) != nullptr,
                "Public exponent inversion failed");
        return true;
    }
    return false;
}

const std::vector<unsigned>& small_primes()
{
    static const auto primes = [] {
        std::vector<bool> composite(smooth_bound + 1U, false);
        std::vector<unsigned> result;
        for (unsigned x = 2; x <= smooth_bound; ++x) {
            if (composite[x]) {
                continue;
            }
            result.push_back(x);
            if (x <= smooth_bound / x) {
                for (unsigned j = x * x; j <= smooth_bound; j += x) {
                    composite[j] = true;
                }
            }
        }
        return result;
    }();
    return primes;
}

struct Smoothness {
    bool smooth;
    bool power_smooth;
};

Smoothness smoothness(const BIGNUM* value, bool plus)
{
    auto remainder = bn();
    copy(remainder.get(), value);
    require((plus ? BN_add_word(remainder.get(), 1)
                  : BN_sub_word(remainder.get(), 1)) == 1,
            "Smoothness operand failed");
    bool powers_ok = true;
    for (const unsigned factor : small_primes()) {
        std::uint64_t power = 1;
        while (!BN_is_one(remainder.get())) {
            const auto rem = BN_mod_word(remainder.get(), factor);
            require(rem != static_cast<BN_ULONG>(-1), "Smoothness modulo failed");
            if (rem != 0) {
                break;
            }
            require(BN_div_word(remainder.get(), factor) == 0,
                    "Smoothness division failed");
            if (power <= smooth_bound) {
                power *= factor;
                if (power > smooth_bound) {
                    powers_ok = false;
                }
            }
        }
        if (BN_is_one(remainder.get())) {
            return {true, powers_ok};
        }
    }
    return {false, false};
}

// Construct an even product of distinct small primes. The final prime
// multiplier is selected from the interval that gives the desired bit length.
bool smooth_prime(BIGNUM* out, bool plus, BN_CTX* ctx)
{
    const auto& primes = small_primes();
    const auto first_large = static_cast<std::size_t>(
        std::lower_bound(primes.begin(), primes.end(), 16384U) - primes.begin());

    auto product = bn();
    auto low = bn();
    auto high = bn();
    auto lower = bn();
    auto upper = bn();
    auto rem = bn();

    // Keep p close to the ordinary 1024-bit prime size range.
    require(BN_set_word(low.get(), 3) == 1 &&
            BN_lshift(low.get(), low.get(), 1022) == 1 &&
            BN_set_bit(high.get(), 1024) == 1 &&
            BN_sub_word(high.get(), 2) == 1,
            "Smooth-prime bounds failed");

    for (unsigned attempt = 0; attempt < 32768; ++attempt) {
        struct UsedFactors {
            std::vector<unsigned char> values;
            explicit UsedFactors(std::size_t count) : values(count, 0U) {}
            ~UsedFactors() { OPENSSL_cleanse(values.data(), values.size()); }
        } buffer{primes.size()};
        auto& used = buffer.values;
        used[0] = 1U; // 2 occurs exactly once.
        require(BN_set_word(product.get(), 2) == 1, "Smooth product failed");

        while (BN_num_bits(product.get()) < 1008) {
            const auto index = first_large + uniform(
                static_cast<std::uint32_t>(primes.size() - first_large));
            if (used[index]) {
                continue;
            }
            used[index] = 1U;
            require(BN_mul_word(product.get(), primes[index]) == 1,
                    "Smooth product multiplication failed");
        }

        require(BN_div(lower.get(), rem.get(), low.get(), product.get(), ctx) == 1,
                "Smooth lower bound failed");
        if (!BN_is_zero(rem.get())) {
            require(BN_add_word(lower.get(), 1) == 1, "Smooth bound rounding failed");
        }
        require(BN_div(upper.get(), nullptr, high.get(), product.get(), ctx) == 1,
                "Smooth upper bound failed");

        const BN_ULONG lo = BN_get_word(lower.get());
        const BN_ULONG hi = BN_get_word(upper.get());
        if (lo > smooth_bound || hi < 3) {
            continue;
        }
        const auto begin = std::lower_bound(primes.begin(), primes.end(),
                                             static_cast<unsigned>(lo));
        const auto end = std::upper_bound(primes.begin(), primes.end(),
            static_cast<unsigned>(std::min<BN_ULONG>(hi, smooth_bound)));
        if (begin >= end) {
            continue;
        }
        const auto index = static_cast<std::size_t>(begin - primes.begin()) +
            uniform(static_cast<std::uint32_t>(end - begin));
        if (used[index]) {
            continue;
        }

        copy(out, product.get());
        require(BN_mul_word(out, primes[index]) == 1 &&
                (plus ? BN_sub_word(out, 1) : BN_add_word(out, 1)) == 1,
                "Smooth prime candidate failed");
        if (BN_num_bits(out) == prime_bits && prime(out, ctx)) {
            return true;
        }
    }
    return false;
}

bool algebraic_pair(Material& key, BN_CTX* ctx)
{
    auto add = bn();
    auto rem = bn();
    auto t = bn();
    require(BN_set_word(add.get(), 8) == 1 && BN_one(rem.get()) == 1,
            "Algebraic congruence failed");

    // q = 4t + 1 with even t; derive and check p = 3t + 1.
    for (unsigned attempt = 0; attempt < 8192; ++attempt) {
        random_prime(key.q.get(), prime_bits, ctx, add.get(), rem.get());
        copy(t.get(), key.q.get());
        require(BN_sub_word(t.get(), 1) == 1 &&
                BN_div_word(t.get(), 4) == 0,
                "Algebraic parameter failed");
        copy(key.p.get(), t.get());
        require(BN_mul_word(key.p.get(), 3) == 1 &&
                BN_add_word(key.p.get(), 1) == 1,
                "Algebraic prime construction failed");
        if (BN_num_bits(key.p.get()) != prime_bits ||
            BN_num_bits(key.q.get()) != prime_bits) {
            continue;
        }
        set_public(key, ctx);
        if (BN_num_bits(key.n.get()) == modulus_bits &&
            prime(key.p.get(), ctx)) {
            return true;
        }
    }
    return false;
}

void conventional_evp(Material& key)
{
    using PKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Pctx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
    Pctx gen{EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), &EVP_PKEY_CTX_free};
    auto e = bn();
    require(gen != nullptr && BN_set_word(e.get(), exponent) == 1 &&
            EVP_PKEY_keygen_init(gen.get()) == 1 &&
            EVP_PKEY_CTX_set_rsa_keygen_bits(gen.get(), modulus_bits) == 1 &&
            EVP_PKEY_CTX_set1_rsa_keygen_pubexp(gen.get(), e.get()) == 1,
            "Conventional RSA initialization failed");
    EVP_PKEY* raw = nullptr;
    const int result = EVP_PKEY_generate(gen.get(), &raw);
    PKey pkey{raw, &EVP_PKEY_free};
    require(result == 1 && pkey != nullptr, "Conventional RSA generation failed");
    Pctx check{EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr),
               &EVP_PKEY_CTX_free};
    require(check != nullptr && EVP_PKEY_pairwise_check(check.get()) == 1,
            "Conventional RSA pairwise validation failed");

    const auto extract = [&](BIGNUM* destination, const char* name) {
        BIGNUM* value = nullptr;
        const int ok = EVP_PKEY_get_bn_param(pkey.get(), name, &value);
        BigNum owned{value, &BN_clear_free};
        require(ok == 1 && owned != nullptr, "RSA parameter extraction failed");
        copy(destination, owned.get());
    };
    extract(key.p.get(), OSSL_PKEY_PARAM_RSA_FACTOR1);
    extract(key.q.get(), OSSL_PKEY_PARAM_RSA_FACTOR2);
    extract(key.n.get(), OSSL_PKEY_PARAM_RSA_N);
    extract(key.e.get(), OSSL_PKEY_PARAM_RSA_E);
}

constexpr unsigned flag(Flaw flaw)
{
    return 1U << static_cast<unsigned>(flaw);
}

// Evaluate only the synthetic factors; no factoring from public input.
bool classify(const Material& key, unsigned& flags, BN_CTX* ctx)
{
    const auto* p = key.p.get();
    const auto* q = key.q.get();
    const auto* n = key.n.get();
    const auto* e = key.e.get();
    if (BN_is_negative(p) || BN_is_negative(q) || BN_is_negative(n) ||
        BN_is_negative(e) || BN_cmp(p, q) == 0 ||
        !BN_is_odd(p) || !BN_is_odd(q) || BN_num_bits(n) != modulus_bits ||
        !BN_is_odd(e) || BN_num_bits(e) < 2 || BN_cmp(e, n) >= 0 ||
        !prime(p, ctx) || !prime(q, ctx)) {
        return false;
    }

    auto product = bn();
    auto gap = bn();
    auto a = bn();
    auto b = bn();
    auto gcd = bn();
    auto quotient = bn();
    auto lambda = bn();
    auto phi = bn();
    auto d = bn();
    auto residue = bn();

    require(BN_mul(product.get(), p, q, ctx) == 1, "Modulus validation failed");
    if (BN_cmp(product.get(), n) != 0) {
        return false;
    }

    const BIGNUM* lo = BN_cmp(p, q) < 0 ? p : q;
    const BIGNUM* hi = BN_cmp(p, q) < 0 ? q : p;
    require(BN_sub(gap.get(), hi, lo) == 1, "Distance validation failed");

    if (BN_num_bits(gap.get()) <= close_limit_bits) {
        flags |= flag(Flaw::close_primes);
    }
    if (BN_num_bits(lo) <= 256) {
        flags |= flag(Flaw::unbalanced);
    }
    if (key.weak_rng) {
        flags |= flag(Flaw::weak_prng);
    }

    copy(a.get(), lo);
    copy(b.get(), hi);
    require(BN_sub_word(a.get(), 1) == 1 &&
            BN_sub_word(b.get(), 1) == 1 &&
            BN_mul(phi.get(), a.get(), b.get(), ctx) == 1 &&
            BN_gcd(gcd.get(), a.get(), b.get(), ctx) == 1 &&
            BN_div(quotient.get(), nullptr, a.get(), gcd.get(), ctx) == 1 &&
            BN_mul(lambda.get(), quotient.get(), b.get(), ctx) == 1 &&
            BN_gcd(gcd.get(), e, lambda.get(), ctx) == 1,
            "RSA totient validation failed");
    if (!BN_is_one(gcd.get())) {
        return false;
    }
    require(BN_mod_inverse(d.get(), e, lambda.get(), ctx) != nullptr &&
            BN_mod_mul(residue.get(), e, d.get(), lambda.get(), ctx) == 1,
            "RSA inverse validation failed");
    if (!BN_is_one(residue.get())) {
        return false;
    }
    if (BN_num_bits(d.get()) <= 256) {
        flags |= flag(Flaw::small_d);
        require(BN_mod_mul(residue.get(), e, d.get(), phi.get(), ctx) == 1,
                "Small exponent validation failed");
        if (BN_num_bits(d.get()) != small_d_bits || !BN_is_one(residue.get())) {
            return false;
        }
    } else if (BN_num_bits(d.get()) <= prime_bits) {
        // Exclude intermediate-size private exponents conservatively.
        return false;
    }

    if (smoothness(p, false).smooth || smoothness(q, false).smooth) {
        flags |= flag(Flaw::p_minus_1);
    }
    if (smoothness(p, true).smooth || smoothness(q, true).smooth) {
        flags |= flag(Flaw::p_plus_1);
    }

    require(BN_mul_word(a.get(), 4) == 1 && BN_mul_word(b.get(), 3) == 1,
            "Algebraic relationship validation failed");
    if (BN_cmp(a.get(), b.get()) == 0) {
        flags |= flag(Flaw::algebraic);
    }
    return true;
}

std::string public_decimal(const BIGNUM* value)
{
    const auto free_string = [](char* p) { OPENSSL_free(p); };
    std::unique_ptr<char, decltype(free_string)> str{BN_bn2dec(value), free_string};
    require(str != nullptr, "Public decimal conversion failed");
    return std::string{str.get()};
}

} // namespace

BigNum bn()
{
    BigNum value{BN_secure_new(), &BN_clear_free};
    require(value != nullptr, "BIGNUM allocation failed");
    return value;
}

Context context()
{
    Context ctx{BN_CTX_secure_new(), &BN_CTX_free};
    require(ctx != nullptr, "BN_CTX allocation failed");
    return ctx;
}

bool validate_material(const Materials& keys, Flaw intended)
{
    if (static_cast<std::uint32_t>(intended) >= category_count) {
        return false;
    }
    const bool shared = intended == Flaw::shared_prime;
    if (keys.size() != (shared ? 2U : 1U)) {
        return false;
    }
    auto ctx = context();
    unsigned all_flags = 0;
    for (const auto& key : keys) {
        unsigned found = 0;
        if (!classify(key, found, ctx.get())) {
            return false;
        }
        const auto* p = key.p.get();
        const auto* q = key.q.get();
        if (intended != Flaw::unbalanced &&
            (BN_num_bits(p) != prime_bits || BN_num_bits(q) != prime_bits)) {
            return false;
        }
        if (intended != Flaw::small_d && !BN_is_word(key.e.get(), exponent)) {
            return false;
        }
        if (intended == Flaw::unbalanced &&
            (std::min(BN_num_bits(p), BN_num_bits(q)) != small_factor_bits ||
             std::max(BN_num_bits(p), BN_num_bits(q)) != modulus_bits - small_factor_bits)) {
            return false;
        }
        if (intended == Flaw::close_primes) {
            auto gap = bn();
            require(BN_usub(gap.get(), BN_cmp(p, q) > 0 ? p : q,
                            BN_cmp(p, q) > 0 ? q : p) == 1,
                    "Target gap validation failed");
            if (BN_num_bits(gap.get()) != close_gap_bits) {
                return false;
            }
        }
        if (intended == Flaw::p_minus_1 &&
            !smoothness(p, false).power_smooth && !smoothness(q, false).power_smooth) {
            return false;
        }
        if (intended == Flaw::p_plus_1 &&
            !smoothness(p, true).power_smooth && !smoothness(q, true).power_smooth) {
            return false;
        }
        all_flags |= found;
    }
    if (shared) {
        auto g = bn();
        require(BN_gcd(g.get(), keys[0].n.get(), keys[1].n.get(), ctx.get()) == 1,
                "Shared-factor validation failed");
        if (BN_is_one(g.get()) || BN_cmp(g.get(), keys[0].n.get()) == 0 ||
            BN_cmp(g.get(), keys[1].n.get()) == 0 ||
            BN_num_bits(g.get()) != prime_bits) {
            return false;
        }
        all_flags |= flag(Flaw::shared_prime);
    }
    return all_flags == (intended == Flaw::factordb ? 0U : flag(intended));
}

Materials generate_material(Flaw flaw)
{
    auto ctx = context();

    // Keep the weak generator's single time seed across all internal retries.
    const auto seed = flaw == Flaw::weak_prng ? std::make_unique<WeakSeed>() : nullptr;

    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        Materials keys;
        keys.emplace_back();
        auto& key = keys.front();
        bool generated = true;

        switch (flaw) {
        case Flaw::close_primes:
            generated = close_pair(key, ctx.get());
            break;
        case Flaw::unbalanced:
            random_prime(key.p.get(), small_factor_bits, ctx.get());
            random_prime(key.q.get(), modulus_bits - small_factor_bits, ctx.get());
            set_public(key, ctx.get());
            break;
        case Flaw::shared_prime: {
            standard_pair(key, ctx.get());
            keys.emplace_back();
            // Vector may have reallocated; use fresh references.
            auto& first = keys[0];
            auto& second = keys[1];
            copy(second.p.get(), first.p.get());
            do {
                random_prime(second.q.get(), prime_bits, ctx.get());
            } while (BN_cmp(second.q.get(), first.p.get()) == 0 ||
                     BN_cmp(second.q.get(), first.q.get()) == 0);
            set_public(second, ctx.get());
            break;
        }
        case Flaw::weak_prng:
            key.weak_rng = true;
            generated = weak_prime(key.p.get(), ctx.get()) &&
                        weak_prime(key.q.get(), ctx.get());
            if (generated) {
                set_public(key, ctx.get());
            }
            break;
        case Flaw::small_d:
            generated = small_exponent(key, ctx.get());
            break;
        case Flaw::p_minus_1:
        case Flaw::p_plus_1:
            generated = smooth_prime(key.p.get(), flaw == Flaw::p_plus_1, ctx.get());
            if (generated) {
                random_prime(key.q.get(), prime_bits, ctx.get());
                set_public(key, ctx.get());
            }
            break;
        case Flaw::algebraic:
            generated = algebraic_pair(key, ctx.get());
            break;
        case Flaw::factordb:
            conventional_evp(key);
            break;
        default:
            throw std::runtime_error("Invalid challenge category");
        }
        if (!generated && (flaw == Flaw::p_minus_1 ||
                           flaw == Flaw::p_plus_1 || flaw == Flaw::algebraic)) {
            throw std::runtime_error("Bounded structured-prime search exhausted");
        }
        if (generated && validate_material(keys, flaw)) {
            return keys;
        }
    }
    throw std::runtime_error("Challenge generation retry limit reached");
}

bool independent_of(const Challenge& generated, std::span<const PublicKey> previous)
{
    if (generated.empty()) { return false; }
    if (previous.empty()) { return true; }

    const auto parse_public = [](const std::string& decimal) {
        BIGNUM* raw = nullptr;
        const int count = BN_dec2bn(&raw, decimal.c_str());
        BigNum value{raw, &BN_clear_free};
        require(count > 0 && value != nullptr &&
                static_cast<std::size_t>(count) == decimal.size() &&
                !BN_is_negative(value.get()) && BN_num_bits(value.get()) == modulus_bits,
                "Invalid internal public modulus");
        return value;
    };

    auto ctx = context();
    auto gcd = bn();
    for (const auto& current : generated) {
        const auto n = parse_public(current.n);
        for (const auto& earlier : previous) {
            const auto other = parse_public(earlier.n);
            require(BN_gcd(gcd.get(), n.get(), other.get(), ctx.get()) == 1,
                    "Batch independence check failed");
            if (!BN_is_one(gcd.get())) {
                return false;
            }
        }
    }
    return true;
}

Challenge generate(Flaw flaw, Submitter submit, std::span<const PublicKey> previous)
{
    for (unsigned retry = 0; retry < 16; ++retry) {
        auto keys = generate_material(flaw);

        Challenge result;
        result.reserve(keys.size());
        for (const auto& key : keys) {
            result.push_back({public_decimal(key.n.get()), public_decimal(key.e.get())});
        }

        // Verify independence from earlier, locally generated categories BEFORE
        // allowing any public file to be written or disposable factors published.
        // The intended shared pair is checked within validate_material().
        if (!independent_of(result, previous)) {
            continue;
        }
        if (flaw == Flaw::factordb && (submit == nullptr || !submit(keys.front()))) {
            throw SubmissionError("FactorDB submission failed or was not confirmed");
        }
        return result;
    }
    throw std::runtime_error("Batch independence retry limit reached");
}

} // namespace flawrsa

#include "challenge.hpp"
#include "selection.hpp"

#include <openssl/bn.h>
#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <system_error>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using flawrsa::Flaw;

void expect(bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void expect_public(const flawrsa::Challenge& output)
{
    expect(!output.empty(), "Public challenge is empty");
    for (const auto& item : output) {
        expect(!item.n.empty() && item.n.find_first_not_of("0123456789") ==
                   std::string::npos &&
               !item.e.empty() && item.e.find_first_not_of("0123456789") ==
                   std::string::npos,
               "Public output is not decimal");
        BIGNUM* raw = nullptr;
        const int parsed = BN_dec2bn(&raw, item.n.c_str());
        flawrsa::BigNum n{raw, &BN_clear_free};
        expect(parsed > 0 && n && BN_num_bits(n.get()) == 2048,
               "Public modulus is not 2048 bits");
    }
}

std::string public_text(const BIGNUM* value)
{
    char* raw = BN_bn2dec(value);
    expect(raw != nullptr, "Public test conversion failed");
    const auto release = [](char* data) { OPENSSL_free(data); };
    const std::unique_ptr<char, decltype(release)> owned{raw, release};
    return std::string{owned.get()};
}

// Independently check every prime power against the release bound without
// using the production prime sieve or smoothness classifier.
bool bounded_prime_powers(const BIGNUM* value, bool plus)
{
    auto remainder = flawrsa::bn();
    expect(BN_copy(remainder.get(), value) != nullptr, "Test copy failed");
    expect((plus ? BN_add_word(remainder.get(), 1) :
                   BN_sub_word(remainder.get(), 1)) == 1, "Test adjustment failed");
    constexpr unsigned bound = 65536;
    for (unsigned i = 2; i <= bound && !BN_is_one(remainder.get()); ++i) {
        std::uint64_t power = 1;
        for (;;) {
            const auto residue = BN_mod_word(remainder.get(), i);
            expect(residue != static_cast<BN_ULONG>(-1), "Test modulo failed");
            if (residue != 0) { break; }
            expect(BN_div_word(remainder.get(), i) == 0, "Test division failed");
            power *= i;
            if (power > bound) { return false; }
            if (BN_is_one(remainder.get())) { break; }
        }
    }
    return BN_is_one(remainder.get());
}

void test_definition(const flawrsa::Material& key, Flaw flaw)
{
    const auto* p = key.p.get();
    const auto* q = key.q.get();
    const auto* low = BN_cmp(p, q) < 0 ? p : q;
    const auto* high = BN_cmp(p, q) < 0 ? q : p;
    expect(BN_cmp(p, q) != 0, "Repeated factor in a modulus");
    expect(key.weak_rng == (flaw == Flaw::weak_prng), "Unexpected RNG provenance");
    if (flaw == Flaw::unbalanced) {
        expect(BN_num_bits(low) == 64 && BN_num_bits(high) == 1984,
               "Incorrect unbalanced factor size");
    } else {
        expect(BN_num_bits(p) == 1024 && BN_num_bits(q) == 1024,
               "Incorrect balanced factor size");
    }
    if (flaw != Flaw::small_d) {
        expect(BN_is_word(key.e.get(), 65537), "Wrong conventional exponent");
    }

    auto a = flawrsa::bn();
    auto b = flawrsa::bn();
    auto phi = flawrsa::bn();
    auto d = flawrsa::bn();
    auto ctx = flawrsa::context();
    switch (flaw) {
    case Flaw::close_primes:
        expect(BN_sub(a.get(), high, low) == 1 && BN_num_bits(a.get()) == 256,
               "Incorrect prime gap");
        break;
    case Flaw::small_d:
        expect(BN_copy(a.get(), p) != nullptr && BN_copy(b.get(), q) != nullptr &&
               BN_sub_word(a.get(), 1) == 1 && BN_sub_word(b.get(), 1) == 1 &&
               BN_mul(phi.get(), a.get(), b.get(), ctx.get()) == 1 &&
               BN_mod_inverse(d.get(), key.e.get(), phi.get(), ctx.get()) != nullptr &&
               BN_num_bits(d.get()) == 128,
               "Small private exponent definition failed");
        break;
    case Flaw::p_minus_1:
        expect(bounded_prime_powers(p, false) || bounded_prime_powers(q, false),
               "Predecessor prime-power bound failed");
        break;
    case Flaw::p_plus_1:
        expect(bounded_prime_powers(p, true) || bounded_prime_powers(q, true),
               "Successor prime-power bound failed");
        break;
    case Flaw::algebraic:
        expect(BN_copy(a.get(), low) != nullptr && BN_copy(b.get(), high) != nullptr &&
               BN_sub_word(a.get(), 1) == 1 && BN_sub_word(b.get(), 1) == 1 &&
               BN_mul_word(a.get(), 4) == 1 && BN_mul_word(b.get(), 3) == 1 &&
               BN_cmp(a.get(), b.get()) == 0,
               "Algebraic relation failed");
        break;
    default:
        break;
    }
}

void test_all_material()
{
    flawrsa::Challenge previous;
    for (std::uint32_t id = 0; id < flawrsa::category_count; ++id) {
        const auto flaw = static_cast<Flaw>(id);
        auto keys = flawrsa::generate_material(flaw);
        expect(keys.size() == (flaw == Flaw::shared_prime ? 2U : 1U),
               "Wrong key count");
        expect(flawrsa::validate_material(keys, flaw), "Cross-validation failed");
        const auto wrong = flaw == Flaw::factordb ? Flaw::close_primes : Flaw::factordb;
        expect(!flawrsa::validate_material(keys, wrong), "Wrong category was accepted");

        auto ctx = flawrsa::context();
        auto n = flawrsa::bn();
        flawrsa::Challenge current;
        for (const auto& key : keys) {
            test_definition(key, flaw);
            current.push_back({public_text(key.n.get()), public_text(key.e.get())});
            expect(BN_mul(n.get(), key.p.get(), key.q.get(), ctx.get()) == 1 &&
                   BN_cmp(n.get(), key.n.get()) == 0 &&
                   BN_num_bits(key.n.get()) == 2048, "Modulus invariant failed");
        }
        if (flaw == Flaw::shared_prime) {
            auto shared = flawrsa::bn();
            expect(BN_gcd(shared.get(), keys[0].n.get(), keys[1].n.get(), ctx.get()) == 1 &&
                   BN_cmp(shared.get(), keys[0].p.get()) == 0 &&
                   BN_cmp(shared.get(), keys[1].p.get()) == 0,
                   "Shared prime invariant failed");
        }

        expect(flawrsa::independent_of(current, previous),
               "Independent synthetic category shared a factor");
        expect(!flawrsa::independent_of(current, current),
               "Duplicate synthetic modulus was accepted across categories");
        previous.insert(previous.end(), current.begin(), current.end());

        // Negative control: corrupt a synthetic modulus without altering factors.
        expect(BN_add_word(keys[0].n.get(), 2) == 1, "Test mutation failed");
        expect(!flawrsa::validate_material(keys, flaw), "Corrupt modulus was accepted");
        std::cout << "PASS category " << id + 1U << '\n';
    }
}

bool fake_success(const flawrsa::Material& key)
{
    auto product = flawrsa::bn();
    auto ctx = flawrsa::context();
    return BN_mul(product.get(), key.p.get(), key.q.get(), ctx.get()) == 1 &&
           BN_cmp(product.get(), key.n.get()) == 0;
}

bool fake_failure(const flawrsa::Material&) { return false; }

void test_submission()
{
    const auto output = flawrsa::generate(Flaw::factordb, fake_success);
    expect_public(output);
    expect(output.size() == 1U && output[0].e == "65537", "Conventional RSA output failed");

    bool threw = false;
    try {
        static_cast<void>(flawrsa::generate(Flaw::factordb, fake_failure));
    } catch (const flawrsa::SubmissionError&) {
        threw = true;
    }
    expect(threw, "Failed FactorDB submission accepted");
}

void test_reply()
{
    using flawrsa::valid_submission_reply;
    expect(valid_submission_reply(
        R"({"jsonrpc":"2.0","id":1,"result":{"id":123,"status":"FF","created_ids":[1,2]}})"),
        "Valid acknowledgement rejected");
    expect(valid_submission_reply(
        R"({"result":{"status":"FF","id":"90000000000000000001"},"id":1,"jsonrpc":"2.0"})"),
        "String server ID rejected");
    expect(valid_submission_reply(
        R"({"id":1,"jsonrpc":"2.0","result":{"id":{"kind":"stored","fid":123456,"text":"#123456"},"status":"FF","created_ids":[123456,12,34]}})"),
        "Structured stored FactorDB ID rejected");
    expect(valid_submission_reply(
        R"({"id":1,"jsonrpc":"2.0","result":{"id":{"fid":"12345678901234567890","text":"redacted","kind":"stored"},"status":"FF"}})"),
        "Structured string FID rejected");
    constexpr std::array<std::string_view, 15> rejected{
        R"({"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"status FF"}})",
        R"({"jsonrpc":"2.0","id":null,"error":{"code":-32602,"message":"Invalid params"}})",
        R"({"jsonrpc":"2.0","id":null,"result":{"id":123,"status":"FF"}})",
        R"({"jsonrpc":"2.0","id":1,"result":{"id":123,"status":"CF"}})",
        R"({"jsonrpc":"2.0","id":2,"result":{"id":123,"status":"FF"}})",
        R"({"jsonrpc":"2.0","id":1,"result":{"id":123,"status":"FF"},"error":null})",
        R"({"jsonrpc":"2.0","id":1,"result":{"id":123,"status":"FF"}} trailing)",
        R"({"jsonrpc":"2.0","id":1,"result":{"id":null,"status":"FF"}})",
        R"({"jsonrpc":"2.0","id":1,"result":{"id":123,"status":"FF","status":"CF"}})",
        R"({"jsonrpc":"2.0","id":1,"result":{"id":123,"status":"FF")",
        "<html>HTTP 200</html>",
        R"({"id":1,"jsonrpc":"2.0","result":{"id":{"kind":"literal","text":"15"},"status":"FF"}})",
        R"({"id":1,"jsonrpc":"2.0","result":{"id":{"kind":"expr","text":"123"},"status":"FF"}})",
        R"({"id":1,"jsonrpc":"2.0","result":{"id":{"kind":"stored","fid":0},"status":"FF"}})",
        R"({"id":1,"jsonrpc":"2.0","result":{"id":{"kind":"stored","fid":1,"fid":2},"status":"FF"}})"
    };
    for (auto sample : rejected) {
        expect(!valid_submission_reply(sample), "Invalid acknowledgement accepted");
    }
}

void test_selection()
{
    std::vector<std::uint32_t> bounds;
    std::vector<Flaw> tried;
    const auto fake = [](Flaw) { return flawrsa::Challenge{{"123", "65537"}}; };

    const auto fallback = flawrsa::random_challenge(
        [&](std::uint32_t bound) {
            bounds.push_back(bound);
            return bound == 9U ? 8U : 2U;
        },
        [&](Flaw flaw) {
            tried.push_back(flaw);
            if (flaw == Flaw::factordb) {
                throw flawrsa::SubmissionError("mock offline");
            }
            return fake(flaw);
        });
    expect(bounds == std::vector<std::uint32_t>{9, 8} &&
           tried == std::vector<Flaw>{Flaw::factordb, Flaw::shared_prime} &&
           fallback.size() == 1U, "Silent offline selection contract failed");

    for (std::uint32_t id = 0; id < flawrsa::category_count; ++id) {
        unsigned draws = 0;
        const auto output = flawrsa::random_challenge(
            [&](std::uint32_t bound) {
                expect(bound == 9U, "Unexpected fallback draw");
                ++draws;
                return id;
            },
            [&](Flaw flaw) {
                expect(static_cast<std::uint32_t>(flaw) == id, "Selection changed");
                return fake(flaw);
            });
        expect(draws == 1U && output.size() == 1U, "Successful selection retried");
    }

    bool threw = false;
    unsigned draws = 0;
    try {
        static_cast<void>(flawrsa::random_challenge(
            [&](std::uint32_t) { ++draws; return 0U; },
            [](Flaw) -> flawrsa::Challenge { throw std::runtime_error("mock failure"); }));
    } catch (const std::runtime_error&) {
        threw = true;
    }
    expect(threw && draws == 1U, "Unrelated failure triggered fallback");
}

} // namespace

int main(int argc, char* argv[])
{
    unsigned rounds = 1;
    if (argc != 1) {
        if (argc != 3 || std::string_view{argv[1]} != "--stress") {
            std::cerr << "Usage: FlawRSA-tests [--stress ROUNDS]\n";
            return 2;
        }
        const std::string_view argument{argv[2]};
        const auto parsed = std::from_chars(argument.data(),
                                            argument.data() + argument.size(), rounds);
        if (parsed.ec != std::errc{} || parsed.ptr != argument.data() + argument.size() ||
            rounds == 0 || rounds > 100) {
            std::cerr << "Stress rounds must be between 1 and 100.\n";
            return 2;
        }
    }
    try {
        test_reply();
        test_selection();
        std::cout << "PASS submission reply parser and random selection\n";
        for (unsigned i = 0; i < rounds; ++i) {
            std::cout << "Generation test round " << i + 1U << '/' << rounds << '\n';
            test_all_material();
        }
        test_submission();
        std::cout << "PASS mocked FactorDB submission\n";
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
    return 0;
}

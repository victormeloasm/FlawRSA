#include "challenge.hpp"
#include "selection.hpp"

#include <sodium.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace {

struct Category {
    std::string_view title;
    const char* filename;
};

constexpr std::array<Category, flawrsa::category_count> categories{{
    {"Excessively close primes", "close_primes.txt"},
    {"Unbalanced primes", "unbalanced_primes.txt"},
    {"Shared prime factors", "shared_prime.txt"},
    {"Weak PRNG", "weak_prng.txt"},
    {"Small private exponent", "small_private_exponent.txt"},
    {"p-1 smoothness", "p_minus_1.txt"},
    {"p+1 smoothness", "p_plus_1.txt"},
    {"Predictable algebraic prime structure", "algebraic_primes.txt"},
    {"FactorDB", "factordb.txt"},
}};

constexpr const char* default_output = "challenge.txt";
constexpr std::string_view version = "1.0.0";

void print_help()
{
    std::cout
        << "FlawRSA - Synthetic RSA challenge generator\n"
        << "Usage: FlawRSA [option]\n\n"
        << "  --list       List challenge categories\n"
        << "  --flaw ID    Generate one challenge in challenge.txt\n"
        << "  --rand          Generate a randomly selected challenge\n"
        << "  -rand           Alias for --rand\n"
        << "  --rand-offline  Random selection among the eight offline categories\n"
        << "  --all           Generate every category in separate TXT files\n"
        << "  --clean         Remove only FlawRSA challenge TXT files in this directory\n"
        << "  --version       Show the release version\n"
        << "  --help          Show this help\n\n"
        << "FactorDB publishes disposable factors publicly.\n"
        << "Generated keys must never be used in production.\n";
}

void print_list()
{
    for (std::size_t i = 0; i < categories.size(); ++i) {
        std::cout << i + 1U << ". " << categories[i].title << '\n';
    }
    std::cout << "\nFactorDB publishes disposable factors publicly.\n";
}

void write_challenge(const char* filename, const flawrsa::Challenge& challenge)
{
    if (challenge.empty()) { throw std::runtime_error("Empty challenge"); }

    // Use a unique temporary file in the output directory, then replace the
    // destination only after all public parameters were written successfully.
    std::string pattern = std::string{filename} + ".tmp.XXXXXX";
    std::vector<char> temporary(pattern.begin(), pattern.end());
    temporary.push_back('\0');
    const int fd = mkstemp(temporary.data());
    if (fd < 0) { throw std::runtime_error("Output file could not be created"); }

    FILE* stream = fdopen(fd, "w");
    if (stream == nullptr) {
        static_cast<void>(close(fd));
        static_cast<void>(unlink(temporary.data()));
        throw std::runtime_error("Output file could not be opened");
    }

    bool written = true;
    for (std::size_t i = 0; i < challenge.size(); ++i) {
        if ((i != 0 && std::fputc('\n', stream) == EOF) ||
            std::fprintf(stream, "n = %s\ne = %s\n",
                         challenge[i].n.c_str(), challenge[i].e.c_str()) < 0) {
            written = false;
            break;
        }
    }
    if (std::fclose(stream) != 0) { written = false; }
    if (!written || std::rename(temporary.data(), filename) != 0) {
        static_cast<void>(unlink(temporary.data()));
        throw std::runtime_error("Output file could not be written");
    }
}

int generate_all()
{
    bool complete = true;
    flawrsa::Challenge previous;
    for (std::size_t i = 0; i < categories.size(); ++i) {
        std::cout << "Generating " << categories[i].title << "...\n" << std::flush;
        try {
            const auto challenge = flawrsa::generate(static_cast<flawrsa::Flaw>(i),
                                                     flawrsa::submit_factors, previous);
            previous.insert(previous.end(), challenge.begin(), challenge.end());
            write_challenge(categories[i].filename, challenge);
            std::cout << categories[i].filename << ": saved\n";
        } catch (const flawrsa::SubmissionError& error) {
            // Submission errors already identify FactorDB.
            std::cerr << error.what() << '\n';
            complete = false;
        } catch (const std::exception& error) {
            std::cerr << categories[i].title << ": " << error.what() << '\n';
            complete = false;
        }
    }
    return complete ? 0 : 1;
}

int generate_random(bool offline_only = false)
{
    if (sodium_init() < 0) {
        std::cerr << "Challenge generation failed.\n";
        return 1;
    }
    try {
        const auto draw = [](std::uint32_t count) { return randombytes_uniform(count); };
        const auto generate = [](flawrsa::Flaw flaw) {
            return flawrsa::generate(flaw, flawrsa::submit_factors_quick);
        };
        const auto result = offline_only
            ? generate(static_cast<flawrsa::Flaw>(draw(flawrsa::offline_count)))
            : flawrsa::random_challenge(draw, generate);
        write_challenge(default_output, result);
    } catch (...) {
        // All failures other than the internal FactorDB fallback are generic.
        std::cerr << "Challenge generation failed.\n";
        return 1;
    }
    std::cout << "Challenge saved.\n";
    return 0;
}

int clean_challenges()
{
    unsigned removed = 0;
    bool complete = true;

    const auto remove_known_file = [&](const char* filename) {
        struct stat info {};
        if (lstat(filename, &info) != 0) {
            const int code = errno;
            if (code != ENOENT) {
                std::cerr << filename << ": " << std::strerror(code) << '\n';
                complete = false;
            }
            return;
        }
        // Never remove directories, links, or special files. There is no
        // wildcard expansion, recursion, or access outside the current directory.
        if (!S_ISREG(info.st_mode)) {
            std::cerr << filename << ": not a regular file; preserved\n";
            complete = false;
            return;
        }
        if (unlink(filename) == 0) {
            ++removed;
        } else {
            const int code = errno;
            if (code != ENOENT) {
                std::cerr << filename << ": " << std::strerror(code) << '\n';
                complete = false;
            }
        }
    };

    remove_known_file(default_output);
    for (const auto& category : categories) {
        remove_known_file(category.filename);
    }

    std::cout << "Removed " << removed << " challenge file(s).\n";
    return complete ? 0 : 1;
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc == 1) {
        print_help();
        return 0;
    }

    const std::string_view option{argv[1]};
    if (argc == 2 && option == "--help") {
        print_help();
        return 0;
    }
    if (argc == 2 && option == "--version") {
        std::cout << "FlawRSA " << version << '\n';
        return 0;
    }
    if (argc == 2 && option == "--clean") {
        return clean_challenges();
    }
    if (argc == 2 && option == "--rand-offline") {
        return generate_random(true);
    }
    if (argc == 2 && option == "--list") {
        print_list();
        return 0;
    }
    if (argc == 2 && option == "--all") {
        return generate_all();
    }
    if (argc == 2 && (option == "--rand" || option == "-rand")) {
        return generate_random();
    }

    if (argc == 3 && option == "--flaw") {
        const std::string_view argument{argv[2]};
        unsigned id = 0;
        const auto* end = argument.data() + argument.size();
        const auto parsed = std::from_chars(argument.data(), end, id);
        if (parsed.ec != std::errc{} || parsed.ptr != end ||
            id == 0 || id > categories.size()) {
            std::cerr << "Invalid category ID. Use --list.\n";
            return 1;
        }
        try {
            write_challenge(default_output,
                flawrsa::generate(static_cast<flawrsa::Flaw>(id - 1U)));
            std::cout << "Challenge saved.\n";
            return 0;
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }

    std::cerr << "Invalid arguments. Use --help.\n";
    return 1;
}

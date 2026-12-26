#include "challenge.hpp"

#include <curl/curl.h>
#include <openssl/crypto.h>

#include <array>
#include <charconv>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string_view>

namespace flawrsa {
namespace {

// A small, bounded JSON reader used only for the submission acknowledgement.
// It never extracts or requests factor lists from the service.
class Json {
public:
    explicit Json(std::string_view input) : input_(input) {}

    [[nodiscard]] bool done()
    {
        whitespace();
        return pos_ == input_.size();
    }

    [[nodiscard]] std::string_view string()
    {
        expect('"');
        const std::size_t start = pos_;
        while (pos_ < input_.size()) {
            const char c = input_[pos_++];
            if (c == '"') {
                return input_.substr(start, pos_ - start - 1U);
            }
            if (static_cast<unsigned char>(c) < 0x20U) {
                fail();
            }
            if (c == '\\') {
                if (pos_ == input_.size()) {
                    fail();
                }
                const char escaped = input_[pos_++];
                if (escaped == 'u') {
                    for (unsigned i = 0; i < 4; ++i) {
                        if (pos_ == input_.size() ||
                            std::string_view{"0123456789abcdefABCDEF"}.find(
                                input_[pos_++]) == std::string_view::npos) {
                            fail();
                        }
                    }
                } else if (std::string_view{"\"\\/bfnrt"}.find(escaped) ==
                           std::string_view::npos) {
                    fail();
                }
            }
        }
        fail();
    }

    template<class Callback>
    void object(Callback callback)
    {
        expect('{');
        if (take('}')) {
            return;
        }
        do {
            const auto name = string();
            // Reject escaped field names to avoid ambiguous duplicate keys.
            if (name.find('\\') != std::string_view::npos) { fail(); }
            expect(':');
            callback(name);
        } while (take(','));
        expect('}');
    }

    [[nodiscard]] std::string_view atom()
    {
        whitespace();
        const std::size_t start = pos_;
        while (pos_ < input_.size() &&
               std::string_view{",]} \t\r\n"}.find(input_[pos_]) ==
                   std::string_view::npos) {
            ++pos_;
        }
        const auto token = input_.substr(start, pos_ - start);
        if (token == "true" || token == "false" || token == "null") {
            return token;
        }
        std::size_t i = 0;
        if (i < token.size() && token[i] == '-') { ++i; }
        const auto digit = [](char c) { return c >= '0' && c <= '9'; };
        if (i == token.size() || !digit(token[i])) { fail(); }
        if (token[i] == '0') {
            ++i;
        } else {
            while (i < token.size() && digit(token[i])) { ++i; }
        }
        if (i < token.size() && token[i] == '.') {
            ++i;
            if (i == token.size() || !digit(token[i])) { fail(); }
            while (i < token.size() && digit(token[i])) { ++i; }
        }
        if (i < token.size() && (token[i] == 'e' || token[i] == 'E')) {
            ++i;
            if (i < token.size() && (token[i] == '+' || token[i] == '-')) { ++i; }
            if (i == token.size() || !digit(token[i])) { fail(); }
            while (i < token.size() && digit(token[i])) { ++i; }
        }
        if (i != token.size()) { fail(); }
        return token;
    }

    [[nodiscard]] bool positive_id()
    {
        whitespace();
        const auto token = pos_ < input_.size() && input_[pos_] == '"'
            ? string() : atom();
        return !token.empty() && token.front() >= '1' && token.front() <= '9' &&
            token.find_first_not_of("0123456789") == std::string_view::npos;
    }

    // The newer FactorDB RPC represents stored IDs as an object:
    // {"kind":"stored","fid":123,"text":"..."}.
    // Keep support for scalar numeric IDs used by older acknowledgements.
    [[nodiscard]] bool stored_id()
    {
        whitespace();
        if (pos_ == input_.size()) { fail(); }
        if (input_[pos_] != '{') { return positive_id(); }

        bool kind_seen = false, stored = false, fid_seen = false, valid_fid = false;
        object([&](std::string_view member) {
            if (member == "kind") {
                if (kind_seen) { fail(); }
                kind_seen = true;
                stored = string() == "stored";
            } else if (member == "fid") {
                if (fid_seen) { fail(); }
                fid_seen = true;
                valid_fid = positive_id();
            } else {
                // Ignore display text and other metadata; never log it.
                skip();
            }
        });
        return kind_seen && stored && fid_seen && valid_fid;
    }

    void skip(unsigned depth = 0)
    {
        if (depth >= 16) { fail(); }
        whitespace();
        if (pos_ == input_.size()) { fail(); }
        if (input_[pos_] == '{') {
            object([&](std::string_view) { skip(depth + 1U); });
        } else if (take('[')) {
            if (!take(']')) {
                do { skip(depth + 1U); } while (take(','));
                expect(']');
            }
        } else if (input_[pos_] == '"') {
            static_cast<void>(string());
        } else {
            static_cast<void>(atom());
        }
    }

private:
    std::string_view input_;
    std::size_t pos_ = 0;

    [[noreturn]] static void fail() { throw std::runtime_error("Invalid JSON"); }

    void whitespace()
    {
        while (pos_ < input_.size() &&
               std::string_view{" \t\r\n"}.find(input_[pos_]) !=
                   std::string_view::npos) {
            ++pos_;
        }
    }

    bool take(char c)
    {
        whitespace();
        if (pos_ < input_.size() && input_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    void expect(char c)
    {
        if (!take(c)) { fail(); }
    }
};

struct WipeString {
    void operator()(char* value) const noexcept
    {
        if (value != nullptr) {
            OPENSSL_clear_free(value, std::strlen(value) + 1U);
        }
    }
};
using Decimal = std::unique_ptr<char, WipeString>;

template<std::size_t N>
struct WipeBuffer {
    std::array<char, N> bytes{};
    ~WipeBuffer() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

struct Response : WipeBuffer<8192> {
    std::size_t size = 0;
};

std::size_t receive(char* data, std::size_t size, std::size_t count,
                    void* opaque) noexcept
{
    auto& response = *static_cast<Response*>(opaque);
    if (size != 0 && count > (response.bytes.size() - response.size) / size) {
        return 0;
    }
    const std::size_t length = size * count;
    std::memcpy(response.bytes.data() + response.size, data, length);
    response.size += length;
    return length;
}

struct CurlGlobal {
    const bool ok = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
    ~CurlGlobal() { if (ok) { curl_global_cleanup(); } }
};

} // namespace

namespace {

enum class ReplyState { confirmed, rpc_error, unconfirmed, invalid };
struct Reply {
    ReplyState state = ReplyState::invalid;
    int error_code = 0;
    std::string reason = "invalid acknowledgement";
};

Reply parse_reply(std::string_view response)
{
    const char* field = "JSON-RPC envelope";
    try {
        Json reader{response};
        bool version = false, id_seen = false, id_matches = false;
        bool result = false, error = false;
        bool status_seen = false, fully_factored = false, server_id = false;
        int rpc_code = 0;
        reader.object([&](std::string_view name) {
            field = "JSON-RPC envelope";
            if (name == "jsonrpc") {
                field = "jsonrpc";
                if (version || reader.string() != "2.0") {
                    throw std::runtime_error("Invalid JSON-RPC version");
                }
                version = true;
            } else if (name == "id") {
                field = "RPC request id";
                if (id_seen) { throw std::runtime_error("Duplicate JSON-RPC ID"); }
                id_seen = true;
                const auto token = reader.atom();
                if (token != "1" && token != "null") {
                    throw std::runtime_error("Invalid JSON-RPC ID");
                }
                id_matches = token == "1";
            } else if (name == "error") {
                field = "RPC error";
                if (error) { throw std::runtime_error("Duplicate error"); }
                error = true;
                reader.object([&](std::string_view member) {
                    if (member == "code") {
                        const auto token = reader.atom();
                        const auto parsed = std::from_chars(
                            token.data(), token.data() + token.size(), rpc_code);
                        if (parsed.ec != std::errc{} ||
                            parsed.ptr != token.data() + token.size()) {
                            throw std::runtime_error("Invalid JSON-RPC error code");
                        }
                    } else {
                        reader.skip();
                    }
                });
            } else if (name == "result") {
                field = "result";
                if (result) { throw std::runtime_error("Duplicate result"); }
                result = true;
                reader.object([&](std::string_view member) {
                    field = "result";
                    if (member == "status") {
                        field = "result.status";
                        if (status_seen) { throw std::runtime_error("Duplicate status"); }
                        status_seen = true;
                        fully_factored = reader.string() == "FF";
                    } else if (member == "id") {
                        field = "result.id";
                        if (server_id || !reader.stored_id()) {
                            throw std::runtime_error("Missing or invalid stored factorization ID");
                        }
                        server_id = true;
                    } else {
                        reader.skip();
                    }
                });
            } else {
                reader.skip();
            }
        });

        if (!reader.done()) {
            return {ReplyState::invalid, 0, "trailing non-JSON data"};
        }
        if (!version || !id_seen || (result && error)) {
            return {ReplyState::invalid, 0, "incomplete or contradictory JSON-RPC envelope"};
        }
        if (error) {
            return {ReplyState::rpc_error, rpc_code, "RPC error"};
        }
        if (!id_matches || !result || !status_seen || !server_id) {
            const char* missing = !id_matches ? "unmatched request id" :
                                  !result ? "missing result object" :
                                  !status_seen ? "missing result.status" :
                                  "missing stored result.id";
            return {ReplyState::invalid, 0, missing};
        }
        return {fully_factored ? ReplyState::confirmed : ReplyState::unconfirmed, 0, ""};
    } catch (const std::exception& error) {
        // Parser exception messages are locally defined; they never contain
        // the reply text, request factors, or account token.
        return {ReplyState::invalid, 0, std::string{field} + ": " + error.what()};
    }
}

// curl_slist_append copies its argument. Wipe those copies before release.
struct ClearHeaders {
    void operator()(curl_slist* list) const noexcept
    {
        for (auto* node = list; node != nullptr; node = node->next) {
            if (node->data != nullptr) {
                OPENSSL_cleanse(node->data, std::strlen(node->data));
            }
        }
        curl_slist_free_all(list);
    }
};

bool submit_impl(const Material& key, long connect_seconds, long total_seconds)
{
    // Only fresh, locally generated and validated disposable factors arrive here.
    Decimal n{BN_bn2dec(key.n.get())};
    Decimal p{BN_bn2dec(key.p.get())};
    Decimal q{BN_bn2dec(key.q.get())};
    if (!n || !p || !q) {
        throw SubmissionError("FactorDB: decimal conversion failed");
    }

    WipeBuffer<4096> request;
    const int length = std::snprintf(
        request.bytes.data(), request.bytes.size(),
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"report_factors\","
        "\"params\":{\"target\":{\"expr\":\"%s\"},"
        "\"factors\":[\"%s\",\"%s\"],\"credit\":false}}",
        n.get(), p.get(), q.get());
    if (length < 0 || static_cast<std::size_t>(length) >= request.bytes.size()) {
        throw SubmissionError("FactorDB: request construction failed");
    }

    CurlGlobal global;
    if (!global.ok) { throw SubmissionError("FactorDB: curl initialization failed"); }

    Response response;
    std::unique_ptr<curl_slist, ClearHeaders> headers{
        curl_slist_append(nullptr, "Content-Type: application/json")};
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> curl{
        curl_easy_init(), &curl_easy_cleanup};
    if (!curl || !headers) { throw SubmissionError("FactorDB: curl allocation failed"); }

    // Authentication is optional; never request or log the token.
    if (const char* token = std::getenv("FACTORDB_API_TOKEN");
        token != nullptr && token[0] != '\0') {
        WipeBuffer<1024> header;
        const std::size_t token_size = std::strlen(token);
        if (token_size > 512U || std::strpbrk(token, "\r\n") != nullptr) {
            throw SubmissionError("FactorDB: invalid token environment variable");
        }
        const int header_length = std::snprintf(header.bytes.data(), header.bytes.size(),
                                                 "X-Fdb-User-Token: %s", token);
        if (header_length < 0 || static_cast<std::size_t>(header_length) >= header.bytes.size()) {
            throw SubmissionError("FactorDB: token header construction failed");
        }
        curl_slist* updated = curl_slist_append(headers.get(), header.bytes.data());
        if (updated == nullptr) {
            throw SubmissionError("FactorDB: header allocation failed");
        }
        static_cast<void>(headers.release());
        headers.reset(updated);
    }

    const auto set = [&](CURLoption option, auto value) {
        return curl_easy_setopt(curl.get(), option, value) == CURLE_OK;
    };

    if (!set(CURLOPT_URL, "https://factordb.com/rpc") ||
        !set(CURLOPT_HTTPHEADER, headers.get()) ||
        !set(CURLOPT_POST, 1L) ||
        !set(CURLOPT_POSTFIELDS, request.bytes.data()) ||
        !set(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(length)) ||
        !set(CURLOPT_CONNECTTIMEOUT, connect_seconds) ||
        !set(CURLOPT_TIMEOUT, total_seconds) ||
        !set(CURLOPT_PROTOCOLS_STR, "https") ||
        !set(CURLOPT_FOLLOWLOCATION, 0L) ||
        !set(CURLOPT_SSL_VERIFYPEER, 1L) ||
        !set(CURLOPT_SSL_VERIFYHOST, 2L) ||
        !set(CURLOPT_NOSIGNAL, 1L) ||
        !set(CURLOPT_VERBOSE, 0L) ||
        !set(CURLOPT_WRITEFUNCTION, &receive) ||
        !set(CURLOPT_WRITEDATA, &response)) {
        throw SubmissionError("FactorDB: curl option initialization failed");
    }

    const CURLcode transfer = curl_easy_perform(curl.get());
    long code = 0;
    double seconds = 0.0;
    static_cast<void>(curl_easy_getinfo(curl.get(), CURLINFO_TOTAL_TIME, &seconds));
    const auto duration = " (network: " + std::to_string(seconds) + " s)";
    if (transfer != CURLE_OK) {
        // curl_easy_strerror is a static description, never a remote message.
        throw SubmissionError("FactorDB: curl error " + std::to_string(transfer) +
                              " - " + curl_easy_strerror(transfer) + duration);
    }
    if (curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &code) != CURLE_OK) {
        throw SubmissionError("FactorDB: missing HTTP status" + duration);
    }
    if (code < 200 || code >= 300) {
        const char* hint = code == 429 ? " (rate limit or quota)" :
                           code == 401 || code == 403 ? " (access/authentication refused)" : "";
        throw SubmissionError("FactorDB: HTTP " + std::to_string(code) + hint + duration);
    }

    const auto reply = parse_reply({response.bytes.data(), response.size});
    switch (reply.state) {
    case ReplyState::confirmed:
        return true;
    case ReplyState::rpc_error:
        throw SubmissionError("FactorDB: JSON-RPC error " + std::to_string(reply.error_code) +
                              duration);
    case ReplyState::unconfirmed:
        throw SubmissionError("FactorDB: submission did not confirm status FF" + duration);
    case ReplyState::invalid:
        throw SubmissionError("FactorDB: invalid acknowledgement: " + reply.reason +
                              " (response bytes: " + std::to_string(response.size) + ")" + duration);
    }
    throw SubmissionError("FactorDB: unexpected acknowledgement state");
}

} // namespace

bool valid_submission_reply(std::string_view response)
{
    return parse_reply(response).state == ReplyState::confirmed;
}

bool submit_factors(const Material& key)
{
    return submit_impl(key, 5L, 20L);
}

bool submit_factors_quick(const Material& key)
{
    return submit_impl(key, 2L, 5L);
}

} // namespace flawrsa

// Linked ONLY into FlawRSA-test-cli. Never accesses an external service.
#include "challenge.hpp"

namespace flawrsa {
bool submit_factors(const Material&) { return false; }
bool submit_factors_quick(const Material&) { return false; }
} // namespace flawrsa

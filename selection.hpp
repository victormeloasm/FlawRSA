#pragma once

#include "challenge.hpp"

namespace flawrsa {

// The production caller supplies libsodium's randombytes_uniform. Tests inject
// deterministic draws and generators, without using the network.
template<class Draw, class Generate>
Challenge random_challenge(Draw draw, Generate generate)
{
    const auto selected = static_cast<Flaw>(draw(category_count));
    try {
        return generate(selected);
    } catch (const SubmissionError&) {
        if (selected != Flaw::factordb) {
            throw;
        }
        // Exactly one fallback draw, restricted to the offline categories.
        return generate(static_cast<Flaw>(draw(offline_count)));
    }
}

} // namespace flawrsa

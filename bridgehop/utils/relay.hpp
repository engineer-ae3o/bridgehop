#pragma once


#include "utils/platform.hpp"

#include <span>
#include <cstdint>


namespace bhop::utils {

    template<platform::rng rng, platform::system system>
    void relay(std::span<const uint8_t> packet, platform::transport auto& transport, platform::timers auto& timers) {
        (void)packet;
        (void)transport;
        (void)timers;
    }

} // namespace bhop::utils

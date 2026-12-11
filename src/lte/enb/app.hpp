#pragma once

#include "types.hpp"

#include <atomic>

namespace lte::enb
{

int Run(const EnbConfig &config, const std::atomic_bool &shutdownRequested);

} // namespace lte::enb

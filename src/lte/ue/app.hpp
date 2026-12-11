#pragma once

#include "types.hpp"

#include <atomic>

namespace lte::ue
{
int Run(const Config &config, const std::atomic_bool &shutdownRequested);
} // namespace lte::ue

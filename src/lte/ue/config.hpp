#pragma once

#include "types.hpp"

namespace lte::ue
{
Config ParseConfig(const std::string &yamlText);
Config LoadConfig(const std::string &path);
} // namespace lte::ue

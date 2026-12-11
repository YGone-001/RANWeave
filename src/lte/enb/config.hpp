#pragma once

#include "types.hpp"

#include <string>

namespace lte::enb
{

EnbConfig ParseConfig(const std::string &yamlText);
EnbConfig LoadConfig(const std::string &path);

} // namespace lte::enb

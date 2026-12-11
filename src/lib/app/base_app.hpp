#pragma once

#include <string>
#include <unordered_map>
#include <vector>

namespace app
{

void Initialize();

void RunAtExit(void (*fun)());

void DeleteAtExit(const std::string &file);

} // namespace app

#pragma once

#include <stdexcept>

class LibError : public std::runtime_error
{
  public:
    explicit LibError(const std::string &what);
    LibError(const std::string &what, int err);
};
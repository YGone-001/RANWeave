#pragma once

#include <utils/octet_string.hpp>

namespace nr::security
{

inline void Wipe(uint8_t *bytes, size_t size) noexcept
{
    auto *volatileBytes = static_cast<volatile uint8_t *>(bytes);
    for (size_t i = 0; i < size; ++i)
        volatileBytes[i] = 0;
}

struct SecretOctets
{
    OctetString value;

    ~SecretOctets()
    {
        Wipe(value.data(), value.length());
    }
};

} // namespace nr::security

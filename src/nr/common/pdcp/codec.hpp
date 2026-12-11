#pragma once

#include <cstddef>
#include <cstdint>

namespace nr::pdcp
{

enum class Profile : uint8_t { Srb12, Drb12, Drb18 };

constexpr size_t MaxSduSize = 9000;
constexpr size_t MacSize = 4;

constexpr unsigned SnBits(Profile profile)
{
    switch (profile)
    {
    case Profile::Srb12:
    case Profile::Drb12:
        return 12;
    case Profile::Drb18:
        return 18;
    }
    return 0;
}

constexpr size_t HeaderSize(Profile profile)
{
    return SnBits(profile) ? (SnBits(profile) + 7) / 8 : 0;
}

constexpr size_t TrailerSize(Profile profile, bool integrity)
{
    return profile == Profile::Srb12 || integrity ? MacSize : 0;
}

enum class WireResult { Data, Invalid, UnsupportedControl };

struct PduLayout
{
    uint32_t sn = 0;
    size_t headerSize = 0;
    size_t payloadSize = 0;
    size_t trailerSize = 0;
};

bool EncodeHeader(Profile profile, uint32_t sn, uint8_t *out, size_t capacity);
WireResult DecodeLayout(Profile profile, bool integrity, const uint8_t *pdu, size_t size, PduLayout &out);

} // namespace nr::pdcp

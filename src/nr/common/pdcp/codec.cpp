#include "codec.hpp"

namespace nr::pdcp
{

bool EncodeHeader(Profile profile, uint32_t sn, uint8_t *out, size_t capacity)
{
    const unsigned bits = SnBits(profile);
    const size_t headerSize = HeaderSize(profile);
    if (!bits || sn >= (1u << bits) || !out || capacity < headerSize)
        return false;

    for (size_t i = headerSize; i > 0; --i)
    {
        out[i - 1] = static_cast<uint8_t>(sn);
        sn >>= 8;
    }
    if (profile != Profile::Srb12)
        out[0] |= 0x80;
    return true;
}

WireResult DecodeLayout(Profile profile, bool integrity, const uint8_t *pdu, size_t size, PduLayout &out)
{
    const size_t headerSize = HeaderSize(profile);
    if (!headerSize || !pdu || !size)
        return WireResult::Invalid;
    if (profile != Profile::Srb12 && (pdu[0] & 0x80) == 0)
        return WireResult::UnsupportedControl;

    const size_t trailerSize = TrailerSize(profile, integrity);
    if (size <= headerSize + trailerSize || size > headerSize + MaxSduSize + trailerSize)
        return WireResult::Invalid;

    uint32_t sn = 0;
    for (size_t i = 0; i < headerSize; ++i)
        sn = (sn << 8) | pdu[i];
    sn &= (1u << SnBits(profile)) - 1;
    out = {sn, headerSize, size - headerSize - trailerSize, trailerSize};
    return WireResult::Data;
}

} // namespace nr::pdcp

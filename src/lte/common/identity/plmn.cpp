#include "plmn.hpp"

namespace lte::identity
{

std::array<uint8_t, 3> EncodePlmn(const Plmn &plmn)
{
    if (plmn.mcc.size() != 3 || (plmn.mnc.size() != 2 && plmn.mnc.size() != 3))
        throw IdentityError("PLMN requires a three-digit MCC and a two- or three-digit MNC");
    auto digit = [](char c) -> uint8_t {
        if (c < '0' || c > '9')
            throw IdentityError("PLMN contains a non-decimal digit");
        return static_cast<uint8_t>(c - '0');
    };
    uint8_t mnc3 = plmn.mnc.size() == 3 ? digit(plmn.mnc[2]) : 0x0F;
    return {static_cast<uint8_t>((digit(plmn.mcc[1]) << 4U) | digit(plmn.mcc[0])),
            static_cast<uint8_t>((mnc3 << 4U) | digit(plmn.mcc[2])),
            static_cast<uint8_t>((digit(plmn.mnc[1]) << 4U) | digit(plmn.mnc[0]))};
}

Plmn DecodePlmn(const uint8_t *data, std::size_t length)
{
    if (data == nullptr || length != 3)
        throw IdentityError("PLMN identity must contain three octets");
    std::array<uint8_t, 6> digits = {static_cast<uint8_t>(data[0] & 0x0F), static_cast<uint8_t>(data[0] >> 4U),
                                     static_cast<uint8_t>(data[1] & 0x0F), static_cast<uint8_t>(data[2] & 0x0F),
                                     static_cast<uint8_t>(data[2] >> 4U),  static_cast<uint8_t>(data[1] >> 4U)};
    for (size_t i = 0; i < 5; ++i)
        if (digits[i] > 9)
            throw IdentityError("PLMN identity contains an invalid BCD digit");
    if (digits[5] > 9 && digits[5] != 0x0F)
        throw IdentityError("PLMN identity contains an invalid MNC digit");
    Plmn result;
    result.mcc = std::string{static_cast<char>('0' + digits[0]), static_cast<char>('0' + digits[1]),
                             static_cast<char>('0' + digits[2])};
    result.mnc = std::string{static_cast<char>('0' + digits[3]), static_cast<char>('0' + digits[4])};
    if (digits[5] != 0x0F)
        result.mnc.push_back(static_cast<char>('0' + digits[5]));
    return result;
}

} // namespace lte::identity

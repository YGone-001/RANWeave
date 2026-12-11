#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>

namespace lte::identity
{

// A narrow error from the identity codec. It is deliberately not the S1AP codec's exception:
// the identity component must remain usable without the eNB codec. The eNB adapter translates
// it back to CodecError so existing S1AP callers keep their observable exception type.
class IdentityError : public std::runtime_error
{
  public:
    explicit IdentityError(const std::string &message) : std::runtime_error(message)
    {
    }
};

struct Plmn
{
    std::string mcc;
    std::string mnc;

    [[nodiscard]] std::string toString() const
    {
        return mcc + "/" + mnc;
    }
};

// TS 24.301 / TS 36.413 TBCD PLMN identity: three octets, MCC first, then MNC with an
// 0xF filler nibble for a two-digit MNC. The exact validation and error messages are those
// of the established LTE codec.
std::array<uint8_t, 3> EncodePlmn(const Plmn &plmn);
Plmn DecodePlmn(const uint8_t *data, std::size_t length);

} // namespace lte::identity

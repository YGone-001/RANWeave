#pragma once

#include <optional>
#include <utils/octet_string.hpp>

namespace rls
{

constexpr uint8_t BearerProfileVersion = 1;
constexpr uint8_t FullBearerProfileVersion = 2;
constexpr int BearerGrantLimit = 1024;
constexpr int BearerHeaderSize = 14;
constexpr int DataBearerHeaderSize = 18;

enum class BearerDirection : uint8_t { Uplink, Downlink };
enum class SignallingBearer : uint8_t { Srb0, Srb1 };

struct BearerFrame
{
    BearerDirection direction;
    SignallingBearer bearer;
    uint64_t epoch;
    OctetString pdu;
    uint8_t drb{};
    uint8_t lcid{};
    uint32_t generation{};
    bool data() const { return drb != 0; }
};

// SBI v1 fixes simulated logical channels 0 (CCCH) and 1 (DCCH).
OctetString EncodeBearerFrame(const BearerFrame &frame);
std::optional<BearerFrame> DecodeBearerFrame(const OctetString &wire);

} // namespace rls

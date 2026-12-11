#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace platform::ip
{

enum class Family : uint8_t { IPv4 = 4, IPv6 = 6 };
enum class Families : uint8_t { IPv4 = 1, IPv6 = 2, Dual = 3 };
using Ipv4 = std::array<uint8_t, 4>;
using Iid = std::array<uint8_t, 8>;
using Address = std::array<uint8_t, 16>;

struct Packet
{
    Family family{};
    Address source{};
    Address destination{};
    size_t transportOffset{};
    uint8_t protocol{};
    bool fragmented{};
    bool hasExtensions{};
    std::optional<uint8_t> icmpType;
};

// A view of the validated headers. Fragment contents are never interpreted as transport.
std::optional<Packet> Parse(const uint8_t *data, size_t size, size_t maximumSize = 65575);
std::optional<Families> SessionFamilies(unsigned wireType);
bool Includes(Families families, Family family);
bool AllowsNegotiated(Families requested, Families negotiated);

struct SessionAddress
{
    std::optional<Ipv4> ipv4;
    std::optional<Iid> iid;
    std::optional<std::array<uint8_t, 8>> prefix{};
};

std::optional<SessionAddress> DecodeSessionAddress(Families families, const uint8_t *data, size_t size);
Ipv4 AsIpv4(const Address &address);
Address LinkLocal(const Iid &iid);
bool IsLinkLocal(const Address &address);
bool MatchesSessionEndpoint(const SessionAddress &session, const Packet &packet, bool uplink);
bool AcceptDownlink(SessionAddress &session, const Packet &packet, const uint8_t *data, size_t size);
bool MatchesPrefix(const Address &address, const Address &prefix, unsigned bits);

} // namespace platform::ip

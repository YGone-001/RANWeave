#include "packet.hpp"

#include <algorithm>

namespace platform::ip
{
namespace
{

uint16_t Read16(const uint8_t *data)
{
    return static_cast<uint16_t>(data[0] << 8U) | data[1];
}

std::optional<Packet> ParseV4(const uint8_t *data, size_t size)
{
    if (size < 20)
        return {};
    const size_t headerLength = (data[0] & 15U) * 4U;
    if (headerLength < 20 || headerLength > size || Read16(data + 2) != size)
        return {};

    Packet packet{};
    packet.family = Family::IPv4;
    packet.transportOffset = headerLength;
    packet.protocol = data[9];
    packet.fragmented = (Read16(data + 6) & 0x3fffU) != 0;
    std::copy_n(data + 12, 4, packet.source.begin());
    std::copy_n(data + 16, 4, packet.destination.begin());
    return packet;
}

bool IsExtension(uint8_t protocol)
{
    return protocol == 0 || protocol == 43 || protocol == 44 || protocol == 51 || protocol == 60;
}

std::optional<Packet> ParseV6(const uint8_t *data, size_t size)
{
    if (size < 40 || Read16(data + 4) != size - 40)
        return {};

    Packet packet{};
    packet.family = Family::IPv6;
    packet.transportOffset = 40;
    packet.protocol = data[6];
    std::copy_n(data + 8, 16, packet.source.begin());
    std::copy_n(data + 24, 16, packet.destination.begin());

    for (unsigned count = 0; IsExtension(packet.protocol); ++count)
    {
        const auto offset = packet.transportOffset;
        if (count == 8 || size - offset < 8 || (packet.protocol == 0 && offset != 40))
            return {};

        const auto next = data[offset];
        packet.hasExtensions = true;
        if (packet.protocol == 44)
        {
            if (packet.fragmented || (Read16(data + offset + 2) & 6U) != 0 || next == 44)
                return {};
            packet.fragmented = true;
            packet.protocol = next;
            packet.transportOffset += 8;
            return packet;
        }

        const size_t length = packet.protocol == 51 ? (data[offset + 1] + 2U) * 4U
                                                     : (data[offset + 1] + 1U) * 8U;
        if (length > size - offset || (packet.protocol == 51 && length < 12))
            return {};
        packet.protocol = next;
        packet.transportOffset += length;
    }

    // Mobility, HIP and Shim6 are outside this profile. ESP remains opaque.
    if (packet.protocol == 135 || packet.protocol == 139 || packet.protocol == 140 ||
        (size == 40 && packet.protocol != 59))
        return {};
    if (packet.protocol == 58 && size - packet.transportOffset >= 4)
        packet.icmpType = data[packet.transportOffset];
    return packet;
}

} // namespace

std::optional<Packet> Parse(const uint8_t *data, size_t size, size_t maximumSize)
{
    if (!data || size == 0 || size > maximumSize)
        return {};
    switch (data[0] >> 4U)
    {
    case 4: return ParseV4(data, size);
    case 6: return ParseV6(data, size);
    default: return {};
    }
}

std::optional<Families> SessionFamilies(unsigned wireType)
{
    if (wireType < 1 || wireType > 3)
        return {};
    return static_cast<Families>(wireType);
}

bool Includes(Families families, Family family)
{
    return (static_cast<unsigned>(families) & (family == Family::IPv4 ? 1U : 2U)) != 0;
}

bool AllowsNegotiated(Families requested, Families negotiated)
{
    return requested == Families::Dual || requested == negotiated;
}

std::optional<SessionAddress> DecodeSessionAddress(Families families, const uint8_t *data, size_t size)
{
    const bool hasV4 = Includes(families, Family::IPv4);
    const bool hasV6 = Includes(families, Family::IPv6);
    if (!data || (!hasV4 && !hasV6) || size != (hasV4 ? 4U : 0U) + (hasV6 ? 8U : 0U))
        return {};
    SessionAddress address{};
    if (hasV6)
    {
        auto &iid = address.iid.emplace();
        std::copy_n(data, 8, iid.begin());
        if (iid == Iid{})
            return {};
    }
    if (hasV4)
    {
        auto &ipv4 = address.ipv4.emplace();
        std::copy_n(data + (hasV6 ? 8 : 0), 4, ipv4.begin());
        if (ipv4 == Ipv4{} || ipv4[0] >= 224)
            return {};
    }
    return address;
}

Ipv4 AsIpv4(const Address &address)
{
    return {address[0], address[1], address[2], address[3]};
}

Address LinkLocal(const Iid &iid)
{
    Address result{0xfe, 0x80};
    std::copy(iid.begin(), iid.end(), result.begin() + 8);
    return result;
}

bool IsLinkLocal(const Address &address)
{
    return address[0] == 0xfe && (address[1] & 0xc0) == 0x80;
}

bool MatchesSessionEndpoint(const SessionAddress &session, const Packet &packet, bool uplink)
{
    const auto &endpoint = uplink ? packet.source : packet.destination;
    if (packet.family == Family::IPv4)
        return session.ipv4 && AsIpv4(endpoint) == *session.ipv4;
    if (!session.iid)
        return false;

    const auto linkLocal = LinkLocal(*session.iid);
    if (endpoint == linkLocal)
        return true;

    // A router can advertise to all nodes on this isolated point-to-point link.
    Address allNodes{0xff, 0x02};
    allNodes.back() = 1;
    if (!uplink && endpoint == allNodes && packet.icmpType == 134 && IsLinkLocal(packet.source))
        return true;
    if (endpoint[0] == 0xff || IsLinkLocal(endpoint))
        return false;

    // The NAS IID is used by this profile. The TUN kernel installs/ages the
    // advertised prefixes and accepts only its configured destination addresses.
    return session.prefix && std::equal(session.prefix->begin(), session.prefix->end(), endpoint.begin()) &&
           std::equal(session.iid->begin(), session.iid->end(), endpoint.begin() + 8);
}

bool MatchesPrefix(const Address &address, const Address &prefix, unsigned bits)
{
    if (bits > 128)
        return false;
    const auto bytes = bits / 8;
    if (!std::equal(address.begin(), address.begin() + bytes, prefix.begin()))
        return false;
    if (bits % 8 == 0)
        return true;
    const auto mask = static_cast<uint8_t>(0xffU << (8 - bits % 8));
    return ((address[bytes] ^ prefix[bytes]) & mask) == 0;
}

bool AcceptDownlink(SessionAddress &session, const Packet &packet, const uint8_t *data, size_t size)
{
    if (!MatchesSessionEndpoint(session, packet, false))
        return false;
    if (packet.icmpType != 134)
        return true;
    if (size < 56 || packet.transportOffset != 40 || !IsLinkLocal(packet.source) ||
        data[7] != 255 || data[41] != 0)
        return false;

    // RFC 4861 RA validation, including the ICMPv6 pseudo-header checksum.
    uint32_t checksum = static_cast<uint32_t>(size - 40) + 58;
    for (size_t offset = 8; offset < 40; offset += 2)
        checksum += Read16(data + offset);
    for (size_t offset = 40; offset + 1 < size; offset += 2)
        checksum += Read16(data + offset);
    if ((size & 1U) != 0)
        checksum += static_cast<uint32_t>(data[size - 1]) << 8;
    while (checksum > 0xffff)
        checksum = (checksum & 0xffff) + (checksum >> 16);
    if (checksum != 0xffff)
        return false;

    std::optional<std::array<uint8_t, 8>> advertised;
    for (size_t offset = 56; offset < size;)
    {
        if (size - offset < 2 || data[offset + 1] == 0)
            return false;
        const size_t length = data[offset + 1] * 8U;
        if (length > size - offset)
            return false;
        if (data[offset] == 3)
        {
            if (length != 32)
                return false;
            if (data[offset + 3] & 0x40)
            {
                Address prefix{};
                std::copy_n(data + offset + 16, prefix.size(), prefix.begin());
                const auto valid = static_cast<uint32_t>(Read16(data + offset + 4)) << 16 | Read16(data + offset + 6);
                const auto preferred = static_cast<uint32_t>(Read16(data + offset + 8)) << 16 | Read16(data + offset + 10);
                if (data[offset + 2] != 64 || prefix[0] == 0xff || IsLinkLocal(prefix) ||
                    prefix == Address{} || valid == 0 || preferred > valid || advertised)
                    return false;
                auto &bytes = advertised.emplace();
                std::copy_n(prefix.begin(), bytes.size(), bytes.begin());
            }
        }
        offset += length;
    }
    if (!advertised || (session.prefix && session.prefix != advertised))
        return false;
    session.prefix = advertised;
    return true;
}

} // namespace platform::ip

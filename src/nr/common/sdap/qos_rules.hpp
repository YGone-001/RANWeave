#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <vector>
#include <platform/ip/packet.hpp>
#include <utils/octet_string.hpp>

namespace nr::sdap
{

constexpr bool SupportedNonGbr5Qi(int id) { return id >= 5 && id <= 9; }

struct IpFilterAddress
{
    platform::ip::Address value{};
    platform::ip::Address mask{};
};

struct PortRange
{
    uint16_t first{}, last{};
};

struct QosFilter
{
    uint8_t id{}, direction{};
    std::optional<platform::ip::Family> family;
    std::optional<IpFilterAddress> local, remote;
    std::optional<PortRange> localPort, remotePort;
    std::optional<uint8_t> protocol;
};

struct QosRule
{
    uint8_t id{}, precedence{}, qfi{};
    bool isDefault{};
    std::vector<QosFilter> filters;
};

// Policy state belongs to one NAS session. A candidate is published only after
// the rules and flow descriptions agree with the authorized radio mapping.
class QosRules
{
  public:
    static std::optional<QosRules> Establish(const OctetString &wire);
    std::optional<QosRules> modified(const OctetString &wire, platform::ip::Families families,
                                     uint8_t additionalQfi) const;
    uint8_t classify(const platform::ip::Packet &packet, const OctetString &bytes, bool uplink) const;
    uint8_t defaultQfi() const { return m_defaultQfi; }

  private:
    uint8_t m_defaultQfi{};
    std::vector<QosRule> m_rules;
};

} // namespace nr::sdap

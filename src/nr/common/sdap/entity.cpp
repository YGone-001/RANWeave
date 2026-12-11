#include "entity.hpp"
#include "qos_rules.hpp"

#include <stdexcept>

namespace nr::sdap
{
namespace
{

bool ValidDirection(Direction direction)
{
    return direction == Direction::Uplink || direction == Direction::Downlink;
}

bool ValidHeader(Header header)
{
    return header == Header::Absent || header == Header::Present;
}

} // namespace

bool ValidQfi(unsigned qfi)
{
    return qfi > 0 && qfi < 64;
}

std::optional<uint8_t> EndMarkerQfi(const OctetString &pdu)
{
    if (pdu.length() != 1 || (pdu.data()[0] & 0x80) || !ValidQfi(pdu.data()[0] & 0x3f))
        return {};
    return pdu.data()[0] & 0x3f;
}

std::optional<int> DefaultQfi(const OctetString &rules)
{
    const auto policy = QosRules::Establish(rules);
    return policy ? std::optional<int>{policy->defaultQfi()} : std::nullopt;
}

bool Mapping::valid() const
{
    return session >= 1 && session <= 15 && ValidQfi(flow) &&
           bearer >= 1 && bearer <= 32 && channel >= 4 && channel <= 32 &&
           (!additionalFlow || (additionalFlow != flow && ValidQfi(additionalFlow)));
}

Entity::Entity(Mapping mapping, Header ul, Header dl) : m_mapping(mapping), m_uplink(ul), m_downlink(dl)
{
    if (!mapping.valid() || !ValidHeader(ul) || !ValidHeader(dl) ||
        (mapping.additionalFlow && (ul != Header::Present || dl != Header::Present)))
        throw std::invalid_argument("invalid NR SDAP session mapping");
}

std::optional<OctetString> Entity::encode(Direction direction, int session, int flow, const OctetString &payload) const
{
    if (!ValidDirection(direction) || session != m_mapping.session || !m_mapping.contains(flow) || !payload.length())
        return std::nullopt;

    const bool uplink = direction == Direction::Uplink;
    OctetString pdu;
    if ((uplink ? m_uplink : m_downlink) == Header::Present)
        pdu.appendOctet(flow | (uplink ? 0x80 : 0));
    pdu.append(payload);
    return pdu;
}

std::optional<OctetString> Entity::decode(Direction direction, int bearer, const OctetString &pdu,
                                          uint8_t *qfi) const
{
    if (!ValidDirection(direction) || bearer != m_mapping.bearer || !pdu.length())
        return std::nullopt;
    const bool uplink = direction == Direction::Uplink;
    if ((uplink ? m_uplink : m_downlink) == Header::Absent)
    {
        if (qfi)
            *qfi = m_mapping.flow;
        return pdu.copy();
    }
    if (pdu.length() < 2)
        return std::nullopt;
    const uint8_t flagsAndFlow = pdu.data()[0];
    if (!m_mapping.contains(flagsAndFlow & 0x3f) ||
        (uplink ? !(flagsAndFlow & 0x80) : (flagsAndFlow & 0xc0) != 0))
        return std::nullopt;
    if (qfi)
        *qfi = flagsAndFlow & 0x3f;
    return pdu.subCopy(1);
}

bool Entity::setAdditionalFlow(uint8_t qfi)
{
    auto candidate = m_mapping;
    candidate.additionalFlow = qfi;
    if (!candidate.valid() || (qfi && (m_uplink != Header::Present || m_downlink != Header::Present)))
        return false;
    m_mapping = candidate;
    return true;
}

} // namespace nr::sdap

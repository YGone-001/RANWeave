#include "qos_rules.hpp"

#include "entity.hpp"

#include <algorithm>
#include <bitset>

namespace nr::sdap
{
namespace
{

enum Operation : uint8_t { Create = 1, Delete, AddFilters, ReplaceFilters, DeleteFilters, KeepFilters };

struct Cursor
{
    const uint8_t *data;
    size_t remaining;

    const uint8_t *take(size_t count)
    {
        if (count > remaining)
            return nullptr;
        const auto *p = data;
        data += count;
        remaining -= count;
        return p;
    }
};

uint16_t Read16(const uint8_t *p)
{
    return static_cast<uint16_t>(p[0] << 8 | p[1]);
}

bool LoadAddress(Cursor &bytes, QosFilter &filter, bool local, platform::ip::Family family)
{
    auto &field = local ? filter.local : filter.remote;
    if (field || (filter.family && filter.family != family))
        return false;
    filter.family = family;
    auto &address = field.emplace();
    if (family == platform::ip::Family::IPv4)
    {
        const auto *p = bytes.take(8);
        if (!p)
            return false;
        std::copy_n(p, 4, address.value.begin());
        std::copy_n(p + 4, 4, address.mask.begin());
        return true;
    }
    const auto *p = bytes.take(17);
    if (!p || p[16] > 128)
        return false;
    std::copy_n(p, 16, address.value.begin());
    for (unsigned bit = 0; bit < p[16]; ++bit)
        address.mask[bit / 8] |= 0x80U >> (bit % 8);
    return true;
}

bool LoadPort(Cursor &bytes, std::optional<PortRange> &field, bool range)
{
    const auto *p = bytes.take(range ? 4 : 2);
    if (!p || field)
        return false;
    PortRange ports{Read16(p), range ? Read16(p + 2) : Read16(p)};
    if (ports.first > ports.last)
        return false;
    field = ports;
    return true;
}

bool LoadFilter(Cursor &input, QosFilter &filter, bool defaultRule)
{
    const auto *header = input.take(2);
    if (!header || (header[0] & 0xc0) || !(header[0] & 0x30) || !header[1])
        return false;
    const auto *contents = input.take(header[1]);
    if (!contents)
        return false;
    filter.direction = (header[0] >> 4) & 3;
    filter.id = header[0] & 0xf;
    if (defaultRule)
        return filter.direction == 3 && header[1] == 1 && contents[0] == 1;
    Cursor bytes{contents, header[1]};
    while (bytes.remaining)
    {
        switch (*bytes.take(1))
        {
        case 0x10:
            if (!LoadAddress(bytes, filter, false, platform::ip::Family::IPv4))
                return false;
            break;
        case 0x11:
            if (!LoadAddress(bytes, filter, true, platform::ip::Family::IPv4))
                return false;
            break;
        case 0x21:
            if (!LoadAddress(bytes, filter, false, platform::ip::Family::IPv6))
                return false;
            break;
        case 0x23:
            if (!LoadAddress(bytes, filter, true, platform::ip::Family::IPv6))
                return false;
            break;
        case 0x30: {
            const auto *p = bytes.take(1);
            if (!p || filter.protocol)
                return false;
            filter.protocol = *p;
            break;
        }
        case 0x40:
            if (!LoadPort(bytes, filter.localPort, false))
                return false;
            break;
        case 0x41:
            if (!LoadPort(bytes, filter.localPort, true))
                return false;
            break;
        case 0x50:
            if (!LoadPort(bytes, filter.remotePort, false))
                return false;
            break;
        case 0x51:
            if (!LoadPort(bytes, filter.remotePort, true))
                return false;
            break;
        default: return false;
        }
    }
    return true;
}

bool Apply(Cursor &wire, std::vector<QosRule> &rules, std::bitset<256> &seen, bool initial)
{
    const auto *header = wire.take(3);
    if (!header || !header[0] || seen.test(header[0]))
        return false;
    const auto length = Read16(header + 1);
    const auto *data = wire.take(length);
    if (!data || !length)
        return false;
    seen.set(header[0]);
    Cursor item{data + 1, static_cast<size_t>(length - 1)};
    const unsigned operation = data[0] >> 5;
    const unsigned count = data[0] & 0xf;
    const bool isDefault = (data[0] & 0x10) != 0;
    const auto existing = std::find_if(rules.begin(), rules.end(), [&](const auto &rule) { return rule.id == header[0]; });
    if (operation < Create || operation > KeepFilters || initial != isDefault ||
        ((existing == rules.end()) != (operation == Create)) || (existing != rules.end() && existing->isDefault))
        return false;
    if (operation == Delete)
    {
        if (count || item.remaining)
            return false;
        rules.erase(existing);
        return true;
    }
    if ((operation == KeepFilters && count) || ((operation == AddFilters || operation == DeleteFilters) && !count) ||
        (isDefault && count > 1))
        return false;
    QosRule rule = operation == Create ? QosRule{header[0], 0, 0, isDefault, {}} : *existing;
    if (operation == ReplaceFilters)
        rule.filters.clear();
    std::bitset<16> changed;
    for (unsigned i = 0; i < count; ++i)
    {
        QosFilter filter{};
        if (operation == DeleteFilters)
        {
            const auto *id = item.take(1);
            if (!id || *id > 15)
                return false;
            filter.id = *id;
        }
        else if (!LoadFilter(item, filter, isDefault))
            return false;
        if (changed.test(filter.id))
            return false;
        changed.set(filter.id);
        const auto current = std::find_if(rule.filters.begin(), rule.filters.end(), [&](const auto &f) {
            return f.id == filter.id;
        });
        if (operation == DeleteFilters)
        {
            if (current == rule.filters.end())
                return false;
            rule.filters.erase(current);
        }
        else
        {
            if (current != rule.filters.end() || rule.filters.size() == 15)
                return false;
            rule.filters.push_back(std::move(filter));
        }
    }
    const auto *suffix = item.take(2);
    if (!suffix || item.remaining || suffix[0] == 80 || !ValidQfi(suffix[1]) ||
        (!isDefault && rule.filters.empty()) || (rule.qfi && rule.qfi != suffix[1]))
        return false;
    rule.precedence = suffix[0];
    rule.qfi = suffix[1];
    if (operation == Create)
        rules.push_back(std::move(rule));
    else
        *existing = std::move(rule);
    return true;
}

bool AddressMatches(const IpFilterAddress &filter, const platform::ip::Address &address)
{
    for (size_t i = 0; i < address.size(); ++i)
        if ((filter.value[i] & filter.mask[i]) != (address[i] & filter.mask[i]))
            return false;
    return true;
}

bool Matches(const QosFilter &filter, const platform::ip::Packet &packet, const OctetString &bytes, bool uplink)
{
    if (!(filter.direction & (uplink ? 2 : 1)) || (filter.family && filter.family != packet.family) ||
        (filter.protocol && filter.protocol != packet.protocol) ||
        (filter.local && !AddressMatches(*filter.local, uplink ? packet.source : packet.destination)) ||
        (filter.remote && !AddressMatches(*filter.remote, uplink ? packet.destination : packet.source)))
        return false;
    if (!filter.localPort && !filter.remotePort)
        return true;
    const size_t extent = static_cast<size_t>(bytes.length());
    if (packet.fragmented || (packet.protocol != 6 && packet.protocol != 17 && packet.protocol != 132) ||
        packet.transportOffset > extent || extent - packet.transportOffset < (packet.protocol == 6 ? 20U :
            packet.protocol == 17 ? 8U : 12U))
        return false;
    const auto *header = bytes.data() + packet.transportOffset;
    const auto local = Read16(header + (uplink ? 0 : 2));
    const auto remote = Read16(header + (uplink ? 2 : 0));
    return (!filter.localPort || (local >= filter.localPort->first && local <= filter.localPort->last)) &&
           (!filter.remotePort || (remote >= filter.remotePort->first && remote <= filter.remotePort->last));
}

} // namespace

std::optional<QosRules> QosRules::Establish(const OctetString &wire)
{
    Cursor cursor{wire.data(), static_cast<size_t>(wire.length())};
    QosRules result;
    std::bitset<256> seen;
    if (!Apply(cursor, result.m_rules, seen, true) || cursor.remaining || result.m_rules.size() != 1)
        return {};
    result.m_defaultQfi = result.m_rules.front().qfi;
    return result;
}

std::optional<QosRules> QosRules::modified(const OctetString &wire, platform::ip::Families families,
                                           uint8_t additionalQfi) const
{
    if (!m_defaultQfi || (additionalQfi && (!ValidQfi(additionalQfi) || additionalQfi == m_defaultQfi)) ||
        wire.length() > 4096)
        return {};
    Cursor cursor{wire.data(), static_cast<size_t>(wire.length())};
    auto result = *this;
    std::bitset<256> seen;
    while (cursor.remaining)
        if (!Apply(cursor, result.m_rules, seen, false) || result.m_rules.size() > 8)
            return {};
    std::bitset<256> precedence;
    for (const auto &rule : result.m_rules)
    {
        if ((!rule.isDefault && rule.qfi != additionalQfi) || precedence.test(rule.precedence))
            return {};
        precedence.set(rule.precedence);
        for (const auto &filter : rule.filters)
            if (filter.family && !platform::ip::Includes(families, *filter.family))
                return {};
    }
    if (additionalQfi && result.m_rules.size() < 2)
        return {};
    std::sort(result.m_rules.begin(), result.m_rules.end(), [](const auto &a, const auto &b) {
        return a.precedence < b.precedence;
    });
    return result;
}

uint8_t QosRules::classify(const platform::ip::Packet &packet, const OctetString &bytes, bool uplink) const
{
    for (const auto &rule : m_rules)
        if (rule.isDefault || std::any_of(rule.filters.begin(), rule.filters.end(), [&](const auto &filter) {
                return Matches(filter, packet, bytes, uplink);
            }))
            return rule.qfi;
    return m_defaultQfi;
}

} // namespace nr::sdap

#pragma once

#include <cstdint>
#include <optional>

namespace lte
{
// TS 23.203 V17.2.0 table 6.1.7-A. Operator-defined QCI resource types
// require an explicit mapping, which is outside this profile.
enum class ResourceType { Unsupported, NonGbr, Gbr };

inline ResourceType QciResourceType(uint8_t qci)
{
    switch (qci)
    {
    case 1: case 2: case 3: case 4:
    case 65: case 66: case 67: case 71: case 72: case 73: case 74: case 75: case 76:
        return ResourceType::Gbr;
    case 5: case 6: case 7: case 8: case 9: case 10: case 69: case 70: case 79: case 80:
        return ResourceType::NonGbr;
    default:
        return ResourceType::Unsupported;
    }
}

// Negotiated rates in bits per second.
struct GbrQos
{
    uint64_t maximumDl{}, maximumUl{}, guaranteedDl{}, guaranteedUl{};
};

struct ErabQos
{
    uint8_t qci{};
    uint8_t priorityLevel{};
    bool preemptionCapability{}, preemptionVulnerability{};
    std::optional<GbrQos> gbr;

    [[nodiscard]] bool valid() const
    {
        const auto resource = QciResourceType(qci);
        if (priorityLevel < 1 || priorityLevel > 15 || resource == ResourceType::Unsupported)
            return false;
        if (resource == ResourceType::NonGbr)
            return !gbr;
        return gbr && gbr->guaranteedDl <= gbr->maximumDl && gbr->guaranteedUl <= gbr->maximumUl &&
               gbr->maximumDl <= 10000000000ULL && gbr->maximumUl <= 10000000000ULL;
    }
};

struct UeAmbr
{
    uint64_t downlink{}, uplink{};
};
} // namespace lte

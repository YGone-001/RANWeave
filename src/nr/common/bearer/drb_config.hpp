#pragma once

#include "drb.hpp"

struct ASN_RRC_RRCReconfiguration;
struct ASN_RRC_RRCReconfigurationComplete;

namespace nr::bearer
{

struct DataConfig
{
    int tid{};
    std::vector<sdap::Mapping> add;
    std::vector<uint8_t> release;
    std::vector<OctetString> nas;
    std::vector<uint8_t> releaseChannels;
    std::optional<FlowUpdate> flowUpdate{};
};

OctetString EncodeDataConfig(const DataConfig &config);
std::optional<DataConfig> DecodeDataConfig(const ASN_RRC_RRCReconfiguration &message);
OctetString EncodeDataConfigComplete(int tid);
bool ValidDataConfigComplete(const ASN_RRC_RRCReconfigurationComplete &message);

} // namespace nr::bearer

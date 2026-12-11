#include "utils.hpp"

#include <utils/common.hpp>

namespace nr::gnb
{

PduSessionTree::PduSessionTree() : mapByDownTeid{}, mapByUeId{}
{
}

bool PduSessionTree::insert(uint64_t session, uint32_t downTeid)
{
    const int ue = GetUeId(session);
    const int psi = GetPsi(session);
    if (session == 0 || downTeid == 0 || findBySessionId(ue, psi) || findByDownTeid(downTeid))
        return false;

    mapByDownTeid.emplace(downTeid, session);
    mapByUeId[ue].emplace(psi, session);
    return true;
}

uint64_t PduSessionTree::findByDownTeid(uint32_t teid)
{
    if (mapByDownTeid.count(teid))
        return mapByDownTeid[teid];
    return {};
}

uint64_t PduSessionTree::findBySessionId(int ue, int psi)
{
    if (!mapByUeId.count(ue))
        return {};

    auto &map = mapByUeId[ue];
    if (!map.count(psi))
        return {};

    return map[psi];
}

void PduSessionTree::remove(uint64_t session, uint32_t downTeid)
{
    int ueId = GetUeId(session);
    int psi = GetPsi(session);

    auto tunnel = mapByDownTeid.find(downTeid);
    if (tunnel == mapByDownTeid.end() || tunnel->second != session)
        return;

    mapByDownTeid.erase(tunnel);
    auto ue = mapByUeId.find(ueId);
    ue->second.erase(psi);
    if (ue->second.empty())
        mapByUeId.erase(ue);
}

void PduSessionTree::enumerateByUe(int ue, std::vector<uint64_t> &output)
{
    if (mapByUeId.count(ue) == 0)
        return;
    auto &map = mapByUeId[ue];

    for (auto &item : map)
        output.push_back(item.second);
}

namespace
{
template <typename Map, typename Id>
qos::Bucket *FindBucket(Map &map, Id id, bool uplink)
{
    const auto it = map.find(id);
    if (it == map.end())
        return nullptr;
    return uplink ? &it->second.uplink : &it->second.downlink;
}
} // namespace

qos::Bucket *RateLimiter::ue(int id, bool uplink)
{
    return FindBucket(byUe, id, uplink);
}

qos::Bucket *RateLimiter::session(uint64_t id, bool uplink)
{
    return FindBucket(bySession, id, uplink);
}

bool RateLimiter::updateUe(int id, AggregateMaximumBitRate rates, uint64_t generation, qos::Tick now)
{
    if (rates && !rates->valid())
        return false;
    return byUe[id].replace(rates, generation, now, maxPacketBytes);
}

bool RateLimiter::updateSession(uint64_t id, AggregateMaximumBitRate rates, uint64_t generation, qos::Tick now)
{
    if (rates && !rates->valid())
        return false;
    return bySession[id].replace(rates, generation, now, maxPacketBytes);
}

} // namespace nr::gnb

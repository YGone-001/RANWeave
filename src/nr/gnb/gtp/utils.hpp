#pragma once

#include <memory>
#include <unordered_map>
#include <vector>

#include <nr/gnb/types.hpp>

namespace nr::gnb
{

inline uint64_t MakeSessionResInd(int ueId, int psi)
{
    return (static_cast<uint64_t>(static_cast<uint32_t>(ueId)) << 32) | static_cast<uint32_t>(psi);
}

inline int GetUeId(uint64_t sessionResInd)
{
    return static_cast<int>((sessionResInd >> 32uLL) & 0xFFFFFFFFuLL);
}

inline int GetPsi(uint64_t sessionResInd)
{
    return static_cast<int>(sessionResInd & 0xFFFFFFFFuLL);
}

class PduSessionTree
{
    std::unordered_map<uint32_t, uint64_t> mapByDownTeid;
    std::unordered_map<int, std::unordered_map<int, uint64_t>> mapByUeId;

  public:
    PduSessionTree();
    bool insert(uint64_t session, uint32_t downTeid);
    uint64_t findByDownTeid(uint32_t teid);
    uint64_t findBySessionId(int ue, int psi);
    void remove(uint64_t session, uint32_t downTeid);
    void enumerateByUe(int ue, std::vector<uint64_t> &output);
};

// Both maps are owned by the GTP task and settle at its decision timestamp.
class RateLimiter
{
    const uint64_t maxPacketBytes;
    std::unordered_map<int, qos::Directions> byUe;
    std::unordered_map<uint64_t, qos::Directions> bySession;

  public:
    explicit RateLimiter(uint64_t maxPacketBytes = 65535) : maxPacketBytes{maxPacketBytes} {}
    qos::Bucket *ue(int id, bool uplink);
    qos::Bucket *session(uint64_t id, bool uplink);
    bool updateUe(int id, AggregateMaximumBitRate rates, uint64_t generation, qos::Tick now);
    bool updateSession(uint64_t id, AggregateMaximumBitRate rates, uint64_t generation, qos::Tick now);
    void removeUe(int id) { byUe.erase(id); }
    void removeSession(uint64_t id) { bySession.erase(id); }
};

} // namespace nr::gnb

#pragma once

#include "utils.hpp"

#include <deque>
#include <map>
#include <stdexcept>

namespace rlc::func
{

inline int UmdPduHeaderSize(int snLength, ESegmentInfo si)
{
    if (si == ESegmentInfo::FULL)
        return 1;
    return (snLength == 6 ? 1 : 2) + (si::requiresSo(si) ? 2 : 0);
}

inline int AmdPduHeaderSize(int snLength, ESegmentInfo si)
{
    return (snLength == 12 ? 2 : 3) + (si::requiresSo(si) ? 2 : 0);
}

inline int modulus(int length, int shortLength, int longLength)
{
    if (length != shortLength && length != longLength)
        throw std::invalid_argument("Unsupported NR RLC sequence number width");
    return 1 << length;
}

inline int distance(int from, int to, int mod)
{
    return (to - from + mod) % mod;
}

inline void addVolume(int &total, int amount)
{
    const int remaining = std::numeric_limits<int>::max() - total;
    total += amount <= remaining ? amount : remaining;
}

struct QueuedSdu
{
    int id;
    std::vector<uint8_t> data;
};

enum class RxInsert
{
    Rejected,
    Duplicate,
    Stored,
};

// Payload storage is charged only for previously unseen bytes. A delivered SN
// retains just a marker until its owner advances the receive window.
class RxBuffer
{
    struct Assembly
    {
        std::map<int, std::vector<uint8_t>> chunks;
        int bytes{};
        int end{-1};
        bool delivered{};
    };

    std::map<int, Assembly> entries;
    int used{};

  public:
    RxInsert insert(const RxPdu &pdu, int capacity);
    std::vector<uint8_t> takeIfComplete(int sn);
    [[nodiscard]] bool delivered(int sn) const;
    [[nodiscard]] bool hasGap(int sn) const;
    [[nodiscard]] std::vector<ByteRange> missing(int sn) const;

    [[nodiscard]] int size() const
    {
        return used;
    }

    template <typename Predicate> void discardIf(Predicate discard)
    {
        for (auto entry = entries.begin(); entry != entries.end();)
        {
            if (discard(entry->first))
            {
                used -= entry->second.bytes;
                entry = entries.erase(entry);
            }
            else
                ++entry;
        }
    }

    void clear()
    {
        entries.clear();
        used = 0;
    }
};

} // namespace rlc::func

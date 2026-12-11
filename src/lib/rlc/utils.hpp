#pragma once

#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <vector>

#include "rlc.hpp"

namespace rlc
{

inline constexpr int MaxStatusSize = 1024 * 1024;
inline constexpr int StatusHeaderSize = 3;

enum class ESegmentInfo
{
    FULL = 0,
    FIRST = 1,
    LAST = 2,
    MIDDLE = 3,
};

namespace si
{
inline bool hasLast(ESegmentInfo si)
{
    return si == ESegmentInfo::FULL || si == ESegmentInfo::LAST;
}

inline bool requiresSo(ESegmentInfo si)
{
    return si == ESegmentInfo::LAST || si == ESegmentInfo::MIDDLE;
}

inline ESegmentInfo forRange(int start, int end, int length)
{
    if (start == 0)
        return end == length ? ESegmentInfo::FULL : ESegmentInfo::FIRST;
    return end == length ? ESegmentInfo::LAST : ESegmentInfo::MIDDLE;
}
} // namespace si

struct ByteRange
{
    int begin;
    int end; // Exclusive.
};

struct NackBlock
{
    int nackSn;
    int soStart;
    int soEnd;
    int nackRange;

    [[nodiscard]] int encodedSize(bool shortSn) const;
};

struct RxPdu
{
    ESegmentInfo si{};
    int so{};
    int sn{};
    uint8_t *data{};
    int size{};

    RxPdu() = default;
    RxPdu(const RxPdu &) = delete;
    RxPdu &operator=(const RxPdu &) = delete;

    virtual ~RxPdu()
    {
        delete[] data;
    }
};

struct AmdPdu : RxPdu
{
    bool p{};
};

struct UmdPdu : RxPdu
{
};

struct StatusPdu
{
    int ackSn{};
    std::vector<NackBlock> nackBlocks;

    [[nodiscard]] int calculatedSize(bool shortSn) const;
};

class RlcTimer
{
    const int64_t period;
    std::optional<int64_t> expiry;

  public:
    explicit RlcTimer(int64_t period) : period(period)
    {
    }

    bool cycle(int64_t currentTime)
    {
        if (!expiry || currentTime < *expiry)
            return false;
        stop();
        return true;
    }

    void start(int64_t currentTime)
    {
        constexpr auto last = std::numeric_limits<int64_t>::max();
        expiry = currentTime > last - period ? last : currentTime + period;
    }

    void stop()
    {
        expiry.reset();
    }

    [[nodiscard]] bool isRunning() const
    {
        return expiry.has_value();
    }

    [[nodiscard]] bool stoppedOrExpired(int64_t currentTime) const
    {
        return !expiry || currentTime >= *expiry;
    }

    [[nodiscard]] std::optional<int64_t> deadline() const
    {
        return expiry;
    }
};

} // namespace rlc

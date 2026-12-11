#include "entity_tm.hpp"

#include <algorithm>

namespace rlc
{

TmEntity::TmEntity(IRlcConsumer *consumer, int txMaxSize) : IRlcEntity(consumer), txMaxSize(txMaxSize)
{
    if (txMaxSize < 0)
        throw std::invalid_argument("Invalid NR RLC TM buffer capacity");
}

void TmEntity::receivePdu(uint8_t *data, int size)
{
    if (data && size > 0 && size <= MaxSduSize)
        consumer->deliverSdu(this, data, size);
}

bool TmEntity::tryReceiveSdu(const uint8_t *data, int size, int sduId)
{
    if (!data || size <= 0 || size > MaxSduSize || size > txMaxSize - txCurrentSize)
        return false;
    txBuffer.push_back({sduId, {data, data + size}});
    txCurrentSize += size;
    return true;
}

int TmEntity::createPdu(uint8_t *buffer, int maxSize)
{
    if (!buffer || txBuffer.empty())
        return 0;
    const auto &data = txBuffer.front().data;
    const auto size = static_cast<int>(data.size());
    if (maxSize < size)
        return 0;
    std::memcpy(buffer, data.data(), data.size());
    txBuffer.pop_front();
    txCurrentSize -= size;
    return size;
}

void TmEntity::discardSdu(int)
{
    // TS 38.322 section 5.4 defines upper-layer discard for UM and AM.
}

void TmEntity::reestablishment()
{
    txBuffer.clear();
    txCurrentSize = 0;
}

void TmEntity::timerCycle(int64_t currentTime)
{
    tCurrent = std::max(tCurrent, currentTime);
}

void TmEntity::calculateDataVolume(RlcDataVolume &volume)
{
    volume = {0, txCurrentSize, 0, 0};
}

} // namespace rlc

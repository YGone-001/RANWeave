#include "entity_um.hpp"

#include "encoder.hpp"

#include <algorithm>
#include <memory>

namespace rlc
{

UmEntity::UmEntity(IRlcConsumer *consumer, int snLength, int tReassemblyPeriod, int txMaxSize, int rxMaxSize)
    : IRlcEntity(consumer), snLength(snLength), snModulus(func::modulus(snLength, 6, 12)), windowSize(snModulus / 2),
      txMaxSize(txMaxSize), rxMaxSize(rxMaxSize), reassemblyTimer(tReassemblyPeriod)
{
    if (tReassemblyPeriod < 0 || txMaxSize < 0 || rxMaxSize < 0)
        throw std::invalid_argument("Invalid NR RLC UM timer or buffer capacity");
}

int UmEntity::modulusRx(int sn) const
{
    const int lower = (rxNextHighest + windowSize) % snModulus;
    return func::distance(lower, sn, snModulus);
}

void UmEntity::advanceReassembly()
{
    while (rxBuffer.delivered(rxNextReassembly))
        rxNextReassembly = (rxNextReassembly + 1) % snModulus;
    const int next = modulusRx(rxNextReassembly);
    rxBuffer.discardIf([&](int sn) { return modulusRx(sn) < next; });
}

void UmEntity::updateTimer()
{
    const int next = modulusRx(rxNextReassembly);
    const int trigger = modulusRx(rxTimerTrigger);
    const bool gap = rxBuffer.hasGap(rxNextReassembly);
    if (reassemblyTimer.isRunning() &&
        (trigger <= next || trigger > windowSize || (windowSize == next + 1 && !gap)))
        reassemblyTimer.stop();
    if (!reassemblyTimer.isRunning() && (windowSize > next + 1 || (windowSize == next + 1 && gap)))
    {
        reassemblyTimer.start(tCurrent);
        rxTimerTrigger = rxNextHighest;
    }
}

void UmEntity::receivePdu(uint8_t *data, int size)
{
    std::unique_ptr<UmdPdu> pdu(RlcEncoder::DecodeUmd(data, size, snLength == 6));
    if (!pdu)
        return;
    if (pdu->si == ESegmentInfo::FULL)
    {
        consumer->deliverSdu(this, pdu->data, pdu->size);
        return;
    }

    const int sn = pdu->sn;
    const int position = modulusRx(sn);
    if (position < modulusRx(rxNextReassembly))
        return;
    if (rxBuffer.insert(*pdu, rxMaxSize) != func::RxInsert::Stored)
        return;

    if (position >= windowSize)
    {
        rxNextHighest = (sn + 1) % snModulus;
        rxBuffer.discardIf([&](int oldSn) { return modulusRx(oldSn) >= windowSize; });
        if (modulusRx(rxNextReassembly) >= windowSize)
        {
            rxNextReassembly = (rxNextHighest + windowSize) % snModulus;
            advanceReassembly();
        }
    }

    auto delivered = rxBuffer.takeIfComplete(sn);
    if (!delivered.empty())
    {
        advanceReassembly();
        consumer->deliverSdu(this, delivered.data(), static_cast<int>(delivered.size()));
    }
    updateTimer();
}

bool UmEntity::tryReceiveSdu(const uint8_t *data, int size, int sduId)
{
    if (!data || size <= 0 || size > MaxSduSize || size > txMaxSize - txCurrentSize)
        return false;
    txBuffer.push_back({sduId, {data, data + size}});
    txCurrentSize += size;
    return true;
}

int UmEntity::createPdu(uint8_t *buffer, int capacity)
{
    if (!buffer || capacity <= 0 || txBuffer.empty())
        return 0;
    const auto &data = txBuffer.front().data;
    const int length = static_cast<int>(data.size());
    const int remaining = length - txOffset;
    auto si = si::forRange(txOffset, length, length);
    int header = func::UmdPduHeaderSize(snLength, si);
    if (remaining > capacity - header)
    {
        si = txOffset == 0 ? ESegmentInfo::FIRST : ESegmentInfo::MIDDLE;
        header = func::UmdPduHeaderSize(snLength, si);
    }

    const int size = std::min(remaining, capacity - header);
    const int encoded = RlcEncoder::EncodeUmd(buffer, capacity, snLength == 6, si, txOffset, txNext,
                                               data.data() + txOffset, size);
    if (encoded == 0)
        return 0;

    txOffset += size;
    if (txOffset == length)
    {
        txCurrentSize -= length;
        if (si == ESegmentInfo::LAST)
            txNext = (txNext + 1) % snModulus;
        txBuffer.pop_front();
        txOffset = 0;
    }
    return encoded;
}

void UmEntity::timerCycle(int64_t currentTime)
{
    tCurrent = std::max(tCurrent, currentTime);
    if (reassemblyTimer.cycle(tCurrent))
    {
        rxNextReassembly = rxTimerTrigger;
        advanceReassembly();
        updateTimer();
    }
}

void UmEntity::discardSdu(int sduId)
{
    const auto it = std::find_if(txBuffer.begin(), txBuffer.end(), [sduId](const auto &sdu) { return sdu.id == sduId; });
    if (it == txBuffer.end() || (it == txBuffer.begin() && txOffset != 0))
        return;
    txCurrentSize -= static_cast<int>(it->data.size());
    txBuffer.erase(it);
}

void UmEntity::reestablishment()
{
    txBuffer.clear();
    rxBuffer.clear();
    txCurrentSize = txNext = txOffset = 0;
    rxNextReassembly = rxNextHighest = rxTimerTrigger = 0;
    reassemblyTimer.stop();
}

void UmEntity::calculateDataVolume(RlcDataVolume &volume)
{
    volume = {rxBuffer.size(), 0, 0, 0};
    int offset = txOffset;
    for (const auto &sdu : txBuffer)
    {
        const int size = static_cast<int>(sdu.data.size());
        func::addVolume(volume.transmissionSize, size - offset + func::UmdPduHeaderSize(snLength,
                                                                                     si::forRange(offset, size, size)));
        offset = 0;
    }
}

} // namespace rlc

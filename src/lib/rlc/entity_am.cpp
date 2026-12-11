#include "entity_am.hpp"

#include "encoder.hpp"

#include <algorithm>
#include <memory>

namespace rlc
{
namespace
{

void appendRange(std::vector<ByteRange> &ranges, ByteRange range)
{
    if (!ranges.empty() && ranges.back().end == range.begin)
        ranges.back().end = range.end;
    else
        ranges.push_back(range);
}

std::vector<ByteRange> intersect(const std::vector<ByteRange> &a, const std::vector<ByteRange> &b)
{
    std::vector<ByteRange> result;
    size_t i = 0, j = 0;
    while (i < a.size() && j < b.size())
    {
        const auto begin = std::max(a[i].begin, b[j].begin);
        const auto end = std::min(a[i].end, b[j].end);
        if (begin < end)
            appendRange(result, {begin, end});
        if (a[i].end < b[j].end)
            ++i;
        else
            ++j;
    }
    return result;
}

bool covers(const std::vector<ByteRange> &ranges, ByteRange wanted)
{
    auto found = std::lower_bound(ranges.begin(), ranges.end(), wanted.begin,
                                  [](ByteRange range, int begin) { return range.end <= begin; });
    return found != ranges.end() && found->begin <= wanted.begin && found->end >= wanted.end;
}

} // namespace

AmEntity::AmEntity(IRlcConsumer *consumer, int snLength, int txMaxSize, int rxMaxSize, int pollPdu, int pollByte,
                   int maxRetThreshold, int pollRetransmitPeriod, int reassemblyPeriod, int statusProhibitPeriod)
    : IRlcEntity(consumer), snLength(snLength), snModulus(func::modulus(snLength, 12, 18)), windowSize(snModulus / 2),
      txMaxSize(txMaxSize), rxMaxSize(rxMaxSize), pollPdu(pollPdu), pollByte(pollByte), maxRetThreshold(maxRetThreshold),
      pollRetransmitTimer(pollRetransmitPeriod), reassemblyTimer(reassemblyPeriod), statusProhibitTimer(statusProhibitPeriod)
{
    if (txMaxSize < 0 || rxMaxSize < 0 || pollPdu < -1 || pollPdu == 0 || pollByte < -1 || pollByte == 0 ||
        maxRetThreshold < 0 || pollRetransmitPeriod < 0 || reassemblyPeriod < 0 || statusProhibitPeriod < 0)
        throw std::invalid_argument("Invalid NR RLC AM configuration");
}

int AmEntity::txPosition(int sn) const
{
    return func::distance(txNextAck, sn, snModulus);
}

int AmEntity::rxPosition(int sn) const
{
    return func::distance(rxNext, sn, snModulus);
}

bool AmEntity::windowStalled() const
{
    return txPosition(txNext) >= windowSize;
}

bool AmEntity::canSendNew() const
{
    return sending || (!txBuffer.empty() && !windowStalled());
}

bool AmEntity::statusReady() const
{
    return statusTriggered && statusProhibitTimer.stoppedOrExpired(tCurrent);
}

void AmEntity::receivePdu(uint8_t *data, int size)
{
    if (!data || size <= 0)
        return;
    if (data[0] & 0x80)
    {
        std::unique_ptr<AmdPdu> pdu(RlcEncoder::DecodeAmd(data, size, snLength == 12));
        if (pdu)
            receiveData(*pdu);
    }
    else
    {
        std::unique_ptr<StatusPdu> pdu(RlcEncoder::DecodeStatus(data, size, snLength == 12));
        if (pdu)
            receiveStatus(*pdu);
    }
}

void AmEntity::receiveData(const AmdPdu &pdu)
{
    const auto result = rxPosition(pdu.sn) >= windowSize ? func::RxInsert::Rejected : rxBuffer.insert(pdu, rxMaxSize);
    if (result != func::RxInsert::Stored)
    {
        statusTriggered |= pdu.p;
        return;
    }

    if (rxPosition(pdu.sn) >= rxPosition(rxNextHighest))
        rxNextHighest = (pdu.sn + 1) % snModulus;

    auto complete = rxBuffer.takeIfComplete(pdu.sn);
    if (!complete.empty())
    {
        while (rxBuffer.delivered(rxHighestStatus))
            rxHighestStatus = (rxHighestStatus + 1) % snModulus;

        const int oldNext = rxNext;
        while (rxBuffer.delivered(rxNext))
            rxNext = (rxNext + 1) % snModulus;
        if (rxNext != oldNext)
        {
            const int advanced = func::distance(oldNext, rxNext, snModulus);
            rxBuffer.discardIf([&](int sn) { return func::distance(oldNext, sn, snModulus) < advanced; });
        }
        consumer->deliverSdu(this, complete.data(), static_cast<int>(complete.size()));
    }

    if (pdu.p)
        delayedPolls.insert(pdu.sn);
    checkDelayedPolls();
    updateReassemblyTimer();
}

void AmEntity::checkDelayedPolls()
{
    for (auto poll = delayedPolls.begin(); poll != delayedPolls.end();)
    {
        const int position = rxPosition(*poll);
        if (position < rxPosition(rxHighestStatus) || position >= windowSize)
        {
            statusTriggered = true;
            poll = delayedPolls.erase(poll);
        }
        else
            ++poll;
    }
}

void AmEntity::updateReassemblyTimer()
{
    const int trigger = rxPosition(rxNextStatusTrigger);
    const bool gap = rxBuffer.hasGap(rxNext);
    if (reassemblyTimer.isRunning() && (trigger == 0 || trigger > windowSize || (trigger == 1 && !gap)))
        reassemblyTimer.stop();

    const int highest = rxPosition(rxNextHighest);
    if (!reassemblyTimer.isRunning() && (highest > 1 || (highest == 1 && gap)))
    {
        reassemblyTimer.start(tCurrent);
        rxNextStatusTrigger = rxNextHighest;
    }
}

bool AmEntity::validateFeedback(const StatusPdu &pdu, std::map<int, std::vector<ByteRange>> &missing) const
{
    const int ackPosition = txPosition(pdu.ackSn);
    if (ackPosition > txPosition(txNext))
        return false;

    int previousPosition = -1;
    int previousEnd = 0;
    for (const auto &block : pdu.nackBlocks)
    {
        const int count = block.nackRange < 0 ? 1 : block.nackRange;
        const int position = txPosition(block.nackSn);
        if (position >= ackPosition || count > ackPosition - position)
            return false;

        for (int i = 0; i < count; ++i)
        {
            const auto sn = (block.nackSn + i) % snModulus;
            auto entry = sent.find(sn);
            if (entry == sent.end())
                return false;
            const int length = entry->second.length;
            const int begin = i == 0 && block.soStart >= 0 ? block.soStart : 0;
            const int end = i == count - 1 && block.soEnd >= 0 && block.soEnd != 0xffff ? block.soEnd + 1 : length;
            if (begin >= end || end > length || position + i < previousPosition ||
                (position + i == previousPosition && begin < previousEnd))
                return false;
            appendRange(missing[sn], {begin, end});
            previousPosition = position + i;
            previousEnd = end;
        }
    }

    // A peer can report a partly transmitted SDU, but the unsent suffix cannot
    // be positively acknowledged. It must be covered by its NACK ranges.
    if (sending && txPosition(*sending) < ackPosition)
    {
        auto ranges = missing.find(*sending);
        const auto &sdu = sent.at(*sending);
        if (ranges == missing.end() || !covers(ranges->second, {sdu.submitted, sdu.length}))
            return false;
    }
    return true;
}

bool AmEntity::scheduleRetry(SentSdu &sdu, std::vector<ByteRange> ranges)
{
    const bool newlyPending = std::any_of(ranges.begin(), ranges.end(),
                                          [&](auto range) { return !covers(sdu.pending, range); });
    sdu.pending = std::move(ranges);
    if (!newlyPending || sdu.retryCount >= maxRetThreshold)
        return false;
    return ++sdu.retryCount == maxRetThreshold;
}

void AmEntity::receiveStatus(const StatusPdu &pdu)
{
    std::map<int, std::vector<ByteRange>> missing;
    if (!validateFeedback(pdu, missing))
        return;

    const int ackPosition = txPosition(pdu.ackSn);
    if (txPosition(pollSn) < ackPosition)
        pollRetransmitTimer.stop();

    std::vector<int> delivered;
    int failures = 0;
    for (int position = 0; position < ackPosition; ++position)
    {
        const auto sn = (txNextAck + position) % snModulus;
        auto &sdu = sent.at(sn);
        if (sdu.data.empty())
            continue;
        auto nack = missing.find(sn);
        auto outstanding = nack != missing.end() ? intersect(sdu.outstanding, nack->second) : std::vector<ByteRange>{};
        failures += scheduleRetry(sdu, outstanding);
        sdu.outstanding = std::move(outstanding);
        if (sdu.outstanding.empty() && sdu.submitted == sdu.length)
        {
            delivered.push_back(sdu.id);
            txCurrentSize -= sdu.length;
            std::vector<uint8_t>{}.swap(sdu.data);
        }
    }
    while (txNextAck != txNext && sent.at(txNextAck).data.empty())
    {
        sent.erase(txNextAck);
        txNextAck = (txNextAck + 1) % snModulus;
    }
    for (int id : delivered)
        consumer->sduSuccessfulDelivery(this, id);
    for (int i = 0; i < failures; ++i)
        consumer->maxRetransmissionReached(this);
}

std::map<int, AmEntity::SentSdu>::iterator AmEntity::nextRetransmission()
{
    auto first = sent.lower_bound(txNextAck);
    auto retry = std::find_if(first, sent.end(), [](const auto &sdu) { return !sdu.second.pending.empty(); });
    if (retry != sent.end())
        return retry;
    retry = std::find_if(sent.begin(), first, [](const auto &sdu) { return !sdu.second.pending.empty(); });
    return retry == first ? sent.end() : retry;
}

StatusPdu AmEntity::buildStatus(int capacity) const
{
    StatusPdu pdu;
    pdu.ackSn = rxHighestStatus;
    int used = StatusHeaderSize;
    const int bound = rxPosition(rxHighestStatus);
    for (int position = 0; position < bound;)
    {
        const int sn = (rxNext + position) % snModulus;
        const auto gaps = rxBuffer.missing(sn);
        if (gaps.empty())
        {
            ++position;
            continue;
        }

        std::vector<NackBlock> blocks;
        int count = 1;
        if (gaps.size() == 1 && gaps[0].begin == 0 && gaps[0].end == MaxSduSize)
        {
            for (; count < 255 && count < bound - position; ++count)
            {
                const auto next = rxBuffer.missing((sn + count) % snModulus);
                if (next.size() != 1 || next[0].begin != 0 || next[0].end != MaxSduSize)
                    break;
            }
            // If only a single NACK fits, report that missing SN now.
            // The range would add an octet and leave this grant unused.
            const int singleSize = snLength == 12 ? 2 : 3;
            if (count > 1 && capacity - used == singleSize)
                count = 1;
            blocks.push_back({sn, -1, -1, count > 1 ? count : -1});
        }
        else
        {
            for (const auto &gap : gaps)
                blocks.push_back({sn, gap.begin, gap.end - 1, -1});
        }

        int blockSize = 0;
        for (const auto &block : blocks)
            blockSize += block.encodedSize(snLength == 12);
        if (blockSize > capacity - used)
        {
            // Every hole for an SN must fit before ACK_SN advances beyond it.
            pdu.ackSn = sn;
            break;
        }
        pdu.nackBlocks.insert(pdu.nackBlocks.end(), blocks.begin(), blocks.end());
        used += blockSize;
        position += count;
    }
    return pdu;
}

int AmEntity::createPdu(uint8_t *buffer, int capacity)
{
    if (!buffer || capacity <= 0)
        return 0;
    if (statusReady() && capacity >= StatusHeaderSize)
    {
        const int bound = std::min(capacity, MaxStatusSize);
        const auto status = buildStatus(bound);
        const int size = RlcEncoder::EncodeStatus(buffer, bound, status, snLength == 12);
        if (size != 0)
        {
            statusTriggered = false;
            statusProhibitTimer.start(tCurrent);
            return size;
        }
    }
    auto retry = nextRetransmission();
    if (retry != sent.end())
        return createRetryPdu(buffer, capacity, retry->first, retry->second);
    return createTxPdu(buffer, capacity);
}

int AmEntity::encodeAmd(uint8_t *buffer, int capacity, int sn, const SentSdu &sdu, ByteRange range, bool poll)
{
    const auto si = si::forRange(range.begin, range.end, sdu.length);
    const int encoded = RlcEncoder::EncodeAmd(buffer, capacity, snLength == 12, si, range.begin, sn,
                                               sdu.data.data() + range.begin, range.end - range.begin, poll);
    if (encoded != 0 && poll)
    {
        pollSn = (txNext + snModulus - 1) % snModulus;
        pduWithoutPoll = byteWithoutPoll = 0;
        pollRetransmitTimer.start(tCurrent);
        forcePoll = false;
    }
    return encoded;
}

int AmEntity::createTxPdu(uint8_t *buffer, int capacity)
{
    if (!canSendNew())
        return 0;

    const int start = sending ? sent.at(*sending).submitted : 0;
    const int header = func::AmdPduHeaderSize(snLength, start == 0 ? ESegmentInfo::FIRST : ESegmentInfo::MIDDLE);
    if (capacity <= header)
        return 0;
    if (!sending)
    {
        auto &queued = txBuffer.front();
        const int length = static_cast<int>(queued.data.size());
        auto &sdu = sent.try_emplace(txNext, SentSdu{queued.id, length, {}, 0, -1, {}, {}}).first->second;
        sdu.data = std::move(queued.data);
        txBuffer.pop_front();
        sending = txNext;
        txNext = (txNext + 1) % snModulus;
    }

    const int sn = *sending;
    auto &sdu = sent.at(sn);
    const int size = std::min(sdu.length - start, capacity - header);
    const ByteRange range{start, start + size};
    if (pollPdu > 0)
        func::addVolume(pduWithoutPoll, 1);
    if (pollByte > 0)
        func::addVolume(byteWithoutPoll, size);

    const bool finished = range.end == sdu.length;
    const bool poll = forcePoll || (pollPdu > 0 && pduWithoutPoll >= pollPdu) ||
                      (pollByte > 0 && byteWithoutPoll >= pollByte) ||
                      (finished && (txBuffer.empty() || windowStalled()));

    const int encoded = encodeAmd(buffer, capacity, sn, sdu, range, poll);
    if (encoded != 0)
    {
        appendRange(sdu.outstanding, range);
        sdu.submitted = range.end;
        if (finished)
            sending.reset();
    }
    return encoded;
}

int AmEntity::createRetryPdu(uint8_t *buffer, int capacity, int sn, SentSdu &sdu)
{
    auto &first = sdu.pending.front();
    const int header = func::AmdPduHeaderSize(snLength, first.begin == 0 ? ESegmentInfo::FIRST : ESegmentInfo::MIDDLE);
    if (capacity <= header)
        return 0;
    const int size = std::min(first.end - first.begin, capacity - header);
    const ByteRange range{first.begin, first.begin + size};
    const bool lastPending = range.end == first.end && sdu.pending.size() == 1 &&
                             std::none_of(sent.begin(), sent.end(), [sn](const auto &item) {
                                 return item.first != sn && !item.second.pending.empty();
                             });
    const bool poll = forcePoll || (windowStalled() && !sending) ||
                      (lastPending && !sending && txBuffer.empty());
    const int encoded = encodeAmd(buffer, capacity, sn, sdu, range, poll);
    if (encoded != 0)
    {
        if (range.end == first.end)
            sdu.pending.erase(sdu.pending.begin());
        else
            first.begin = range.end;
    }
    return encoded;
}

void AmEntity::onReassemblyExpiry()
{
    rxHighestStatus = rxNextStatusTrigger;
    while (rxBuffer.delivered(rxHighestStatus))
        rxHighestStatus = (rxHighestStatus + 1) % snModulus;

    statusTriggered = true;
    checkDelayedPolls();
    const int highest = rxPosition(rxNextHighest);
    const int status = rxPosition(rxHighestStatus);
    if (highest > status + 1 || (highest == status + 1 && rxBuffer.hasGap(rxHighestStatus)))
    {
        reassemblyTimer.start(tCurrent);
        rxNextStatusTrigger = rxNextHighest;
    }
}

void AmEntity::onPollExpiry()
{
    const bool pending = nextRetransmission() != sent.end();
    if ((!canSendNew() && !pending) || (windowStalled() && !sending))
    {
        for (int position = txPosition(txNext); position > 0; --position)
        {
            auto &sdu = sent.at((txNextAck + position - 1) % snModulus);
            if (sdu.outstanding.empty())
                continue;
            if (scheduleRetry(sdu, sdu.outstanding))
                consumer->maxRetransmissionReached(this);
            break;
        }
    }
    forcePoll = true;
}

void AmEntity::timerCycle(int64_t currentTime)
{
    tCurrent = std::max(tCurrent, currentTime);
    if (pollRetransmitTimer.cycle(tCurrent))
        onPollExpiry();
    if (reassemblyTimer.cycle(tCurrent))
        onReassemblyExpiry();
    statusProhibitTimer.cycle(tCurrent);
}

std::optional<int64_t> AmEntity::nextTimerDeadline() const
{
    std::optional<int64_t> next;
    for (auto timer : {pollRetransmitTimer.deadline(), reassemblyTimer.deadline(), statusProhibitTimer.deadline()})
        if (timer && (!next || *timer < *next))
            next = timer;
    return next;
}

bool AmEntity::tryReceiveSdu(const uint8_t *data, int size, int sduId)
{
    if (!data || size <= 0 || size > MaxSduSize || size > txMaxSize - txCurrentSize)
        return false;
    txBuffer.push_back({sduId, {data, data + size}});
    txCurrentSize += size;
    return true;
}

void AmEntity::discardSdu(int sduId)
{
    const auto it = std::find_if(txBuffer.begin(), txBuffer.end(), [sduId](const auto &sdu) { return sdu.id == sduId; });
    if (it == txBuffer.end())
        return;
    txCurrentSize -= static_cast<int>(it->data.size());
    txBuffer.erase(it);
}

void AmEntity::reestablishment()
{
    txBuffer.clear();
    sent.clear();
    sending.reset();
    rxBuffer.clear();
    delayedPolls.clear();
    txNext = txNextAck = pollSn = pduWithoutPoll = byteWithoutPoll = txCurrentSize = 0;
    rxNext = rxNextHighest = rxHighestStatus = rxNextStatusTrigger = 0;
    statusTriggered = forcePoll = false;
    pollRetransmitTimer.stop();
    reassemblyTimer.stop();
    statusProhibitTimer.stop();
}

void AmEntity::calculateDataVolume(RlcDataVolume &volume)
{
    volume = {rxBuffer.size(), 0, 0, 0};
    if (sending)
    {
        const auto &sdu = sent.at(*sending);
        func::addVolume(volume.transmissionSize,
                        sdu.length - sdu.submitted + func::AmdPduHeaderSize(snLength, ESegmentInfo::LAST));
    }
    for (const auto &sdu : txBuffer)
        func::addVolume(volume.transmissionSize, static_cast<int>(sdu.data.size()) +
                                                   func::AmdPduHeaderSize(snLength, ESegmentInfo::FULL));
    for (const auto &[sn, sdu] : sent)
        for (const auto &range : sdu.pending)
            func::addVolume(volume.retransmissionSize, range.end - range.begin +
                                  func::AmdPduHeaderSize(snLength, si::forRange(range.begin, range.end, sdu.length)));
    if (statusReady())
        volume.statusSize = buildStatus(MaxStatusSize).calculatedSize(snLength == 12);
}

} // namespace rlc

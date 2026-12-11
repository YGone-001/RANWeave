#pragma once

#include "func.hpp"
#include "rlc.hpp"

#include <set>

namespace rlc
{

class AmEntity : public IRlcEntity
{
    struct SentSdu
    {
        int id;
        int length;
        std::vector<uint8_t> data;
        int submitted{};
        int retryCount{-1};
        std::vector<ByteRange> outstanding;
        std::vector<ByteRange> pending;
    };

    const int snLength;
    const int snModulus;
    const int windowSize;
    const int txMaxSize;
    const int rxMaxSize;
    const int pollPdu;
    const int pollByte;
    const int maxRetThreshold;

    int txNext{};
    int txNextAck{};
    int pollSn{};
    int pduWithoutPoll{};
    int byteWithoutPoll{};
    int txCurrentSize{};
    std::deque<func::QueuedSdu> txBuffer;
    std::map<int, SentSdu> sent;
    std::optional<int> sending;

    int rxNext{};
    int rxNextHighest{};
    int rxHighestStatus{};
    int rxNextStatusTrigger{};
    func::RxBuffer rxBuffer;
    std::set<int> delayedPolls;
    bool statusTriggered{};
    bool forcePoll{};

    int64_t tCurrent{};
    RlcTimer pollRetransmitTimer;
    RlcTimer reassemblyTimer;
    RlcTimer statusProhibitTimer;

    [[nodiscard]] int txPosition(int sn) const;
    [[nodiscard]] int rxPosition(int sn) const;
    [[nodiscard]] bool windowStalled() const;
    [[nodiscard]] bool canSendNew() const;
    [[nodiscard]] bool statusReady() const;

    void receiveData(const AmdPdu &pdu);
    void receiveStatus(const StatusPdu &pdu);
    bool validateFeedback(const StatusPdu &pdu, std::map<int, std::vector<ByteRange>> &missing) const;
    void checkDelayedPolls();
    void updateReassemblyTimer();
    void onPollExpiry();
    void onReassemblyExpiry();
    bool scheduleRetry(SentSdu &sdu, std::vector<ByteRange> ranges);
    std::map<int, SentSdu>::iterator nextRetransmission();
    StatusPdu buildStatus(int capacity) const;
    int createTxPdu(uint8_t *buffer, int capacity);
    int createRetryPdu(uint8_t *buffer, int capacity, int sn, SentSdu &sdu);
    int encodeAmd(uint8_t *buffer, int capacity, int sn, const SentSdu &sdu, ByteRange range, bool poll);

  public:
    AmEntity(IRlcConsumer *consumer, int snLength, int txMaxSize, int rxMaxSize, int pollPdu, int pollByte,
             int maxRetThreshold, int pollRetransmitPeriod, int reassemblyPeriod, int statusProhibitPeriod);
    void receivePdu(uint8_t *data, int size) override;
    bool tryReceiveSdu(const uint8_t *data, int size, int sduId) override;
    int createPdu(uint8_t *buffer, int maxSize) override;
    void timerCycle(int64_t currentTime) override;
    std::optional<int64_t> nextTimerDeadline() const override;
    void discardSdu(int sduId) override;
    void reestablishment() override;
    void calculateDataVolume(RlcDataVolume &volume) override;
    int64_t debug_getCurrentTime() override { return tCurrent; }
};

} // namespace rlc

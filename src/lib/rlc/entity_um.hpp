#pragma once

#include "func.hpp"
#include "rlc.hpp"

namespace rlc
{

class UmEntity : public IRlcEntity
{
    const int snLength;
    const int snModulus;
    const int windowSize;
    const int txMaxSize;
    const int rxMaxSize;
    int txCurrentSize{};
    int txNext{};
    int txOffset{};
    std::deque<func::QueuedSdu> txBuffer;
    func::RxBuffer rxBuffer;
    int rxNextReassembly{};
    int rxNextHighest{};
    int rxTimerTrigger{};
    int64_t tCurrent{};
    RlcTimer reassemblyTimer;

    [[nodiscard]] int modulusRx(int sn) const;
    void advanceReassembly();
    void updateTimer();

  public:
    UmEntity(IRlcConsumer *consumer, int snLength, int tReassemblyPeriod, int txMaxSize, int rxMaxSize);
    void receivePdu(uint8_t *data, int size) override;
    bool tryReceiveSdu(const uint8_t *data, int size, int sduId) override;
    int createPdu(uint8_t *buffer, int maxSize) override;
    void timerCycle(int64_t currentTime) override;
    std::optional<int64_t> nextTimerDeadline() const override { return reassemblyTimer.deadline(); }
    void discardSdu(int sduId) override;
    void reestablishment() override;
    void calculateDataVolume(RlcDataVolume &volume) override;
    int64_t debug_getCurrentTime() override { return tCurrent; }
};

} // namespace rlc

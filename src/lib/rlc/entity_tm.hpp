#pragma once

#include "func.hpp"
#include "rlc.hpp"

namespace rlc
{

class TmEntity : public IRlcEntity
{
    const int txMaxSize;
    int txCurrentSize{};
    int64_t tCurrent{};
    std::deque<func::QueuedSdu> txBuffer;

  public:
    TmEntity(IRlcConsumer *consumer, int txMaxSize);
    void receivePdu(uint8_t *data, int size) override;
    bool tryReceiveSdu(const uint8_t *data, int size, int sduId) override;
    int createPdu(uint8_t *buffer, int maxSize) override;
    void timerCycle(int64_t currentTime) override;
    std::optional<int64_t> nextTimerDeadline() const override { return std::nullopt; }
    void discardSdu(int sduId) override;
    void reestablishment() override;
    void calculateDataVolume(RlcDataVolume &volume) override;
    int64_t debug_getCurrentTime() override { return tCurrent; }
};

} // namespace rlc

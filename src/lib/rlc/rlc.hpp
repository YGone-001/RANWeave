#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>

namespace rlc
{

inline constexpr int MaxSduSize = 65536;

struct IRlcConsumer;
struct RlcDataVolume;

class IRlcEntity
{
  protected:
    IRlcConsumer *consumer;

  public:
    explicit IRlcEntity(IRlcConsumer *consumer) : consumer(consumer)
    {
        if (!consumer)
            throw std::invalid_argument("An NR RLC entity requires a consumer");
    }
    virtual ~IRlcEntity() = default;
    IRlcEntity(const IRlcEntity &) = delete;
    IRlcEntity &operator=(const IRlcEntity &) = delete;

    virtual void receivePdu(uint8_t *data, int size) = 0;
    [[nodiscard]] virtual bool tryReceiveSdu(const uint8_t *data, int size, int sduId) = 0;
    // Existing callers may submit without inspecting admission. An integrated
    // bearer should use tryReceiveSdu to propagate backpressure.
    void receiveSdu(uint8_t *data, int size, int sduId)
    {
        (void)tryReceiveSdu(data, size, sduId);
    }
    virtual int createPdu(uint8_t *buffer, int maxSize) = 0;
    virtual void timerCycle(int64_t currentTime) = 0;
    virtual std::optional<int64_t> nextTimerDeadline() const = 0;
    virtual void discardSdu(int sduId) = 0;
    virtual void reestablishment() = 0;
    virtual void calculateDataVolume(RlcDataVolume &volume) = 0;
    virtual int64_t debug_getCurrentTime() = 0;
};

struct IRlcConsumer
{
    virtual void deliverSdu(IRlcEntity *entity, uint8_t *data, int size) = 0;
    virtual void maxRetransmissionReached(IRlcEntity *entity) = 0;
    virtual void sduSuccessfulDelivery(IRlcEntity *entity, int sduId) = 0;
};

struct RlcDataVolume
{
    int receptionSize{};
    int transmissionSize{};
    int retransmissionSize{};
    int statusSize{};
};

IRlcEntity *NewTmEntity(IRlcConsumer *consumer, int txMaxSize);
IRlcEntity *NewUmEntity(IRlcConsumer *consumer, int snLength, int tReassemblyPeriod, int txMaxSize, int rxMaxSize);
IRlcEntity *NewAmEntity(IRlcConsumer *consumer, int snLength, int txMaxSize, int rxMaxSize, int pollPdu, int pollByte,
                        int maxRetThreshold, int pollRetransmitPeriod, int reassemblyPeriod, int statusProhibitPeriod);

} // namespace rlc

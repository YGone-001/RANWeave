// Phase 18-F-B6-B1-R2-C3: the LTE AM entity on the simulated Uu bearer.
//
// The transport carries opaque RLC PDUs on DCCH; AMD and STATUS are told apart
// by the D/C bit, which is what the LTE header itself uses. Phase 18-F-B6-B2
// gives the bearer an explicit endpoint role: a UE transmits uplink and accepts
// downlink, an eNB the reverse, and neither infers its role from a frame.
#pragma once

#include "lte_am.hpp"
#include "uu_transport.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace lte::rlc::am
{

enum class EndpointRole : uint8_t
{
    UE,
    ENB,
};

[[nodiscard]] const char *ToString(EndpointRole role);
[[nodiscard]] uu::Direction TransmitDirection(EndpointRole role);
[[nodiscard]] uu::Direction ReceiveDirection(EndpointRole role);

class LteAmBearer
{
  public:
    // What the bearer refused before an entity could see it.
    struct Rejections
    {
        uint64_t foreignAssociation{0};
        uint64_t wrongDirection{0};
        uint64_t wrongChannel{0};
        uint64_t emptyPayload{0};
        uint64_t malformedRlc{0};

        [[nodiscard]] uint64_t Total() const
        {
            return foreignAssociation + wrongDirection + wrongChannel + emptyPayload + malformedRlc;
        }
    };

    LteAmBearer() = default;

    // The socket is moved in: the bearer owns this transport endpoint.
    LteAmBearer(std::unique_ptr<uu::Socket> socket, uint16_t peerPort, EndpointRole role, uint32_t association,
                AmConfig config, LteAmEntity::Deliverer deliverer,
                uu::LogicalChannel channel = uu::LogicalChannel::DCCH);

    // The socket is borrowed: one endpoint can carry several associations (an
    // eNB radio with several UE contexts) and still route by association.
    LteAmBearer(uu::Socket &transport, uint16_t peerPort, EndpointRole role, uint32_t association, AmConfig config,
                LteAmEntity::Deliverer deliverer, uu::LogicalChannel channel = uu::LogicalChannel::DCCH);

    // Phase 18-F-B6-D6: a bearer with no socket of its own. The caller supplies
    // the PDU sender (typically a DRB that adds its own DTCH routing header),
    // and feeds received frames through OnFrame.
    using PduSender = std::function<void(const std::vector<uint8_t> &pdu)>;
    LteAmBearer(EndpointRole role, uint32_t association, AmConfig config, LteAmEntity::Deliverer deliverer,
                uu::LogicalChannel channel, PduSender sender);

    LteAmBearer(const LteAmBearer &) = delete;
    LteAmBearer &operator=(const LteAmBearer &) = delete;

    void SubmitSdu(const std::vector<uint8_t> &sdu);
    void SubmitSdus(const std::vector<std::vector<uint8_t>> &sdus);

    // Receives at most one frame and dispatches it. Returns false on timeout,
    // which is normal and never an error.
    bool Pump(int timeoutMs);

    // Validates one already received frame and passes it to the entity. Returns
    // true when the frame was accepted; a rejected frame changes no RLC state.
    bool OnFrame(const uu::Frame &frame);

    void Tick();
    // Activity-aware scheduling hooks. A bearer with no timer, transmission or
    // pending STATUS reports NeverTick and can be skipped entirely.
    [[nodiscard]] uint32_t NextTickIn() const;
    // Advances the timers to nowMs with a bounded catch-up. The bearer keeps a
    // tick base so an idle period is not applied to work created afterwards.
    void AdvanceTo(int64_t nowMs);
    void SetActivityCallback(std::function<void()> callback);
    // R1B: install the opt-in forensics tap for this association and bearer.
    // The role is "ue" or "enb"; when the environment does not target this UE
    // or bearer, the entity keeps no tracer at all.
    void SetTraceIdentity(const char *role, uint32_t ueId, uint64_t generation, uint8_t bearerId);
    [[nodiscard]] int64_t LastTickMs() const
    {
        return lastTickMs_;
    }
    [[nodiscard]] uint64_t &ScheduleVersion()
    {
        return scheduleVersion_;
    }

    [[nodiscard]] EndpointRole Role() const
    {
        return role_;
    }
    [[nodiscard]] uu::LogicalChannel Channel() const
    {
        return channel_;
    }
    [[nodiscard]] uint32_t Association() const
    {
        return association_;
    }
    [[nodiscard]] AmState State() const;
    [[nodiscard]] uint16_t VtA() const;
    [[nodiscard]] uint16_t VtS() const;
    [[nodiscard]] uint16_t VrR() const;
    [[nodiscard]] uint16_t VrH() const;
    // Phase 18-F-B6-D8: PDUs transmitted but not yet acknowledged. The AM
    // window itself stays the standard 512; this is the value a user-plane
    // backpressure policy watches.
    [[nodiscard]] uint16_t OutstandingPdus() const;
    [[nodiscard]] size_t Delivered() const;
    [[nodiscard]] size_t Sent() const
    {
        return sent_;
    }
    // Entity counters, so a test can state the retransmission count it observed
    // instead of inferring it from the frame stream.
    [[nodiscard]] size_t Transmissions() const
    {
        return entity_.Transmissions();
    }
    [[nodiscard]] size_t Retransmissions() const
    {
        return entity_.Retransmissions();
    }
    [[nodiscard]] size_t DroppedOutOfWindow() const
    {
        return entity_.DroppedOutOfWindow();
    }
    [[nodiscard]] size_t StatusSent() const
    {
        return entity_.StatusSent();
    }
    [[nodiscard]] size_t StatusReceived() const
    {
        return entity_.StatusReceived();
    }
    [[nodiscard]] size_t PollsSent() const
    {
        return entity_.PollsSent();
    }
    [[nodiscard]] size_t PollsReceived() const
    {
        return entity_.PollsReceived();
    }
    [[nodiscard]] size_t StatusRejected() const
    {
        return entity_.StatusRejected();
    }
    [[nodiscard]] size_t StatusAckAdvances() const
    {
        return entity_.StatusAckAdvances();
    }
    [[nodiscard]] size_t StatusNacks() const
    {
        return entity_.StatusNacks();
    }
    [[nodiscard]] uint16_t LastStatusSentAckSn() const
    {
        return entity_.LastStatusSentAckSn();
    }
    [[nodiscard]] uint16_t LastStatusReceivedAckSn() const
    {
        return entity_.LastStatusReceivedAckSn();
    }
    [[nodiscard]] size_t PollExpiries() const
    {
        return entity_.PollExpiries();
    }
    [[nodiscard]] size_t ReorderExpiries() const
    {
        return entity_.ReorderExpiries();
    }
    [[nodiscard]] size_t TxNewPdus() const
    {
        return entity_.TxNewPdus();
    }
    [[nodiscard]] uint16_t FailedSn() const
    {
        return entity_.FailedSn();
    }
    [[nodiscard]] const Rejections &Refused() const
    {
        return refused_;
    }
    [[nodiscard]] const uu::Socket &Transport() const
    {
        return *transport_;
    }
    [[nodiscard]] uu::Socket &Transport()
    {
        return *transport_;
    }

    void Release() noexcept;

  private:
    void Send(const std::vector<uint8_t> &pdu);

    std::unique_ptr<uu::Socket> owned_{};
    uu::Socket *transport_{nullptr};
    PduSender externalSender_{};
    uint16_t peerPort_{0};
    EndpointRole role_{EndpointRole::UE};
    uint32_t association_{0};
    uu::LogicalChannel channel_{uu::LogicalChannel::DCCH};
    LteAmEntity entity_{};
    int64_t lastTickMs_{0};
    uint32_t lastKnownNext_{LteAmEntity::NeverTick};
    uint64_t scheduleVersion_{0};
    std::function<void()> onActivity_{};
    size_t sent_{0};
    size_t delivered_{0};
    Rejections refused_{};
};

} // namespace lte::rlc::am

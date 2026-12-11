// Phase 18-F-B6-B1-R2: the LTE RLC AM entity (TS 36.322 Release 18).
//
// Its own entity, not the NR one: the NR engine carries NR PDU objects and the
// NR segment-info enum, so it cannot be adapted without inventing NR headers.
// This entity reuses only the protocol-neutral ideas (SN comparison, SO
// overlap, segment insertion, tick-driven timers) and consumes the LTE codec.
#pragma once

#include "rlc_am.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace lte::rlc::am
{

enum class AmState : uint8_t
{
    ACTIVE,
    FAILED,
    RELEASED,
};

const char *ToString(AmState state);

// R1B: one observable RLC event. The entity fills the protocol fields; the
// bearer adds the UE/bearer identity and direction. The structure is only
// populated when a tracer is installed, so the ordinary path stays unchanged.
struct TraceRecord
{
    bool transmit{true};
    const char *event{""};
    const char *reason{""};
    uint16_t sn{0};
    uint16_t ackSn{0};
    uint16_t soStart{0};
    uint16_t soEnd{0};
    uint16_t nackCount{0};
    uint16_t vtA{0};
    uint16_t vtS{0};
    uint16_t vrR{0};
    uint16_t vrH{0};
    uint16_t outstanding{0};
    uint64_t transmissions{0};
    uint64_t retransmissions{0};
    uint64_t statusSent{0};
    uint64_t statusReceived{0};
    uint64_t statusRejected{0};
    uint64_t statusNacks{0};
    uint8_t flags{0};
    std::string detail{};
};

struct AmConfig
{
    // Largest PDU this entity may emit, header included.
    size_t maxPduBytes{128};
    // Transmissions of one PDU before the entity fails (maxRetxThreshold).
    uint8_t maxRetx{8};
    uint32_t pollTicks{10};
    uint32_t reorderingTicks{10};
    uint32_t prohibitTicks{5};
    // PDU-count and byte-count poll triggers (TS 36.331 pollPDU / pollByte).
    // Zero disables the trigger; a poll is included when either counter reaches
    // its limit, and both counters reset when a poll is sent.
    uint32_t pollPdu{0};
    uint32_t pollByte{0};
};

// One stored transmission: the exact Data field plus the framing that produced
// it, so a retransmission, or a re-segmentation of it, reproduces the same SDU
// boundary.
struct StoredSdu
{
    uint16_t sn{0};
    FramingInfo fi{FramingInfo::COMPLETE};
    std::vector<uint8_t> data{};
    // SDU elements inside this PDU: every element but the last carries an LI.
    std::vector<uint16_t> li{};
    uint8_t transmissions{0};
    bool acked{false};
};

class LteAmEntity
{
  public:
    using Sender = std::function<void(std::vector<uint8_t>)>;
    using Deliverer = std::function<void(std::vector<uint8_t>)>;
    using Tracer = std::function<void(const TraceRecord &)>;

    LteAmEntity() = default;
    LteAmEntity(AmConfig config, Sender sender, Deliverer deliverer);

    void SubmitSdu(const std::vector<uint8_t> &sdu);
    // Packs several whole SDUs into one AMD PDU with an E/LI chain. Refused if
    // they do not fit in one PDU; they are never silently split without LI.
    void SubmitSdus(const std::vector<std::vector<uint8_t>> &sdus);
    void OnPdu(const std::vector<uint8_t> &pdu);
    void OnStatusPdu(const std::vector<uint8_t> &pdu);
    void OnTick();
    // Ticks until the next protocol action (the nearest running timer), or
    // NeverTick when no timer, transmission or pending STATUS exists. An idle
    // entity can be skipped entirely.
    static constexpr uint32_t NeverTick = 0xFFFFFFFFU;
    [[nodiscard]] uint32_t NextTickIn() const noexcept;
    // Advances `ticks` 1 ms ticks through the existing timer logic. The caller
    // bounds the count; no protocol semantics change.
    void Tick(uint32_t ticks);
    // Called after every received or submitted event that may create work.
    void SetActivityCallback(std::function<void()> callback);
    // R1B: opt-in event tap. Absence means no extra work and no allocation.
    void SetTracer(Tracer tracer);

    [[nodiscard]] AmState State() const noexcept
    {
        return state_;
    }
    [[nodiscard]] uint16_t VtA() const noexcept
    {
        return vtA_;
    }
    [[nodiscard]] uint16_t VtS() const noexcept
    {
        return vtS_;
    }
    [[nodiscard]] uint16_t VrR() const noexcept
    {
        return vrR_;
    }
    [[nodiscard]] uint16_t VrH() const noexcept
    {
        return vrH_;
    }
    [[nodiscard]] size_t Transmissions() const noexcept
    {
        return transmissionsCount_;
    }
    [[nodiscard]] size_t Retransmissions() const noexcept
    {
        return retransmissions_;
    }
    [[nodiscard]] size_t DeliveredSdus() const noexcept
    {
        return delivered_;
    }
    [[nodiscard]] size_t DroppedOutOfWindow() const noexcept
    {
        return droppedOutOfWindow_;
    }
    [[nodiscard]] size_t StatusSent() const noexcept
    {
        return statusSent_;
    }
    [[nodiscard]] size_t StatusReceived() const noexcept
    {
        return statusReceived_;
    }
    [[nodiscard]] size_t PollsSent() const noexcept
    {
        return pollsSent_;
    }
    [[nodiscard]] size_t PollsReceived() const noexcept
    {
        return pollsReceived_;
    }
    [[nodiscard]] size_t StatusRejected() const noexcept
    {
        return statusRejected_;
    }
    [[nodiscard]] size_t StatusAckAdvances() const noexcept
    {
        return statusAckAdvances_;
    }
    [[nodiscard]] size_t StatusNacks() const noexcept
    {
        return statusNacks_;
    }
    [[nodiscard]] uint16_t LastStatusSentAckSn() const noexcept
    {
        return lastStatusSentAckSn_;
    }
    [[nodiscard]] uint16_t LastStatusReceivedAckSn() const noexcept
    {
        return lastStatusReceivedAckSn_;
    }
    [[nodiscard]] size_t PollExpiries() const noexcept
    {
        return pollExpiries_;
    }
    [[nodiscard]] size_t ReorderExpiries() const noexcept
    {
        return reorderExpiries_;
    }
    [[nodiscard]] size_t TxNewPdus() const noexcept
    {
        return txNewPdus_;
    }
    [[nodiscard]] uint16_t Outstanding() const noexcept
    {
        return static_cast<uint16_t>((static_cast<uint32_t>(vtS_) + SnModulus - vtA_) % SnModulus);
    }
    // The SN whose retransmissions exhausted maxRetx, or 0xFFFF if the entity
    // did not fail that way. Only meaningful when State() is FAILED.
    [[nodiscard]] uint16_t FailedSn() const noexcept
    {
        return failedSn_;
    }

    void Release() noexcept;

  private:
    struct RxSegment
    {
        uint16_t so{0};
        bool lsf{false};
        std::vector<uint8_t> data{};
    };
    struct RxEntry
    {
        // SDU boundaries belong to the first and the last segment of the
        // original PDU, not to whichever segment arrived last.
        FramingInfo firstFi{FramingInfo::COMPLETE};
        FramingInfo lastFi{FramingInfo::COMPLETE};
        std::vector<RxSegment> segments{};
        bool complete{false};
        size_t totalSize{0};
        std::vector<uint16_t> li{};
    };

    // Counts one new-data PDU and asks whether it must carry a poll.
    bool CountNewData(size_t bytes);
    void SendPdu(uint16_t sn, bool poll, FramingInfo fi, const std::vector<uint8_t> &data,
                 std::optional<std::pair<uint16_t, uint16_t>> soRange, const std::vector<uint16_t> &li = {});
    void TransmitStored(StoredSdu &stored, bool poll, const char *reason = "poll");
    void TryDeliverInOrder();
    void SendStatus();
    void Fail(uint16_t sn);
    void EmitTrace(TraceRecord record) const;

    static int Distance(uint16_t from, uint16_t to);

    AmConfig config_{};
    Sender sender_{};
    Deliverer deliverer_{};

    AmState state_{AmState::RELEASED};
    uint16_t vtA_{0};
    uint16_t vtS_{0};
    uint16_t vrR_{0};
    uint16_t vrH_{0};
    uint16_t vrX_{0};

    std::function<void()> onActivity_{};
    Tracer tracer_{};
    uint32_t pollTimer_{0};
    uint32_t reorderTimer_{0};
    uint32_t prohibitTimer_{0};
    bool reordering_{false};
    bool statusPending_{false};
    uint32_t pduWithoutPoll_{0};
    uint32_t byteWithoutPoll_{0};

    std::map<uint16_t, StoredSdu> transmissions_{};
    std::map<uint16_t, RxEntry> receive_{};
    // An SDU that spans several AMD PDUs is assembled here; FI says whether a
    // PDU starts, continues, or ends it.
    std::vector<uint8_t> assembly_{};

    size_t transmissionsCount_{0};
    size_t retransmissions_{0};
    size_t delivered_{0};
    size_t droppedOutOfWindow_{0};
    size_t statusSent_{0};
    size_t statusReceived_{0};
    size_t pollsSent_{0};
    size_t pollsReceived_{0};
    size_t txNewPdus_{0};
    size_t statusRejected_{0};
    size_t statusAckAdvances_{0};
    size_t statusNacks_{0};
    uint16_t lastStatusSentAckSn_{0};
    uint16_t lastStatusReceivedAckSn_{0};
    size_t pollExpiries_{0};
    size_t reorderExpiries_{0};
    uint16_t failedSn_{0xFFFF};
};

} // namespace lte::rlc::am

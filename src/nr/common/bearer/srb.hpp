#pragma once

#include <deque>
#include <memory>
#include <set>
#include <lib/rlc/rlc.hpp>
#include <lib/rls/bearer_frame.hpp>
#include <nr/common/pdcp/entity.hpp>

namespace nr::bearer
{

// The RRC actor owns the runtime. Callbacks defer copies to queues owned by this instance.
class RadioBearer final : private rlc::IRlcConsumer
{
  public:
    using Emit = std::function<void(rls::BearerFrame &&)>;
    enum class Protection { Bootstrap, Integrity, Full };

    RadioBearer(rls::SignallingBearer bearer, rls::BearerDirection direction, uint64_t epoch);
    RadioBearer(rls::BearerDirection direction, uint64_t epoch, uint8_t drb, uint8_t lcid,
                uint32_t generation, security::Context &&tx, security::Context &&rx);
    uint64_t epoch() const { return m_epoch; }
    bool submit(const OctetString &sdu);
    bool receive(rls::BearerFrame &&frame, pdcp::Tick now);
    void drive(pdcp::Tick now, const Emit &emit);
    std::optional<pdcp::Tick> deadline() const;
    bool idle() const;
    bool failed() const { return m_failed; }
    uint64_t nextTxCount() const { return m_tx ? m_tx->nextCount() : 0; }
    uint64_t nextRxCount() const { return m_rx ? m_rx->state().deliver : 0; }

    std::optional<OctetString> takeRlc();
    std::optional<OctetString> takeSdu();
    pdcp::RxResult decode(const OctetString &pdu, pdcp::Tick now, security::Context *activating = nullptr);
    bool promoteTx(security::Context &&candidate);
    bool promoteRx(security::Context &&candidate);
    security::Identity identity(bool tx) const;

  private:
    void deliverSdu(rlc::IRlcEntity *, uint8_t *, int) override;
    void maxRetransmissionReached(rlc::IRlcEntity *) override { m_failed = true; }
    void sduSuccessfulDelivery(rlc::IRlcEntity *, int) override;
    bool admit(const uint8_t *data, size_t size);

    void startAm(security::Context &&tx, security::Context &&rx);
    const rls::SignallingBearer m_bearer;
    const uint8_t m_drb{};
    const uint8_t m_lcid{};
    const uint32_t m_generation{};
    const rls::BearerDirection m_txDirection;
    const uint64_t m_epoch;
    std::unique_ptr<rlc::IRlcEntity> m_rlc;
    std::unique_ptr<pdcp::Tx> m_tx;
    std::unique_ptr<pdcp::Rx> m_rx;
    std::deque<OctetString> m_lower;
    std::deque<OctetString> m_upper;
    std::optional<pdcp::Tick> m_wake;
    size_t m_unacknowledged = 0;
    bool m_failed = false;
};

using Srb = RadioBearer;

pdcp::Tick Now();

class Wake
{
  public:
    std::optional<std::pair<int, pdcp::Tick>> arm(std::optional<pdcp::Tick> due, pdcp::Tick now);
    bool consume(int timer);

  private:
    std::optional<pdcp::Tick> m_due;
    int m_token = 100;
};

inline void KeepEarliest(std::optional<pdcp::Tick> &next, std::optional<pdcp::Tick> candidate)
{
    if (candidate && (!next || *candidate < *next))
        next = candidate;
}
std::optional<security::Context> MakeContext(const security::RootKey &key, security::Identity identity,
                                             Srb::Protection protection);

// Move-only ownership of the root across actors. Algorithms are derived at the RRC owner.
class AsKey
{
  public:
    AsKey() = default;
    explicit AsKey(const security::RootKey &key) : m_key(key), m_valid(true) {}
    AsKey(const AsKey &) = delete;
    AsKey &operator=(const AsKey &) = delete;
    AsKey(AsKey &&other) noexcept;
    AsKey &operator=(AsKey &&other) noexcept;
    ~AsKey();
    void clear() noexcept;
    const security::RootKey *get() const { return m_valid ? &m_key : nullptr; }

  private:
    security::RootKey m_key{};
    bool m_valid = false;
};

// Keep a process-lifetime digest of used initial roots. A new bearer epoch cannot
// restart COUNT under a previously used key.
class AsKeyHistory
{
  public:
    using Digest = std::array<uint8_t, 32>;
    std::optional<Digest> unused(const AsKey &key) const;
    void spend(const Digest &digest) { m_spent.insert(digest); }

  private:
    std::set<Digest> m_spent;
};

} // namespace nr::bearer

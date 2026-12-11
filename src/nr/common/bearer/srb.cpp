#include "srb.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <limits>
#include <lib/crypt/crypt.hpp>
#include <nr/common/security/secret_octets.hpp>

namespace nr::bearer
{
namespace
{

constexpr int RlcCapacity = 24 * 1024;
constexpr size_t DeferredCapacity = 64;
constexpr int GrantsPerEvent = 8;
constexpr int AmGrant = 24;

std::optional<OctetString> Take(std::deque<OctetString> &queue)
{
    if (queue.empty())
        return std::nullopt;
    auto item = std::move(queue.front());
    queue.pop_front();
    return item;
}

} // namespace

pdcp::Tick Now()
{
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

std::optional<std::pair<int, pdcp::Tick>> Wake::arm(std::optional<pdcp::Tick> due, pdcp::Tick now)
{
    if (!due || (m_due && *m_due <= *due))
        return std::nullopt;
    m_due = due;
    m_token = m_token == std::numeric_limits<int>::max() ? 101 : m_token + 1;
    return std::pair{m_token, *due > now ? *due - now : 1};
}

bool Wake::consume(int token)
{
    if (!m_due || token != m_token)
        return false;
    m_due.reset();
    return true;
}

RadioBearer::RadioBearer(rls::SignallingBearer bearer, rls::BearerDirection direction, uint64_t epoch)
    : m_bearer(bearer), m_txDirection(direction), m_epoch(epoch)
{
    if (m_bearer == rls::SignallingBearer::Srb0)
    {
        m_rlc.reset(rlc::NewTmEntity(this, rls::BearerGrantLimit));
        return;
    }

    auto tx = security::Context::Create(identity(true), {}, nullptr, nullptr);
    auto rx = security::Context::Create(identity(false), {}, nullptr, nullptr);
    startAm(std::move(tx.value()), std::move(rx.value()));
}

RadioBearer::RadioBearer(rls::BearerDirection direction, uint64_t epoch, uint8_t drb, uint8_t lcid, uint32_t generation,
                         security::Context &&tx, security::Context &&rx)
    : m_bearer(rls::SignallingBearer::Srb1), m_drb(drb), m_lcid(lcid), m_generation(generation),
      m_txDirection(direction), m_epoch(epoch)
{
    startAm(std::move(tx), std::move(rx));
}

void RadioBearer::startAm(security::Context &&tx, security::Context &&rx)
{
    m_rlc.reset(rlc::NewAmEntity(this, 12, RlcCapacity, RlcCapacity, -1, -1, 8, 45, 35, 0));
    const auto profile = m_drb ? pdcp::Profile::Drb12 : pdcp::Profile::Srb12;
    const auto header = m_drb ? pdcp::SdapHeader::Present : pdcp::SdapHeader::Absent;
    const auto reorder = m_drb ? std::optional<pdcp::Tick>{100} : std::nullopt;
    m_tx = std::make_unique<pdcp::Tx>(profile, std::move(tx),
                                    [this](const pdcp::Bytes &pdu) { return admit(pdu.data(), pdu.size()); }, header);
    m_rx = std::make_unique<pdcp::Rx>(pdcp::RxConfig{profile, reorder, RlcCapacity, header},
                                    std::move(rx), [this](uint32_t, const pdcp::Bytes &sdu) {
                                        if (m_upper.size() == DeferredCapacity)
                                            m_failed = true;
                                        else
                                            m_upper.push_back(OctetString::FromArray(sdu.data(), sdu.size()));
                                    });
}

security::Identity RadioBearer::identity(bool tx) const
{
    const bool uplink = (m_txDirection == rls::BearerDirection::Uplink) == tx;
    return {m_epoch, m_drb ? security::BearerClass::Data : security::BearerClass::Signalling,
            m_drb ? m_drb : uint8_t{1},
            uplink ? security::Direction::Uplink : security::Direction::Downlink};
}

bool RadioBearer::admit(const uint8_t *data, size_t size)
{
    if (!m_rlc->tryReceiveSdu(data, static_cast<int>(size), 0))
        return false;
    if (m_tx)
        ++m_unacknowledged;
    return true;
}

bool RadioBearer::submit(const OctetString &sdu)
{
    if (m_failed)
        return false;
    if (!m_tx)
        return admit(sdu.data(), sdu.length());
    const auto result = m_tx->submit(sdu.data(), sdu.length());
    return result == pdcp::TxResult::Submitted || result == pdcp::TxResult::Pending;
}

bool RadioBearer::receive(rls::BearerFrame &&frame, pdcp::Tick now)
{
    const auto expected = m_txDirection == rls::BearerDirection::Uplink ? rls::BearerDirection::Downlink
                                                                        : rls::BearerDirection::Uplink;
    if (m_failed || frame.epoch != m_epoch || frame.bearer != m_bearer || frame.direction != expected ||
        frame.drb != m_drb || frame.lcid != m_lcid || frame.generation != m_generation ||
        frame.pdu.length() < 1 || frame.pdu.length() > rls::BearerGrantLimit)
        return false;
    m_rlc->timerCycle(static_cast<int64_t>(now));
    m_rlc->receivePdu(frame.pdu.data(), frame.pdu.length());
    return true;
}

void RadioBearer::drive(pdcp::Tick now, const Emit &emit)
{
    m_wake.reset();
    m_rlc->timerCycle(static_cast<int64_t>(now));
    if (m_rx)
        m_rx->expire(now);
    for (int i = 0; i < GrantsPerEvent && !m_failed; ++i)
    {
        if (m_tx && m_tx->hasPending())
            m_tx->retry();
        std::array<uint8_t, rls::BearerGrantLimit> pdu{};
        const int grant = m_drb ? 32 : m_tx ? AmGrant : rls::BearerGrantLimit;
        const int size = m_rlc->createPdu(pdu.data(), grant);
        if (size == 0)
            return;
        emit({m_txDirection, m_bearer, m_epoch, OctetString::FromArray(pdu.data(), size), m_drb, m_lcid, m_generation});
    }
    if (!m_failed)
        m_wake = now + 1;
}

std::optional<pdcp::Tick> RadioBearer::deadline() const
{
    auto earliest = m_wake;
    const auto add = [&](pdcp::Tick due) { earliest = earliest ? std::min(*earliest, due) : due; };
    if (const auto due = m_rlc->nextTimerDeadline())
        add(static_cast<pdcp::Tick>(*due));
    if (m_rx)
        if (const auto due = m_rx->state().deadline)
            add(*due);
    return earliest;
}

bool RadioBearer::idle() const
{
    return !m_tx || (!m_tx->hasPending() && m_unacknowledged == 0);
}

void RadioBearer::deliverSdu(rlc::IRlcEntity *, uint8_t *data, int size)
{
    if (!m_tx && m_upper.size() < DeferredCapacity)
        m_upper.push_back(OctetString::FromArray(data, size));
    else if (m_tx && m_lower.size() < DeferredCapacity)
        m_lower.push_back(OctetString::FromArray(data, size));
    else
        m_failed = true;
}

void RadioBearer::sduSuccessfulDelivery(rlc::IRlcEntity *, int)
{
    if (m_unacknowledged)
        --m_unacknowledged;
}

std::optional<OctetString> RadioBearer::takeRlc()
{
    return Take(m_lower);
}

std::optional<OctetString> RadioBearer::takeSdu()
{
    return Take(m_upper);
}

pdcp::RxResult RadioBearer::decode(const OctetString &pdu, pdcp::Tick now, security::Context *activating)
{
    if (!m_rx)
        return pdcp::RxResult::Invalid;
    if (activating)
        return m_rx->receiveActivatingSrb(pdu.data(), pdu.length(), now, std::move(*activating));
    return m_rx->receive(pdu.data(), pdu.length(), now);
}

bool RadioBearer::promoteTx(security::Context &&candidate)
{
    return m_tx && m_tx->promote(std::move(candidate));
}

bool RadioBearer::promoteRx(security::Context &&candidate)
{
    return m_rx && m_rx->promote(std::move(candidate));
}

std::optional<security::Context> MakeContext(const security::RootKey &key, security::Identity identity,
                                             RadioBearer::Protection protection)
{
    if (protection == RadioBearer::Protection::Bootstrap)
        return security::Context::Create(identity, {}, nullptr, nullptr);
    auto enc = security::DeriveAlgorithmKey(key, security::Purpose::RrcEncryption, security::Algorithm::Aes);
    auto mac = security::DeriveAlgorithmKey(key, security::Purpose::RrcIntegrity, security::Algorithm::Aes);
    if (!enc || !mac)
        return std::nullopt;
    auto ctx = security::Context::Create(identity, {security::Algorithm::Aes, security::Algorithm::Aes,
                                                    protection == RadioBearer::Protection::Full, true}, &*enc, &*mac);
    security::Wipe(enc->bytes.data(), enc->bytes.size());
    security::Wipe(mac->bytes.data(), mac->bytes.size());
    return ctx;
}

AsKey::AsKey(AsKey &&other) noexcept
{
    *this = std::move(other);
}

AsKey &AsKey::operator=(AsKey &&other) noexcept
{
    if (this != &other)
    {
        clear();
        m_key = other.m_key;
        m_valid = other.m_valid;
        other.clear();
    }
    return *this;
}

AsKey::~AsKey()
{
    clear();
}

void AsKey::clear() noexcept
{
    security::Wipe(m_key.data(), m_key.size());
    m_valid = false;
}

std::optional<AsKeyHistory::Digest> AsKeyHistory::unused(const AsKey &key) const
{
    constexpr size_t MaxInitialKeys = 65536;
    const auto *root = key.get();
    if (!root || m_spent.size() == MaxInitialKeys)
        return std::nullopt;
    security::SecretOctets input{OctetString::FromArray(root->data(), root->size())};
    auto tag = crypto::HmacSha256(input.value, OctetString::FromAscii("RANWeave initial AS key history"));
    Digest digest{};
    std::copy_n(tag.data(), digest.size(), digest.begin());
    if (m_spent.count(digest))
        return std::nullopt;
    return digest;
}

} // namespace nr::bearer

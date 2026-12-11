#include "user_plane.hpp"

#include <atomic>
#include <random>

#include <lte/common/user-plane/ip_packet.hpp>

namespace lte::enb
{

TeidSequence::TeidSequence(uint32_t seed, uint64_t window) : m_seed(seed), m_window(window)
{
    if (m_window == 0)
        throw std::invalid_argument("A TEID sequence must have a non-zero issuance window");
}

uint32_t TeidSequence::next()
{
    // Process-wide monotonic allocation prevents an old downlink packet from a
    // released context matching the next Attach.
    //
    // A 64-bit step counter is used rather than a 32-bit one so that the end of
    // the window can be recognised at all. The wire value is `seed + step + 1`
    // in 32-bit modular arithmetic, so the arithmetic is explicitly modulo
    // 2^32 and cannot silently truncate a wider counter.
    //
    // Over the window the values walk `window` consecutive 32-bit patterns, so
    // every one of them is distinct and no identifier is ever issued twice.
    // Zero is reserved and is not issued: the step that would have produced it
    // is spent and never reused, which costs at most one step and cannot cause
    // a repeat because each step is reserved by exactly one caller.
    //
    // Exhaustion fails closed: a TeidExhausted is thrown and no identifier is
    // returned. The counter is never advanced past the window, so the sequence
    // cannot wrap open again.
    //
    // The guarantee is process-lifetime only. Nothing is persisted, so a later
    // run may issue an identifier an earlier run used, and no cross-restart
    // uniqueness is claimed.
    for (;;)
    {
        // Reserve one step at a time. The counter is never advanced past the
        // end of the window, so exhaustion is sticky, and two threads never
        // reserve the same step.
        uint64_t step = m_steps.load(std::memory_order_relaxed);
        for (;;)
        {
            if (step >= m_window)
                throw TeidExhausted("The local S1-U TEID issuance window is exhausted");
            if (m_steps.compare_exchange_weak(step, step + 1U, std::memory_order_relaxed))
                break;
        }
        const uint32_t candidate = m_seed + static_cast<uint32_t>(step + 1U);
        if (candidate == 0)
            continue;
        return candidate;
    }
}

uint32_t AllocateLocalTeid()
{
    // The one production sequence. Its window is the whole non-zero 32-bit
    // space, so the no-reissue guarantee lasts the life of the process and is
    // not derived from any record of what has already been given out.
    static TeidSequence sequence{[] {
        std::random_device random;
        const uint32_t value = (static_cast<uint32_t>(random()) << 16U) ^ static_cast<uint32_t>(random());
        return value == 0 ? 1U : value;
    }()};
    return sequence.next();
}

RetiredTeidLedger::RetiredTeidLedger(size_t capacity) : m_capacity(capacity)
{
    if (m_capacity == 0)
        throw std::invalid_argument("The retired-TEID ledger must keep at least one record");
}

bool RetiredTeidLedger::retire(uint32_t teid)
{
    if (teid == 0)
        throw std::invalid_argument("A zero identifier is not a GTP-U tunnel identifier");
    if (m_byTeid.count(teid) != 0)
        return false;
    const uint64_t order = m_nextOrder++;
    m_byTeid.emplace(teid, order);
    m_byOrder.emplace(order, teid);
    while (m_byOrder.size() > m_capacity)
    {
        const auto oldest = m_byOrder.begin();
        m_byTeid.erase(oldest->second);
        m_byOrder.erase(oldest);
        ++m_evictions;
    }
    return true;
}

bool RetiredTeidLedger::contains(uint32_t teid) const
{
    return m_byTeid.count(teid) != 0;
}

void DefaultBearerContext::establish(const BearerParameters &parameters, bool restoringAccess)
{
    if (m_established)
        throw BearerError("An EPS bearer is already established");
    if (logicalExists() && (!restoringAccess || parameters.erabId != m_parameters.erabId ||
        parameters.ueId != m_parameters.ueId || parameters.linkedDefaultEbi != m_parameters.linkedDefaultEbi))
        throw BearerError("Access restoration cannot replace a logical EPS bearer identity");
    if (parameters.erabId < 5 || parameters.erabId > 15 || parameters.qci == 0 || parameters.ueId == 0 ||
        parameters.sgwTeid == 0 || parameters.localTeid == 0)
        throw BearerError("Invalid EPS bearer parameters");
    if (m_kind == BearerKind::DEFAULT && parameters.linkedDefaultEbi != 0)
        throw BearerError("A default bearer cannot have a linked EBI");
    if (m_kind == BearerKind::DEDICATED &&
        (parameters.linkedDefaultEbi < 5 || parameters.linkedDefaultEbi > 15 ||
         parameters.linkedDefaultEbi == parameters.erabId))
        throw BearerError("A dedicated bearer has an invalid linked default EBI");
    m_restoringAccess = restoringAccess;
    m_parameters = parameters;
    m_established = true;
    m_ueReady = false;
    // A dedicated bearer carries its negotiated MBR from setup, not only from
    // a later E-RAB Modify. Install the bucket here so the first GBR packet is
    // already subject to the rate the network signalled.
    updateMbr(qos::Now());
}

void DefaultBearerContext::activateUe(uint32_t ueId, uint8_t epsBearerIdentity,
                                      const std::array<uint8_t, 4> &ipv4Address)
{
    if (ipv4Address == platform::ip::Ipv4{})
        throw BearerError("Assigned UE IPv4 address is zero");
    activateSession(ueId, epsBearerIdentity, {ipv4Address, std::nullopt});
}

void DefaultBearerContext::activateSession(uint32_t ueId, uint8_t epsBearerIdentity,
                                           const platform::ip::SessionAddress &address)
{
    if (!m_established)
        throw BearerError("EPS bearer signaling is not established");
    if (m_ueReady)
        throw BearerError("EPS bearer is already active");
    if (ueId != m_parameters.ueId)
        throw BearerError("Bearer-ready UE identity does not match the S1 context");
    if (epsBearerIdentity != m_parameters.erabId)
        throw BearerError("EPS bearer identity does not match the E-RAB");
    if ((!address.ipv4 && !address.iid) || (address.ipv4 && *address.ipv4 == platform::ip::Ipv4{}) ||
        (address.iid && *address.iid == platform::ip::Iid{}))
        throw BearerError("Assigned UE session address is invalid");
    m_address = address;
    m_ueIpv4 = address.ipv4.value_or(platform::ip::Ipv4{});
    m_ueReady = true;
    m_logicalConfirmed = true;
    m_restoringAccess = false;
    updateMbr(qos::Now());
}

void DefaultBearerContext::rebindAccessIdentity(uint32_t from, uint32_t to)
{
    if (!m_established)
        throw BearerError("EPS bearer signaling is not established");
    if (m_ueReady)
        throw BearerError("An active EPS bearer cannot be re-bound to another UE");
    if (to == 0)
        throw BearerError("A prepared EPS bearer cannot be bound to no UE identity");
    if (from != m_parameters.ueId)
        throw BearerError("Access identity re-binding does not name the identity the bearer is bound to");
    m_parameters.ueId = to;
}

const platform::ip::SessionAddress &DefaultBearerContext::packetAddress(
    const DefaultBearerContext *linkedDefault) const
{
    if (m_kind == BearerKind::DEFAULT)
        return m_address;
    if (linkedDefault == nullptr || !linkedDefault->active() || linkedDefault->m_kind != BearerKind::DEFAULT ||
        linkedDefault->m_parameters.ueId != m_parameters.ueId ||
        linkedDefault->m_parameters.erabId != m_parameters.linkedDefaultEbi)
        throw BearerError("Dedicated bearer has no active linked PDN owner");
    return linkedDefault->m_address;
}

void DefaultBearerContext::validateUplink(uint32_t ueId, const uint8_t *packet, size_t size,
                                         const DefaultBearerContext *linkedDefault) const
{
    if (!active())
        throw BearerError("EPS bearer is inactive");
    if (ueId != m_parameters.ueId)
        throw BearerError("Uplink UE identity does not match the bearer");
    const auto info = platform::ip::Parse(packet, size, ip::MaximumPacketSize);
    if (!info)
        throw ip::ValidationError("Malformed uplink IP packet");
    if (!platform::ip::MatchesSessionEndpoint(packetAddress(linkedDefault), *info, true))
        throw BearerError("Uplink IP source does not match the assigned UE address");
}

void DefaultBearerContext::validateDownlink(uint32_t incomingTeid, const uint8_t *packet, size_t size,
                                           const DefaultBearerContext *linkedDefault,
                                           platform::ip::SessionAddress *candidateAddress)
{
    if (!active())
        throw BearerError("EPS bearer is inactive");
    if (incomingTeid != m_parameters.localTeid)
        throw BearerError("Unknown or stale downlink TEID");
    const auto info = platform::ip::Parse(packet, size, ip::MaximumPacketSize);
    if (!info)
        throw ip::ValidationError("Malformed downlink IP packet");
    if (candidateAddress)
        *candidateAddress = m_address;
    auto &address = candidateAddress ? *candidateAddress : m_address;
    const bool accepted = m_kind == BearerKind::DEFAULT
                              ? platform::ip::AcceptDownlink(address, *info, packet, size)
                              : info->icmpType != 134 &&
                                    platform::ip::MatchesSessionEndpoint(packetAddress(linkedDefault), *info, false);
    if (!accepted)
        throw BearerError("Downlink IP destination does not match the assigned UE address");
}

void DefaultBearerContext::release()
{
    m_parameters = {};
    m_logicalConfirmed = false;
    m_counters = {};
    m_mbr = {};
    m_mbrRates.reset();
    m_ueIpv4 = {};
    m_address = {};
    m_ueReady = false;
    m_established = false;
    m_restoringAccess = false;
}

void DefaultBearerContext::releaseAccessTransport()
{
    m_parameters.localTeid = 0;
    m_parameters.sgwTeid = 0;
    m_parameters.sgwAddress = {};
    m_ueReady = false;
    m_established = false;
    m_restoringAccess = false;
}

void DefaultBearerContext::updateMbr(qos::Tick now)
{
    const auto &gbr = m_parameters.qos.gbr;
    const auto rates = gbr ? std::optional{qos::RatePair{gbr->maximumUl, gbr->maximumDl}} : std::nullopt;
    if (rates != m_mbrRates && m_mbr.replace(rates, m_mbr.uplink.generation() + 1, now, ip::MaximumPacketSize))
        m_mbrRates = rates;
}

void DefaultBearerContext::modifyQos(const ErabQos &qos)
{
    if (!m_established || !qos.valid() ||
        QciResourceType(m_parameters.qci) != QciResourceType(qos.qci))
        throw BearerError("Inactive bearer or invalid/unsupported E-RAB QoS");
    m_parameters.qos = qos;
    m_parameters.qci = qos.qci;
}

void DefaultBearerContext::modifyTransport(const std::array<uint8_t, 4> &address, uint32_t teid)
{
    if (!m_established || teid == 0 || address[0] == 0 || address[0] >= 224 ||
        address == std::array<uint8_t, 4>{255, 255, 255, 255})
        throw BearerError("Inactive bearer or invalid IPv4 S1-U transport endpoint");
    m_parameters.sgwAddress = address;
    m_parameters.sgwTeid = teid;
}

} // namespace lte::enb

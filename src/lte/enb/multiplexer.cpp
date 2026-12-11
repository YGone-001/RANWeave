#include "multiplexer.hpp"

#include <poll.h>

#include "codec.hpp"
#include "runtime_metrics.hpp"

#include <iomanip>
#include <limits>
#include <set>
#include <algorithm>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace lte::enb
{

namespace
{

// A pending Initial Context Setup transaction is abandoned after this many
// multiplexer polls without an active AS security procedure, so it cannot hold
// E-RAB reservations forever.
constexpr uint32_t kPendingIcsPolls = 2000;

int64_t SteadyNowMs()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

void Log(const char *level, const std::string &message)
{
    std::cout << "[lte-enb] [" << level << "] " << message << std::endl;
}

std::string Hex(uint32_t value, int width)
{
    std::ostringstream stream;
    stream << "0x" << std::uppercase << std::hex << std::setfill('0') << std::setw(width) << value;
    return stream.str();
}

std::string Describe(const EnbUeEntry &entry)
{
    std::ostringstream stream;
    stream << "LTE UE " << entry.radioUeId << " (eNB-UE-S1AP-ID=" << entry.enbUeS1apId
           << ", MME-UE-S1AP-ID=" << entry.mmeUeS1apId << ", " << ToString(entry.s1) << ")";
    return stream.str();
}

// Routes one Handover Notify through the association-aware send, so a PDU that
// cannot reach the live association is reported as a send failure instead of
// being recorded as a notification that never left the eNB. The send is given
// as a callable so this stays a free class and needs no access to the
// multiplexer's private transport.
class NotifyingS1apSender final : public IS1apSender
{
  public:
    explicit NotifyingS1apSender(std::function<bool(uint16_t, const std::vector<uint8_t> &)> send)
        : m_send(std::move(send))
    {
    }

    void sendS1ap(uint16_t stream, const std::vector<uint8_t> &pdu) override
    {
        if (!m_send(stream, pdu))
            throw std::runtime_error("no live association carried this Handover Notify");
    }

  private:
    std::function<bool(uint16_t, const std::vector<uint8_t> &)> m_send;
};

} // namespace

EnbMultiplexer::EnbMultiplexer(const EnbConfig &config, IS1apSender &sender)
    : m_config(config), m_ueLink(config.ueLinkAddress, config.ueLinkPort),
      m_registry(static_cast<size_t>(config.maxUes)),
      m_s1u(config.s1uAddress, config.s1uPort, config.allowLoopbackS1u, m_registry, m_ueLink,
            config.s1uReceiveBufferBytes)
{
    m_registry.setPerfCounters(&m_perf);
    initUuTransport();
    bindAssociation(sender, 1);
}

EnbMultiplexer::EnbMultiplexer(const EnbConfig &config)
    : m_config(config), m_ueLink(config.ueLinkAddress, config.ueLinkPort),
      m_registry(static_cast<size_t>(config.maxUes)),
      m_s1u(config.s1uAddress, config.s1uPort, config.allowLoopbackS1u, m_registry, m_ueLink,
            config.s1uReceiveBufferBytes)
{
    m_registry.setPerfCounters(&m_perf);
    initUuTransport();
}

void S1apSenderBinding::bind(IS1apSender &sender, uint32_t epoch)
{
    if (epoch == 0)
        throw std::runtime_error("An association epoch must be non-zero");
    m_sender = &sender;
    m_epoch = epoch;
}

void S1apSenderBinding::unbind(uint32_t epoch)
{
    if (m_sender == nullptr || m_epoch != epoch)
        return;
    m_sender = nullptr;
}

bool S1apSenderBinding::send(uint32_t epoch, uint16_t stream, const std::vector<uint8_t> &pdu)
{
    if (m_sender == nullptr)
    {
        ++m_unboundRejects;
        return false;
    }
    if (m_epoch != epoch)
    {
        ++m_staleRejects;
        return false;
    }
    m_sender->sendS1ap(stream, pdu);
    return true;
}

uint32_t EnbMultiplexer::bindAssociation(IS1apSender &sender, int outboundStreams)
{
    if (m_sender.bound())
        throw std::runtime_error("An SCTP association is already bound");
    // Wraparound is handled explicitly: zero is never a valid epoch, so a
    // counter that rolls over skips it instead of colliding with "unbound".
    if (++m_nextAssociationEpoch == 0)
        ++m_nextAssociationEpoch;
    m_associationEpoch = m_nextAssociationEpoch;
    m_sender.bind(sender, m_associationEpoch);
    // Preparations belong to the association they were made under, so the
    // owner is created with that association's epoch and is gone when the
    // association is. Its cleanup releases anything a caller left prepared;
    // it never touches a context whose ownership has already been transferred
    // to a reached UE.
    m_preparations = std::make_unique<s1ap::HandoverPreparationOwner>(m_registry, m_associationEpoch);
    setOutboundStreams(outboundStreams);
    m_injectionTriggered = false;
    ++m_recovery.associationsEstablished;
    return m_associationEpoch;
}

void EnbMultiplexer::unbindAssociation()
{
    // Nothing pending under this association may be committed afterwards.
    while (!m_pendingIcs.empty())
        cancelPendingIcs(m_pendingIcs.begin()->first);
    // Destroyed first, while the registry it holds provisional contexts in is
    // still alive.
    m_preparations.reset();
    // No DRB may outlive the S1 association that carries its EPS session.
    m_drbs.clear();
    m_drbConfigs.clear();
    if (m_associationEpoch != 0)
        m_sender.unbind(m_associationEpoch);
    m_associationEpoch = 0;
}

bool EnbMultiplexer::associationBound() const
{
    return m_sender.bound();
}

uint32_t EnbMultiplexer::associationEpoch() const
{
    return m_associationEpoch;
}

uint32_t EnbMultiplexer::nextAssociationEpoch() const
{
    uint32_t next = m_nextAssociationEpoch + 1U;
    return next == 0 ? 1U : next;
}

bool EnbMultiplexer::sendS1ap(uint16_t stream, const std::vector<uint8_t> &pdu)
{
    if (m_injectionArmed)
    {
        // One-shot deterministic interruption: the PDU is dropped and the
        // caller tears the association down instead of transmitting.
        m_injectionArmed = false;
        m_injectionTriggered = true;
        // The interruption has now actually happened, so it is counted once as
        // an injected loss and the association-loss event it causes is not
        // counted a second time as unexpected.
        noteInjectedAssociationLoss();
        return false;
    }
    const bool sent = m_sender.send(m_associationEpoch, stream, pdu);
    if (!sent)
    {
        if (m_sender.bound())
            ++m_recovery.staleSenderRejects;
        else
            ++m_recovery.unboundSenderRejects;
    }
    return sent;
}

bool EnbMultiplexer::sendS1ap(uint32_t epoch, uint16_t stream, const std::vector<uint8_t> &pdu)
{
    if (m_injectionArmed)
    {
        m_injectionArmed = false;
        m_injectionTriggered = true;
        noteInjectedAssociationLoss();
        return false;
    }
    const bool sent = m_sender.send(epoch, stream, pdu);
    if (!sent)
    {
        if (m_sender.bound())
            ++m_recovery.staleSenderRejects;
        else
            ++m_recovery.unboundSenderRejects;
    }
    return sent;
}

void EnbMultiplexer::armLossBeforeNextS1apSend()
{
    m_injectionArmed = true;
}

bool EnbMultiplexer::injectionTriggered() const
{
    return m_injectionTriggered;
}

bool EnbMultiplexer::injectionArmed() const
{
    return m_injectionArmed;
}

void EnbMultiplexer::clearInjection()
{
    m_injectionArmed = false;
    m_injectionTriggered = false;
}

void EnbMultiplexer::noteInjectedAssociationLoss()
{
    ++m_recovery.injectedAssociationLosses;
    m_injectedLossPending = true;
}

bool EnbMultiplexer::takeInjectedAssociationLoss()
{
    const bool injected = m_injectedLossPending;
    m_injectedLossPending = false;
    return injected;
}

void EnbMultiplexer::classifyAssociationLoss(bool stopping, bool established)
{
    // The mark is consumed on every teardown, including one that counts
    // nothing, so a mark left by a consumed command can never be applied to a
    // later and unrelated failure.
    const bool injected = takeInjectedAssociationLoss();
    if (!established || stopping || injected)
        return;
    ++m_recovery.unexpectedAssociationLosses;
}

size_t EnbMultiplexer::invalidateAccess()
{
    // An unexpected association loss is not a 3GPP UE Context Release
    // procedure. No S1AP message is fabricated here; the simulated UEs are
    // told only through the internal S1_ACCESS_LOST software-radio indication,
    // which is explicitly not a NAS or RRC message.
    //
    // Detaching the sender first guarantees that nothing generated during this
    // cleanup can still reach the failed association, and that a later
    // reconnection binds a brand-new epoch instead of reviving this one.
    unbindAssociation();
    m_accessInvalidatedAt = std::chrono::steady_clock::now();
    ++m_recovery.accessInvalidations;

    size_t affected = 0;
    for (auto *entry : m_registry.all())
    {
        if (!entry->s1Active())
            continue;
        // A context that never reached bearer-active was mid-procedure: the
        // association died before it could be completed, so the attempt failed.
        if (entry->s1 == UeS1State::CONTEXT_PENDING)
            ++m_recovery.failedUeRestorations;
        const uint8_t defaultEbi = entry->bearer.parameters().erabId;
        const size_t bearers = (entry->bearer.logicalExists() ? 1U : 0U) + entry->dedicatedBearers.size();
        ++affected;
        ++m_recovery.activeUesAffectedByLoss;
        m_recovery.logicalBearersRetained += bearers;
        for (const auto &bearer : entry->dedicatedBearers)
            if (bearer.parameters().localTeid != 0)
                ++m_recovery.localTeidsInvalidated;
        if (entry->bearer.parameters().localTeid != 0)
            ++m_recovery.localTeidsInvalidated;

        m_registry.releaseS1(*entry);
        try
        {
            // Generation-bound: the payload carries the new access generation,
            // so a late or duplicated notification is rejected by the UE.
            sendRadio(*entry, lte::ue::link::MessageType::S1_ACCESS_LOST,
                      lte::ue::link::EncodeBearerRestoration(defaultEbi, entry->accessGeneration));
        }
        catch (const std::exception &e)
        {
            // One unreachable simulated radio peer must not block the cleanup
            // of the other UEs.
            Log("WARN", std::string("Access-loss notification failed for LTE UE ") +
                            std::to_string(entry->radioUeId) + ": " + e.what());
        }
    }
    return affected;
}

uint64_t EnbMultiplexer::restorationLatencyMs() const
{
    return m_restorationLatencyMs;
}

const RecoveryCounters &EnbMultiplexer::recoveryCounters() const
{
    return m_recovery;
}

RecoveryCounters &EnbMultiplexer::recoveryCounters()
{
    return m_recovery;
}

void EnbMultiplexer::setOutboundStreams(int outboundStreams)
{
    if (outboundStreams < 1)
        throw std::runtime_error("The negotiated outbound SCTP stream count must be at least one");
    m_outboundStreams = outboundStreams;
}

bool EnbMultiplexer::poll(int radioBudget, int s1uBudget)
{
    // Downlink S1-U is serviced before the Uu batch. The shared GTP-U socket
    // cannot grow past rmem_max, and a Uu burst at the start of a 64-UE level
    // otherwise starves the S1-U receive queue; the queue then drops whole
    // PDCP PDUs that no RLC retransmission can recover. Uu-only progress is
    // still counted as handled so DrainUserPlane keeps its bounded batches.
    bool handled = false;
    if (m_s1u.poll(s1uBudget))
        handled = true;
    if (pollUu())
        handled = true;

    const bool counting = m_perf.enabled.load(std::memory_order_relaxed);
    if (counting)
        m_perf.pollIterations.fetch_add(1, std::memory_order_relaxed);
    uint8_t buffer[lte::ue::link::MaxDataPduSize + lte::ue::link::HeaderSize];
    for (int budget = radioBudget; budget > 0; --budget)
    {
        InetAddress peer;
        const int length = m_ueLink.Receive(buffer, sizeof(buffer), 0, peer);
        if (length <= 0)
            break;
        handled = true;
        if (counting)
            m_perf.radioPacketsPolled.fetch_add(1, std::memory_order_relaxed);
        const auto receivedAt = std::chrono::steady_clock::now();
        handleRadioFrame(buffer, static_cast<size_t>(length), peer);
        if (m_radioObserver)
            m_radioObserver(peer, buffer, static_cast<size_t>(length), receivedAt, std::chrono::steady_clock::now());
    }
    return handled;
}

int DrainUserPlane(EnbMultiplexer &multiplexer, int batchLimit)
{
    int drained = 0;
    for (int i = 0; i < batchLimit; ++i)
    {
        // The S1-U budget is larger than the legacy radio budget because the
        // GTP-U socket is the only path for downlink PDCP PDUs: a packet it
        // drops is lost above RLC. The batch stays bounded and the socket
        // buffer is untouched.
        if (!multiplexer.poll(16, 64))
            break;
        ++drained;
    }
    return drained;
}

void EnbMultiplexer::setRadioFrameObserver(RadioFrameObserver observer)
{
    m_radioObserver = std::move(observer);
}

int EnbMultiplexer::radioReceiveBufferBytes() const
{
    return ReadSocketReceiveBuffer(m_ueLink.NativeFd());
}

void EnbMultiplexer::handleS1ap(const uint8_t *data, size_t size, uint16_t stream)
{
    if (m_perf.enabled.load(std::memory_order_relaxed))
        m_perf.sctpMessagesReceived.fetch_add(1, std::memory_order_relaxed);
    try
    {
        const auto pdu = s1ap::ProbeS1apPdu(data, size);
        if (pdu.kind == s1ap::S1apPdu::Kind::INITIATING && pdu.procedureCode == 9)
            onInitialContextSetupRequest(data, size);
        else if (pdu.kind == s1ap::S1apPdu::Kind::INITIATING && pdu.procedureCode == 11)
            onDownlinkNasTransport(data, size);
        else if (pdu.kind == s1ap::S1apPdu::Kind::INITIATING && pdu.procedureCode == 23)
            onUeContextReleaseCommand(data, size);
        else if (pdu.kind == s1ap::S1apPdu::Kind::INITIATING && pdu.procedureCode == 5)
            onErabSetupRequest(data, size);
        else if (pdu.kind == s1ap::S1apPdu::Kind::INITIATING && pdu.procedureCode == 6)
            onErabModifyRequest(data, size);
        else if (pdu.kind == s1ap::S1apPdu::Kind::INITIATING && pdu.procedureCode == 7)
            onErabReleaseCommand(data, size);
        else if (pdu.kind == s1ap::S1apPdu::Kind::INITIATING && pdu.procedureCode == 10)
            onPaging(data, size, stream);
        else if (s1ap::ClassifyHandoverMessage(pdu) != s1ap::LiveHandoverMessage::NONE)
            onLiveHandover(pdu, data, size);
        else
            throw s1ap::CodecError("Unexpected S1AP procedure code " + std::to_string(pdu.procedureCode));
    }
    catch (const std::exception &e)
    {
        // A rejected UE-specific message never endangers the shared
        // association or the contexts of the other UEs.
        ++m_recovery.staleMessagesRejected;
        Log("WARN", std::string("Rejected post-setup S1AP message on stream ") + std::to_string(stream) + ": " +
                       e.what());
    }
}

void EnbMultiplexer::onLiveHandover(const s1ap::S1apPdu &probe, const uint8_t *data, size_t size)
{
    s1ap::LiveHandoverContext context;
    context.registry = &m_registry;
    context.sourceRecords = &m_handoverSources;
    context.associationEpoch = m_associationEpoch;
    context.associationBound = associationBound();

    const s1ap::LiveHandoverOutcome outcome = s1ap::HandleLiveHandoverPdu(probe, data, size, context);

    switch (outcome.message)
    {
    case s1ap::LiveHandoverMessage::HANDOVER_REQUEST: ++m_liveHandover.requests; break;
    case s1ap::LiveHandoverMessage::HANDOVER_COMMAND: ++m_liveHandover.commands; break;
    case s1ap::LiveHandoverMessage::HANDOVER_PREPARATION_FAILURE: ++m_liveHandover.preparationFailures; break;
    case s1ap::LiveHandoverMessage::HANDOVER_CANCEL: ++m_liveHandover.cancels; break;
    default: break;
    }

    switch (outcome.disposition)
    {
    case s1ap::LiveHandoverDisposition::RECOGNIZED_BUT_NOT_EXECUTABLE: ++m_liveHandover.notExecutable; break;
    case s1ap::LiveHandoverDisposition::REJECTED: ++m_liveHandover.rejected; break;
    case s1ap::LiveHandoverDisposition::EXECUTED: ++m_liveHandover.executed; break;
    default: break;
    }
    if (outcome.mutatedState)
        ++m_liveHandover.mutations;

    // The refusal is signalled with the standard message when one was built.
    // A response that cannot be carried is counted and logged; the message is
    // refused either way, and nothing was acted on.
    if (!outcome.responsePdu.empty())
    {
        const uint16_t stream = SctpStreamForUe(m_outboundStreams, outcome.mmeUeS1apId);
        if (sendS1ap(stream, outcome.responsePdu))
            ++m_liveHandover.responsesSent;
        else
        {
            ++m_liveHandover.responsesUnsent;
            Log("WARN", "A live handover refusal could not be transmitted on the current association");
        }
    }

    Log(outcome.disposition == s1ap::LiveHandoverDisposition::REJECTED ? "WARN" : "INFO",
        std::string("Live ") + s1ap::ToString(outcome.message) + " " + s1ap::ToString(outcome.disposition) + ": " +
            s1ap::ToString(outcome.refusal) + " (" + outcome.detail + ")");
}

void EnbMultiplexer::onPaging(const uint8_t *data, size_t size, uint16_t stream)
{
    ++m_paging.received;
    if (stream != 0)
    {
        // TS 36.412: non-UE-associated S1AP signalling uses stream identifier
        // zero. A page that claims to belong to a UE-associated stream is never
        // attached to an active UE context.
        ++m_paging.invalid;
        throw s1ap::CodecError("S1AP Paging arrived on a UE-associated SCTP stream");
    }

    s1ap::PagingMessage page;
    try
    {
        page = s1ap::DecodePaging(data, size);
    }
    catch (const std::exception &)
    {
        // A malformed Paging PDU can carry a permanent subscriber identity in
        // its APER octets, and neither those octets nor an unchecked decoder
        // message derived from them may reach an ordinary log. Only the fact of
        // the rejection, its length and a fixed category are recorded here, and
        // the exception handed on to the shared S1AP dispatcher is a fixed
        // allowlisted reason rather than the decoder's message, so the
        // dispatcher's own rejection line cannot echo untrusted input either.
        ++m_paging.invalid;
        Log("WARN", "Rejected S1AP Paging PDU (" + std::to_string(size) +
                        " bytes): category=aper-decode; raw payload withheld");
        throw s1ap::CodecError("S1AP Paging PDU rejected during APER decode");
    }
    ++m_paging.valid;

    if (page.cnDomain != 0)
    {
        // CS-domain paging never targets an EPS bearer.
        ++m_paging.csDomainIgnored;
        Log("INFO", "Ignoring S1AP Paging for the circuit-switched domain");
        return;
    }
    if (page.identity != s1ap::PagingMessage::Identity::S_TMSI)
    {
        // Never echo an IMSI page: it carries a permanent subscriber identity.
        ++m_paging.unsupportedIdentity;
        Log("WARN", "Ignoring S1AP Paging addressed by IMSI (identity redacted): this phase pages only by S-TMSI");
        return;
    }
    // Only the decoded identity is recorded, never the raw APER octets: an
    // ignore-criticality information element that this decoder does not inspect
    // could still carry a permanent subscriber identity in its bytes.
    if (!servesPagingTai(page.taiList))
    {
        ++m_paging.filteredByTac;
        std::ostringstream filtered;
        filtered << "Ignoring S1AP Paging for M-TMSI=0x" << std::uppercase << std::hex << std::setfill('0')
                 << std::setw(8) << page.sTmsi.mTmsi << std::dec
                 << ": its TAI list does not include the served tracking area " << m_config.plmn.toString()
                 << "/TAC=" << m_config.tac;
        Log("INFO", filtered.str());
        return;
    }

    // A real eNB broadcasts the page over its cell. This software radio link
    // has no broadcast medium and the eNB holds no UE NAS identity, so the
    // notification is delivered to the bounded set of retained idle radio
    // endpoints and each UE matches its own S-TMSI. Active contexts are not
    // touched: an ECM-CONNECTED UE simply has no page to answer.
    size_t notified = 0;
    size_t idle = 0;
    for (auto *entry : m_registry.all())
    {
        if (entry->s1 != UeS1State::IDLE_RETAINED)
            continue;
        ++idle;
        if (idle > static_cast<size_t>(m_config.maxUes))
            break;
        const std::vector<uint8_t> payload = lte::ue::link::EncodePagingNotification(
            {page.sTmsi.mmeCode, page.sTmsi.mTmsi, m_config.tac});
        auto frame =
            lte::ue::link::Encode({lte::ue::link::MessageType::PAGING_INDICATION, entry->radioUeId, payload});
        // One unusable radio endpoint must never cost the other idle UEs their
        // page, so a send that fails or cannot even be attempted is confined to
        // this entry and the fanout continues.
        bool delivered = false;
        try
        {
            delivered = m_ueLink.TrySend(entry->peer, frame.data(), frame.size());
        }
        catch (const std::exception &)
        {
            delivered = false;
        }
        if (delivered)
        {
            ++notified;
            ++entry->pagingNotifications;
            ++m_paging.notificationsDelivered;
        }
        else
        {
            ++m_paging.notificationFailures;
            Log("WARN", "Simulated paging notification to LTE UE " + std::to_string(entry->radioUeId) +
                            " was dropped; the remaining retained idle UEs are still notified");
        }
    }

    std::ostringstream stream2;
    stream2 << "S1AP Paging: MMEC=0x" << std::uppercase << std::hex << std::setfill('0') << std::setw(2)
            << static_cast<int>(page.sTmsi.mmeCode) << " M-TMSI=0x" << std::setw(8) << page.sTmsi.mTmsi
            << std::dec << " TAI=" << m_config.plmn.toString() << "/TAC=" << page.taiList.front().tac
            << " CN=ps-domain UE-identity-index=" << page.ueIdentityIndexValue << "; notified " << notified
            << " of " << idle << " retained idle UE(s)";
    Log("INFO", stream2.str());
}

bool EnbMultiplexer::servesPagingTai(const std::vector<s1ap::Tai> &taiList) const
{
    for (const auto &tai : taiList)
    {
        if (tai.tac == m_config.tac && tai.plmn.mcc == m_config.plmn.mcc && tai.plmn.mnc == m_config.plmn.mnc)
            return true;
    }
    return false;
}

void EnbMultiplexer::onInitialContextSetupRequest(const uint8_t *data, size_t size)
{
    auto request = s1ap::DecodeInitialContextSetupRequest(data, size);
    auto *entry = m_registry.findByEnbUeS1apId(request.enbUeS1apId);
    if (entry == nullptr)
        throw s1ap::CodecError("Initial Context Setup Request references an unknown eNB-UE-S1AP-ID");
    if (entry->s1 != UeS1State::CONTEXT_PENDING)
        throw s1ap::CodecError("Initial Context Setup Request does not match a pending S1 UE context");
    if (entry->mmeUeS1apId != 0 && entry->mmeUeS1apId != request.mmeUeS1apId)
        throw s1ap::CodecError("MME-UE-S1AP-ID changed for the active UE context");
    if (const auto *owner = m_registry.findByMmeUeS1apId(request.mmeUeS1apId); owner != nullptr && owner != entry)
        throw s1ap::CodecError("MME-UE-S1AP-ID is already owned by another UE context");
    // Decode and ownership checks precede any assignment or TEID indexing.
    auto fail = [&](const std::string &category, int value) {
        sendS1ap(streamFor(*entry), s1ap::EncodeInitialContextSetupFailure(
            request.mmeUeS1apId, request.enbUeS1apId, category, value));
    };
    std::set<uint8_t> seen;
    for (const auto &item : request.erabs)
        if (!seen.insert(item.erabId).second)
        {
            fail("radioNetwork", 31); // multiple-E-RAB-ID-instances
            return;
        }
    const bool restoring = entry->bearer.logicalExists();
    const bool declared = entry->declaredBearers.has_value();
    // A Service Request is a resume: the bearers it restores are ones the UE's
    // own NAS has already confirmed and only their transport is new. On a cell
    // the UE reached by Tracking Area Update this eNB holds none of them,
    // because the Update established no bearer here, and ECM-IDLE has since
    // dropped the access transport and with it the declaration. The MME is the
    // one still holding the bearers, so nothing but this says the session being
    // set up is that session and not a new one.
    const bool resuming = entry->sessionRetained;
    // Whether the transport being set up is a restoration the UE confirms
    // rather than a new bearer it accepts. Which E-RAB plays which role is
    // still decided by `restoring` and `declared` alone: a resumed session this
    // cell holds nothing of and that named no inventory leaves those roles
    // unknowable, and they are not guessed off the network's list.
    const bool restoringTransport = restoring || declared || resuming;
    // A mobility uplink onto a cell that has never seen this session's Attach
    // has to say which E-RAB is which. Without that the E-RAB list of an
    // Initial Context Setup Request names only identifiers and QoS and marks no
    // roles, so on such a target the roles could only be guessed from QCI or
    // from the order of that list. Nothing is set up rather than guessed.
    if (entry->mobilityBootstrap && !restoring && !declared)
    {
        fail("radioNetwork", 25);
        return;
    }
    // A declaration that contradicts the logical bearer contexts this eNB still
    // holds is not a description of this session, and neither side of the
    // contradiction is believed.
    if (declared && restoring && entry->declaredBearers->defaultEbi != entry->bearer.parameters().erabId)
    {
        fail("radioNetwork", 25);
        return;
    }
    // Initial Attach has one provisional default candidate; BEARER_READY must
    // confirm its identity against the UE's validated NAS. No NAS is decrypted
    // here. Multiple unknown roles cannot be inferred from order or QCI.
    if ((!restoring && !declared && request.erabs.size() != 1) || entry->bearer.signalingEstablished() ||
        (restoring && !entry->bearer.logicalConfirmed()))
    {
        fail("radioNetwork", 29);
        return;
    }
    auto candidate = *entry;
    // Which E-RAB plays which role is decided before any of them is touched,
    // and it is never decided by the order of the network's list: a dedicated
    // bearer is defined on top of its default bearer, so the default is
    // established first whatever order the MME listed its E-RABs in. Each
    // outcome is recorded against the requested item, so the response still
    // reports the E-RABs in the order the MME sent them.
    const uint8_t defaultEbi = declared ? entry->declaredBearers->defaultEbi
                              : restoring ? entry->bearer.parameters().erabId
                                          : request.erabs.front().erabId;
    std::vector<size_t> order;
    order.reserve(request.erabs.size());
    for (size_t index = 0; index < request.erabs.size(); ++index)
        if (request.erabs[index].erabId == defaultEbi)
            order.push_back(index);
    for (size_t index = 0; index < request.erabs.size(); ++index)
        if (request.erabs[index].erabId != defaultEbi)
            order.push_back(index);
    std::vector<std::optional<s1ap::ErabSetupItem>> establishedAt(request.erabs.size());
    std::vector<std::optional<s1ap::ErabFailedItem>> failedAt(request.erabs.size());
    std::vector<s1ap::ErabSetupItem> established;
    std::vector<s1ap::ErabFailedItem> failed;
    established.reserve(8);
    failed.reserve(request.erabs.size());
    size_t establishedCount = 0;
    bool defaultEstablished = false;
    bool nonGbrEstablished = false;
    for (const size_t index : order)
    {
        const auto &erab = request.erabs[index];
        const ErabQos qos{erab.qci, erab.priorityLevel, erab.preemptionCapability,
                          erab.preemptionVulnerability, erab.gbr};
        auto *bearer = m_registry.findBearer(candidate, erab.erabId);
        // A declaration names the roles where one exists, the retained contexts
        // name them where this eNB already holds them, and an Initial Attach has
        // exactly one candidate, which is the default bearer of the new session
        // and is confirmed later against the UE's validated NAS.
        bool dedicatedRole = false;
        if (declared)
        {
            const auto &inventory = *entry->declaredBearers;
            if (erab.erabId == inventory.defaultEbi)
                dedicatedRole = false;
            else if (std::find(inventory.dedicatedEbis.begin(), inventory.dedicatedEbis.end(), erab.erabId) !=
                     inventory.dedicatedEbis.end())
                dedicatedRole = true;
            else
            {
                // The network offered a bearer this UE never confirmed. Neither
                // the offer nor the claim can make it true on its own, so it is
                // not established for this UE.
                failedAt[index] = s1ap::ErabFailedItem{erab.erabId, "radioNetwork", 30};
                continue;
            }
        }
        else if (restoring)
            dedicatedRole = bearer != nullptr && bearer->kind() == BearerKind::DEDICATED;
        if (erab.erabId < 5 || erab.erabId > 15 || (restoring && bearer == nullptr))
        {
            failedAt[index] = s1ap::ErabFailedItem{erab.erabId, "radioNetwork", 30};
            continue;
        }
        if (establishedCount >= 8)
        {
            failedAt[index] = s1ap::ErabFailedItem{erab.erabId, "radioNetwork", 25};
            continue;
        }
        if (!qos.valid() || (erab.erabId == defaultEbi && QciResourceType(erab.qci) != ResourceType::NonGbr))
        {
            failedAt[index] = s1ap::ErabFailedItem{erab.erabId, "radioNetwork", 27};
            continue;
        }
        if (!erab.ipv4Transport || erab.transportLayerAddress[0] == 0 ||
            erab.transportLayerAddress[0] >= 224 || TeidFromBytes(erab.gtpTeid) == 0)
        {
            failedAt[index] = s1ap::ErabFailedItem{erab.erabId, "transport", 0};
            continue;
        }
        if (bearer == nullptr && !dedicatedRole)
            bearer = &candidate.bearer;
        if (bearer != nullptr &&
            (bearer->signalingEstablished() || (restoring && !bearer->logicalConfirmed()) ||
             (bearer->kind() == BearerKind::DEDICATED && bearer->parameters().linkedDefaultEbi != defaultEbi)))
        {
            failedAt[index] = s1ap::ErabFailedItem{erab.erabId, "radioNetwork", 29};
            continue;
        }
        uint32_t localTeid = 0;
        try
        {
            localTeid = m_registry.allocateLocalTeid();
            const uint8_t linkedDefault = static_cast<uint8_t>(erab.erabId == defaultEbi ? 0 : defaultEbi);
            if (bearer == nullptr)
                // A dedicated E-RAB of a fresh-target mobility bootstrap: the UE
                // declared it, so it is established on top of the default bearer
                // established first above and marked as a restoration of a
                // bearer its NAS already confirmed.
                m_registry.addDedicatedBearer(candidate,
                    {erab.erabId, erab.qci, entry->radioUeId, erab.transportLayerAddress,
                     TeidFromBytes(erab.gtpTeid), localTeid, linkedDefault, qos}, true);
            else
                bearer->establish({erab.erabId, erab.qci, entry->radioUeId, erab.transportLayerAddress,
                                   TeidFromBytes(erab.gtpTeid), localTeid, linkedDefault, qos},
                                  restoringTransport);
            establishedAt[index] = s1ap::ErabSetupItem{erab.erabId, ParseIpv4(m_config.s1uAddress),
                                                       TeidToBytes(localTeid)};
            ++establishedCount;
            defaultEstablished |= erab.erabId == defaultEbi;
            nonGbrEstablished |= QciResourceType(erab.qci) == ResourceType::NonGbr;
        }
        catch (const std::exception &)
        {
            // Candidate is private; an unsuccessful item never becomes indexed.
            // An identifier reserved here but never bound is released, so a
            // failed item cannot leak a reservation and make later allocations
            // impossible.
            if (localTeid != 0)
                m_registry.unbindLocalTeid(candidate, localTeid);
            failedAt[index] = s1ap::ErabFailedItem{erab.erabId, "radioNetwork", 25};
        }
    }
    for (const auto &slot : establishedAt)
        if (slot.has_value())
            established.push_back(*slot);
    for (const auto &slot : failedAt)
        if (slot.has_value())
            failed.push_back(*slot);
    if (!defaultEstablished || !nonGbrEstablished)
    {
        // Candidate is discarded whole and nothing is bound yet, so every
        // identifier the loop reserved is released before returning. Without
        // this a failed establishment would leak reservations until valid
        // allocations became impossible.
        for (const auto &slot : establishedAt)
            if (slot.has_value())
                m_registry.unbindLocalTeid(candidate, TeidFromBytes(slot->gtpTeid));
        fail("radioNetwork", 25);
        return;
    }
    // Complete the wire outcome before publishing transport. A failed encode
    // or index allocation leaves all original logical bearers untouched.
    const auto response = s1ap::EncodeInitialContextSetupResponse(
        request.mmeUeS1apId, request.enbUeS1apId, established, failed);
    candidate.ueAmbr = UeAmbr{request.ueAmbrDl, request.ueAmbrUl};
    candidate.s1 = UeS1State::CONTEXT_ESTABLISHED;
    candidate.sgwPeer = InetAddress(Ipv4ToString(candidate.bearer.parameters().sgwAddress), 2152);
    const uint32_t previousMmeId = entry->mmeUeS1apId;

    // A Uu/SRB1 UE may only be answered after the radio-side AS security
    // procedure completed, so its transaction is staged and committed from
    // commitPendingIcs() once the completion has been verified.
    if (entry->transport == RadioTransportKind::UuSrb1)
    {
        auto rollbackReservations = [&] {
            for (const auto &slot : establishedAt)
                if (slot.has_value())
                    m_registry.unbindLocalTeid(candidate, TeidFromBytes(slot->gtpTeid));
        };
        if (m_bridge == nullptr)
        {
            rollbackReservations();
            fail("radioNetwork", 33);
            return;
        }
        // A duplicate request while the first is still pending must not stage a
        // second transaction: that would leak the first request's reservations
        // and could emit two responses.
        if (m_pendingIcs.find(entry->enbUeS1apId) != m_pendingIcs.end())
        {
            rollbackReservations();
            fail("radioNetwork", 30);
            return;
        }
        try
        {
            m_bridge->StartAsSecurity(entry->radioUeId, request);
        }
        catch (const std::exception &)
        {
            rollbackReservations();
            fail("radioNetwork", 33);
            return;
        }
        // Diagnostic, one per process: the actual AS selection is otherwise
        // invisible, and the operator allowlist cannot be checked against the
        // MME's capability bytes without it. Algorithm identities are not
        // secret; no key material is printed.
        static bool loggedAsSelection = false;
        if (!loggedAsSelection)
        {
            if (const auto *context = m_bridge->SecurityContextOf(entry->radioUeId))
            {
                const auto selected = context->Algorithms();
                const uint32_t enc = (static_cast<uint32_t>(request.encryptionAlgorithms[0]) << 8) |
                                     request.encryptionAlgorithms[1];
                const uint32_t integ = (static_cast<uint32_t>(request.integrityAlgorithms[0]) << 8) |
                                       request.integrityAlgorithms[1];
                loggedAsSelection = true;
                Log("INFO", "AS security selection (first UE): capabilities enc=" + Hex(enc, 4) +
                                " int=" + Hex(integ, 4) + " selected integrity=" +
                                std::to_string(selected.rrcIntegrity) + " ciphering=" +
                                std::to_string(selected.rrcCiphering) + " up-ciphering=" +
                                std::to_string(selected.upCiphering));
            }
        }
        PendingIcs pending;
        pending.enbUeS1apId = entry->enbUeS1apId;
        pending.mmeUeS1apId = request.mmeUeS1apId;
        pending.response = response;
        pending.established = established;
        pending.candidate = candidate;
        // A message-level NAS-PDU is retained and delivered only after the
        // radio-side security procedure is active, exactly once.
        pending.deliverNas = request.nasPduPresent && !request.nasPdu.empty();
        pending.nasPdu = request.nasPdu;
        pending.ticksLeft = kPendingIcsPolls;
        m_pendingIcs[entry->enbUeS1apId] = std::move(pending);
        return;
    }

    try
    {
        for (const auto &item : established)
        {
            auto *bearer = m_registry.findBearer(candidate, item.erabId);
            m_registry.bindLocalTeid(*entry, *bearer, bearer->parameters().localTeid);
        }
        m_registry.setMmeUeS1apId(*entry, request.mmeUeS1apId);
        if (!sendS1ap(streamFor(*entry), response))
            // The association died, or a test injection interrupted it, before
            // the outcome could leave the eNB. Nothing is published: the catch
            // below rolls back every allocated TEID so no half-committed bearer
            // can ever become forwardable.
            throw BearerError("Initial Context Setup Response could not be transmitted; context rolled back");
        candidate.mmeUeS1apId = request.mmeUeS1apId;
        *entry = std::move(candidate);
        entry->updateAggregateRate(qos::Now());
    }
    catch (...)
    {
        for (const auto &item : established)
            m_registry.unbindLocalTeid(*entry, TeidFromBytes(item.gtpTeid));
        if (previousMmeId == 0)
            m_registry.clearMmeUeS1apId(*entry);
        throw;
    }
    // Always notify default first, regardless of the MME's E-RAB list order.
    // A fresh-target mobility bootstrap needs the same notification as a
    // restoration on a cell that already held the contexts: in both cases the
    // bearers are ones this UE's NAS has already confirmed, and the fresh
    // transport of the target cell is what it is being told to confirm.
    if (restoringTransport)
        sendRadio(*entry, lte::ue::link::MessageType::S1_CONTEXT_RESTORED,
                  lte::ue::link::EncodeBearerRestoration(defaultEbi, entry->accessGeneration));
    for (const auto &item : established)
    {
        const auto *bearer = m_registry.findBearer(*entry, item.erabId);
        Log("INFO", "Initial Context Setup EBI=" + std::to_string(item.erabId) +
            " QCI=" + std::to_string(bearer->parameters().qci) +
            " eNB-TEID=" + Hex(bearer->parameters().localTeid, 8) +
            " SGW-TEID=" + Hex(bearer->parameters().sgwTeid, 8));
        if (restoringTransport && item.erabId != defaultEbi)
            sendRadio(*entry, lte::ue::link::MessageType::DEDICATED_BEARER_RESTORED,
                      lte::ue::link::EncodeBearerRestoration(item.erabId, entry->accessGeneration));
        const auto &requested = *std::find_if(request.erabs.begin(), request.erabs.end(),
            [&](const auto &r) { return r.erabId == item.erabId; });
        if (requested.nasPduPresent)
            sendRadio(*entry, lte::ue::link::MessageType::NAS_DOWNLINK, requested.nasPdu);
    }
}

void EnbMultiplexer::onErabSetupRequest(const uint8_t *data, size_t size)
{
    auto request = s1ap::DecodeErabSetupRequest(data, size);
    auto *entry = m_registry.findByEnbUeS1apId(request.enbUeS1apId);
    if (entry == nullptr)
        throw s1ap::CodecError("E-RAB Setup Request references an unknown or released eNB-UE-S1AP-ID");
    if (entry->mmeUeS1apId != request.mmeUeS1apId)
        throw s1ap::CodecError("E-RAB Setup Request does not match the UE context identity pair");
    if (!entry->s1Active())
        throw s1ap::CodecError("E-RAB Setup Request does not match an active S1 UE context");
    if (!entry->bearer.signalingEstablished())
        throw BearerError("A dedicated E-RAB requires an established default bearer");

    auto candidate = *entry;
    std::vector<s1ap::ErabSetupItem> established;
    std::vector<s1ap::ErabFailedItem> failed;
    std::array<bool, 16> retained{};
    established.reserve(EnbUeEntry::MaxDedicatedBearers);
    failed.reserve(request.erabs.size());
    for (const auto &erab : request.erabs)
    {
        const ErabQos qos{erab.qci, erab.priorityLevel, erab.preemptionCapability,
                          erab.preemptionVulnerability, erab.gbr};
        auto *previous = m_registry.findBearer(candidate, erab.erabId);
        if (previous && previous->signalingEstablished())
        {
            failed.push_back({erab.erabId, "radioNetwork", 31});
            continue;
        }
        if (!qos.valid())
        {
            failed.push_back({erab.erabId, "radioNetwork", 27});
            continue;
        }
        if (erab.transportLayerAddress[0] == 0 || erab.transportLayerAddress[0] >= 224 ||
            TeidFromBytes(erab.gtpTeid) == 0 || erab.nasPdu.empty())
        {
            failed.push_back({erab.erabId, "transport", 0});
            continue;
        }
        uint32_t localTeid = 0;
        try
        {
            // A dedicated bearer this eNB retained is re-established, and so is
            // one the UE declared with a mobility uplink onto a cell that never
            // saw its Attach: both are EPS bearers its NAS already confirmed,
            // so the fresh transport is restored and generation-bound rather
            // than announced as a brand-new bearer. An E-RAB the UE never
            // confirmed is none of those and stays an ordinary new bearer.
            const auto &declared = entry->declaredBearers;
            const bool restore = previous != nullptr ||
                                 (declared.has_value() &&
                                  std::find(declared->dedicatedEbis.begin(), declared->dedicatedEbis.end(),
                                            erab.erabId) != declared->dedicatedEbis.end());
            localTeid = m_registry.allocateLocalTeid();
            m_registry.addDedicatedBearer(candidate,
                {erab.erabId, erab.qci, entry->radioUeId, erab.transportLayerAddress,
                 TeidFromBytes(erab.gtpTeid), localTeid, entry->bearer.parameters().erabId, qos}, restore);
            established.push_back({erab.erabId, ParseIpv4(m_config.s1uAddress), TeidToBytes(localTeid)});
            if (restore)
                retained[erab.erabId] = true;
        }
        catch (const std::exception &e)
        {
            // An identifier reserved here but never bound is released, so a
            // failed item cannot leak a reservation.
            if (localTeid != 0)
                m_registry.unbindLocalTeid(candidate, localTeid);
            failed.push_back({erab.erabId, "radioNetwork", 25});
            Log("WARN", "Failed dedicated E-RAB " + std::to_string(erab.erabId) + ": " + e.what());
        }
    }
    const auto response = s1ap::EncodeErabSetupResponse(request.mmeUeS1apId, request.enbUeS1apId, established, failed);
    try
    {
        for (const auto &item : established)
        {
            auto *bearer = m_registry.findBearer(candidate, item.erabId);
            m_registry.bindLocalTeid(*entry, *bearer, bearer->parameters().localTeid);
        }
        if (!sendS1ap(streamFor(*entry), response))
            // Same rule as Initial Context Setup: an outcome that never left the
            // eNB is not an outcome, so the half-created dedicated bearers are
            // rolled back and never become ready.
            throw BearerError("E-RAB Setup Response could not be transmitted; context rolled back");
        *entry = std::move(candidate);
    }
    catch (...)
    {
        for (const auto &item : established)
            m_registry.unbindLocalTeid(*entry, TeidFromBytes(item.gtpTeid));
        throw;
    }
    for (const auto &item : established)
    {
        const auto &erab = *std::find_if(request.erabs.begin(), request.erabs.end(),
            [&](const auto &r) { return r.erabId == item.erabId; });
        // Committed transport only. A candidate that failed, or whose response
        // never left the eNB, was rolled back above and never reaches this line,
        // so the recorded TEIDs are the ones actually in force. This is the
        // standalone counterpart of the Initial Context Setup line and gives a
        // later fresh-TEID restoration an explicit baseline to compare against.
        const auto *bearer = m_registry.findBearer(*entry, item.erabId);
        Log("INFO", "Dedicated E-RAB Setup EBI=" + std::to_string(item.erabId) +
                        " QCI=" + std::to_string(bearer->parameters().qci) +
                        " eNB-TEID=" + Hex(bearer->parameters().localTeid, 8) +
                        " SGW-TEID=" + Hex(bearer->parameters().sgwTeid, 8));
        if (entry->transport == RadioTransportKind::UuSrb1)
        {
            if (m_bridge != nullptr && !erab.nasPdu.empty())
                m_bridge->SendDownlinkNas(entry->radioUeId, erab.nasPdu);
        }
        else
            sendRadio(*entry, lte::ue::link::MessageType::NAS_DOWNLINK, erab.nasPdu);
        if (retained[erab.erabId])
            sendRadio(*entry, lte::ue::link::MessageType::DEDICATED_BEARER_RESTORED,
                lte::ue::link::EncodeBearerRestoration(erab.erabId, entry->accessGeneration));
    }

    // A Uu UE learns a new dedicated bearer on the same SRB1 its existing DRBs
    // run on: the new DRB is added and the configuration carries only it.
    if (entry->transport == RadioTransportKind::UuSrb1 && !established.empty() && m_bridge != nullptr)
    {
        auto *securityContext = m_bridge->SecurityContextOf(entry->radioUeId);
        auto runtime = m_drbs.find(entry->radioUeId);
        if (securityContext != nullptr && securityContext->IsActive() && runtime != m_drbs.end())
        {
            try
            {
                const auto keys = securityContext->DeriveAccessKeys();
                const auto algorithms = securityContext->Algorithms();
                lte::rrc::DrbReconfiguration configuration;
                configuration.transactionId = m_uuDrbTransaction & 0x03U;
                m_uuDrbTransaction = static_cast<uint8_t>((m_uuDrbTransaction + 1U) & 0x03U);
                uint8_t nextChannel = 3;
                for (const auto &drb : m_drbConfigs[entry->radioUeId].drbs)
                    if (drb.logicalChannelIdentity >= nextChannel)
                        nextChannel = static_cast<uint8_t>(drb.logicalChannelIdentity + 1);
                for (const auto &item : established)
                {
                    if (runtime->second->HasBearer(item.erabId))
                        continue;
                    lte::rrc::DrbToAdd drb;
                    drb.ebi = item.erabId;
                    drb.drbIdentity = item.erabId;
                    drb.logicalChannelIdentity = nextChannel++;
                    drb.priority = 2;
                    drb.am = lte::rrc::MapAmRlcConfiguration(7, 3, 14, 7, 1, 1);
                    drb.am.maxPduBytes = 1700;
                    configuration.drbs.push_back(drb);
                    lte::rrc::DrbBearerConfig bearerConfig;
                    bearerConfig.ebi = item.erabId;
                    bearerConfig.drbIdentity = item.erabId;
                    bearerConfig.am = drb.am;
                    bearerConfig.cipheringAlgorithm = algorithms.upCiphering;
                    bearerConfig.kUpEnc = keys.kUpEnc;
                    (void)runtime->second->AddBearer(bearerConfig);
                }
                if (!configuration.drbs.empty())
                {
                    for (const auto &drb : configuration.drbs)
                        m_drbConfigs[entry->radioUeId].drbs.push_back(drb);
                    ++m_uuDrbConfigurations;
                    (void)m_bridge->SendDrbConfiguration(entry->radioUeId, configuration);
                }
            }
            catch (const std::exception &e)
            {
                Log("WARN", std::string("Dedicated DRB could not be configured: ") + e.what());
            }
        }
    }
}

void EnbMultiplexer::onErabModifyRequest(const uint8_t *data, size_t size)
{
    const auto request = s1ap::DecodeErabModifyRequest(data, size);
    auto *entry = m_registry.findByEnbUeS1apId(request.enbUeS1apId);
    if (!entry || !entry->s1Active() || entry->mmeUeS1apId != request.mmeUeS1apId)
        throw s1ap::CodecError("E-RAB Modify has an unknown/stale S1AP identity pair");
    std::vector<uint8_t> modified;
    std::vector<s1ap::ErabFailedItem> failed;
    // Every item is validated into a candidate first and published only after
    // the Modify Response has actually left the eNB. An association loss in the
    // middle of the procedure therefore cannot leave a partially applied
    // NAS/QoS/transport transition behind.
    struct PendingModification
    {
        BearerContext *target;
        BearerContext candidate;
        const s1ap::ErabToBeModifiedItem *item;
    };
    std::vector<PendingModification> pending;
    for (const auto &item : request.erabs)
    {
        auto *bearer = m_registry.findBearer(*entry, item.erabId);
        if (!bearer || !bearer->signalingEstablished())
        {
            failed.push_back({item.erabId, "radioNetwork", 30}); // unknown-E-RAB-ID
            continue;
        }
        auto candidate = *bearer;
        try
        {
            if (item.transport)
            {
                if (!item.transport->ipv4)
                    throw BearerError("Only IPv4 S1-U transport replacement is supported");
                candidate.modifyTransport(item.transport->address, item.transport->teid);
            }
            else
            {
                candidate.modifyQos(item.qos);
                if (item.nasPdu.empty())
                    throw BearerError("Ordinary E-RAB Modify requires a NAS-PDU");
            }
        }
        catch (const BearerError &e)
        {
            failed.push_back({item.erabId, item.transport ? "transport" : "radioNetwork", item.transport ? 0 : 27});
            Log("WARN", "E-RAB Modify failed EBI=" + std::to_string(item.erabId) + ": " + e.what());
            continue;
        }
        pending.push_back({bearer, std::move(candidate), &item});
        modified.push_back(item.erabId);
    }
    if (!sendS1ap(streamFor(*entry),
                  s1ap::EncodeErabModifyResponse(request.mmeUeS1apId, request.enbUeS1apId, modified, failed)))
        throw BearerError("E-RAB Modify Response could not be transmitted; no bearer state was published");
    for (auto &entry2 : pending)
    {
        // The event loop cannot classify a packet between these operations.
        // NAS delivery is independent of the later UE Accept/Reject.
        if (!entry2.item->transport)
        {
            if (entry->transport == RadioTransportKind::UuSrb1)
            {
                if (m_bridge != nullptr)
                    m_bridge->SendDownlinkNas(entry->radioUeId, entry2.item->nasPdu);
            }
            else
                sendRadio(*entry, lte::ue::link::MessageType::NAS_DOWNLINK, entry2.item->nasPdu);
        }
        *entry2.target = std::move(entry2.candidate);
        entry2.target->updateMbr(qos::Now());
        Log("INFO", "E-RAB Modify applied EBI=" + std::to_string(entry2.item->erabId) + " QCI=" +
                        std::to_string(entry2.target->parameters().qci) +
                        " SGW-TEID=" + Hex(entry2.target->parameters().sgwTeid, 8) +
                        " eNB-TEID=" + Hex(entry2.target->parameters().localTeid, 8) +
                        (entry2.item->transport ? " transport replacement (QoS/NAS ignored)" : " QoS metadata; NAS relayed"));
    }
    if (request.ueAmbr && !modified.empty())
    {
        entry->ueAmbr = request.ueAmbr;
        entry->updateAggregateRate(qos::Now());
    }
}

void EnbMultiplexer::onErabReleaseCommand(const uint8_t *data, size_t size)
{
    auto command = s1ap::DecodeErabReleaseCommand(data, size);
    auto *entry = m_registry.findByEnbUeS1apId(command.enbUeS1apId);
    if (entry == nullptr)
        throw s1ap::CodecError("E-RAB Release Command references an unknown or released eNB-UE-S1AP-ID");
    if (entry->mmeUeS1apId != command.mmeUeS1apId)
        throw s1ap::CodecError("E-RAB Release Command does not match the UE context identity pair");

    // Validate the whole list before releasing anything, so a rejected item
    // cannot leave a half-applied release behind when the association drops.
    for (auto erabId : command.erabIds)
    {
        // Releasing the default bearer is a PDN teardown, not an E-RAB release;
        // treating it as one would leave the UE registered with no user plane.
        if (entry->bearer.parameters().erabId == erabId)
            throw BearerError("The default bearer cannot be released by an E-RAB Release Command");
        if (m_registry.findBearer(*entry, erabId) == nullptr)
            throw BearerError("E-RAB Release Command names an unknown dedicated bearer");
    }
    for (auto erabId : command.erabIds)
    {
        if (entry->transport == RadioTransportKind::UuSrb1)
        {
            const auto runtime = m_drbs.find(entry->radioUeId);
            if (runtime != m_drbs.end())
                runtime->second->ReleaseBearer(erabId);
        }
        auto *target = m_registry.findBearer(*entry, erabId);
        if (target && QciResourceType(target->parameters().qci) == ResourceType::Gbr)
        {
            for (const bool uplink : {true, false})
            {
                const auto &bucket = target->mbr(uplink);
                if (bucket.counters().offered.packets)
                    Log("INFO", "LTE rate owner=mbr ue=" + std::to_string(entry->radioUeId) +
                                " ebi=" + std::to_string(erabId) + (uplink ? " ul" : " dl") + bucket.summary());
            }
        }
        m_registry.releaseBearer(*entry, erabId);
        Log("INFO", "Released dedicated E-RAB " + std::to_string(erabId) + " for " + Describe(*entry));
    }

    if (command.nasPduPresent)
    {
        // The network deactivates the bearer through NAS. Forwarding the
        // protected message lets the UE apply its own ESM state machine and
        // answer with the matching deactivate accept.
        if (entry->transport == RadioTransportKind::UuSrb1)
        {
            if (m_bridge != nullptr)
                m_bridge->SendDownlinkNas(entry->radioUeId, command.nasPdu);
        }
        else
            sendRadio(*entry, lte::ue::link::MessageType::NAS_DOWNLINK, command.nasPdu);
    }
    else
    {
        for (auto erabId : command.erabIds)
            sendRadio(*entry, lte::ue::link::MessageType::BEARER_RELEASED, {erabId});
    }

    auto response = s1ap::EncodeErabReleaseResponse(command.mmeUeS1apId, command.enbUeS1apId, command.erabIds);
    sendS1ap(streamFor(*entry), response);
}

void EnbMultiplexer::onDownlinkNasTransport(const uint8_t *data, size_t size)
{
    auto downlink = s1ap::DecodeDownlinkNasTransport(data, size);
    auto *entry = m_registry.findByEnbUeS1apId(downlink.enbUeS1apId);
    if (entry == nullptr)
        throw s1ap::CodecError("Downlink NAS Transport references an unknown or released eNB-UE-S1AP-ID");
    if (entry->mmeUeS1apId != 0 && entry->mmeUeS1apId != downlink.mmeUeS1apId)
        throw s1ap::CodecError("MME-UE-S1AP-ID changed for the active UE context");
    if (const auto *owner = m_registry.findByMmeUeS1apId(downlink.mmeUeS1apId); owner != nullptr && owner != entry)
        throw s1ap::CodecError("MME-UE-S1AP-ID is already owned by another UE context");
    if (!entry->s1Active())
        throw s1ap::CodecError("Downlink NAS Transport does not match an active S1 UE context");
    m_registry.setMmeUeS1apId(*entry, downlink.mmeUeS1apId);

    // A Uu/SRB1 UE receives the NAS inside DLInformationTransfer on its own
    // bearer; the legacy software-radio indication is not used for it at all.
    if (entry->transport == RadioTransportKind::UuSrb1)
    {
        if (m_bridge == nullptr)
            throw s1ap::CodecError("Downlink NAS Transport for a Uu UE without a bound bridge");
        // The bridge owns the association's identity bookkeeping; handing it the
        // original PDU keeps its MME-UE-S1AP-ID learning and validation in one
        // place instead of duplicating them here.
        m_bridge->OnDownlinkNasTransport(std::vector<uint8_t>(data, data + size));
        Log("INFO", "Forwarded Downlink NAS Transport to SRB1 UE " + std::to_string(entry->radioUeId));
        return;
    }

    sendRadio(*entry, lte::ue::link::MessageType::NAS_DOWNLINK, std::move(downlink.nasPdu));
    Log("INFO", "Forwarded Downlink NAS Transport to " + Describe(*entry));
}

void EnbMultiplexer::onUeContextReleaseCommand(const uint8_t *data, size_t size)
{
    auto command = s1ap::DecodeUeContextReleaseCommand(data, size);
    Log("INFO", "UE Context Release Command received: cause=" + command.causeCategory + "/" +
                    std::to_string(command.causeValue));

    EnbUeEntry *entry;
    if (command.enbUeS1apId.has_value())
    {
        entry = m_registry.findByEnbUeS1apId(*command.enbUeS1apId);
        if (entry == nullptr)
            throw s1ap::CodecError("UE Context Release references an unknown or released eNB-UE-S1AP-ID");
        if (entry->mmeUeS1apId != 0 && entry->mmeUeS1apId != command.mmeUeS1apId)
            throw s1ap::CodecError("UE Context Release does not match the UE context identity pair");
    }
    else
    {
        // Signalling-based release carries only the MME-UE-S1AP-ID; the
        // target UE resolves from the registry instead of a guess.
        entry = m_registry.findByMmeUeS1apId(command.mmeUeS1apId);
        if (entry == nullptr)
            throw s1ap::CodecError("UE Context Release references an unknown or released MME-UE-S1AP-ID");
    }

    // A successful-handover release is a different transition from the
    // ECM-IDLE one below, and it is never taken on the strength of the Cause
    // field alone. The source must hold its own record of having commanded this
    // UE into this handover, and the isolated MME must have installed a release
    // decision it could only build from a confirmed core path. If either is
    // missing the whole command is refused: nothing is released, no TEID is
    // retired and no Complete is sent.
    if (s1ap::IsSuccessfulHandoverReleaseCause(command))
    {
        s1ap::HandoverSourceReleaseDecision decision;
        s1ap::SourceReleaseRefusalRecord refusal;
        if (!s1ap::VerifyHandoverSourceRelease(*entry, m_associationEpoch, command, m_handoverSources,
                                               m_releaseDecisions, &decision, &refusal))
        {
            Log("WARN", "Refused a handover UE Context Release Command: " + std::string(s1ap::ToString(refusal.refusal)) +
                            " (" + refusal.detail + ")");
            throw s1ap::CodecError(std::string("UE Context Release Command is not an authorized handover release: ") +
                                   s1ap::ToString(refusal.refusal));
        }

        const uint32_t mmeId = decision.mmeUeS1apId;
        const uint32_t enbId = decision.enbUeS1apId;
        const s1ap::HandoverTransactionId transaction = decision.transaction;
        const auto release = s1ap::ReleaseHandoverSourceContext(decision, m_registry, m_associationEpoch, &refusal);
        if (!release.released)
        {
            Log("WARN", std::string("Handover release of the source context failed: ") +
                            s1ap::ToString(refusal.refusal) + " (" + refusal.detail + ")");
            throw s1ap::CodecError(std::string("The handover release of the source context failed: ") +
                                   s1ap::ToString(refusal.refusal));
        }

        // The records that authorized this release are spent. Nothing may
        // reuse them, and a duplicate command will find no context at all
        // rather than re-running the cleanup against whatever holds the
        // identifier now.
        m_handoverSources.erase(
            std::remove_if(m_handoverSources.begin(), m_handoverSources.end(),
                           [&transaction](const s1ap::HandoverSourceRecord &record) {
                               return record.transaction == transaction;
                           }),
            m_handoverSources.end());
        m_releaseDecisions.erase(
            std::remove_if(m_releaseDecisions.begin(), m_releaseDecisions.end(),
                           [&transaction](const s1ap::HandoverSourceReleaseDecision &candidate) {
                               return candidate.transaction == transaction;
                           }),
            m_releaseDecisions.end());

        // Deliberately no S1_CONTEXT_RELEASED: the UE is connected to the
        // target, and telling it that the access it left has ended would be a
        // statement about an access it is no longer on.
        Log("INFO", "Handover source context released for LTE UE " + std::to_string(decision.radioUeId) +
                        " (eNB-UE-S1AP-ID=" + std::to_string(enbId) +
                        ", MME-UE-S1AP-ID=" + std::to_string(mmeId) + "); " +
                        std::to_string(release.retiredTeids.size()) +
                        " source TEID(s) retired and no idle-release notification was sent");
        auto complete = s1ap::EncodeUeContextReleaseComplete(mmeId, enbId);
        sendS1ap(SctpStreamForUe(m_outboundStreams, enbId), complete);
        Log("INFO", "UE Context Release Complete sent for eNB-UE-S1AP-ID=" + std::to_string(enbId));
        return;
    }

    const uint32_t mmeId = command.mmeUeS1apId;
    const uint32_t enbId = entry->enbUeS1apId;
    const uint8_t erabId = entry->bearer.parameters().erabId;
    const uint32_t radioUeId = entry->radioUeId;
    const bool notify = entry->bearer.logicalExists();
    if (entry->transport == RadioTransportKind::UuSrb1)
    {
        // The bridge owns the radio release of a Uu UE: it sends the real
        // RRCConnectionRelease on SRB1, emits the UE Context Release Complete
        // and keeps the endpoint for paging. The multiplexer then releases only
        // its own registry and DRB state; sending the legacy notification or a
        // second Complete would be a duplicate.
        if (m_bridge == nullptr)
            throw s1ap::CodecError("UE Context Release for a Uu UE without a bound bridge");
        m_bridge->OnUeContextReleaseCommand(std::vector<uint8_t>(data, data + size));
        releaseUuDrbs(radioUeId);
        m_registry.releaseS1(*entry);
        Log("INFO", "Released the SRB1 access and DRB user plane of LTE UE " + std::to_string(radioUeId) +
                        " (eNB-UE-S1AP-ID=" + std::to_string(enbId) + ", MME-UE-S1AP-ID=" +
                        std::to_string(mmeId) + "); the EPS bearer context is retained");
        return;
    }
    // The DRBs belong to this access and are destroyed with it. The EPS bearer
    // contexts themselves are retained by releaseS1 below, exactly as ECM-IDLE
    // requires.
    releaseUuDrbs(radioUeId);
    m_registry.releaseS1(*entry);
    if (notify)
    {
        try
        {
            sendRadio(*entry, lte::ue::link::MessageType::S1_CONTEXT_RELEASED,
                      lte::ue::link::EncodeBearerRestoration(erabId, entry->accessGeneration));
        }
        catch (const std::exception &e)
        {
            // Old S1AP IDs are already invalid. Complete the MME release even
            // if the software radio notification cannot be delivered.
            Log("WARN", std::string("S1 release radio notification failed: ") + e.what());
        }
    }
    Log("INFO", "Released S1 context of LTE UE " + std::to_string(radioUeId) + " (eNB-UE-S1AP-ID=" +
                    std::to_string(enbId) + ", MME-UE-S1AP-ID=" + std::to_string(mmeId) +
                    "); its TEID mapping was invalidated");
    auto complete = s1ap::EncodeUeContextReleaseComplete(mmeId, enbId);
    sendS1ap(SctpStreamForUe(m_outboundStreams, enbId), complete);
    Log("INFO", "UE Context Release Complete sent for eNB-UE-S1AP-ID=" + std::to_string(enbId));
}

void EnbMultiplexer::handleRadioFrame(const uint8_t *data, size_t size, const InetAddress &peer)
{
    try
    {
        auto radio = lte::ue::link::Decode(data, size);
        if (!lte::ue::link::IsUplink(radio.type))
            throw lte::ue::link::DecodeError("Unexpected LTE radio-link direction");

        // A handover arrival is not a UE this registry already serves. It is
        // handled before any entry lookup so it cannot fall into `registerPeer`
        // and so an arrival under a radio identity that belongs to a live UE is
        // refused as a conflict rather than merged into that UE's context.
        if (radio.type == lte::ue::link::MessageType::SIMULATED_HANDOVER_ACCESS)
        {
            onHandoverAccess(radio, peer);
            return;
        }

        auto *entry = m_registry.find(radio.ueId);
        if (entry != nullptr && entry->peer != peer)
            throw lte::ue::link::DecodeError("LTE radio-link datagram from an endpoint that does not own this UE identity");
        if (entry == nullptr)
        {
            if (m_registry.findByPeer(peer) != nullptr)
                throw lte::ue::link::DecodeError("A radio endpoint may not claim another active UE identity");
            if (radio.type != lte::ue::link::MessageType::NAS_UPLINK &&
                radio.type != lte::ue::link::MessageType::SERVICE_REQUEST &&
                radio.type != lte::ue::link::MessageType::NAS_UPLINK_MOBILITY &&
                radio.type != lte::ue::link::MessageType::NAS_UPLINK_MOBILITY_CONTEXT)
                throw lte::ue::link::DecodeError("Data arrived before an LTE UE NAS context");
            entry = &m_registry.registerPeer(radio.ueId, peer);
        }

        if (radio.type == lte::ue::link::MessageType::S1_CONTEXT_RELEASE_REQUEST)
        {
            if (!entry->s1Active() || !entry->bearer.signalingEstablished() || entry->mmeUeS1apId == 0 ||
                radio.payload[0] != entry->bearer.parameters().erabId)
                throw lte::ue::link::DecodeError("S1 release request does not match an active registered UE context");
            auto request = s1ap::EncodeUeContextReleaseRequest(entry->mmeUeS1apId, entry->enbUeS1apId);
            sendS1ap(streamFor(*entry), request);
            Log("INFO", "UE Context Release Request sent for " + Describe(*entry) +
                            ": cause=radioNetwork/user-inactivity");
        }
        else if (radio.type == lte::ue::link::MessageType::SERVICE_REQUEST)
        {
            // An ECM-IDLE UE is kept in IDLE_RETAINED precisely so it can send
            // this, and such an entry need not hold a confirmed bearer on this
            // cell: a UE that arrived by a Tracking Area Update carried its
            // session over NAS and this cell established no bearer for it at
            // all. The MME holds the bearer contexts and is the one that
            // decides what a Service Request restores, so the frame is
            // forwarded for any UE whose session the network still holds. A
            // session its own NAS has already deleted holds nothing to restore
            // and is refused here.
            if (!entry->bearer.logicalConfirmed() && !entry->sessionRetained)
                throw lte::ue::link::DecodeError("Service Request has no retained EPS session");
            if (entry->s1Active())
                throw lte::ue::link::DecodeError("Duplicate Service Request cannot replace a pending or active S1 context");
            const uint32_t mTmsi = (static_cast<uint32_t>(radio.payload[1]) << 24U) |
                                   (static_cast<uint32_t>(radio.payload[2]) << 16U) |
                                   (static_cast<uint32_t>(radio.payload[3]) << 8U) | radio.payload[4];
            std::vector<uint8_t> nasPdu(radio.payload.begin() + 5, radio.payload.end());
            startInitialUeMessage(*entry, std::move(nasPdu), s1ap::STmsi{radio.payload[0], mTmsi});
        }
        else if (radio.type == lte::ue::link::MessageType::NAS_UPLINK)
        {
            if (entry->s1Active())
            {
                if (entry->mmeUeS1apId == 0)
                    throw lte::ue::link::DecodeError(
                        "Uplink NAS cannot be routed before the MME assigned an MME-UE-S1AP-ID");
                auto uplink =
                    s1ap::EncodeUplinkNasTransport(m_config, {entry->enbUeS1apId, entry->mmeUeS1apId}, radio.payload);
                sendS1ap(streamFor(*entry), uplink);
                Log("INFO", "Uplink NAS Transport sent for " + Describe(*entry));
            }
            else
            {
                // A new Attach is a new logical session, unlike Service Request.
                m_registry.beginNewAttach(*entry);
                startInitialUeMessage(*entry, std::move(radio.payload), std::nullopt);
            }
        }
        else if (radio.type == lte::ue::link::MessageType::NAS_UPLINK_MOBILITY ||
                 radio.type == lte::ue::link::MessageType::NAS_UPLINK_MOBILITY_CONTEXT)
        {
            // Uplink NAS that continues an existing EPS session over a new S1
            // connection because the UE reselected this cell in ECM-IDLE. This
            // is deliberately not the fresh-Attach branch above: a fresh Attach
            // is a new logical session and tears down whatever EPS bearer
            // context this eNB still holds, and reselecting into a cell is
            // neither. The session's bearer contexts survive so the network can
            // reconcile them; only the access epoch restarts here.
            if (entry->s1Active())
                throw lte::ue::link::DecodeError(
                    "A mobility uplink opens a new S1 connection and cannot replace an active one");
            // The identity prefix is always five octets. A context-carrying
            // uplink then declares the bearer inventory before its protected
            // NAS, which is what lets a cell that has never seen the session's
            // Attach tell the default bearer from the dedicated ones.
            const bool declares = radio.type == lte::ue::link::MessageType::NAS_UPLINK_MOBILITY_CONTEXT;
            lte::ue::link::BearerInventory inventory{};
            size_t offset = 5;
            if (declares)
                offset += lte::ue::link::DecodeBearerInventory(radio.payload.data() + 5,
                                                              radio.payload.size() - 5, inventory);
            if (radio.payload.size() <= offset)
                throw lte::ue::link::DecodeError("A mobility uplink carries no NAS payload");
            const uint32_t mTmsi = (static_cast<uint32_t>(radio.payload[1]) << 24U) |
                                   (static_cast<uint32_t>(radio.payload[2]) << 16U) |
                                   (static_cast<uint32_t>(radio.payload[3]) << 8U) | radio.payload[4];
            if (mTmsi == 0)
                throw lte::ue::link::DecodeError("A mobility uplink carries a zero M-TMSI");
            // The access generation counts access epochs on this cell, and the
            // UE restarts its own count when it reselects one. Restarting here
            // keeps the two in step without touching the EPS bearer contexts,
            // which belong to the session rather than to the cell. The new
            // epoch is numbered one rather than zero: zero means "no epoch at
            // all" and every generation-bound message carrying it is refused.
            entry->accessGeneration = 1;
            entry->mobilityBootstrap = true;
            entry->declaredBearers = declares ? std::make_optional(inventory) : std::nullopt;
            std::vector<uint8_t> nasPdu(radio.payload.begin() + offset, radio.payload.end());
            startInitialUeMessage(*entry, std::move(nasPdu), s1ap::STmsi{radio.payload[0], mTmsi});
        }
        else if (radio.type == lte::ue::link::MessageType::EPS_SESSION_DELETED)
        {
            const auto deleted = lte::ue::link::DecodeBearerRestoration(radio.payload);
            const bool releaseRaced = entry->s1 == UeS1State::IDLE_RETAINED &&
                                      entry->accessGeneration == deleted.second + 1U;
            if (deleted.first != entry->bearer.parameters().erabId ||
                (deleted.second != entry->accessGeneration && !releaseRaced))
                throw BearerError("Stale EPS session deletion indication");
            m_registry.deleteBearerContexts(*entry);
        }
        else if (radio.type == lte::ue::link::MessageType::BEARER_TRANSPORT_READY)
        {
            const auto ready = lte::ue::link::DecodeBearerTransportReady(radio.payload.data(), radio.payload.size());
            auto *bearer = m_registry.findBearer(*entry, ready.ebi);
            if (!entry->s1Active() || ready.generation == 0 ||
                ready.generation != entry->accessGeneration || bearer == nullptr || !bearer->signalingEstablished() || !bearer->restorationPending())
                throw BearerError("Stale or unrequested bearer transport confirmation");
            if (bearer->kind() == BearerKind::DEDICATED && !entry->bearer.active())
                throw BearerError("Dedicated transport confirmation precedes default readiness");
            // The UE restates the PDN address its own NAS assigned, because a
            // cell that never saw this session's Attach cannot learn it without
            // decrypting NAS. It only ever confirms an address: one this eNB
            // already holds is never replaced by a different claim, and a
            // dedicated bearer names the address of its own default bearer.
            std::array<uint8_t, 4> address = ready.ueIpv4.value_or(bearer->ueIpv4());
            if (address == std::array<uint8_t, 4>{})
                throw BearerError("Bearer transport confirmation names no UE address");
            if (bearer->kind() == BearerKind::DEFAULT && bearer->ueIpv4() != std::array<uint8_t, 4>{} &&
                address != bearer->ueIpv4())
                throw BearerError("Bearer transport confirmation contradicts the assigned UE address");
            if (bearer->kind() == BearerKind::DEDICATED && address != entry->bearer.ueIpv4())
                throw BearerError("Dedicated transport confirmation contradicts the assigned UE address");
            bearer->activateUe(entry->radioUeId, ready.ebi, address);
            if (bearer->kind() == BearerKind::DEFAULT)
            {
                entry->s1 = UeS1State::BEARER_ACTIVE;
                announceS1Context(*entry);
                ++m_recovery.successfulUeRestorations;
                if (m_recovery.accessInvalidations != 0 && m_restorationLatencyMs == 0)
                    m_restorationLatencyMs = static_cast<uint64_t>(
                        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() -
                                                                             m_accessInvalidatedAt)
                            .count());
            }
        }
        else if (radio.type == lte::ue::link::MessageType::BEARER_READY)
        {
            if (entry->bearer.restorationPending())
                throw BearerError("Restoration requires a generation-bound confirmation");
            onBearerReady(*entry, radio.payload);
        }
        else if (radio.type == lte::ue::link::MessageType::DATA_UPLINK)
        {
            m_s1u.forwardUplink(*entry, radio.payload.data(), radio.payload.size());
        }
        else if (radio.type == lte::ue::link::MessageType::DATA_UPLINK_BEARER)
        {
            if (radio.payload.size() < 2)
                throw lte::ue::link::DecodeError("Malformed bearer-aware uplink frame");
            BearerContext *bearer = m_registry.findBearer(*entry, radio.payload[0]);
            if (bearer == nullptr || bearer->kind() != BearerKind::DEDICATED)
                throw lte::ue::link::DecodeError("Uplink names an unknown or released dedicated bearer");
            m_s1u.forwardUplink(*entry, *bearer, radio.payload.data() + 1, radio.payload.size() - 1);
        }
        else if (radio.type == lte::ue::link::MessageType::BEARER_ACTIVATED)
        {
            if (radio.payload.size() != 1)
                throw lte::ue::link::DecodeError("Unexpected legacy bearer activation confirmation");
            BearerContext *bearer = m_registry.findBearer(*entry, radio.payload[0]);
            if (bearer == nullptr || bearer->kind() != BearerKind::DEDICATED || bearer->restorationPending())
                throw lte::ue::link::DecodeError("Activation names an unknown or restoring dedicated bearer");
            // The UE shares the PDN address of its default bearer, so a
            // dedicated bearer becomes forwardable only after this confirmation.
            bearer->activateUe(entry->radioUeId, radio.payload[0], entry->bearer.ueIpv4());
            Log("INFO", "Dedicated EPS bearer " + std::to_string(radio.payload[0]) +
                            " ready for forwarding on LTE UE " + std::to_string(entry->radioUeId));
        }
        else
            throw lte::ue::link::DecodeError("Unsupported LTE radio-link message for an active UE");
    }
    catch (const std::exception &e)
    {
        // Counts every datagram rejected as stale, malformed or unauthorized:
        // a stale generation, an unknown EBI, a duplicated confirmation, an
        // identity claimed from another endpoint and a genuine decode failure
        // all land here and none of them disturbs any other UE context.
        ++m_recovery.staleMessagesRejected;
        Log("WARN", std::string("Rejected LTE UE radio-link datagram: ") + e.what());
    }
}

void EnbMultiplexer::onBearerReady(EnbUeEntry &entry, const std::vector<uint8_t> &payload)
{
    if (payload.size() != 5)
        throw lte::ue::link::DecodeError("Malformed bearer-ready payload");
    const std::array<uint8_t, 4> ipv4{{payload[1], payload[2], payload[3], payload[4]}};
    entry.bearer.activateUe(entry.radioUeId, payload[0], ipv4);
    entry.s1 = UeS1State::BEARER_ACTIVE;
    Log("INFO", "S1-U user plane ready for LTE UE " + std::to_string(entry.radioUeId) + " IPv4 " +
                    Ipv4ToString(ipv4));
    announceS1Context(entry);
}

void EnbMultiplexer::announceS1Context(EnbUeEntry &entry)
{
    // The identity is read out of this eNB's own registry entry and never out
    // of a frame, so it can only restate what the Initial Context Setup already
    // bound. A context that is not yet UE-ready, or whose MME half the MME has
    // not yet stated, has nothing to state and is left alone.
    if (!entry.s1Active() || entry.enbUeS1apId == 0 || entry.mmeUeS1apId == 0)
        return;
    lte::ue::link::S1ContextIdentity identity;
    identity.enbUeS1apId = entry.enbUeS1apId;
    identity.mmeUeS1apId = entry.mmeUeS1apId;
    sendRadio(entry, lte::ue::link::MessageType::S1_CONTEXT_ESTABLISHED,
              lte::ue::link::EncodeS1ContextEstablished(identity));
}

void EnbMultiplexer::startInitialUeMessage(EnbUeEntry &entry, std::vector<uint8_t> nasPdu,
                                           std::optional<s1ap::STmsi> sTmsi)
{
    const uint32_t enbUeId = m_registry.allocateEnbUeS1apId();
    m_registry.bindEnbUeS1apId(entry, enbUeId);
    entry.releaseRequested = false;
    entry.lastUuSeen = std::chrono::steady_clock::now();
    entry.s1 = UeS1State::CONTEXT_PENDING;
    auto initial = s1ap::EncodeInitialUeMessage(m_config, enbUeId, nasPdu, sTmsi);
    if (!sendS1ap(SctpStreamForUe(m_outboundStreams, enbUeId), initial))
    {
        // Nothing left the eNB, so no S1 procedure exists. The provisional
        // context is discarded instead of lingering in CONTEXT_PENDING and
        // blocking a later Service Request. The entry is returned to
        // IDLE_RETAINED first so releaseS1 does not advance the access
        // generation: no access epoch was ever created.
        entry.s1 = UeS1State::IDLE_RETAINED;
        m_registry.releaseS1(entry);
        throw BearerError("Initial UE Message could not be transmitted; the provisional context was discarded");
    }
    Log("INFO", "Initial UE Message sent for LTE UE " + std::to_string(entry.radioUeId) +
                    " with fresh eNB-UE-S1AP-ID=" + std::to_string(enbUeId));
}

void EnbMultiplexer::sendRadio(EnbUeEntry &entry, lte::ue::link::MessageType type, std::vector<uint8_t> payload)
{
    // The transport is a property of this UE, not of the message. A Uu/SRB1 UE
    // has no legacy endpoint: it learns everything it needs from RRC and NAS on
    // its own bearer, so a legacy software-radio frame for it has nowhere to go.
    // Dropping it here is deliberate and never falls back to the legacy link.
    if (entry.transport == RadioTransportKind::UuSrb1)
    {
        m_bridgeDroppedLegacyFrames++;
        return;
    }
    auto frame = lte::ue::link::Encode({type, entry.radioUeId, std::move(payload)});
    m_ueLink.Send(entry.peer, frame.data(), frame.size());
}

void EnbMultiplexer::initUuTransport()
{
    if (m_config.uuPort == 0 || m_config.uuAddress.empty())
        return;

    std::string why;
    auto socket = uu::Socket::BindLoopback(m_config.uuPort, &why);
    if (!socket)
        throw std::runtime_error("The eNB Uu endpoint could not be bound: " + why);
    m_uuSocket = std::make_unique<uu::Socket>(std::move(*socket));

    s1ap::EnbRrcBridge::Config bridge;
    bridge.enb = m_config;
    bridge.srb1.setup.transactionId = 0;
    bridge.srb1.setup.srbIdentity = 1;
    bridge.srb1.setup.tPollRetransmit = 2;   // ms15
    bridge.srb1.setup.pollPdu = 7;           // pInfinity
    bridge.srb1.setup.pollByte = 14;         // kBinfinity
    bridge.srb1.setup.maxRetxThreshold = 5;  // t8
    bridge.srb1.setup.tReordering = 1;       // ms5
    bridge.srb1.setup.tStatusProhibit = 1;   // ms5
    bridge.algorithms.ciphering.ordered = {2, 1, 0};
    bridge.algorithms.integrity.ordered = {2, 1, 0};
    bridge.algorithms.ciphering.generation = 1;
    bridge.algorithms.integrity.generation = 1;
    bridge.algorithms.nasIntegrityAlgorithm = 2;

    m_bridge = std::make_unique<s1ap::EnbRrcBridge>(
        *m_uuSocket, bridge,
        [this](uint32_t enbUeS1apId, const std::vector<uint8_t> &pdu) {
            (void)sendS1ap(SctpStreamForUe(m_outboundStreams, enbUeS1apId), pdu);
        },
        [this] { return m_registry.allocateEnbUeS1apId(); },
        [this](uint32_t association, uint32_t enbUeS1apId, uint16_t peerPort, const std::vector<uint8_t> &) {
            // The pending context exists before the Initial UE Message leaves,
            // so no downlink answer can arrive for an unregistered UE. A UE
            // that reconnects for a Service Request keeps its radio identity and
            // endpoint and therefore its retained registry entry; reusing it is
            // what keeps the EPS bearer contexts and the access epoch, while a
            // fresh RRC connection binds a fresh eNB-UE-S1AP-ID to it.
            auto *existing = m_registry.find(association);
            EnbUeEntry *entry = existing;
            if (entry == nullptr)
            {
                entry = &m_registry.registerPeer(association, InetAddress(m_config.uuAddress, peerPort));
            }
            else
            {
                if (entry->transport != RadioTransportKind::UuSrb1 ||
                    entry->peer != InetAddress(m_config.uuAddress, peerPort))
                    throw std::runtime_error(
                        "A new SRB1 connection does not match this cell's retained UE session");
                if (!entry->sessionRetained || entry->s1 != UeS1State::IDLE_RETAINED)
                {
                    // The UE disappeared without a Detach and the eNB still
                    // holds an active access for it. A new RRC connection from
                    // the same radio identity is a new access: retire the old
                    // local TEIDs, destroy its DRB entities and retain only the
                    // logical EPS session, then bind the fresh S1 context.
                    Log("WARN", "SRB1 association " + std::to_string(association) +
                                    " reconnected over a stale active access; releasing the old access");
                    m_drbs.erase(association);
                    m_registry.releaseS1(*entry);
                }
            }
            entry->transport = RadioTransportKind::UuSrb1;
            entry->lastUuSeen = std::chrono::steady_clock::now();
            entry->releaseRequested = false;
            m_registry.bindEnbUeS1apId(*entry, enbUeS1apId);
            entry->s1 = UeS1State::CONTEXT_PENDING;
            Log("INFO", "SRB1 UE association " + std::to_string(association) + " bound to eNB-UE-S1AP-ID=" +
                            std::to_string(enbUeS1apId) +
                            (existing != nullptr ? " (retained EPS session)" : ""));
        });
    m_bridge->SetUserPlaneHandler(
        [this](uint32_t association, const uu::Frame &frame) { onUuUserPlane(association, frame); });
    m_bridge->SetDrbCompleteHandler([](uint32_t association, uint8_t transactionId) {
        Log("INFO", "DRB configuration " + std::to_string(transactionId) + " acknowledged by SRB1 association " +
                        std::to_string(association));
    });
    m_bridge->SetLivenessCallback([this](uint32_t association, bool keepalive) {
        if (auto *entry = m_registry.find(association); entry != nullptr)
        {
            entry->lastUuSeen = std::chrono::steady_clock::now();
            if (keepalive)
                entry->keepaliveSeen = true;
        }
    });
    m_s1u.SetUuDownlinkHandler([this](EnbUeEntry &entry, BearerContext &bearer, const uint8_t *packet, size_t size) {
        return onUuDownlink(entry, bearer, packet, size);
    });
}

bool EnbMultiplexer::pollUu()
{
    if (m_bridge == nullptr)
        return false;
    // The Uu socket is the production user-plane carrier now. A single frame
    // per turn let a TCP burst overflow the loopback UDP receive queue, and a
    // lost RLC PDU was never recovered because the DRB entities were not
    // ticked. Drain a bounded batch, then tick the SRB and every DRB entity so
    // STATUS and retransmission timers advance.
    ++m_uuPollBatches;
    bool received = false;
    for (int i = 0; i < 64; ++i)
    {
        if (!m_bridge->Pump(0))
            break;
        received = true;
        ++m_uuFramesReceived;
    }
    m_bridge->Tick();
    serviceDrbTicks();
    commitPendingIcs();
    // A liveness judgement is only valid when every frame the socket already
    // holds has been dispatched. With 512 UEs a keepalive backlog can outlast
    // the bounded 64-frame drain; checking first would release UEs whose
    // keepalives are queued, not absent.
    if (m_uuSocket != nullptr)
    {
        pollfd readable{m_uuSocket->Fd(), POLLIN, 0};
        if (::poll(&readable, 1, 0) > 0)
            return received;
    }
    checkUuLiveness();
    return received;
}

uint64_t EnbMultiplexer::srbSchedulerPushes() const
{
    return m_bridge == nullptr ? 0 : m_bridge->Runtime().SchedulerPushes();
}

uint64_t EnbMultiplexer::srbSchedulerTicks() const
{
    return m_bridge == nullptr ? 0 : m_bridge->Runtime().SchedulerTicks();
}

void EnbMultiplexer::scheduleDrb(uint32_t association, uint8_t ebi)
{
    const auto it = m_drbs.find(association);
    if (it == m_drbs.end())
        return;
    auto *bearer = it->second->BearerForTick(ebi);
    if (bearer == nullptr)
        return;
    bearer->AdvanceTo(SteadyNowMs());
    const int64_t deadline = it->second->NextDeadlineMs();
    if (deadline == std::numeric_limits<int64_t>::max())
        return;
    const uint64_t version = ++it->second->ScheduleVersion();
    ++m_drbSchedulerPushes;
    m_drbTicks.Push({deadline, association, ebi, it->second->Generation(), version});
}

void EnbMultiplexer::serviceDrbTicks()
{
    const int64_t now = SteadyNowMs();
    for (int i = 0; i < 128; ++i)
    {
        lte::rlc::RlcTickScheduler::Entry entry;
        if (!m_drbTicks.PopDue(now, entry))
            break;
        const auto it = m_drbs.find(entry.id);
        if (it == m_drbs.end() || it->second->Generation() != entry.generation)
            continue;
        if (it->second->ScheduleVersion() != entry.version)
            continue;
        const int64_t late = now - entry.deadlineMs;
        if (late > 0)
        {
            ++m_drbDeadlineLateCount;
            m_drbDeadlineLateMaxMs = std::max<uint64_t>(m_drbDeadlineLateMaxMs, static_cast<uint64_t>(late));
        }
        ++m_drbSchedulerTicks;
        it->second->AdvanceTo(now);
        const int64_t deadline = it->second->NextDeadlineMs();
        if (deadline == std::numeric_limits<int64_t>::max())
            continue;
        const uint64_t version = ++it->second->ScheduleVersion();
        ++m_drbSchedulerPushes;
        m_drbTicks.Push({deadline, entry.id, entry.subId, it->second->Generation(), version});
    }
}

void EnbMultiplexer::checkUuLiveness()
{
    // The Uu transport has no retransmission at the socket layer and an idle UE
    // sends no RLC data, so the eNB cannot infer a dead peer from a quiet
    // socket. Every production Uu UE sends an internal keepalive; a peer that
    // has been silent for ten seconds is treated as lost and its S1 context
    // is released through the real S1AP procedure. This is simulator liveness,
    // not a 3GPP message and not an RRC or NAS procedure.
    const auto now = std::chrono::steady_clock::now();
    if (m_lastUuLivenessCheck != std::chrono::steady_clock::time_point{} &&
        now - m_lastUuLivenessCheck < std::chrono::seconds(1))
        return;
    m_lastUuLivenessCheck = now;
    std::vector<EnbUeEntry *> silent;
    for (auto *entry : m_registry.all())
    {
        if (entry->transport != RadioTransportKind::UuSrb1 || !entry->s1Active() ||
            entry->mmeUeS1apId == 0 || entry->releaseRequested || !entry->keepaliveSeen)
            continue;
        if (now - entry->lastUuSeen < std::chrono::seconds(10))
            continue;
        silent.push_back(entry);
    }
    // A single silent peer is a dead UE. Many peers going silent together is
    // this host's own scheduling or transport pressure (512 UE processes, a
    // Uu backlog, a slow loop), and releasing them would destroy a live fleet.
    // Only an isolated silence (at most four UEs) is an individual failure.
    if (silent.size() > 4)
    {
        Log("WARN", "Skipped Uu peer liveness releases for " + std::to_string(silent.size()) +
                        " simultaneously silent peers; treating it as local scheduling/transport pressure");
        return;
    }
    for (auto *entry : silent)
    {
        try
        {
            auto request = s1ap::EncodeUeContextReleaseRequest(entry->mmeUeS1apId, entry->enbUeS1apId,
                                                               "radioNetwork", 21);
            if (sendS1ap(streamFor(*entry), request))
            {
                entry->releaseRequested = true;
                Log("WARN", "Uu peer of LTE UE " + std::to_string(entry->radioUeId) +
                                " has been silent for 10s; sent UE Context Release Request "
                                "(radioNetwork/radio-connection-with-UE-lost)");
            }
        }
        catch (const std::exception &e)
        {
            Log("WARN", std::string("UE Context Release Request for a silent Uu peer failed: ") + e.what());
        }
    }
}

size_t EnbMultiplexer::bridgeAssociationCount() const
{
    return m_bridge == nullptr ? 0 : m_bridge->Runtime().ContextCount();
}

size_t EnbMultiplexer::uuDrbCount(uint32_t radioUeId) const
{
    const auto it = m_drbs.find(radioUeId);
    return it == m_drbs.end() ? 0 : it->second->BearerCount();
}

const lte::rrc::DrbRuntime *EnbMultiplexer::uuDrbs(uint32_t radioUeId) const
{
    const auto it = m_drbs.find(radioUeId);
    return it == m_drbs.end() ? nullptr : it->second.get();
}

bool EnbMultiplexer::establishUuDrbs(EnbUeEntry &entry, const std::vector<uint8_t> &identities)
{
    if (m_bridge == nullptr || entry.transport != RadioTransportKind::UuSrb1 || identities.empty())
        return false;
    const auto *securityContext = m_bridge->SecurityContextOf(entry.radioUeId);
    if (securityContext == nullptr || !securityContext->IsActive())
        return false;
    security::AsKeys keys;
    security::AsAlgorithmSet algorithms;
    try
    {
        keys = securityContext->DeriveAccessKeys();
        algorithms = securityContext->Algorithms();
    }
    catch (const std::exception &e)
    {
        Log("WARN", std::string("DRB keys cannot be derived for SRB1 association ") +
                        std::to_string(entry.radioUeId) + ": " + e.what());
        return false;
    }

    // The default bearer's DRB is configured first whatever order the MME
    // listed its E-RABs in, and the logical channel identities are assigned in
    // that same deterministic order.
    const uint8_t defaultEbi = entry.bearer.parameters().erabId;
    std::vector<uint8_t> ordered = identities;
    std::sort(ordered.begin(), ordered.end());
    std::stable_sort(ordered.begin(), ordered.end(), [defaultEbi](uint8_t left, uint8_t right) {
        if (left == defaultEbi)
            return true;
        if (right == defaultEbi)
            return false;
        return left < right;
    });

    lte::rrc::DrbReconfiguration configuration;
    configuration.transactionId = m_uuDrbTransaction & 0x03U;
    m_uuDrbTransaction = static_cast<uint8_t>((m_uuDrbTransaction + 1U) & 0x03U);

    const uint32_t association = entry.radioUeId;
    auto runtime = std::make_unique<lte::rrc::DrbRuntime>(
        rlc::am::EndpointRole::ENB, association,
        [this, association](const std::vector<uint8_t> &payload) {
            return m_bridge != nullptr && m_bridge->SendUserPlane(association, payload);
        },
        [this, association](uint8_t ebi, const std::vector<uint8_t> &packet) {
            onUuUplinkIp(association, ebi, packet);
        });
    runtime->SetReadyHandler([this, association](const lte::rrc::DrbReady &ready) {
        auto *target = m_registry.find(association);
        if (target == nullptr || target->transport != RadioTransportKind::UuSrb1 || !target->s1Active())
            return false;
        auto *bearer = m_registry.findBearer(*target, ready.ebi);
        if (bearer == nullptr || !bearer->signalingEstablished() || bearer->active())
            return false;
        // A UE process that was restarted (for example after its peer died)
        // begins at generation 0 while the retained entry's generation advanced
        // when the previous access ended. A generation-0 READY on a new S1
        // context is therefore the fresh process's new-access baseline, not a
        // stale frame: adopt the new baseline and let the READY restate the
        // PDN address the network assigned to the new session. A same-process
        // ECM-IDLE restoration keeps its advanced generation and still has to
        // match it.
        const bool freshProcess = ready.generation == 0 && target->accessGeneration != 0;
        if (ready.generation != target->accessGeneration && !freshProcess)
            return false;
        if (bearer->kind() == BearerKind::DEDICATED && !target->bearer.active())
            return false;
        platform::ip::SessionAddress address{};
        if (ready.ipv4 != platform::ip::Ipv4{})
            address.ipv4 = ready.ipv4;
        address.iid = ready.ipv6Iid;
        const auto &reference = bearer->kind() == BearerKind::DEFAULT
            ? bearer->sessionAddress() : target->bearer.sessionAddress();
        if ((reference.ipv4 || reference.iid) &&
            (reference.ipv4 != address.ipv4 || reference.iid != address.iid) && !freshProcess)
            return false;
        if (freshProcess)
        {
            target->accessGeneration = 0;
            Log("INFO", "Fresh UE process restored its access at generation 0 for LTE UE " +
                            std::to_string(target->radioUeId) + "; adopting PDN address " +
                            Ipv4ToString(ready.ipv4));
        }
        try
        {
            bearer->activateSession(target->radioUeId, ready.ebi, address);
        }
        catch (const std::exception &e)
        {
            Log("WARN", std::string("DRB ready refused for EBI ") + std::to_string(ready.ebi) + ": " + e.what());
            return false;
        }
        if (bearer->kind() == BearerKind::DEFAULT)
            target->s1 = UeS1State::BEARER_ACTIVE;
        Log("INFO", "DRB user plane ready for LTE UE " + std::to_string(target->radioUeId) + " EBI=" +
                        std::to_string(ready.ebi) + " IPv4 " + Ipv4ToString(ready.ipv4));
        return true;
    });

    uint8_t logicalChannel = 3;
    uint8_t priority = 1;
    for (uint8_t ebi : ordered)
    {
        lte::rrc::DrbToAdd drb;
        drb.ebi = ebi;
        drb.drbIdentity = ebi;
        drb.logicalChannelIdentity = logicalChannel++;
        drb.priority = priority++;
        try
        {
            drb.am = lte::rrc::MapAmRlcConfiguration(7, 3, 14, 7, 1, 1);
        }
        catch (const lte::rrc::Srb1ConfigException &)
        {
            return false;
        }
        drb.am.maxPduBytes = 1700;
        configuration.drbs.push_back(drb);

        lte::rrc::DrbBearerConfig bearerConfig;
        bearerConfig.ebi = ebi;
        bearerConfig.drbIdentity = ebi;
        bearerConfig.am = drb.am;
        bearerConfig.cipheringAlgorithm = algorithms.upCiphering;
        bearerConfig.kUpEnc = keys.kUpEnc;
        try
        {
            if (!runtime->AddBearer(bearerConfig))
                return false;
        }
        catch (const std::exception &e)
        {
            Log("WARN", std::string("DRB could not be established for EBI ") + std::to_string(ebi) + ": " + e.what());
            return false;
        }
    }

    m_drbs[association] = std::move(runtime);
    m_drbs[association]->EnableRlcTrace(association, entry.accessGeneration);
    m_drbs[association]->SetActivityCallback(
        [this, association](uint8_t ebi) { scheduleDrb(association, ebi); });
    m_drbConfigs[association] = configuration;
    ++m_uuDrbConfigurations;
    if (!m_bridge->SendDrbConfiguration(association, configuration))
    {
        Log("WARN", "DRB configuration could not be sent for SRB1 association " + std::to_string(association));
        return false;
    }
    Log("INFO", "DRB configuration sent for LTE UE " + std::to_string(association) + " with " +
                    std::to_string(configuration.drbs.size()) + " bearer(s)");
    return true;
}

void EnbMultiplexer::releaseUuDrbs(uint32_t radioUeId)
{
    const auto it = m_drbs.find(radioUeId);
    if (it != m_drbs.end())
    {
        const std::string summary = it->second->RlcSummary();
        if (!summary.empty())
            Log("INFO", "RLC state for LTE UE " + std::to_string(radioUeId) + ": " + summary);
    }
    m_drbs.erase(radioUeId);
    m_drbConfigs.erase(radioUeId);
}

void EnbMultiplexer::onUuUserPlane(uint32_t association, const uu::Frame &frame)
{
    const auto it = m_drbs.find(association);
    if (it == m_drbs.end())
    {
        Log("WARN", "DTCH frame for an association with no DRB runtime: " + std::to_string(association));
        return;
    }
    if (!it->second->OnFrame(frame))
    {
        uint8_t kind = 0;
        uint8_t drbIdentity = 0;
        size_t offset = 0;
        std::string detail = " routing=malformed";
        if (lte::rrc::DecodeDrbRouting(frame.payload, kind, drbIdentity, offset))
        {
            const auto *bearer = it->second->Bearer(drbIdentity);
            if (bearer == nullptr)
                detail = " routing=unknown-bearer:" + std::to_string(drbIdentity);
            else
            {
                const auto &refused = bearer->Rlc().Refused();
                detail = " drb=" + std::to_string(drbIdentity) +
                         " foreign=" + std::to_string(refused.foreignAssociation) +
                         " direction=" + std::to_string(refused.wrongDirection) +
                         " channel=" + std::to_string(refused.wrongChannel) +
                         " empty=" + std::to_string(refused.emptyPayload) +
                         " rlc-malformed=" + std::to_string(refused.malformedRlc);
            }
        }
        const auto &counters = it->second->Counters();
        Log("WARN", "Refused a DTCH user-plane frame for SRB1 association " + std::to_string(association) +
                        detail + " runtime(wrong=" + std::to_string(counters.wrongFrameDrops) +
                        " malformed=" + std::to_string(counters.malformedDrops) +
                        " unknown=" + std::to_string(counters.unknownBearerDrops) +
                        " rlc=" + std::to_string(counters.rlcFailures) + ")");
    }
}

void EnbMultiplexer::onUuUplinkIp(uint32_t association, uint8_t ebi, const std::vector<uint8_t> &packet)
{
    auto *entry = m_registry.find(association);
    if (entry == nullptr || entry->transport != RadioTransportKind::UuSrb1 || !entry->s1Active())
        return;
    auto *bearer = m_registry.findBearer(*entry, ebi);
    if (bearer == nullptr || !bearer->active())
    {
        ++entry->counters.bearerInactiveDrops;
        return;
    }
    try
    {
        m_s1u.forwardUplink(*entry, *bearer, packet.data(), packet.size());
    }
    catch (const std::exception &e)
    {
        Log("WARN", std::string("Uplink DRB packet refused for EBI ") + std::to_string(ebi) + ": " + e.what());
    }
}

bool EnbMultiplexer::onUuDownlink(EnbUeEntry &entry, BearerContext &bearer, const uint8_t *packet, size_t size)
{
    const auto it = m_drbs.find(entry.radioUeId);
    if (it == m_drbs.end() || !it->second->HasBearer(bearer.parameters().erabId))
        return false;
    return it->second->SubmitIp(bearer.parameters().erabId, packet, size);
}

bool EnbMultiplexer::bridgeHasAssociation(uint32_t association) const
{
    return m_bridge != nullptr && m_bridge->Runtime().HasContext(association);
}

bool EnbMultiplexer::asSecurityActive(uint32_t association) const
{
    return m_bridge != nullptr && m_bridge->AsSecurityActive(association);
}

void EnbMultiplexer::cancelPendingIcs(uint32_t enbUeS1apId)
{
    const auto it = m_pendingIcs.find(enbUeS1apId);
    if (it == m_pendingIcs.end())
        return;
    for (const auto &item : it->second.established)
        m_registry.unbindLocalTeid(it->second.candidate, TeidFromBytes(item.gtpTeid));
    m_pendingIcs.erase(it);
}

void EnbMultiplexer::commitPendingIcs()
{
    if (m_pendingIcs.empty() || m_bridge == nullptr)
        return;

    std::vector<uint32_t> finished;
    for (auto &slot : m_pendingIcs)
    {
        PendingIcs &pending = slot.second;
        auto *entry = m_registry.findByEnbUeS1apId(pending.enbUeS1apId);
        if (entry == nullptr || entry->transport != RadioTransportKind::UuSrb1)
        {
            finished.push_back(slot.first);
            continue;
        }
        if (!m_bridge->AsSecurityActive(entry->radioUeId))
        {
            if (--pending.ticksLeft == 0)
            {
                Log("WARN", "Initial Context Setup transaction timed out waiting for AS security");
                cancelPendingIcs(slot.first);
                finished.push_back(slot.first);
            }
            continue;
        }

        // The radio-side procedure is complete; only now may the outcome be
        // committed and answered.
        std::vector<s1ap::ErabSetupItem> established = pending.established;
        bool committed = false;
        try
        {
            for (const auto &item : established)
            {
                auto *bearer = m_registry.findBearer(pending.candidate, item.erabId);
                if (bearer != nullptr)
                    m_registry.bindLocalTeid(*entry, *bearer, TeidFromBytes(item.gtpTeid));
            }
            m_registry.setMmeUeS1apId(*entry, pending.mmeUeS1apId);
            if (!sendS1ap(streamFor(*entry), pending.response))
                throw BearerError("Initial Context Setup Response could not be transmitted");
            pending.candidate.mmeUeS1apId = pending.mmeUeS1apId;
            *entry = std::move(pending.candidate);
            entry->updateAggregateRate(qos::Now());
            if (pending.deliverNas && !pending.nasPdu.empty())
                m_bridge->SendDownlinkNas(entry->radioUeId, pending.nasPdu);
            committed = true;
        }
        catch (const std::exception &)
        {
            for (const auto &item : established)
                m_registry.unbindLocalTeid(*entry, TeidFromBytes(item.gtpTeid));
        }
        if (committed && entry->transport == RadioTransportKind::UuSrb1)
        {
            // The user plane is configured over the SRB1 that just became
            // secure. A failure here leaves the S1 context committed but no
            // DRB, so no packet can be misdelivered as if the bearer were up.
            std::vector<uint8_t> identities;
            for (const auto &item : established)
                identities.push_back(item.erabId);
            (void)establishUuDrbs(*entry, identities);
        }
        finished.push_back(slot.first);
    }
    for (uint32_t id : finished)
        m_pendingIcs.erase(id);
}

uint16_t EnbMultiplexer::streamFor(const EnbUeEntry &entry) const
{
    return SctpStreamForUe(m_outboundStreams, entry.enbUeS1apId);
}

s1ap::HandoverPreparationOwner *EnbMultiplexer::preparations()
{
    return m_preparations.get();
}

const s1ap::HandoverPreparationOwner *EnbMultiplexer::preparations() const
{
    return m_preparations.get();
}

bool EnbMultiplexer::prepareHandover(const s1ap::HandoverTransactionId &requested, const s1ap::HandoverRequest &request,
                                     const s1ap::SourceContext &source, const s1ap::TargetContext &target,
                                     const std::vector<s1ap::BearerRoleBinding> &roles, PreparedHandover *prepared,
                                     s1ap::CommitRefusalRecord *failure, const s1ap::CommitFaultInjector &faults)
{
    auto decline = [failure](s1ap::CommitRefusal refusal, std::string detail, std::string causeCategory = "radioNetwork",
                             int causeValue = -1) {
        if (failure != nullptr)
            *failure = s1ap::CommitRefusalRecord{refusal, std::move(detail), std::move(causeCategory), causeValue};
        return false;
    };

    // No association means no preparation owner, and a preparation that
    // belongs to no association cannot be made.
    if (m_preparations == nullptr)
        return decline(s1ap::CommitRefusal::WRONG_STATE, "no S1 association is bound, so no preparation can be made");

    s1ap::PreparationRecord *record = m_preparations->admit(requested, request, source, target, roles, failure);
    if (record == nullptr)
        return false;

    // A refusal of the admission is not a refusal to record it: `admit`
    // returned a record that owns nothing. This reports it as a refusal
    // because nothing was prepared, and the record stays so a repeat of the
    // same request cannot allocate anything either.
    if (record->refusal.has_value())
    {
        if (failure != nullptr)
            *failure = *record->refusal;
        return false;
    }

    const s1ap::HandoverTransactionId id = record->id;

    // Commitment allocates the real target resources. It is all-or-nothing:
    // a plan that cannot be committed whole is rolled back inside `commit` and
    // nothing here reports a partial success.
    s1ap::TargetResourceCommit committed = m_preparations->commit(id, target, faults);
    if (!committed.committed)
    {
        if (failure != nullptr && committed.refusal.has_value())
            *failure = *committed.refusal;
        return false;
    }

    // Issued by the commit and bound to this transaction. It is what an
    // arriving UE must present and what the caller hands to the source.
    const uint32_t arrivalToken = record->arrivalToken;

    // The acknowledge is built from what the commit actually bound. A codec
    // that refuses to build it leaves the resources committed and the
    // preparation unacknowledged, so the caller can cancel rather than being
    // told a message exists that does not.
    s1ap::HandoverRequestAcknowledge built;
    try
    {
        built = m_preparations->acknowledge(id);
    }
    catch (const std::exception &e)
    {
        return decline(s1ap::CommitRefusal::WRONG_STATE,
                       std::string("the Handover Request Acknowledge could not be built: ") + e.what());
    }

    if (!m_preparations->awaitUeAccess(id, failure))
        return false;

    if (prepared != nullptr)
    {
        prepared->transaction = id;
        prepared->arrivalToken = record->arrivalToken;
        prepared->acknowledge = std::move(built);
    }
    return true;
}

void EnbMultiplexer::sendHandoverCommand(EnbUeEntry &entry, const lte::ue::link::SimulatedHandoverCommand &command)
{
    // A command goes to a UE this eNB is already serving. A provisional
    // target context is not one, and neither is an entry with no radio
    // identity, so neither can be handed a command.
    if (entry.radioUeId == 0 || UeRegistry::isProvisional(entry))
        throw std::logic_error("A simulated handover command is sent to a UE this eNB already serves");
    sendRadio(entry, lte::ue::link::MessageType::SIMULATED_HANDOVER_COMMAND,
              lte::ue::link::EncodeSimulatedHandoverCommand(command));
}

void EnbMultiplexer::noteHandoverSourceCommand(const s1ap::HandoverSourceRecord &record)
{
    // One pending handover per UE. A repeat of the same transaction replaces the
    // record with the same facts, and a different transaction for the same UE
    // replaces a stale one: a cell that commanded a UE twice is waiting on the
    // later command, not on the earlier one.
    m_handoverSources.erase(std::remove_if(m_handoverSources.begin(), m_handoverSources.end(),
                                           [&record](const s1ap::HandoverSourceRecord &existing) {
                                               return existing.radioUeId == record.radioUeId;
                                           }),
                            m_handoverSources.end());
    m_handoverSources.push_back(record);
    Log("INFO", "Source recorded that it commanded LTE UE " + std::to_string(record.radioUeId) +
                    " into a handover towards eNB " + std::to_string(record.target.enbId) +
                    " (MME-UE-S1AP-ID=" + std::to_string(record.mmeUeS1apId) + ")");
}

void EnbMultiplexer::authorizeHandoverSourceRelease(const s1ap::HandoverSourceReleaseDecision &decision)
{
    if (!decision.isVerified())
        throw std::logic_error("A handover source release requires a verified decision");
    m_releaseDecisions.erase(std::remove_if(m_releaseDecisions.begin(), m_releaseDecisions.end(),
                                            [&decision](const s1ap::HandoverSourceReleaseDecision &existing) {
                                                return existing.transaction == decision.transaction;
                                            }),
                             m_releaseDecisions.end());
    m_releaseDecisions.push_back(decision);
}

const std::vector<s1ap::HandoverSourceRecord> &EnbMultiplexer::handoverSourceRecords() const
{
    return m_handoverSources;
}

const std::vector<s1ap::HandoverSourceReleaseDecision> &EnbMultiplexer::handoverSourceReleaseDecisions() const
{
    return m_releaseDecisions;
}

s1ap::HandoverNotifyOutcome EnbMultiplexer::notifyHandover(const s1ap::HandoverTransactionId &id)
{
    s1ap::HandoverNotifyOutcome outcome;
    if (m_preparations == nullptr)
    {
        outcome.sent = false;
        outcome.refusal = s1ap::NotifyRefusalRecord{s1ap::NotifyRefusal::NO_PREPARATION,
                                                   "no S1 association is bound, so no preparation exists"};
        return outcome;
    }

    // The stream is the UE-associated one of the reached UE, and the send goes
    // through the association-aware path so it is bound to the epoch this
    // preparation was made under. A later association never carries it.
    uint16_t stream = SctpStreamForUe(m_outboundStreams, id.mmeUeS1apId);
    if (EnbUeEntry *reached = m_registry.findByMmeUeS1apId(id.mmeUeS1apId); reached != nullptr)
        stream = streamFor(*reached);

    const uint32_t epoch = m_associationEpoch;
    NotifyingS1apSender sender(
        [this, epoch](uint16_t s, const std::vector<uint8_t> &pdu) { return sendS1ap(epoch, s, pdu); });

    // What this cell is, from its own configuration. The gate refuses a
    // transaction that was admitted for another one.
    const s1ap::EnbIdentity cell{m_config.plmn, m_config.enbId, m_config.tac};
    return m_preparations->notify(id, cell, sender, stream);
}

void EnbMultiplexer::onHandoverAccess(const lte::ue::link::Message &radio, const InetAddress &peer)
{
    if (m_preparations == nullptr)
        throw lte::ue::link::DecodeError("A handover arrival cannot be accepted while no S1 association is bound");

    const auto access = lte::ue::link::DecodeSimulatedHandoverAccess(radio.payload.data(), radio.payload.size());

    s1ap::TargetArrivalEvidence evidence;
    evidence.access = access;
    evidence.radioUeId = radio.ueId;
    evidence.peer = peer;
    // What this eNB is, read from its own configuration and never from the
    // frame. The frame names the cell so a disagreement with it is detectable
    // rather than silently adopted.
    evidence.target = s1ap::EnbIdentity{m_config.plmn, m_config.enbId, m_config.tac};
    evidence.targetCgi = s1ap::EutranCgi{m_config.plmn, (m_config.enbId & 0xFFFFFU) << 8U};
    evidence.associationEpoch = m_associationEpoch;
    // `sourceCommand` is deliberately left absent. A target does not see the
    // command its source sent this UE, and nothing here reads one out of an
    // opaque container. A two-eNB harness that has driven both ends supplies
    // it through `acceptArrival` directly, as test-harness-verified
    // provenance.

    s1ap::VerifiedTargetArrival verified;
    s1ap::ArrivalRefusalRecord failure;
    if (!m_preparations->acceptArrival(evidence, &verified, &failure))
        throw lte::ue::link::DecodeError(std::string("Refused a handover arrival: ") +
                                         s1ap::ToString(failure.refusal) + " (" + failure.detail + ")");

    // What the arrival gate produced is the evidence a coordinator may be told
    // about. Nothing else is: no decoded request, no committed resource set and
    // no caller-set flag ever becomes one.
    m_lastVerifiedArrival = verified;

    Log("INFO", "Verified handover arrival of LTE UE " + std::to_string(verified.radioUeId) +
                    " to this cell from eNB " + std::to_string(verified.source.enbId) + "; MME-UE-S1AP-ID=" +
                    std::to_string(verified.transaction.mmeUeS1apId) +
                    " and its prepared bearers now belong to the reached UE");
}

UeRegistry &EnbMultiplexer::registry()
{
    return m_registry;
}

const UeRegistry &EnbMultiplexer::registry() const
{
    return m_registry;
}

const std::optional<s1ap::VerifiedTargetArrival> &EnbMultiplexer::lastVerifiedArrival() const
{
    return m_lastVerifiedArrival;
}

InetAddress EnbMultiplexer::ueLinkAddress() const
{
    return m_ueLink.LocalAddress();
}

InetAddress EnbMultiplexer::s1uAddress() const
{
    return m_s1u.localAddress();
}

const PagingCounters &EnbMultiplexer::pagingCounters() const
{
    return m_paging;
}

const S1uEndpointCounters &EnbMultiplexer::s1uCounters() const
{
    return m_s1u.counters();
}

const LiveHandoverCounters &EnbMultiplexer::liveHandoverCounters() const
{
    return m_liveHandover;
}

void EnbMultiplexer::shutdown()
{
    for (auto *entry : m_registry.all())
    {
        if (const auto runtime = m_drbs.find(entry->radioUeId); runtime != m_drbs.end())
        {
            const auto &counters = runtime->second->Counters();
            Log("INFO", "DRB user-plane statistics for LTE UE " + std::to_string(entry->radioUeId) +
                            ": ul=" + std::to_string(counters.uplinkPackets) + "/" +
                            std::to_string(counters.uplinkBytes) + " dl=" +
                            std::to_string(counters.downlinkPackets) + "/" +
                            std::to_string(counters.downlinkBytes) + " ready=" +
                            std::to_string(counters.readyReceived) + " drops(oversize/malformed/pdcp/rlc/unknown)=" +
                            std::to_string(counters.oversizedDrops) + "/" +
                            std::to_string(counters.malformedDrops) + "/" +
                            std::to_string(counters.pdcpFailures) + "/" + std::to_string(counters.rlcFailures) + "/" +
                            std::to_string(counters.unknownBearerDrops) +
                            " send-failures=" + std::to_string(counters.sendFailures));
            const std::string summary = runtime->second->RlcSummary();
            if (!summary.empty())
                Log("INFO", "RLC state for LTE UE " + std::to_string(entry->radioUeId) + ": " + summary);
        }
        Log("INFO", "User-plane statistics for LTE UE " + std::to_string(entry->radioUeId) +
                        ": radio-ul=" + std::to_string(entry->counters.simulatedUplinkPackets) + "/" +
                        std::to_string(entry->counters.simulatedUplinkBytes) +
                        " radio-dl=" + std::to_string(entry->counters.simulatedDownlinkPackets) + "/" +
                        std::to_string(entry->counters.simulatedDownlinkBytes) +
                        " s1u-ul=" + std::to_string(entry->counters.s1uUplinkPackets) + "/" +
                        std::to_string(entry->counters.s1uUplinkBytes) +
                        " s1u-dl=" + std::to_string(entry->counters.s1uDownlinkPackets) + "/" +
                        std::to_string(entry->counters.s1uDownlinkBytes) +
                        " drops(malformed/teid/peer/inactive)=" + std::to_string(entry->counters.malformedDrops) +
                        "/" + std::to_string(entry->counters.invalidTeidDrops) + "/" +
                        std::to_string(entry->counters.unexpectedPeerDrops) + "/" +
                        std::to_string(entry->counters.bearerInactiveDrops) +
                        " send-drops=" + std::to_string(entry->counters.s1uSendDrops));
        for (const bool uplink : {true, false})
        {
            const auto direction = uplink ? " ul" : " dl";
            const auto &aggregate = uplink ? entry->aggregateRate.uplink : entry->aggregateRate.downlink;
            if (aggregate.counters().offered.packets)
                Log("INFO", "LTE rate owner=ue ue=" + std::to_string(entry->radioUeId) + direction +
                            aggregate.summary());
            for (auto &bearer : entry->dedicatedBearers)
            {
                const auto &bucket = bearer.mbr(uplink);
                if (bucket.counters().offered.packets)
                    Log("INFO", "LTE rate owner=mbr ue=" + std::to_string(entry->radioUeId) +
                                " ebi=" + std::to_string(bearer.parameters().erabId) + direction + bucket.summary());
            }
        }
        m_registry.releaseS1(*entry);
    }
    if (m_uuSocket != nullptr)
        Log("INFO", "Uu endpoint statistics: sent=" + std::to_string(m_uuSocket->Sent()) +
                        " malformed=" + std::to_string(m_uuSocket->Malformed()) +
                        " held=" + std::to_string(m_uuSocket->Held()) +
                        " released=" + std::to_string(m_uuSocket->Released()) +
                        " pending-dropped=" + std::to_string(m_uuSocket->PendingDropped()) +
                        " frames-received=" + std::to_string(m_uuFramesReceived) +
                        " poll-batches=" + std::to_string(m_uuPollBatches));
    m_drbs.clear();
    m_drbConfigs.clear();
    Log("INFO", "Shared S1-U endpoint statistics: echo=" + std::to_string(m_s1u.counters().echoRequests) +
                    " drops(malformed/unknown-teid)=" + std::to_string(m_s1u.counters().malformedDrops) + "/" +
                    std::to_string(m_s1u.counters().unknownTeidDrops) +
                    // Appended rather than merged into the pair above: an
                    // unknown TEID and a retired one are different events and
                    // the two counts must never be conflated or summed. This is
                    // the same field the per-event warning reports, so the two
                    // surfaces agree for one process lifetime.
                    " drops(retired-teid)=" + std::to_string(m_s1u.counters().retiredTeidDrops));
    Log("INFO", "S1AP Paging statistics: received=" + std::to_string(m_paging.received) +
                    " valid=" + std::to_string(m_paging.valid) + " invalid=" + std::to_string(m_paging.invalid) +
                    " cs-domain=" + std::to_string(m_paging.csDomainIgnored) +
                    " imsi-unsupported=" + std::to_string(m_paging.unsupportedIdentity) +
                    " tac-filtered=" + std::to_string(m_paging.filteredByTac) +
                    " notified=" + std::to_string(m_paging.notificationsDelivered) +
                    " notify-failures=" + std::to_string(m_paging.notificationFailures));
}

} // namespace lte::enb

#include "task.hpp"

#include <nr/gnb/gtp/proto.hpp>
#include <nr/common/pdcp/codec.hpp>
#include <nr/gnb/rls/task.hpp>
#include <nr/gnb/ngap/task.hpp>
#include <platform/ip/packet.hpp>
#include <utils/common.hpp>
#include <utils/constants.hpp>
#include <utils/libc_error.hpp>

#ifdef RANWEAVE_D06_SEAM
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#endif

#include <asn/ngap/ASN_NGAP_QosFlowSetupRequestItem.h>

namespace nr::gnb
{
namespace
{
constexpr uint64_t FullProfileIpExtent = pdcp::MaxSduSize - 1;
constexpr uint64_t RawProfileIpExtent = 65535;

bool AcceptsPacket(PduSessionType sessionType, const OctetString &pdu, bool fullProfile)
{
    const auto packet = platform::ip::Parse(pdu.data(), pdu.length(),
        fullProfile ? FullProfileIpExtent : RawProfileIpExtent);
    if (!packet)
        return false;
    return sessionType == PduSessionType::IPv4v6 ||
           (sessionType == PduSessionType::IPv4 && packet->family == platform::ip::Family::IPv4) ||
           (sessionType == PduSessionType::IPv6 && packet->family == platform::ip::Family::IPv6);
}
} // namespace

#ifdef RANWEAVE_D06_SEAM
namespace
{
namespace fs = std::filesystem;

std::string D06RunId()
{
    const char *r = std::getenv("RANWEAVE_NR_RUN_ID");
    return r != nullptr ? std::string(r) : std::string();
}

// Writes a small JSON record atomically (tmp + rename) so a concurrent reader (the peer) never observes a partial file.
void D06WriteRecord(const fs::path &dir, const std::string &name, const std::string &json)
{
    std::error_code ec;
    fs::create_directories(dir, ec);
    const fs::path tmp = dir / (name + ".tmp");
    {
        std::ofstream out(tmp, std::ios::trunc);
        out << json;
    }
    fs::rename(tmp, dir / name, ec);
}

long long D06JsonInt(const std::string &text, const std::string &key)
{
    const std::string needle = "\"" + key + "\":";
    const std::size_t at = text.find(needle);
    if (at == std::string::npos)
        return -1;
    return std::strtoll(text.c_str() + at + needle.size(), nullptr, 10);
}

bool D06GateEnabled(const char *point)
{
    const char *dir = std::getenv("RANWEAVE_D06_GATE_DIR");
    const char *mode = std::getenv("RANWEAVE_D06_GATE_MODE");
    return dir != nullptr && *dir != '\0' && mode != nullptr && std::strcmp(mode, point) == 0;
}

bool D06GateUeMatches(int ueId)
{
    const char *ue = std::getenv("RANWEAVE_D06_GATE_UE");
    return ue == nullptr || *ue == '\0' || std::strtoul(ue, nullptr, 10) == static_cast<unsigned long>(ueId);
}

#ifdef RANWEAVE_NGAP_RELEASE_WITNESS
void EmitGtpWitness(const std::string &json)
{
    const char *path = std::getenv("RANWEAVE_NGAP_WITNESS_FILE");
    if (path == nullptr || *path == '\0')
        return;
    std::ofstream out(path, std::ios::app);
    out << json << "\n";
}
#endif

// Waits (bounded) for the peer's release file, then emits a same-process "gate_released" witness event carrying the
// observed release token. The peer only writes that token after it read the gNB's real acceptance receipt, so its
// presence in this process's witness is a causal anchor that gate-release happened AFTER acceptance (never wall-clock).
// Holds no queue lock while waiting and does not touch the FIFO; only this (selected) GTP task is paused.
void D06AwaitReleaseAndWitness(const char *point, int ueId, uint64_t transaction, uint64_t epoch)
{
    const fs::path base(std::getenv("RANWEAVE_D06_GATE_DIR"));
    const fs::path releasePath = base / (std::string("release-") + point);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (std::chrono::steady_clock::now() < deadline)
    {
        if (fs::exists(releasePath))
        {
            std::ifstream in(releasePath);
            std::stringstream ss;
            ss << in.rdbuf();
            const long long observed = D06JsonInt(ss.str(), "observed_release_token");
#ifdef RANWEAVE_NGAP_RELEASE_WITNESS
            std::ostringstream w;
            w << "{\"schema\":\"ngap-release-witness/4\",\"run_id\":\"" << D06RunId()
              << "\",\"event\":\"gate_released\",\"point\":\"" << point << "\",\"ue_id\":" << ueId
              << ",\"transaction\":" << transaction << ",\"epoch\":" << epoch
              << ",\"observed_release_token\":" << observed << "}";
            EmitGtpWitness(w.str());
#endif
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    throw std::runtime_error("D06 gate timed out waiting for release file");
}

// D06A: called from onLoop() BEFORE take(); the setup DATA_TRANSACTION is provably still at the FIFO head
// (pre-dequeue).
void D06GatePreDequeue(const char *point, int ueId, uint64_t transaction, uint64_t epoch)
{
    if (!D06GateEnabled(point) || !D06GateUeMatches(ueId))
        return;
    const fs::path base(std::getenv("RANWEAVE_D06_GATE_DIR"));
    std::ostringstream j;
    j << "{\"schema\":\"ngap-d06/1\",\"run_id\":\"" << D06RunId() << "\",\"point\":\"" << point
      << "\",\"ue_id\":" << ueId << ",\"transaction\":" << transaction << ",\"epoch\":" << epoch
      << ",\"in_fifo\":true,\"dequeued\":false}";
    D06WriteRecord(base, std::string("reached-") + point, j.str());
    D06AwaitReleaseAndWitness(point, ueId, transaction, epoch);
}

// D06B: called from handleDataTransaction() after the ordinary result is produced but before it is pushed to NGAP.
void D06GateResultProduced(const char *point, int ueId, uint64_t transaction, uint64_t epoch, bool accepted)
{
    if (!D06GateEnabled(point) || !D06GateUeMatches(ueId))
        return;
    const fs::path base(std::getenv("RANWEAVE_D06_GATE_DIR"));
    std::ostringstream j;
    j << "{\"schema\":\"ngap-d06/1\",\"run_id\":\"" << D06RunId() << "\",\"point\":\"" << point
      << "\",\"ue_id\":" << ueId << ",\"transaction\":" << transaction << ",\"epoch\":" << epoch
      << ",\"produced\":true,\"enqueued\":false,\"accepted\":" << (accepted ? "true" : "false") << "}";
    D06WriteRecord(base, std::string("reached-") + point, j.str());
    D06AwaitReleaseAndWitness(point, ueId, transaction, epoch);
}
} // namespace
#endif

GtpTask::GtpTask(TaskBase *base, qos::Tick (*clock)())
    : m_base{base}, m_now{clock}, m_udpServer{}, m_ueContexts{},
      m_rateLimiter{base->config->rlsFullBearer ? FullProfileIpExtent : RawProfileIpExtent}, m_pduSessions{},
      m_sessionTree{}
{
    m_logger = m_base->logBase->makeUniqueLogger("gtp");
}

void GtpTask::onStart()
{
    try
    {
        m_udpServer = new udp::UdpServerTask(m_base->config->gtpIp, cons::GtpPort, this);
        m_udpServer->start();
    }
    catch (const LibError &e)
    {
        m_logger->err("GTP/UDP task could not be created. %s", e.what());
    }
}

void GtpTask::onQuit()
{
    if (m_udpServer)
    {
        m_udpServer->quit();
        delete m_udpServer;
    }

    while (!m_ueContexts.empty())
        handleUeContextDelete(m_ueContexts.begin()->first);
}

void GtpTask::onLoop()
{
#ifdef RANWEAVE_D06_SEAM
    // D06A: pause BEFORE the real dequeue while the target setup DATA_TRANSACTION is provably still at the FIFO head.
    // We cannot rely on a single peekFront()+take() because take() pops a message that arrives while it is blocked. So
    // wait for the head WITHOUT popping; if it is the target setup transaction (non-empty additions, never a rate
    // transaction), run the legal pre-dequeue gate; otherwise fall through to take() to process that message normally.
    if (D06GateEnabled("a"))
    {
        for (;;)
        {
            const NtsMessage *front = peekFront();
            if (front != nullptr)
            {
                const auto *w = dynamic_cast<const NmGnbNgapToGtp *>(front);
                if (w != nullptr && w->present == NmGnbNgapToGtp::DATA_TRANSACTION && !w->additions.empty())
                    D06GatePreDequeue("a", w->ueId, w->transaction, w->epoch);
                break;
            }
            if (!waitForFront(200))
                return; // idle or quitting: let the run loop re-enter (also lets quit() proceed)
        }
    }
#endif
    auto msg = take();
    if (!msg)
        return;

    switch (msg->msgType)
    {
    case NtsMessageType::GNB_NGAP_TO_GTP: {
        auto &w = dynamic_cast<NmGnbNgapToGtp &>(*msg);
        switch (w.present)
        {
        case NmGnbNgapToGtp::UE_CONTEXT_UPDATE: {
            handleUeContextUpdate(*w.update);
            break;
        }
        case NmGnbNgapToGtp::UE_CONTEXT_RELEASE: {
            handleUeContextDelete(w.ueId);
            // Acknowledge only after the UE and all its sessions/TEID indexes/AMBR/rate-limiter state are removed.
            auto result = std::make_unique<NmGnbGtpToNgap>();
            result->ueReleased = true;
            result->ueId = w.ueId;
            result->epoch = w.epoch;
            result->transaction = w.transaction;
            m_base->ngapTask->push(std::move(result));
            break;
        }
        case NmGnbNgapToGtp::SESSION_CREATE: {
            handleSessionCreate(std::move(w.resource));
            break;
        }
        case NmGnbNgapToGtp::DATA_TRANSACTION:
            handleDataTransaction(w);
            break;
        case NmGnbNgapToGtp::SESSION_RELEASE: {
            handleSessionRelease(w.ueId, w.psi);
            break;
        }
        }
        break;
    }
    case NtsMessageType::GNB_RLS_TO_GTP: {
        auto &w = dynamic_cast<NmGnbRlsToGtp &>(*msg);
        switch (w.present)
        {
        case NmGnbRlsToGtp::DATA_PDU_DELIVERY: {
            handleUplinkData(w.ueId, w.psi, std::move(w.pdu), w.drb, w.qfi);
            break;
        }
        }
        break;
    }
    case NtsMessageType::UDP_SERVER_RECEIVE:
        handleUdpReceive(dynamic_cast<udp::NwUdpServerReceive &>(*msg));
        break;
    default:
        m_logger->unhandledNts(*msg);
        break;
    }
}

void GtpTask::handleUeContextUpdate(const GtpUeContextUpdate &msg)
{
    auto it = m_ueContexts.find(msg.ueId);
    if (it == m_ueContexts.end())
    {
        if (!msg.isCreate || (msg.ueAmbr && !msg.ueAmbr->valid()))
            return;
        it = m_ueContexts.emplace(msg.ueId, std::make_unique<GtpUeContext>(msg.ueId)).first;
    }
    else if (msg.isCreate)
        return;

    auto &owner = *it->second;
    owner.radioEpoch = msg.radioEpoch;
    if (m_rateLimiter.updateUe(msg.ueId, msg.ueAmbr, 1, m_now()))
    {
        owner.rateEpoch = 1;
        owner.ambr = msg.ueAmbr;
    }
}

void GtpTask::handleDataTransaction(NmGnbNgapToGtp &message)
{
    auto result = std::make_unique<NmGnbGtpToNgap>();
    result->ueId = message.ueId;
    result->epoch = message.epoch;
    result->transaction = message.transaction;
    if (message.ueRate || message.sessionRate)
    {
        const auto owner = m_ueContexts.find(message.ueId);
        if (owner != m_ueContexts.end() && owner->second->radioEpoch == message.epoch &&
            message.additions.empty() && message.releases.empty() && !message.flowChange)
        {
            if (message.ueRate && !message.sessionRate)
            {
                auto &context = *owner->second;
                if (message.transaction > context.rateTransaction)
                {
                    const bool changed = context.ambr != message.ueRate;
                    if (changed)
                        reportAmbr(message.ueId, false);
                    result->accepted = !changed ||
                        m_rateLimiter.updateUe(message.ueId, message.ueRate, context.rateEpoch + 1, m_now());
                    if (result->accepted)
                    {
                        context.rateEpoch += changed;
                        context.ambr = message.ueRate;
                        context.rateTransaction = message.transaction;
                    }
                }
            }
            else if (message.sessionRate && !message.ueRate)
            {
                const auto &[binding, rate] = *message.sessionRate;
                const auto id = MakeSessionResInd(message.ueId, binding.map.session);
                const auto active = m_pduSessions.find(id);
                if (active != m_pduSessions.end() && binding.epoch == message.epoch &&
                    binding.sameBearer(active->second->radioBinding) && binding.map.additionalFlow == active->second->radioBinding.map.additionalFlow)
                {
                    auto &session = *active->second;
                    if (message.transaction > session.rateTransaction)
                    {
                        const bool changed = session.sessionAmbr != rate;
                        if (changed)
                            reportAmbr(id, true);
                        result->accepted = !changed ||
                            m_rateLimiter.updateSession(id, rate,
                                                       m_rateLimiter.session(id, true)->generation() + 1, m_now());
                        if (result->accepted)
                        {
                            session.sessionAmbr = rate;
                            session.rateTransaction = message.transaction;
                        }
                    }
                }
            }
        }
        m_base->ngapTask->push(std::move(result));
        return;
    }
    if (message.flowChange)
    {
        const auto &[old, candidate] = *message.flowChange;
        const auto active = m_pduSessions.find(MakeSessionResInd(message.ueId, old.map.session));
        if (active != m_pduSessions.end() && message.additions.empty() && message.releases.empty() &&
            old.epoch == message.epoch && old.sameBearer(active->second->radioBinding) &&
            old.map.additionalFlow == active->second->radioBinding.map.additionalFlow &&
            old.sameBearer(candidate) && candidate.map.valid())
        {
            active->second->radioBinding = candidate;
            result->accepted = true;
        }
        m_base->ngapTask->push(std::move(result));
        return;
    }
    bool valid = m_udpServer && m_ueContexts.count(message.ueId) &&
                 message.additions.empty() != message.releases.empty();
    std::set<uint32_t> teids;
    std::set<int> sessions;
    for (const auto &resource : message.additions)
        valid = valid && resource && resource->ueId == message.ueId && resource->downTunnel.teid &&
                (!resource->sessionAmbr || resource->sessionAmbr->valid()) &&
                resource->radioBinding.epoch == message.epoch && resource->radioBinding.map.valid() &&
                resource->radioBinding.map.session == resource->psi &&
                sessions.insert(resource->psi).second && teids.insert(resource->downTunnel.teid).second &&
                !m_sessionTree.findBySessionId(message.ueId, resource->psi) &&
                !m_sessionTree.findByDownTeid(resource->downTunnel.teid);
    for (int psi : message.releases)
    {
        const auto it = m_pduSessions.find(MakeSessionResInd(message.ueId, psi));
        valid = valid && it != m_pduSessions.end() && it->second->radioBinding.epoch == message.epoch;
    }
    if (valid)
    {
        for (auto &resource : message.additions)
            handleSessionCreate(std::move(resource));
        for (int psi : message.releases)
            handleSessionRelease(message.ueId, psi);
    }
    result->accepted = valid;
#ifdef RANWEAVE_D06_SEAM
    // D06B: the ordinary result is produced (accepted reflects the real validation) but not yet enqueued onto NGAP.
    D06GateResultProduced("b", message.ueId, message.transaction, message.epoch, result->accepted);
#endif
    m_base->ngapTask->push(std::move(result));
}

void GtpTask::handleSessionCreate(std::unique_ptr<PduSessionResource> session)
{
    if (!session || (session->sessionAmbr && !session->sessionAmbr->valid()))
        return;

    if (!m_ueContexts.count(session->ueId))
    {
        m_logger->err("PDU session resource could not be created, UE context with ID[%d] not found", session->ueId);
        return;
    }

    const auto sessionInd = MakeSessionResInd(session->ueId, session->psi);
    if (!m_sessionTree.insert(sessionInd, session->downTunnel.teid))
    {
        m_logger->err("Duplicate or invalid PDU session or downlink TEID for UE[%d] PSI[%d]", session->ueId,
                      session->psi);
        return;
    }

    m_rateLimiter.updateSession(sessionInd, session->sessionAmbr, 1, m_now());
    m_pduSessions.emplace(sessionInd, std::move(session));
}

void GtpTask::handleSessionRelease(int ueId, int psi)
{
    if (!m_ueContexts.count(ueId))
    {
        m_logger->err("PDU session resource could not be released, UE context with ID[%d] not found", ueId);
        return;
    }

    const auto sessionInd = MakeSessionResInd(ueId, psi);
    auto session = m_pduSessions.find(sessionInd);
    if (session == m_pduSessions.end())
        return;

    reportAmbr(sessionInd, true);
    m_rateLimiter.removeSession(sessionInd);
    m_sessionTree.remove(sessionInd, session->second->downTunnel.teid);
    m_pduSessions.erase(session);
}

void GtpTask::handleUeContextDelete(int ueId)
{
    std::vector<uint64_t> sessions;
    m_sessionTree.enumerateByUe(ueId, sessions);
    for (const auto session : sessions)
        handleSessionRelease(ueId, GetPsi(session));

    // Remove all user information from rate limiter
    reportAmbr(ueId, false);
    m_rateLimiter.removeUe(ueId);

    // Remove UE context
    m_ueContexts.erase(ueId);
}

void GtpTask::handleUplinkData(int ueId, int psi, OctetString &&pdu, const bearer::Binding &binding, uint8_t selectedQfi)
{
    if (!m_udpServer)
        return;

    uint64_t sessionInd = MakeSessionResInd(ueId, psi);

    if (!m_pduSessions.count(sessionInd))
    {
        m_logger->err("Uplink data failure, PDU session not found. UE[%d] PSI[%d]", ueId, psi);
        return;
    }

    auto &pduSession = m_pduSessions[sessionInd];
    const bool fullProfile = m_base->config->rlsFullBearer;
    if (!AcceptsPacket(pduSession->sessionType, pdu, fullProfile) || !pduSession->upTunnel.teid ||
        (pduSession->upTunnel.address.length() != 4 && pduSession->upTunnel.address.length() != 16))
        return;
    int qfi = 0;
    if (m_base->config->rlsFullBearer)
    {
        const auto &expected = pduSession->radioBinding;
        if (!expected.map.valid() || expected.epoch != binding.epoch || expected.generation != binding.generation ||
            expected.map.session != binding.map.session || expected.map.bearer != binding.map.bearer ||
            expected.map.channel != binding.map.channel || expected.map.flow != binding.map.flow ||
            !expected.map.contains(selectedQfi))
            return;
        qfi = selectedQfi;
    }
    else
    {
        const auto &flows = pduSession->qosFlows;
        if (!flows || flows->list.count == 0 || !flows->list.array || !flows->list.array[0])
            return;
        qfi = static_cast<int>(flows->list.array[0]->qosFlowIdentifier);
    }

    const auto size = static_cast<uint64_t>(pdu.length());
    auto *ueRate = m_rateLimiter.ue(ueId, true);
    auto *sessionRate = m_rateLimiter.session(sessionInd, true);
    if (qos::Admit(size, m_now(), ueRate, sessionRate, "ul") == qos::Admission::Accepted)
    {
        gtp::GtpMessage gtp{};
        gtp.payload = std::move(pdu);
        gtp.msgType = gtp::GtpMessage::MT_G_PDU;
        gtp.teid = pduSession->upTunnel.teid;

        auto ul = std::make_unique<gtp::UlPduSessionInformation>();
        ul->qfi = qfi;

        auto cont = std::make_unique<gtp::PduSessionContainerExtHeader>();
        cont->pduSessionInformation = std::move(ul);
        gtp.extHeaders.push_back(std::move(cont));

        OctetString gtpPdu;
        const bool encoded = gtp::EncodeGtpMessage(gtp, gtpPdu);
        const bool forwarded = encoded &&
            m_udpServer->trySend(InetAddress(pduSession->upTunnel.address, cons::GtpPort), gtpPdu);
        if (!encoded)
            m_logger->err("Uplink data failure, GTP encoding failed");
        for (auto *bucket : {ueRate, sessionRate})
            if (bucket)
                bucket->forwarding(size, forwarded);
    }
}

void GtpTask::handleUdpReceive(const udp::NwUdpServerReceive &msg)
{
    OctetView buffer{msg.packet};
    auto gtp = gtp::DecodeGtpMessage(buffer);

    if (!gtp)
    {
        m_logger->warn("Ignoring malformed GTP-U packet");
        return;
    }

    switch (gtp->msgType)
    {
    case gtp::GtpMessage::MT_G_PDU: {
        auto sessionInd = m_sessionTree.findByDownTeid(gtp->teid);
        if (sessionInd == 0)
        {
            m_logger->err("TEID %d not found on GTP-U Downlink", gtp->teid);
            return;
        }

        const auto session = m_pduSessions.find(sessionInd);
        const bool fullProfile = m_base->config->rlsFullBearer;
        if (session == m_pduSessions.end() || !AcceptsPacket(session->second->sessionType, gtp->payload, fullProfile))
            return;

        const auto &peer = session->second->upTunnel.address;
        if ((peer.length() != 4 && peer.length() != 16) || msg.fromAddress != InetAddress(peer, cons::GtpPort))
            return;

        bearer::Binding binding{};
        uint8_t qfi{};
        if (m_base->config->rlsFullBearer)
        {
            binding = session->second->radioBinding;
            if (!binding.map.valid() ||
                gtp->extHeaders.size() != 1 ||
                gtp->extHeaders.front()->type != gtp::ExtHeaderType::PduSessionContainerExtHeader)
            {
                m_logger->debug("NR full profile refused N3 peer or PDU Session Container");
                return;
            }
            const auto &container = static_cast<const gtp::PduSessionContainerExtHeader &>(*gtp->extHeaders.front());
            const auto *dl = dynamic_cast<const gtp::DlPduSessionInformation *>(container.pduSessionInformation.get());
            if (!dl || !binding.map.contains(dl->qfi) || dl->rqi || dl->qmp || dl->ppi || dl->dlQfiSeq)
            {
                m_logger->debug("NR full profile refused inconsistent N3 QFI");
                return;
            }
            qfi = dl->qfi;
        }
        const auto size = static_cast<uint64_t>(gtp->payload.length());
        auto *ueRate = m_rateLimiter.ue(GetUeId(sessionInd), false);
        auto *sessionRate = m_rateLimiter.session(sessionInd, false);
        if (qos::Admit(size, m_now(), ueRate, sessionRate, "dl") == qos::Admission::Accepted)
        {
            auto w = std::make_unique<NmGnbGtpToRls>(NmGnbGtpToRls::DATA_PDU_DELIVERY);
            w->ueId = GetUeId(sessionInd);
            w->psi = GetPsi(sessionInd);
            w->drb = binding;
            w->qfi = qfi;
            w->pdu = std::move(gtp->payload);
            const bool queued = m_base->rlsTask->push(std::move(w));
            for (auto *bucket : {ueRate, sessionRate})
                if (bucket)
                    bucket->forwarding(size, queued);
        }
        return;
    }
    case gtp::GtpMessage::MT_ECHO_REQUEST: {
        if (!m_udpServer)
            return;

        gtp::GtpMessage gtpResponse{};
        gtpResponse.msgType = gtp::GtpMessage::MT_ECHO_RESPONSE;
        gtpResponse.seq = gtp->seq;
        gtpResponse.payload = OctetString::FromOctet2({14, 0});

        OctetString gtpPdu;
        if (gtp::EncodeGtpMessage(gtpResponse, gtpPdu))
            m_udpServer->send(msg.fromAddress, gtpPdu);
        else
            m_logger->err("Uplink data failure, GTP encoding failed");
        return;
    }
    default: {
        m_logger->err("Unhandled GTP-U message type: %d", gtp->msgType);
        return;
    }
    }
}

void GtpTask::reportAmbr(uint64_t id, bool session)
{
    for (const bool uplink : {true, false})
    {
        const auto *bucket = session ? m_rateLimiter.session(id, uplink) : m_rateLimiter.ue(static_cast<int>(id), uplink);
        if (!bucket || !bucket->counters().offered.packets)
            continue;
        const auto &c = bucket->counters();
        const auto n = [](uint64_t value) { return static_cast<unsigned long long>(value); };
        m_logger->debug("NR AMBR owner=%s ue=%d psi=%d direction=%s rate=%llu burst=%llu generation=%llu "
                        "offered=%llu/%llu admitted=%llu/%llu rate-rejected=%llu/%llu "
                        "forwarded=%llu/%llu forwarding-failed=%llu/%llu",
                        session ? "session" : "ue", session ? GetUeId(id) : static_cast<int>(id),
                        session ? GetPsi(id) : 0, uplink ? "ul" : "dl", n(bucket->policy().rate()),
                        n(bucket->policy().burst()), n(bucket->generation()), n(c.offered.packets), n(c.offered.bytes),
                        n(c.admitted.packets), n(c.admitted.bytes), n(c.rejected.packets), n(c.rejected.bytes),
                        n(c.forwarded.packets), n(c.forwarded.bytes), n(c.forwardingFailed.packets),
                        n(c.forwardingFailed.bytes));
    }
}

} // namespace nr::gnb

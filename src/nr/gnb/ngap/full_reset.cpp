#include "task.hpp"
#include "utils.hpp"

#include <string>

#include <asn/ngap/ASN_NGAP_NGAP-PDU.h>
#include <asn/ngap/ASN_NGAP_NGReset.h>
#include <asn/ngap/ASN_NGAP_NGResetAcknowledge.h>
#include <asn/ngap/ASN_NGAP_ProtocolIE-Field.h>
#include <asn/ngap/ASN_NGAP_ResetAll.h>
#include <asn/ngap/ASN_NGAP_ResetType.h>
#include <asn/ngap/ASN_NGAP_UE-associatedLogicalNG-connectionList.h>
#include <lib/app/cli_base.hpp>
#include <lib/asn/ngap.hpp>
#include <nr/gnb/app/task.hpp>
#include <nr/gnb/nts.hpp>
#include <utils/network.hpp>

namespace nr::gnb
{

// Bounded deadline for the peer's Full NG Reset Acknowledge. The gNB never auto-resends a gNB-initiated Full Reset; on
// expiry the operation becomes a terminal UNCONFIRMED record and admission on that attempt stays frozen until a new (or
// otherwise-authorized) transport attempt replaces it.
static constexpr int64_t kGnbFullResetAckDeadlineMs = 5000;

void NgapTask::replyCli(const InetAddress &address, const std::string &output, bool isError)
{
    if (m_base->cliCallbackTask == nullptr)
    {
        m_logger->info("%s", output.c_str());
        return;
    }
    m_base->cliCallbackTask->push(std::make_unique<app::NwCliSendResponse>(address, output, isError));
}

bool NgapTask::isAmfAdmissionFrozen(int amfId) const
{
    auto op = m_gnbFullReset.find(amfId);
    if (op == m_gnbFullReset.end())
        return false;
    auto amf = m_amfCtx.find(amfId);
    if (amf == m_amfCtx.end() || amf->second == nullptr || op->second.generation != amf->second->generation)
        return false; // a stale operation from a retired attempt no longer freezes this AMF
    return op->second.phase == GnbFullResetOp::Phase::WaitingAck ||
           op->second.phase == GnbFullResetOp::Phase::Unconfirmed;
}

void NgapTask::handleGnbMgmt(NmGnbNgapMgmt &msg)
{
    switch (msg.present)
    {
    case NmGnbNgapMgmt::FULL_RESET_REQUEST:
        handleGnbFullResetRequest(msg.amfId, msg.address);
        break;
    case NmGnbNgapMgmt::RESET_STATUS:
        handleGnbResetStatusQuery(msg.amfId, msg.address);
        break;
    }
}

void NgapTask::handleGnbFullResetRequest(int amfId, const InetAddress &address)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
    {
        replyCli(address, "gNB Full Reset rejected: unknown AMF id " + std::to_string(amfId), true);
        return;
    }
    if (!amf->ngapReady || amf->state != EAmfState::CONNECTED)
    {
        replyCli(address, "gNB Full Reset rejected: AMF[" + std::to_string(amfId) + "] is not READY", true);
        return;
    }
    auto opIt = m_gnbFullReset.find(amfId);
    if (opIt != m_gnbFullReset.end() && opIt->second.generation == amf->generation)
    {
        replyCli(address, "gNB Full Reset rejected: a gNB-initiated Full Reset is already recorded for this attempt "
                          "(one operation per transport attempt)",
                 true);
        return;
    }
    for (const auto &[token, pending] : m_pendingResets)
    {
        (void)token;
        if (pending.amfId == amfId && !pending.sent)
        {
            replyCli(address, "gNB Full Reset rejected: an inbound NG Reset is in progress on AMF[" +
                                  std::to_string(amfId) + "]",
                     true);
            return;
        }
    }

    beginGnbFullReset(amfId);
    replyCli(address,
             "gNB Full Reset accepted: NG RESET (Cause + nG-Interface/reset-all) sent to AMF[" + std::to_string(amfId) +
                 "] generation " + std::to_string(amf->generation) + "; query 'gnb-reset-status " +
                 std::to_string(amfId) + "' for completion (wire ACK + local NGAP/GTP/RRC retirement)",
             false);
}

void NgapTask::handleGnbResetStatusQuery(int amfId, const InetAddress &address)
{
    auto op = m_gnbFullReset.find(amfId);
    if (op == m_gnbFullReset.end())
    {
        replyCli(address, "no gNB-initiated Full Reset is recorded for AMF[" + std::to_string(amfId) + "]", false);
        return;
    }
    const auto &state = op->second;
    std::string phase;
    switch (state.phase)
    {
    case GnbFullResetOp::Phase::WaitingAck:
        phase = "PENDING";
        break;
    case GnbFullResetOp::Phase::Completed:
        phase = "COMPLETED";
        break;
    case GnbFullResetOp::Phase::Unconfirmed:
        phase = "UNCONFIRMED";
        break;
    }
    replyCli(address,
             "gNB Full Reset AMF[" + std::to_string(amfId) + "] phase=" + phase + " generation=" +
                 std::to_string(state.generation) + " wire-acked=" + (state.wireAcked ? "yes" : "no") +
                 " local-settled=" + std::to_string(state.localSettled.size()) + "/" +
                 std::to_string(state.targets.size()),
             false);
}

void NgapTask::beginGnbFullReset(int amfId)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    // Drop a stale operation left over from a retired attempt (a current-attempt operation was already rejected upstream).
    auto existing = m_gnbFullReset.find(amfId);
    if (existing != m_gnbFullReset.end())
    {
        cancelAmfTimer(existing->second.timerId);
        m_gnbFullReset.erase(existing);
    }

    GnbFullResetOp op;
    op.token = ++m_nextResetToken;
    op.generation = amf->generation;
    op.phase = GnbFullResetOp::Phase::WaitingAck;
    // Immutable snapshot of every current UE-associated logical NG connection owned by THIS AMF/attempt. Never the whole
    // gNB, another AMF/association, or a UE admitted after this point.
    for (const auto &[id, ue] : m_ueCtx)
        if (ue && ue->associatedAmfId == amfId)
            op.targets.insert(id);
    m_gnbFullReset[amfId] = op;
    auto &stored = m_gnbFullReset[amfId];

    // Freeze and retire the old contexts (reusing the shared reset-cleanup resource primitive) under this operation's
    // token. No AMF-initiated responder ACK is produced for a gNB-initiated request.
    for (const int id : stored.targets)
    {
        auto *ue = findUeContext(id);
        if (ue != nullptr)
            beginResetCleanup(ue, stored.token, /*full=*/true, /*outboundToken=*/stored.token);
    }

    // Build a legal NG RESET: mandatory Cause + ResetType nG-Interface/reset-all, sent on non-UE signalling stream 0.
    auto *pdu = asn::ngap::NewMessagePdu<ASN_NGAP_NGReset>({});
    const bool causeOk = asn::ngap::AddProtocolIeIfUsable(
        *pdu, asn_DEF_ASN_NGAP_Cause, ASN_NGAP_ProtocolIE_ID_id_Cause, ASN_NGAP_Criticality_ignore, [](void *mem) {
            ngap_utils::ToCauseAsn_Ref(NgapCause::RadioNetwork_release_due_to_ngran_generated_reason,
                                       *reinterpret_cast<ASN_NGAP_Cause_t *>(mem));
        });
    const bool typeOk = asn::ngap::AddProtocolIeIfUsable(
        *pdu, asn_DEF_ASN_NGAP_ResetType, ASN_NGAP_ProtocolIE_ID_id_ResetType, ASN_NGAP_Criticality_reject,
        [](void *mem) {
            auto *rt = reinterpret_cast<ASN_NGAP_ResetType_t *>(mem);
            rt->present = ASN_NGAP_ResetType_PR_nG_Interface;
            rt->choice.nG_Interface = ASN_NGAP_ResetAll_reset_all;
        });
    if (!causeOk || !typeOk)
    {
        // A malformed message is never sent. Conservatively keep the operation record (guard used) and fail terminal.
        asn::Free(asn_DEF_ASN_NGAP_NGAP_PDU, pdu);
        stored.phase = GnbFullResetOp::Phase::Unconfirmed;
        m_logger->err("gNB-initiated Full NG Reset could not be encoded; operation marked UNCONFIRMED");
        return;
    }
    sendNgapNonUeAttempt(amfId, pdu, stored.generation);
    stored.timerId = armAmfTimer(AmfTimerArm::Kind::GnbFullResetDeadline, amfId, stored.generation,
                                 kGnbFullResetAckDeadlineMs);
    m_logger->info("gNB-initiated Full NG Reset[%llu] sent to AMF[%d] generation %d (%zu target(s))",
                   static_cast<unsigned long long>(stored.token), amfId, stored.generation, stored.targets.size());
}

void NgapTask::receiveNgResetAcknowledge(int amfId, ASN_NGAP_NGResetAcknowledge *msg)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    auto op = m_gnbFullReset.find(amfId);
    if (op == m_gnbFullReset.end() || op->second.generation != amf->generation ||
        op->second.phase != GnbFullResetOp::Phase::WaitingAck)
    {
        // No current WAITING gNB-initiated operation on this attempt: late/duplicate/unexpected ACK has no effect.
        m_logger->warn("Ignoring NG Reset Acknowledge with no current gNB-initiated operation (AMF[%d])", amfId);
        return;
    }
    if (op->second.wireAcked)
    {
        m_logger->debug("Ignoring duplicate NG Reset Acknowledge for AMF[%d]", amfId);
        return;
    }

    // A Full (nG-Interface/reset-all) ACK carries NO Partial target list. Distinguish "list IE absent" from
    // "list IE present but empty" for the evidence, but reject a present non-empty list (that is a Partial ACK, not a
    // valid settlement of this Full operation). Legal optional fields are not otherwise restricted.
    auto *listIe = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_UE_associatedLogicalNG_connectionList);
    if (listIe != nullptr)
    {
        const int count = listIe->UE_associatedLogicalNG_connectionList.list.count;
        if (count > 0)
        {
            m_logger->err("Rejecting NG Reset Acknowledge carrying a Partial list (%d item(s)) for a Full operation",
                          count);
            return;
        }
        m_logger->info("Full NG Reset Acknowledge carries a present-empty UE list (accepted; no partial targets)");
    }
    else
    {
        m_logger->info("Full NG Reset Acknowledge carries no UE list IE (accepted)");
    }

    op->second.wireAcked = true;
    maybeFinalizeGnbReset(amfId);
}

void NgapTask::onGnbFullResetCleanupSettled(int ueId)
{
    for (auto &[amfId, op] : m_gnbFullReset)
    {
        if (op.phase == GnbFullResetOp::Phase::Unconfirmed)
            continue;
        if (op.targets.count(ueId) == 0)
            continue;
        if (op.localSettled.insert(ueId).second)
            m_logger->debug("gNB Full Reset[%llu] target UE[%d] NGAP/GTP/RRC retired",
                            static_cast<unsigned long long>(op.token), ueId);
        maybeFinalizeGnbReset(amfId);
        return;
    }
}

void NgapTask::maybeFinalizeGnbReset(int amfId)
{
    auto op = m_gnbFullReset.find(amfId);
    if (op == m_gnbFullReset.end() || op->second.phase != GnbFullResetOp::Phase::WaitingAck)
        return;
    if (op->second.wireAcked && op->second.localSettled.size() >= op->second.targets.size())
    {
        op->second.phase = GnbFullResetOp::Phase::Completed;
        cancelAmfTimer(op->second.timerId);
        m_logger->info("gNB-initiated Full NG Reset[%llu] COMPLETE for AMF[%d]: peer ACK received and all %zu old "
                       "target(s) NGAP/GTP/RRC retired; recovery ready",
                       static_cast<unsigned long long>(op->second.token), amfId, op->second.targets.size());
    }
}

void NgapTask::onGnbFullResetTimeout(int amfId)
{
    auto op = m_gnbFullReset.find(amfId);
    if (op == m_gnbFullReset.end())
        return;
    auto amf = m_amfCtx.find(amfId);
    if (amf == m_amfCtx.end() || amf->second == nullptr || op->second.generation != amf->second->generation)
        return;
    if (op->second.phase != GnbFullResetOp::Phase::WaitingAck)
        return;
    // Bounded deadline elapsed with no legal Full ACK: terminal UNCONFIRMED. No auto-resend and no fake recovery; the old
    // resources keep retiring on their own real acks, but admission on this attempt stays frozen and the guard persists.
    op->second.phase = GnbFullResetOp::Phase::Unconfirmed;
    op->second.timerId = 0;
    m_logger->warn("gNB-initiated Full NG Reset[%llu] deadline elapsed for AMF[%d]: UNCONFIRMED (admission frozen until "
                   "a new attempt)",
                   static_cast<unsigned long long>(op->second.token), amfId);
}

void NgapTask::clearGnbFullResetForAmf(int amfId)
{
    auto op = m_gnbFullReset.find(amfId);
    if (op == m_gnbFullReset.end())
        return;
    cancelAmfTimer(op->second.timerId);
    m_gnbFullReset.erase(op);
}

} // namespace nr::gnb

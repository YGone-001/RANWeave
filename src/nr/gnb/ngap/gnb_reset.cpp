#include "task.hpp"
#include "utils.hpp"

#include <algorithm>
#include <string>
#include <vector>

#include <asn/ngap/ASN_NGAP_AMF-UE-NGAP-ID.h>
#include <asn/ngap/ASN_NGAP_NGAP-PDU.h>
#include <asn/ngap/ASN_NGAP_NGReset.h>
#include <asn/ngap/ASN_NGAP_NGResetAcknowledge.h>
#include <asn/ngap/ASN_NGAP_ProtocolIE-Field.h>
#include <asn/ngap/ASN_NGAP_RAN-UE-NGAP-ID.h>
#include <asn/ngap/ASN_NGAP_ResetAll.h>
#include <asn/ngap/ASN_NGAP_ResetType.h>
#include <asn/ngap/ASN_NGAP_UE-associatedLogicalNG-connectionItem.h>
#include <asn/ngap/ASN_NGAP_UE-associatedLogicalNG-connectionList.h>
#include <lib/app/cli_base.hpp>
#include <lib/asn/ngap.hpp>
#include <nr/gnb/app/task.hpp>
#include <nr/gnb/nts.hpp>
#include <utils/network.hpp>

namespace nr::gnb
{

extern "C" void ngap_partial_reset_aper_length_fix(void);

// Bounded deadline for the peer's NG Reset Acknowledge (Full or Partial). The gNB never auto-resends a gNB-initiated
// Reset; on expiry the operation becomes a terminal UNCONFIRMED record. Full keeps admission on the attempt frozen;
// Partial never freezes unrelated admission and simply does not declare the selected target recovered.
static constexpr int64_t kGnbResetAckDeadlineMs = 5000;

// TS 38.413 §9.3.3.1: RAN-UE-NGAP-ID ::= INTEGER (0..4294967295),
//                   AMF-UE-NGAP-ID ::= INTEGER (0..1099511627775).
static constexpr int64_t kRanUeNgapIdMax = 4294967295LL;
static constexpr int64_t kAmfUeNgapIdMax = 1099511627775LL;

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
    auto op = m_gnbReset.find(amfId);
    if (op == m_gnbReset.end())
        return false;
    // Only a Full (nG-Interface/reset-all) operation freezes the whole association: its implicit target set is every
    // old UE of this AMF. A Partial operation selects exactly one frozen UE owner/context/epoch and never blocks
    // unrelated admission (B or any other normal new UE).
    if (op->second.kind != GnbResetOp::Kind::Full)
        return false;
    auto amf = m_amfCtx.find(amfId);
    if (amf == m_amfCtx.end() || amf->second == nullptr || op->second.generation != amf->second->generation)
        return false; // a stale operation from a retired attempt no longer freezes this AMF
    return op->second.phase == GnbResetOp::Phase::WaitingAck ||
           op->second.phase == GnbResetOp::Phase::Unconfirmed;
}

void NgapTask::handleGnbMgmt(NmGnbNgapMgmt &msg)
{
    switch (msg.present)
    {
    case NmGnbNgapMgmt::FULL_RESET_REQUEST:
        handleGnbFullResetRequest(msg.amfId, msg.address);
        break;
    case NmGnbNgapMgmt::PARTIAL_RESET_REQUEST:
        handleGnbPartialResetRequest(msg.amfId, msg.ranUeNgapId, msg.amfUeNgapId, msg.address);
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
    auto opIt = m_gnbReset.find(amfId);
    if (opIt != m_gnbReset.end() && opIt->second.generation == amf->generation)
    {
        replyCli(address, "gNB Full Reset rejected: a gNB-initiated Reset (Full or Partial) is already recorded for "
                          "this attempt (one operation per transport attempt)",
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

    GnbResetOp op;
    op.kind = GnbResetOp::Kind::Full;
    // Immutable snapshot of every current UE-associated logical NG connection owned by THIS AMF/attempt. Never the
    // whole gNB, another AMF/association, or a UE admitted after this point. The epoch is frozen for ownership checks.
    for (const auto &[id, ue] : m_ueCtx)
        if (ue && ue->associatedAmfId == amfId)
            op.targetEpochs.emplace(id, ue->radioEpoch);

    std::string error;
    if (!launchGnbReset(amfId, std::move(op), error))
    {
        replyCli(address, "gNB Full Reset rejected: " + error, true);
        return;
    }
    replyCli(address,
             "gNB Full Reset accepted: NG RESET (Cause + nG-Interface/reset-all) sent to AMF[" + std::to_string(amfId) +
                 "] generation " + std::to_string(amf->generation) + "; query 'gnb-reset-status " +
                 std::to_string(amfId) + "' for completion (wire ACK + local NGAP/GTP/RRC retirement)",
             false);
}

void NgapTask::handleGnbPartialResetRequest(int amfId, int64_t ranUeNgapId, int64_t amfUeNgapId,
                                            const InetAddress &address)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
    {
        replyCli(address, "gNB Partial Reset rejected: unknown AMF id " + std::to_string(amfId), true);
        return;
    }
    if (!amf->ngapReady || amf->state != EAmfState::CONNECTED)
    {
        replyCli(address, "gNB Partial Reset rejected: AMF[" + std::to_string(amfId) + "] is not READY", true);
        return;
    }
    // Full and Partial share the single gNB-initiated quota per transport attempt: a recorded operation (pending or
    // terminal) on the current attempt rejects any second gNB-initiated Reset with no wire send and no cleanup.
    auto opIt = m_gnbReset.find(amfId);
    if (opIt != m_gnbReset.end() && opIt->second.generation == amf->generation)
    {
        replyCli(address, "gNB Partial Reset rejected: a gNB-initiated Reset (Full or Partial) is already recorded for "
                          "this attempt (one operation per transport attempt)",
                 true);
        return;
    }
    for (const auto &[token, pending] : m_pendingResets)
    {
        (void)token;
        if (pending.amfId == amfId && !pending.sent)
        {
            replyCli(address, "gNB Partial Reset rejected: an inbound NG Reset is in progress on AMF[" +
                                  std::to_string(amfId) + "]",
                     true);
            return;
        }
    }
    if (ranUeNgapId < 0 || ranUeNgapId > kRanUeNgapIdMax || amfUeNgapId < 0 || amfUeNgapId > kAmfUeNgapIdMax)
    {
        replyCli(address, "gNB Partial Reset rejected: invalid UE NGAP IDs (RAN must be in 0..4294967295 and AMF in "
                          "0..1099511627775)",
                 true);
        return;
    }

    // Exact current-attempt owner/context/epoch match by the dual UE NGAP ID pair. Never a wildcard, never another
    // AMF, never a half match: missing or ambiguous selection is rejected (no fallback to Full).
    NgapUeContext *selected = nullptr;
    int matches = 0;
    for (const auto &[id, ue] : m_ueCtx)
    {
        (void)id;
        if (ue != nullptr && ue->associatedAmfId == amfId && ue->ranUeNgapId == ranUeNgapId &&
            ue->amfUeNgapId == amfUeNgapId)
        {
            selected = ue;
            ++matches;
        }
    }
    if (matches == 0 || selected == nullptr)
    {
        replyCli(address, "gNB Partial Reset rejected: no UE on AMF[" + std::to_string(amfId) +
                              "] matches RAN-UE-NGAP-ID=" + std::to_string(ranUeNgapId) +
                              " AMF-UE-NGAP-ID=" + std::to_string(amfUeNgapId) + " (no fallback to Full)",
                 true);
        return;
    }
    if (matches > 1)
    {
        replyCli(address, "gNB Partial Reset rejected: ambiguous UE NGAP ID selection on AMF[" + std::to_string(amfId) +
                              "]",
                 true);
        return;
    }
    if (selected->radioEpoch == 0)
    {
        replyCli(address, "gNB Partial Reset rejected: selected UE has no current radio epoch", true);
        return;
    }
    if (m_resetCleanup.count(selected->ctxId) != 0 || m_resetWaiters.count(selected->ctxId) != 0)
    {
        replyCli(address, "gNB Partial Reset rejected: selected UE is already in an in-progress Reset cleanup", true);
        return;
    }

    GnbResetOp op;
    op.kind = GnbResetOp::Kind::Partial;
    // The ordered request list is frozen now: one item carrying both presence and value exactly as selected.
    op.request.push_back(ResetEcho{/*hasAmf=*/true, amfUeNgapId, /*hasRan=*/true, ranUeNgapId});
    op.targetEpochs.emplace(selected->ctxId, selected->radioEpoch);

    std::string error;
    if (!launchGnbReset(amfId, std::move(op), error))
    {
        replyCli(address, "gNB Partial Reset rejected: " + error, true);
        return;
    }
    replyCli(address,
             "gNB Partial Reset accepted: NG RESET (Cause + partOfNG-Interface, 1 target RAN-UE-NGAP-ID=" +
                 std::to_string(ranUeNgapId) + " AMF-UE-NGAP-ID=" + std::to_string(amfUeNgapId) + ") sent to AMF[" +
                 std::to_string(amfId) + "] generation " + std::to_string(amf->generation) +
                 "; query 'gnb-reset-status " + std::to_string(amfId) +
                 "' for completion (wire ACK + local NGAP/GTP/RRC retirement)",
             false);
}

void NgapTask::handleGnbResetStatusQuery(int amfId, const InetAddress &address)
{
    auto op = m_gnbReset.find(amfId);
    if (op == m_gnbReset.end())
    {
        replyCli(address, "no gNB-initiated Full/Partial Reset is recorded for AMF[" + std::to_string(amfId) + "]",
                 false);
        return;
    }
    const auto &state = op->second;
    std::string phase;
    switch (state.phase)
    {
    case GnbResetOp::Phase::WaitingAck:
        phase = "PENDING";
        break;
    case GnbResetOp::Phase::Completed:
        phase = "COMPLETED";
        break;
    case GnbResetOp::Phase::Unconfirmed:
        phase = "UNCONFIRMED";
        break;
    }
    const std::string kind = state.kind == GnbResetOp::Kind::Full ? "Full" : "Partial";
    replyCli(address,
             "gNB " + kind + " Reset AMF[" + std::to_string(amfId) + "] phase=" + phase + " generation=" +
                 std::to_string(state.generation) + " wire-acked=" + (state.wireAcked ? "yes" : "no") +
                 " local-settled=" + std::to_string(state.localSettled.size()) + "/" +
                 std::to_string(state.targetEpochs.size()),
             false);
}

bool NgapTask::launchGnbReset(int amfId, GnbResetOp op, std::string &error)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
    {
        error = "unknown AMF id " + std::to_string(amfId);
        return false;
    }
    op.generation = amf->generation;
    op.phase = GnbResetOp::Phase::WaitingAck;

    // Build a legal NG RESET before mutating any state: mandatory Cause + ResetType (nG-Interface/reset-all for Full,
    // or partOfNG-Interface with the frozen ordered request list for Partial), sent on non-UE signalling stream 0.
    auto *pdu = asn::ngap::NewMessagePdu<ASN_NGAP_NGReset>({});
    const bool causeOk = asn::ngap::AddProtocolIeIfUsable(
        *pdu, asn_DEF_ASN_NGAP_Cause, ASN_NGAP_ProtocolIE_ID_id_Cause, ASN_NGAP_Criticality_ignore, [](void *mem) {
            ngap_utils::ToCauseAsn_Ref(NgapCause::RadioNetwork_release_due_to_ngran_generated_reason,
                                       *reinterpret_cast<ASN_NGAP_Cause_t *>(mem));
        });
    bool typeOk = false;
    if (op.kind == GnbResetOp::Kind::Full)
    {
        typeOk = asn::ngap::AddProtocolIeIfUsable(
            *pdu, asn_DEF_ASN_NGAP_ResetType, ASN_NGAP_ProtocolIE_ID_id_ResetType, ASN_NGAP_Criticality_reject,
            [](void *mem) {
                auto *rt = reinterpret_cast<ASN_NGAP_ResetType_t *>(mem);
                rt->present = ASN_NGAP_ResetType_PR_nG_Interface;
                rt->choice.nG_Interface = ASN_NGAP_ResetAll_reset_all;
            });
    }
    else
    {
        // The standard general length-determinant branch must be active on both encode and decode for this one type.
        ngap_partial_reset_aper_length_fix();
        typeOk = asn::ngap::AddProtocolIeIfUsable(
            *pdu, asn_DEF_ASN_NGAP_ResetType, ASN_NGAP_ProtocolIE_ID_id_ResetType, ASN_NGAP_Criticality_reject,
            [&op](void *mem) {
                auto *rt = reinterpret_cast<ASN_NGAP_ResetType_t *>(mem);
                rt->present = ASN_NGAP_ResetType_PR_partOfNG_Interface;
                rt->choice.partOfNG_Interface = asn::New<ASN_NGAP_UE_associatedLogicalNG_connectionList_t>();
                auto *list = rt->choice.partOfNG_Interface;
                for (const auto &echo : op.request)
                {
                    auto *item = asn::New<ASN_NGAP_UE_associatedLogicalNG_connectionItem_t>();
                    if (echo.hasAmf)
                    {
                        item->aMF_UE_NGAP_ID = asn::New<ASN_NGAP_AMF_UE_NGAP_ID_t>();
                        asn::SetSigned64(echo.amf, *item->aMF_UE_NGAP_ID);
                    }
                    if (echo.hasRan)
                    {
                        item->rAN_UE_NGAP_ID = asn::New<ASN_NGAP_RAN_UE_NGAP_ID_t>();
                        *item->rAN_UE_NGAP_ID = static_cast<unsigned long>(echo.ran);
                    }
                    asn::SequenceAdd(*list, item);
                }
            });
    }
    if (!causeOk || !typeOk)
    {
        // Nothing is sent and no state (cleanup/quota) was consumed: this is a clear pre-send rejection.
        asn::Free(asn_DEF_ASN_NGAP_NGAP_PDU, pdu);
        error = "NG RESET could not be encoded; nothing sent";
        return false;
    }

    // Drop a stale operation left over from a retired attempt (a current-attempt operation was already rejected).
    auto existing = m_gnbReset.find(amfId);
    if (existing != m_gnbReset.end())
    {
        cancelAmfTimer(existing->second.timerId);
        m_gnbReset.erase(existing);
    }

    op.token = ++m_nextResetToken;
    m_gnbReset[amfId] = op;
    auto &stored = m_gnbReset[amfId];

    // Freeze and retire the frozen old context(s) under this operation's identity. Outbound ownership lives on the
    // operation record/ResetCleanup transaction, never in the inbound waiter list. No AMF-initiated responder ACK is
    // produced for a gNB-initiated request.
    for (const auto &[ueId, epoch] : stored.targetEpochs)
    {
        auto *ue = findUeContext(ueId);
        if (ue != nullptr && ue->radioEpoch == epoch)
            beginOutboundResetCleanup(ue, stored, amfId);
    }

    sendNgapNonUeAttempt(amfId, pdu, stored.generation);
    stored.timerId = armAmfTimer(AmfTimerArm::Kind::GnbResetDeadline, amfId, stored.generation,
                                 kGnbResetAckDeadlineMs);
    if (stored.kind == GnbResetOp::Kind::Full)
    {
        m_logger->info("gNB-initiated Full NG Reset[%llu] sent to AMF[%d] generation %d (%zu target(s))",
                       static_cast<unsigned long long>(stored.token), amfId, stored.generation,
                       stored.targetEpochs.size());
    }
    else
    {
        const auto &item = stored.request.front();
        m_logger->info("gNB-initiated Partial NG Reset[%llu] sent to AMF[%d] generation %d (1 target: RAN=%lld AMF=%lld)",
                       static_cast<unsigned long long>(stored.token), amfId, stored.generation,
                       static_cast<long long>(item.ran), static_cast<long long>(item.amf));
    }
    return true;
}

void NgapTask::receiveNgResetAcknowledge(int amfId, ASN_NGAP_NGResetAcknowledge *msg)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    auto op = m_gnbReset.find(amfId);
    if (op == m_gnbReset.end() || op->second.generation != amf->generation ||
        op->second.phase != GnbResetOp::Phase::WaitingAck)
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

    auto *listIe = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_UE_associatedLogicalNG_connectionList);

    if (op->second.kind == GnbResetOp::Kind::Full)
    {
        // TS 38.413 §8.7.4.2.2: a Full (nG-Interface/reset-all) ACK never carries the UE-associated logical NG-connection
        // list IE. ANY presence — including present-empty — is rejected; only the truly absent IE settles a Full op.
        if (listIe != nullptr)
        {
            m_logger->err("Rejecting Full NG Reset Acknowledge: UE-associated list IE present (%d item(s)); Full ACK "
                          "requires the list IE absent",
                          listIe->UE_associatedLogicalNG_connectionList.list.count);
            return;
        }
        m_logger->info("Full NG Reset Acknowledge carries no UE list IE (accepted)");
        op->second.wireAcked = true;
        maybeFinalizeGnbReset(amfId);
        return;
    }

    // Partial (partOfNG-Interface): the ACK must carry the ordered list IE echoing EVERY request item in the same
    // order (unknown connections included). Each item's UE NGAP ID presence and value must match the frozen request
    // contract for that index; empty items, extra/missing items and any value/presence drift reject the whole ACK.
    if (listIe == nullptr)
    {
        m_logger->err("Rejecting Partial NG Reset Acknowledge: missing ordered UE-associated list IE");
        return;
    }
    const int count = listIe->UE_associatedLogicalNG_connectionList.list.count;
    if (count <= 0 || count != static_cast<int>(op->second.request.size()))
    {
        m_logger->err("Rejecting Partial NG Reset Acknowledge: list has %d item(s), request contract has %zu",
                      count, op->second.request.size());
        return;
    }
    bool matched = true;
    int index = 0;
    asn::ForeachItem(listIe->UE_associatedLogicalNG_connectionList,
                     [&](ASN_NGAP_UE_associatedLogicalNG_connectionItem_t &item) {
                         if (!matched)
                         {
                             ++index;
                             return;
                         }
                         const auto &expected = op->second.request[static_cast<size_t>(index)];
                         const bool hasAmf = item.aMF_UE_NGAP_ID != nullptr;
                         const bool hasRan = item.rAN_UE_NGAP_ID != nullptr;
                         const int64_t amfValue = hasAmf ? asn::GetSigned64(*item.aMF_UE_NGAP_ID) : 0;
                         const int64_t ranValue = hasRan ? static_cast<int64_t>(*item.rAN_UE_NGAP_ID) : 0;
                         const bool amfOk = hasAmf == expected.hasAmf && (!expected.hasAmf || amfValue == expected.amf);
                         const bool ranOk = hasRan == expected.hasRan && (!expected.hasRan || ranValue == expected.ran);
                         if (!amfOk || !ranOk)
                         {
                             m_logger->err("Rejecting Partial NG Reset Acknowledge: item %d does not match the frozen "
                                           "request (expected RAN=%s AMF=%s; received RAN=%s AMF=%s)",
                                           index, expected.hasRan ? std::to_string(expected.ran).c_str() : "absent",
                                           expected.hasAmf ? std::to_string(expected.amf).c_str() : "absent",
                                           hasRan ? std::to_string(ranValue).c_str() : "absent",
                                           hasAmf ? std::to_string(amfValue).c_str() : "absent");
                             matched = false;
                         }
                         ++index;
                     });
    if (!matched)
        return;

    m_logger->info("Partial NG Reset Acknowledge accepted with the exact ordered %d-item echo", count);
    op->second.wireAcked = true;
    maybeFinalizeGnbReset(amfId);
}

void NgapTask::onGnbResetCleanupSettled(int ueId, int amfId, int generation, uint64_t token, uint64_t epoch)
{
    auto op = m_gnbReset.find(amfId);
    if (op == m_gnbReset.end())
    {
        m_logger->debug("gNB Reset cleanup of UE[%d] reached no recorded operation (AMF[%d])", ueId, amfId);
        return;
    }
    auto &state = op->second;
    if (state.token != token || state.generation != generation)
        return; // stale or foreign transaction: never settles this operation
    auto target = state.targetEpochs.find(ueId);
    if (target == state.targetEpochs.end() || target->second != epoch)
        return; // context/epoch ownership mismatch: old target must not settle a newer context
    if (state.phase == GnbResetOp::Phase::Unconfirmed)
    {
        m_logger->debug("gNB %s Reset[%llu] target UE[%d] retired after terminal UNCONFIRMED (no recovery claim)",
                        state.kind == GnbResetOp::Kind::Full ? "Full" : "Partial",
                        static_cast<unsigned long long>(state.token), ueId);
        return;
    }
    if (state.localSettled.insert(ueId).second)
        m_logger->debug("gNB %s Reset[%llu] target UE[%d] NGAP/GTP/RRC retired",
                        state.kind == GnbResetOp::Kind::Full ? "Full" : "Partial",
                        static_cast<unsigned long long>(state.token), ueId);
    maybeFinalizeGnbReset(amfId);
}

void NgapTask::maybeFinalizeGnbReset(int amfId)
{
    auto op = m_gnbReset.find(amfId);
    if (op == m_gnbReset.end() || op->second.phase != GnbResetOp::Phase::WaitingAck)
        return;
    if (op->second.wireAcked && op->second.localSettled.size() >= op->second.targetEpochs.size())
    {
        op->second.phase = GnbResetOp::Phase::Completed;
        cancelAmfTimer(op->second.timerId);
        if (op->second.kind == GnbResetOp::Kind::Full)
        {
            m_logger->info("gNB-initiated Full NG Reset[%llu] COMPLETE for AMF[%d]: peer ACK received and all %zu old "
                           "target(s) NGAP/GTP/RRC retired; recovery ready",
                           static_cast<unsigned long long>(op->second.token), amfId,
                           op->second.targetEpochs.size());
        }
        else
        {
            const int ueId = op->second.targetEpochs.begin()->first;
            m_logger->info("gNB-initiated Partial NG Reset[%llu] COMPLETE for AMF[%d]: peer Partial ACK received and "
                           "selected target UE[%d] NGAP/GTP/RRC retired; recovery ready",
                           static_cast<unsigned long long>(op->second.token), amfId, ueId);
        }
    }
}

void NgapTask::onGnbResetTimeout(int amfId)
{
    auto op = m_gnbReset.find(amfId);
    if (op == m_gnbReset.end())
        return;
    auto amf = m_amfCtx.find(amfId);
    if (amf == m_amfCtx.end() || amf->second == nullptr || op->second.generation != amf->second->generation)
        return;
    if (op->second.phase != GnbResetOp::Phase::WaitingAck)
        return;
    // Bounded deadline elapsed with no legal ACK: terminal UNCONFIRMED. No auto-resend and no fake recovery; the old
    // resources keep retiring on their own real acks, but the guard persists. Full keeps admission frozen; Partial
    // never claims the selected target recovered and never freezes unrelated admission.
    op->second.phase = GnbResetOp::Phase::Unconfirmed;
    op->second.timerId = 0;
    const bool full = op->second.kind == GnbResetOp::Kind::Full;
    m_logger->warn("gNB-initiated %s NG Reset[%llu] deadline elapsed for AMF[%d]: UNCONFIRMED (%s)",
                   full ? "Full" : "Partial", static_cast<unsigned long long>(op->second.token), amfId,
                   full ? "admission frozen until a new attempt" : "selected target not declared recovered");
}

void NgapTask::clearGnbResetForAmf(int amfId)
{
    auto op = m_gnbReset.find(amfId);
    if (op == m_gnbReset.end())
        return;
    cancelAmfTimer(op->second.timerId);
    m_gnbReset.erase(op);
}

} // namespace nr::gnb
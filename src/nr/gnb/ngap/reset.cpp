#include "task.hpp"

#include <algorithm>
#include <iterator>
#include <utility>

#include <nr/gnb/gtp/task.hpp>
#include <nr/gnb/rrc/task.hpp>
#include <nr/gnb/sctp/task.hpp>

#include <asn/ngap/ASN_NGAP_AMF-UE-NGAP-ID.h>
#include <asn/ngap/ASN_NGAP_NGReset.h>
#include <asn/ngap/ASN_NGAP_NGResetAcknowledge.h>
#include <asn/ngap/ASN_NGAP_ProtocolIE-Field.h>
#include <asn/ngap/ASN_NGAP_RAN-UE-NGAP-ID.h>
#include <asn/ngap/ASN_NGAP_ResetType.h>
#include <asn/ngap/ASN_NGAP_UE-associatedLogicalNG-connectionItem.h>
#include <asn/ngap/ASN_NGAP_UE-associatedLogicalNG-connectionList.h>
#include <lib/asn/ngap.hpp>
#include <lib/asn/utils.hpp>

namespace nr::gnb
{

// ITU-T X.691 §11.9.3: a SEQUENCE OF whose size upper bound is NOT < 64K (here 65536) has its length encoded as the
// general length determinant, not as a 16-bit constrained value. asn1c 0.9.29 maps range=65536 to NSNNWN (2-octet) on
// decode while its encoder uses the general determinant when effective_bits<0, so the two directions disagree (encode is
// standard, decode is not). Drop the faulty PER size-constraint mapping for this ONE type so both encode and decode use
// the standard general length determinant; verified against the independent Pycrate APER implementation. The 1..65536
// semantic bound is enforced by the partial-reset handler (non-empty request list / per-item validation).
extern "C" void ngap_partial_reset_aper_length_fix(void)
{
    static bool done = false;
    if (done)
        return;
    done = true;
    asn_DEF_ASN_NGAP_UE_associatedLogicalNG_connectionList.encoding_constraints.per_constraints = nullptr;
}

void NgapTask::receiveNgReset(int amfId, ASN_NGAP_NGReset *msg)
{
    ngap_partial_reset_aper_length_fix();
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    // An NG Reset retires UE-associated logical NG connections on the current, ready NG association; it never tears
    // down the SCTP association or redoes NG Setup. If this AMF is not ready, ignore it and touch no UE.
    if (!amf->ngapReady || amf->state != EAmfState::CONNECTED)
    {
        m_logger->warn("NG Reset received on non-ready AMF[%d]; ignoring", amfId);
        return;
    }

    auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_ResetType);
    if (ie == nullptr)
    {
        m_logger->err("NG Reset without ResetType ignored");
        sendErrorIndication(amfId, NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message);
        return;
    }

    // Only AMF-initiated partial reset (partOfNG-Interface) is handled here. A full (nG-Interface) reset is not
    // silently downgraded to a partial one.
    if (ie->ResetType.present != ASN_NGAP_ResetType_PR_partOfNG_Interface ||
        ie->ResetType.choice.partOfNG_Interface == nullptr)
    {
        m_logger->err("NG Reset with unsupported ResetType (%d); not treated as partial",
                      static_cast<int>(ie->ResetType.present));
        return;
    }

    // The §11.9.3 length-determinant codec path does not carry the SIZE(1..65536) bound (see
    // ngap_partial_reset_aper_length_fix), so enforce the protocol list-size bound here, fail-closed: an empty or
    // over-bound request retires nothing and acknowledges nothing.
    const int requestedCount = ie->ResetType.choice.partOfNG_Interface->list.count;
    if (requestedCount < 1 || requestedCount > 65536)
    {
        m_logger->err("NG Reset partOfNG-Interface list size %d outside 1..65536; ignoring", requestedCount);
        return;
    }

    PendingReset pending;
    pending.token = ++m_nextResetToken;
    pending.amfId = amfId;
    pending.generation = amf->generation; // bind this request to the current ready attempt

    auto &list = *ie->ResetType.choice.partOfNG_Interface;
    asn::ForeachItem(list, [&](ASN_NGAP_UE_associatedLogicalNG_connectionItem_t &item) {
        ResetEcho echo;
        if (item.aMF_UE_NGAP_ID != nullptr)
        {
            echo.hasAmf = true;
            echo.amf = asn::GetSigned64(*item.aMF_UE_NGAP_ID);
        }
        if (item.rAN_UE_NGAP_ID != nullptr)
        {
            echo.hasRan = true;
            echo.ran = static_cast<int64_t>(*item.rAN_UE_NGAP_ID);
        }
        if (!echo.hasAmf && !echo.hasRan)
            return; // an item carrying no identifier names no UE: ignore it (no cleanup, no ACK echo)

        // Keep the on-wire echo (presence + value, in order) even when the item is unknown.
        pending.ack.push_back(echo);

        NgapIdPair pair;
        if (echo.hasAmf)
            pair.amfUeNgapId = echo.amf;
        if (echo.hasRan)
            pair.ranUeNgapId = echo.ran;

        // Read-only, association-scoped exact match. Unlike findUeByNgapIdPair this never binds an AMF UE ID and never
        // emits a per-UE Error Indication; only a fully consistent live UE is selected.
        auto resolution = resolveUe(amfId, pair, m_ueCtx);
        if (resolution.status != UeLookupStatus::Found || resolution.ue == nullptr)
            return; // unknown / wrong association / unbound / mismatched: leave every UE untouched

        NgapUeContext *ue = resolution.ue;
        // Even if the list names the same UE more than once, clean it up exactly once.
        if (!pending.pendingTargets.insert(ue->ctxId).second)
            return;

        m_resetWaiters[ue->ctxId].push_back(pending.token);

        auto releaseIt = m_pendingRelease.find(ue->ctxId);
        auto resetIt = m_resetCleanup.find(ue->ctxId);
        if (releaseIt != m_pendingRelease.end())
        {
            // A normal UE Context Release is already tearing this UE down. Do not start a second cleanup; suppress the
            // Release Complete that release would otherwise emit because this connection is being reset.
            releaseIt->second.resetSuppressed = true;
            m_logger->debug("Partial Reset[%llu] adopts in-progress release of UE[%d]",
                            static_cast<unsigned long long>(pending.token), ue->ctxId);
        }
        else if (resetIt != m_resetCleanup.end())
        {
            m_logger->debug("Partial Reset[%llu] waits for in-progress reset cleanup of UE[%d]",
                            static_cast<unsigned long long>(pending.token), ue->ctxId);
        }
        else
        {
            // Start this UE's reset-owned cleanup: freeze the old context so an in-flight PDU-session data transaction,
            // an in-flight Initial Context Setup and a UE-AMBR rate update can no longer commit or reinstall old state;
            // then ask the real RRC and GTP tasks to retire radio and NG/user-plane resources under a reset txn id.
            m_pendingData.erase(ue->ctxId);
            m_pendingContext.erase(ue->ctxId);
            m_pendingUeRate.erase(ue->ctxId);

            ResetCleanup cleanup;
            cleanup.txn = ++m_nextResetTransaction;
            cleanup.epoch = ue->radioEpoch;
            m_resetCleanup[ue->ctxId] = cleanup;

            auto release = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::AN_RELEASE);
            release->ueId = ue->ctxId;
            release->radioEpoch = cleanup.epoch;
            release->transaction = cleanup.txn;
            m_base->rrcTask->push(std::move(release));

            auto cleanupMsg = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_CONTEXT_RELEASE);
            cleanupMsg->ueId = ue->ctxId;
            cleanupMsg->epoch = cleanup.epoch;
            cleanupMsg->transaction = cleanup.txn;
            m_base->gtpTask->push(std::move(cleanupMsg));
        }
    });

    const uint64_t token = pending.token;
    const bool nothingToRetire = pending.pendingTargets.empty();
    m_pendingResets.emplace(token, std::move(pending));
    if (nothingToRetire)
        sendResetAck(token); // no matched live UE: still echo the unknown-with-ID items
}

void NgapTask::resetTargetNgDone(int ueId)
{
    auto waiters = m_resetWaiters.find(ueId);
    if (waiters == m_resetWaiters.end())
        return;

    const std::vector<uint64_t> tokens = waiters->second;
    m_resetWaiters.erase(waiters);
    for (const uint64_t token : tokens)
    {
        auto it = m_pendingResets.find(token);
        if (it == m_pendingResets.end())
            continue;
        it->second.pendingTargets.erase(ueId);
        if (it->second.pendingTargets.empty())
            sendResetAck(token);
    }
}

void NgapTask::sendResetAck(uint64_t token)
{
    ngap_partial_reset_aper_length_fix();
    auto it = m_pendingResets.find(token);
    if (it == m_pendingResets.end() || it->second.sent)
        return;

    // Bind the ACK to the attempt that received the request. If the association has retired/regenerated since, drop it:
    // an old Reset must never ACK on a newer attempt, and the SEND_MESSAGE keeps the original generation for the guard.
    auto *amf = findAmfContext(it->second.amfId);
    if (amf == nullptr || amf->generation != it->second.generation || amf->state != EAmfState::CONNECTED ||
        !amf->ngapReady)
    {
        m_logger->warn("Dropping NG Reset Acknowledge: original attempt retired (AMF[%d])", it->second.amfId);
        m_pendingResets.erase(it);
        return;
    }

    // Copy what we need before sending/erasing the pending request.
    const int amfId = it->second.amfId;
    const int generation = it->second.generation;
    const std::vector<ResetEcho> ack = it->second.ack;

    std::vector<ASN_NGAP_NGResetAcknowledgeIEs *> ies;
    if (!ack.empty())
    {
        auto *ie = asn::New<ASN_NGAP_NGResetAcknowledgeIEs>();
        ie->id = ASN_NGAP_ProtocolIE_ID_id_UE_associatedLogicalNG_connectionList;
        ie->criticality = ASN_NGAP_Criticality_ignore;
        ie->value.present = ASN_NGAP_NGResetAcknowledgeIEs__value_PR_UE_associatedLogicalNG_connectionList;
        for (const auto &echo : ack)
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
            asn::SequenceAdd(ie->value.choice.UE_associatedLogicalNG_connectionList, item);
        }
        ies.push_back(ie);
    }

    // The UE-associated logical NG connection list IE is optional; with nothing to echo the ACK carries no IEs.
    auto *pdu = asn::ngap::NewMessagePdu<ASN_NGAP_NGResetAcknowledge>(ies);
    sendNgapNonUeAttempt(amfId, pdu, generation);

    it->second.sent = true;
    m_pendingResets.erase(it);
    m_logger->info("NG Reset Acknowledge sent for AMF[%d] (token %llu)", amfId,
                   static_cast<unsigned long long>(token));
}

void NgapTask::clearResetStateForAmf(int amfId)
{
    // Remove every pending request that belonged to the retired association, and unhook its tokens from the per-UE
    // waiter lists so a late target completion can never aggregate into an ACK for a newer attempt.
    std::vector<uint64_t> dropped;
    for (const auto &[token, pending] : m_pendingResets)
        if (pending.amfId == amfId)
            dropped.push_back(token);

    for (const uint64_t token : dropped)
    {
        for (auto &[ueId, tokens] : m_resetWaiters)
            tokens.erase(std::remove(tokens.begin(), tokens.end(), token), tokens.end());
        m_pendingResets.erase(token);
    }
    for (auto it = m_resetWaiters.begin(); it != m_resetWaiters.end();)
        it = it->second.empty() ? m_resetWaiters.erase(it) : std::next(it);
}

} // namespace nr::gnb

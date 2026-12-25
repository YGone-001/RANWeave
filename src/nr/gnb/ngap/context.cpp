#include "encode.hpp"
#include "task.hpp"

#include <algorithm>
#include <nr/common/security/secret_octets.hpp>
#include <asn/ngap/ASN_NGAP_InitialContextSetupFailure.h>
#include "utils.hpp"

#include <nr/gnb/gtp/task.hpp>
#include <nr/gnb/rrc/task.hpp>

#include <asn/ngap/ASN_NGAP_AMF-UE-NGAP-ID.h>
#include <asn/ngap/ASN_NGAP_AssociatedQosFlowItem.h>
#include <asn/ngap/ASN_NGAP_AssociatedQosFlowList.h>
#include <asn/ngap/ASN_NGAP_GTPTunnel.h>
#include <asn/ngap/ASN_NGAP_InitialContextSetupRequest.h>
#include <asn/ngap/ASN_NGAP_InitialContextSetupResponse.h>
#include <asn/ngap/ASN_NGAP_NGAP-PDU.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceFailedToSetupItemCxtRes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceFailedToSetupItemSURes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceItemCxtRelReq.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceReleaseCommand.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceReleaseResponse.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceReleaseResponseTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceReleasedItemRelRes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupItemCxtReq.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupItemCxtRes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupItemSUReq.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupItemSURes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupListCxtReq.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupRequest.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupRequestTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupResponse.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupResponseTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupUnsuccessfulTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceToReleaseItemRelCmd.h>
#include <asn/ngap/ASN_NGAP_ProtocolIE-Field.h>
#include <asn/ngap/ASN_NGAP_QosFlowPerTNLInformationItem.h>
#include <asn/ngap/ASN_NGAP_QosFlowPerTNLInformationList.h>
#include <asn/ngap/ASN_NGAP_QosFlowSetupRequestItem.h>
#include <asn/ngap/ASN_NGAP_QosFlowSetupRequestList.h>
#include <asn/ngap/ASN_NGAP_SuccessfulOutcome.h>
#include <asn/ngap/ASN_NGAP_UE-NGAP-ID-pair.h>
#include <asn/ngap/ASN_NGAP_UE-NGAP-IDs.h>
#include <asn/ngap/ASN_NGAP_UEAggregateMaximumBitRate.h>
#include <asn/ngap/ASN_NGAP_UEContextModificationRequest.h>
#include <asn/ngap/ASN_NGAP_UEContextModificationFailure.h>
#include <asn/ngap/ASN_NGAP_UEContextModificationResponse.h>
#include <asn/ngap/ASN_NGAP_UEContextReleaseCommand.h>
#include <asn/ngap/ASN_NGAP_UEContextReleaseComplete.h>
#include <asn/ngap/ASN_NGAP_UEContextReleaseRequest.h>

#ifdef RANWEAVE_NGAP_RELEASE_WITNESS
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <unistd.h>

namespace
{
// Test-only, read-only witness sink. Compiled only into an isolated witness build (RANWEAVE_NGAP_RELEASE_WITNESS) and
// inert unless RANWEAVE_NGAP_WITNESS_FILE is set. It appends one JSON line per witnessed event at the production NGAP
// task's single-threaded dispatch point and never mutates a protocol decision, payload, timer or routing choice.
void EmitReleaseWitness(const std::string &json)
{
    const char *path = std::getenv("RANWEAVE_NGAP_WITNESS_FILE");
    if (path == nullptr || *path == '\0')
        return;
    const int fd = ::open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0)
        return;
    const std::string line = json + "\n";
    ssize_t ignored = ::write(fd, line.data(), line.size());
    (void)ignored;
    ::close(fd);
}

std::string WitnessRunId()
{
    const char *r = std::getenv("RANWEAVE_NR_RUN_ID");
    return r != nullptr ? std::string(r) : std::string();
}
} // namespace
#endif

namespace nr::gnb
{

void NgapTask::receiveInitialContextSetup(int amfId, ASN_NGAP_InitialContextSetupRequest *msg)
{
    m_logger->debug("Initial Context Setup Request received");

    auto *ue = findUeByNgapIdPair(amfId, ngap_utils::FindNgapIdPair(msg));
    if (ue == nullptr)
        return;

    if (!m_base->config->rlsBearerAware)
    {
        completeInitialContext(ue, msg);
        return;
    }

    auto *securityIe = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_SecurityKey);
    security::RootKey key{};
    const bool validSize = securityIe && securityIe->SecurityKey.buf &&
                           !securityIe->SecurityKey.bits_unused && securityIe->SecurityKey.size == key.size();
    bearer::AsKey owned;
    if (validSize)
    {
        std::copy_n(securityIe->SecurityKey.buf, key.size(), key.begin());
        owned = bearer::AsKey(key);
        security::Wipe(key.data(), key.size());
    }
    if (securityIe && securityIe->SecurityKey.buf)
        security::Wipe(securityIe->SecurityKey.buf, securityIe->SecurityKey.size);

    if (m_pendingContext.count(ue->ctxId) || ue->asSecured)
    {
        m_logger->warn("Duplicate Initial Context Setup UE[%d]", ue->ctxId);
        return;
    }
    auto *capability = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_UESecurityCapabilities);
    const auto supportsAes = [](const BIT_STRING_t &bits) {
        return bits.buf && bits.size == 2 && bits.bits_unused == 0 && (bits.buf[0] & 0x40);
    };
    if (!capability || !supportsAes(capability->UESecurityCapabilities.nRencryptionAlgorithms) ||
        !supportsAes(capability->UESecurityCapabilities.nRintegrityProtectionAlgorithms))
    {
        failInitialSecurity(ue, true);
        return;
    }
    if (!ue->radioEpoch || !validSize)
    {
        failInitialSecurity(ue, false);
        return;
    }

    auto saved = asn::WrapUnique(asn::New<ASN_NGAP_InitialContextSetupRequest>(),
                                 asn_DEF_ASN_NGAP_InitialContextSetupRequest);
    if (!asn::DeepCopy(asn_DEF_ASN_NGAP_InitialContextSetupRequest, *msg, saved.get()))
    {
        failInitialSecurity(ue, false);
        return;
    }
    const auto token = ++m_nextSecurityTransaction;
    m_pendingContext.emplace(ue->ctxId, PendingContext{token, std::move(saved), {}});
    auto activate = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::ACTIVATE_SECURITY);
    activate->ueId = ue->ctxId;
    activate->radioEpoch = ue->radioEpoch;
    activate->transaction = token;
    activate->initialAsKey = std::move(owned);
    m_base->rrcTask->push(std::move(activate));
}

void NgapTask::securityResult(const NmGnbRrcToNgap &result)
{
    auto *ue = findUeContext(result.ueId);
    const auto it = m_pendingContext.find(result.ueId);
    if (!ue || ue->radioEpoch != result.radioEpoch || it == m_pendingContext.end() ||
        it->second.token != result.transaction)
        return;

    auto pending = std::move(it->second);
    m_pendingContext.erase(it);
    if (!result.securityAccepted)
        failInitialSecurity(ue, false);
    else
    {
        ue->asSecured = true;
        m_logger->info("NR Initial Context Setup continues after AS security UE[%d]", ue->ctxId);
        completeInitialContext(ue, pending.request.get());
        for (auto &nas : pending.downlink)
            deliverDownlinkNas(ue->ctxId, std::move(nas));
    }
}

void NgapTask::failInitialSecurity(NgapUeContext *ue, bool incompatibleAlgorithms)
{
    const int id = ue->ctxId;
    m_logger->warn("NR Initial Context Setup security rejected UE[%d] incompatible algorithms=%d", id,
                   incompatibleAlgorithms);
    auto *cause = asn::New<ASN_NGAP_InitialContextSetupFailureIEs>();
    cause->id = ASN_NGAP_ProtocolIE_ID_id_Cause;
    cause->criticality = ASN_NGAP_Criticality_ignore;
    cause->value.present = ASN_NGAP_InitialContextSetupFailureIEs__value_PR_Cause;
    cause->value.choice.Cause.present = ASN_NGAP_Cause_PR_radioNetwork;
    cause->value.choice.Cause.choice.radioNetwork =
        incompatibleAlgorithms ? ASN_NGAP_CauseRadioNetwork_encryption_and_or_integrity_protection_algorithms_not_supported
                               : ASN_NGAP_CauseRadioNetwork_failure_in_radio_interface_procedure;
    sendNgapUeAssociated(id, asn::ngap::NewMessagePdu<ASN_NGAP_InitialContextSetupFailure>({cause}));

    auto release = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::AN_RELEASE);
    release->ueId = id;
    release->radioEpoch = ue->radioEpoch;
    m_base->rrcTask->push(std::move(release));
    deleteUeContext(id);
}

void NgapTask::completeInitialContext(NgapUeContext *ue, ASN_NGAP_InitialContextSetupRequest *msg)
{
    auto *reqIe = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_UEAggregateMaximumBitRate);
    if (reqIe)
    {
        const auto &rate = reqIe->UEAggregateMaximumBitRate;
        const auto ambr = ngap_utils::ReadAmbr(rate.uEAggregateMaximumBitRateUL, rate.uEAggregateMaximumBitRateDL);
        if (rate.iE_Extensions || !ambr)
        {
            sendErrorIndication(ue->associatedAmfId, NgapCause::Protocol_semantic_error, ue->ctxId);
            return;
        }
        ue->ueAmbr = ambr;
    }

    auto w = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_CONTEXT_UPDATE);
    w->update = std::make_unique<GtpUeContextUpdate>(true, ue->ctxId, ue->ueAmbr, ue->radioEpoch);
    m_base->gtpTask->push(std::move(w));

    std::vector<ASN_NGAP_PDUSessionResourceSetupItemCxtRes *> successList;
    std::vector<ASN_NGAP_PDUSessionResourceFailedToSetupItemCxtRes *> failedList;

    reqIe = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListCxtReq);
    if (reqIe)
    {
        auto &list = reqIe->PDUSessionResourceSetupListCxtReq.list;
        for (int i = 0; i < list.count; i++)
        {
            auto &item = list.array[i];
            auto *transfer = ngap_encode::Decode<ASN_NGAP_PDUSessionResourceSetupRequestTransfer>(
                asn_DEF_ASN_NGAP_PDUSessionResourceSetupRequestTransfer, item->pDUSessionResourceSetupRequestTransfer);
            if (transfer == nullptr)
            {
                m_logger->err(
                    "Unable to decode a PDU session resource setup request transfer. Ignoring the relevant item");
                asn::Free(asn_DEF_ASN_NGAP_PDUSessionResourceSetupRequestTransfer, transfer);
                continue;
            }

            auto resource = std::make_unique<PduSessionResource>(ue->ctxId, static_cast<int>(item->pDUSessionID));

            bool invalidAmbr = false;
            const auto *ie = asn::ngap::GetProtocolIe(transfer, ASN_NGAP_ProtocolIE_ID_id_PDUSessionAggregateMaximumBitRate);
            if (ie)
            {
                const auto &rate = ie->PDUSessionAggregateMaximumBitRate;
                resource->sessionAmbr = ngap_utils::ReadAmbr(rate.pDUSessionAggregateMaximumBitRateUL,
                                                              rate.pDUSessionAggregateMaximumBitRateDL);
                invalidAmbr = rate.iE_Extensions || !resource->sessionAmbr;
            }

            ie = asn::ngap::GetProtocolIe(transfer, ASN_NGAP_ProtocolIE_ID_id_DataForwardingNotPossible);
            if (ie)
                resource->dataForwardingNotPossible = true;

            ie = asn::ngap::GetProtocolIe(transfer, ASN_NGAP_ProtocolIE_ID_id_PDUSessionType);
            if (ie)
                resource->sessionType = ngap_utils::PduSessionTypeFromAsn(ie->PDUSessionType);

            ie = asn::ngap::GetProtocolIe(transfer, ASN_NGAP_ProtocolIE_ID_id_UL_NGU_UP_TNLInformation);
            if (ie)
            {
                resource->upTunnel.teid =
                    (uint32_t)asn::GetOctet4(ie->UPTransportLayerInformation.choice.gTPTunnel->gTP_TEID);

                resource->upTunnel.address =
                    asn::GetOctetString(ie->UPTransportLayerInformation.choice.gTPTunnel->transportLayerAddress);
            }

            ie = asn::ngap::GetProtocolIe(transfer, ASN_NGAP_ProtocolIE_ID_id_QosFlowSetupRequestList);
            if (ie)
            {
                auto *ptr = asn::New<ASN_NGAP_QosFlowSetupRequestList>();
                asn::DeepCopy(asn_DEF_ASN_NGAP_QosFlowSetupRequestList, ie->QosFlowSetupRequestList, ptr);

                resource->qosFlows = asn::WrapUnique(ptr, asn_DEF_ASN_NGAP_QosFlowSetupRequestList);
            }

            auto error = invalidAmbr ? std::optional{NgapCause::Protocol_semantic_error} :
                                       preparePduSessionResource(ue, resource.get());
            if (error.has_value())
            {
                auto *tr = asn::New<ASN_NGAP_PDUSessionResourceSetupUnsuccessfulTransfer>();
                ngap_utils::ToCauseAsn_Ref(error.value(), tr->cause);

                OctetString encodedTr =
                    ngap_encode::EncodeS(asn_DEF_ASN_NGAP_PDUSessionResourceSetupUnsuccessfulTransfer, tr);

                if (encodedTr.length() == 0)
                    throw std::runtime_error("PDUSessionResourceSetupUnsuccessfulTransfer encoding failed");

                asn::Free(asn_DEF_ASN_NGAP_PDUSessionResourceSetupUnsuccessfulTransfer, tr);

                auto *res = asn::New<ASN_NGAP_PDUSessionResourceFailedToSetupItemCxtRes>();
                res->pDUSessionID = resource->psi;
                asn::SetOctetString(res->pDUSessionResourceSetupUnsuccessfulTransfer, encodedTr);

                failedList.push_back(res);
            }
            else
            {
                auto *tr = asn::New<ASN_NGAP_PDUSessionResourceSetupResponseTransfer>();

                auto &qosList = resource->qosFlows->list;
                for (int iQos = 0; iQos < qosList.count; iQos++)
                {
                    auto *associatedQosFlowItem = asn::New<ASN_NGAP_AssociatedQosFlowItem>();
                    associatedQosFlowItem->qosFlowIdentifier = qosList.array[iQos]->qosFlowIdentifier;
                    asn::SequenceAdd(tr->dLQosFlowPerTNLInformation.associatedQosFlowList, associatedQosFlowItem);
                }

                auto &upInfo = tr->dLQosFlowPerTNLInformation.uPTransportLayerInformation;
                upInfo.present = ASN_NGAP_UPTransportLayerInformation_PR_gTPTunnel;
                upInfo.choice.gTPTunnel = asn::New<ASN_NGAP_GTPTunnel>();
                asn::SetBitString(upInfo.choice.gTPTunnel->transportLayerAddress, resource->downTunnel.address);
                asn::SetOctetString4(upInfo.choice.gTPTunnel->gTP_TEID, (octet4)resource->downTunnel.teid);

                OctetString encodedTr =
                    ngap_encode::EncodeS(asn_DEF_ASN_NGAP_PDUSessionResourceSetupResponseTransfer, tr);

                if (encodedTr.length() == 0)
                    throw std::runtime_error("PDUSessionResourceSetupResponseTransfer encoding failed");

                asn::Free(asn_DEF_ASN_NGAP_PDUSessionResourceSetupResponseTransfer, tr);

                auto *res = asn::New<ASN_NGAP_PDUSessionResourceSetupItemCxtRes>();
                res->pDUSessionID = resource->psi;
                asn::SetOctetString(res->pDUSessionResourceSetupResponseTransfer, encodedTr);

                successList.push_back(res);
                commitPduSessionResource(ue, std::move(resource));
            }

            asn::Free(asn_DEF_ASN_NGAP_PDUSessionResourceSetupRequestTransfer, transfer);
        }
    }

    reqIe = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_NAS_PDU);
    if (reqIe)
        deliverDownlinkNas(ue->ctxId, asn::GetOctetString(reqIe->NAS_PDU));

    std::vector<ASN_NGAP_InitialContextSetupResponseIEs *> responseIes;

    if (!successList.empty())
    {
        auto *ie = asn::New<ASN_NGAP_InitialContextSetupResponseIEs>();
        ie->id = ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListCxtRes;
        ie->criticality = ASN_NGAP_Criticality_ignore;
        ie->value.present = ASN_NGAP_InitialContextSetupResponseIEs__value_PR_PDUSessionResourceSetupListCxtRes;

        for (auto &item : successList)
            asn::SequenceAdd(ie->value.choice.PDUSessionResourceSetupListCxtRes, item);

        responseIes.push_back(ie);
    }

    if (!failedList.empty())
    {
        auto *ie = asn::New<ASN_NGAP_InitialContextSetupResponseIEs>();
        ie->id = ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceFailedToSetupListCxtRes;
        ie->criticality = ASN_NGAP_Criticality_ignore;
        ie->value.present = ASN_NGAP_InitialContextSetupResponseIEs__value_PR_PDUSessionResourceFailedToSetupListCxtRes;

        for (auto &item : failedList)
            asn::SequenceAdd(ie->value.choice.PDUSessionResourceFailedToSetupListCxtRes, item);

        responseIes.push_back(ie);
    }

    auto *response = asn::ngap::NewMessagePdu<ASN_NGAP_InitialContextSetupResponse>(responseIes);
    sendNgapUeAssociated(ue->ctxId, response);
}

void NgapTask::receiveContextRelease(int amfId, ASN_NGAP_UEContextReleaseCommand *msg)
{
    m_logger->debug("UE Context Release Command received");

    auto *ue = findUeByNgapIdPair(amfId, ngap_utils::FindNgapIdPairFromUeNgapIds(msg));
    if (ue == nullptr)
        return;

    if (m_pendingRelease.count(ue->ctxId))
    {
        // A release is already in progress; do not start a second cleanup or emit a second Release Complete.
        m_logger->debug("Duplicate UE Context Release Command ignored UE[%d]", ue->ctxId);
        return;
    }

    if (m_resetCleanup.count(ue->ctxId) != 0 || m_resetWaiters.count(ue->ctxId) != 0)
    {
        // A Full/Partial NG Reset already owns this UE's teardown: do not start a second cleanup or emit a Release Complete.
        m_logger->debug("UE Context Release Command ignored: UE[%d] owned by an in-progress Reset", ue->ctxId);
        return;
    }

    beginContextRelease(ue);
}

void NgapTask::beginContextRelease(NgapUeContext *ue)
{
    PendingRelease pending;
    pending.token = ++m_nextReleaseTransaction;
    pending.epoch = ue->radioEpoch;
    pending.amfId = ue->associatedAmfId;
    m_pendingRelease.emplace(ue->ctxId, pending);

#if defined(RANWEAVE_D06_SEAM) && defined(RANWEAVE_NGAP_RELEASE_WITNESS)
    long long d06CancelledToken = -1;
    long long d06CancelledEpoch = -1;
#endif
#ifdef RANWEAVE_NGAP_RELEASE_WITNESS
    {
        // Read the still-live pending data transaction BEFORE it is cancelled: this is the acceptance-point truth.
        const auto pit = m_pendingData.find(ue->ctxId);
        std::ostringstream j;
        j << "{\"schema\":\"ngap-release-witness/4\",\"run_id\":\"" << WitnessRunId() << "\",\"event\":\"release_accept\""
          << ",\"assoc\":" << ue->associatedAmfId << ",\"ran_id\":" << ue->ranUeNgapId
          << ",\"amf_id\":" << ue->amfUeNgapId << ",\"ctx_id\":" << ue->ctxId
          << ",\"radio_epoch\":" << ue->radioEpoch << ",\"release_token\":" << pending.token;
        if (pit != m_pendingData.end())
        {
            const auto &pd = pit->second;
#if defined(RANWEAVE_D06_SEAM) && defined(RANWEAVE_NGAP_RELEASE_WITNESS)
            d06CancelledToken = static_cast<long long>(pd.token);
            d06CancelledEpoch = static_cast<long long>(pd.epoch);
#endif
            j << ",\"pending\":{\"exists\":true,\"data_token\":" << pd.token
              << ",\"data_epoch\":" << pd.epoch
              << ",\"awaiting_gtp\":" << (pd.awaitingGtp ? "true" : "false") << ",\"psi\":[";
            bool first = true;
            for (const auto &s : pd.additions)
            {
                j << (first ? "" : ",") << s.psi;
                first = false;
            }
            j << "]}";
        }
        else
            j << ",\"pending\":{\"exists\":false}";
        j << "}";
        EmitReleaseWitness(j.str());
    }
#endif

    // A UE Context Release cancels any in-flight PDU session setup/modify data transaction for this UE. The RRC task
    // reports the cancelled reconfiguration back through completeData; without erasing the pending entry that late
    // DRB_RESULT would re-enter completeData and emit a stray Setup Response (and could re-commit a queued GTP batch)
    // after release has already started. Removing it here makes the late callback a no-op.
    m_pendingData.erase(ue->ctxId);

#if defined(RANWEAVE_D06_SEAM) && defined(RANWEAVE_NGAP_RELEASE_WITNESS)
    {
        // Acceptance receipt, emitted AFTER cancellation (m_pendingData.erase above) has taken effect. It carries the
        // release token/epoch and the data token/epoch this release cancelled, so the peer only learns them once
        // the gNB has really accepted the release, and an offline reader can bind acceptance<->cancelled transaction.
        std::ostringstream j;
        j << "{\"schema\":\"ngap-release-witness/4\",\"run_id\":\"" << WitnessRunId()
          << "\",\"event\":\"release_accepted\",\"ctx_id\":" << ue->ctxId << ",\"release_token\":" << pending.token
          << ",\"radio_epoch\":" << pending.epoch << ",\"cancelled_data_token\":" << d06CancelledToken
          << ",\"cancelled_data_epoch\":" << d06CancelledEpoch << "}";
        EmitReleaseWitness(j.str());
        const char *gateDir = std::getenv("RANWEAVE_D06_GATE_DIR");
        if (gateDir != nullptr && *gateDir != '\0')
        {
            const std::filesystem::path dir(gateDir);
            const std::filesystem::path tmp = dir / "accept-receipt.tmp";
            const std::filesystem::path fin = dir / "accept-receipt";
            std::ostringstream rec;
            rec << "{\"schema\":\"ngap-d06/1\",\"run_id\":\"" << WitnessRunId() << "\",\"ctx_id\":" << ue->ctxId
                << ",\"release_token\":" << pending.token << ",\"radio_epoch\":" << pending.epoch
                << ",\"cancelled_data_token\":" << d06CancelledToken
                << ",\"cancelled_data_epoch\":" << d06CancelledEpoch << "}";
            {
                std::ofstream out(tmp, std::ios::trunc);
                out << rec.str();
            }
            std::error_code ec;
            std::filesystem::rename(tmp, fin, ec);
        }
    }
#endif

    // Ask the real RRC and GTP tasks to clean up. Release Complete is withheld until both acknowledge.
    auto release = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::AN_RELEASE);
    release->ueId = ue->ctxId;
    release->radioEpoch = ue->radioEpoch;
    release->transaction = pending.token;
    m_base->rrcTask->push(std::move(release));

    auto cleanup = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_CONTEXT_RELEASE);
    cleanup->ueId = ue->ctxId;
    cleanup->epoch = ue->radioEpoch;
    cleanup->transaction = pending.token;
    m_base->gtpTask->push(std::move(cleanup));
}

void NgapTask::completeReleaseFromRrc(const NmGnbRrcToNgap &result)
{
    auto resetIt = m_resetCleanup.find(result.ueId);
    if (resetIt != m_resetCleanup.end())
    {
        if (resetIt->second.txn != result.transaction || resetIt->second.epoch != result.radioEpoch)
            return; // stale/duplicate
        if (resetIt->second.outboundToken == 0)
            return; // inbound AMF-initiated reset: radio cleanup is independent of the NG Reset Acknowledge (unchanged)
        // gNB-initiated Full/Partial Reset: record RRC retirement; settle the operation once both RRC and GTP are done for
        // this exact frozen transaction/epoch. Never touches the inbound waiter list.
        if (!resetIt->second.rrcDone)
        {
            resetIt->second.rrcDone = true;
            if (resetIt->second.gtpDone)
            {
                const uint64_t epoch = resetIt->second.epoch;
                const uint64_t token = resetIt->second.outboundToken;
                const int ownerAmf = resetIt->second.amfId;
                const int generation = resetIt->second.generation;
                m_resetCleanup.erase(resetIt);
                onGnbResetCleanupSettled(result.ueId, ownerAmf, generation, token, epoch);
            }
        }
        return;
    }
    auto it = m_pendingRelease.find(result.ueId);
    if (it == m_pendingRelease.end() || it->second.token != result.transaction ||
        it->second.epoch != result.radioEpoch)
        return; // stale or duplicate acknowledgement: never completes another/newer release
    it->second.rrcDone = true;
#ifdef RANWEAVE_NGAP_RELEASE_WITNESS
    EmitReleaseWitness("{\"schema\":\"ngap-release-witness/4\",\"run_id\":\"" + WitnessRunId() + "\",\"event\":\"rrc_ack\",\"ctx_id\":" +
        std::to_string(result.ueId) + ",\"release_token\":" + std::to_string(result.transaction) +
        ",\"radio_epoch\":" + std::to_string(result.radioEpoch) + "}");
#endif
    finishReleaseIfComplete(result.ueId);
}

void NgapTask::completeReleaseFromGtp(const NmGnbGtpToNgap &result)
{
    auto resetIt = m_resetCleanup.find(result.ueId);
    if (resetIt != m_resetCleanup.end())
    {
        if (resetIt->second.txn != result.transaction || resetIt->second.epoch != result.epoch)
            return; // stale/duplicate
        if (resetIt->second.outboundToken == 0)
        {
            // Inbound AMF-initiated reset-owned cleanup: a matching GTP ack means the NG/user-plane resources are freed.
            // Retire the NGAP UE context and its UE NGAP IDs now (never emitting a UE Context Release Complete), then let
            // the reset aggregator decide whether every target is settled and the NG Reset Acknowledge can be sent.
            if (result.ueReleased)
            {
                m_resetCleanup.erase(resetIt);
                if (m_ueCtx.count(result.ueId) != 0)
                    deleteUeContext(result.ueId); // old A's NGAP IDs really removed here, before the ACK can be aggregated
                resetTargetNgDone(result.ueId);
            }
            return;
        }
        // gNB-initiated Full/Partial Reset: retire the old NGAP/GTP resources now (only when the live context is still the
        // frozen epoch), wake any inbound waiter because the NG resource is truly gone, then settle once RRC is also done.
        if (result.ueReleased && !resetIt->second.gtpDone)
        {
            resetIt->second.gtpDone = true;
            auto *ue = findUeContext(result.ueId);
            if (ue != nullptr && ue->radioEpoch == resetIt->second.epoch)
                deleteUeContext(result.ueId);
            resetTargetNgDone(result.ueId);
            if (resetIt->second.rrcDone)
            {
                const uint64_t epoch = resetIt->second.epoch;
                const uint64_t token = resetIt->second.outboundToken;
                const int ownerAmf = resetIt->second.amfId;
                const int generation = resetIt->second.generation;
                m_resetCleanup.erase(resetIt);
                onGnbResetCleanupSettled(result.ueId, ownerAmf, generation, token, epoch);
            }
        }
        return;
    }
    auto it = m_pendingRelease.find(result.ueId);
    if (it == m_pendingRelease.end() || it->second.token != result.transaction ||
        it->second.epoch != result.epoch)
        return;
    it->second.gtpDone = true;
#ifdef RANWEAVE_NGAP_RELEASE_WITNESS
    EmitReleaseWitness("{\"schema\":\"ngap-release-witness/4\",\"run_id\":\"" + WitnessRunId() + "\",\"event\":\"gtp_ack\",\"ctx_id\":" +
        std::to_string(result.ueId) + ",\"release_token\":" + std::to_string(result.transaction) +
        ",\"radio_epoch\":" + std::to_string(result.epoch) + "}");
#endif
    finishReleaseIfComplete(result.ueId);
}

void NgapTask::finishReleaseIfComplete(int ueId)
{
    const auto it = m_pendingRelease.find(ueId);
    if (it == m_pendingRelease.end() || !it->second.rrcDone || !it->second.gtpDone)
        return;
    const bool resetSuppressed = it->second.resetSuppressed;
    const uint64_t outboundResetToken = it->second.outboundResetToken;
    const int outboundGeneration = it->second.outboundGeneration;
    const int ownerAmf = it->second.amfId;
    const uint64_t ownerEpoch = it->second.epoch;
    auto *ue = findUeContext(ueId);
    if (ue == nullptr || ue->radioEpoch != it->second.epoch)
    {
        // The frozen context was replaced or removed under us: retire the transaction without fabricating success.
        m_pendingRelease.erase(it);
        if (outboundResetToken != 0)
            onGnbResetCleanupSettled(ueId, ownerAmf, outboundGeneration, outboundResetToken, ownerEpoch);
        resetTargetNgDone(ueId);
        return;
    }
    if (resetSuppressed)
    {
        // This UE is being reset, not normally released: retire its NG context and UE NGAP IDs without a UE Context
        // Release Complete, then report settlement (outbound operation owner, and/or inbound NG-done waiters).
        m_pendingRelease.erase(it);
        deleteUeContext(ueId);
        if (outboundResetToken != 0)
            onGnbResetCleanupSettled(ueId, ownerAmf, outboundGeneration, outboundResetToken, ownerEpoch);
        resetTargetNgDone(ueId);
        return;
    }
    // Both cleanups confirmed. Send Release Complete with the original identifiers while the context still exists.
    auto *response = asn::ngap::NewMessagePdu<ASN_NGAP_UEContextReleaseComplete>({});
    sendNgapUeAssociated(ueId, response);
#ifdef RANWEAVE_NGAP_RELEASE_WITNESS
    EmitReleaseWitness("{\"schema\":\"ngap-release-witness/4\",\"run_id\":\"" + WitnessRunId() + "\",\"event\":\"release_complete\",\"ctx_id\":" +
        std::to_string(ueId) + ",\"release_token\":" + std::to_string(it->second.token) +
        ",\"radio_epoch\":" + std::to_string(it->second.epoch) + "}");
#endif
    m_pendingRelease.erase(it);
    deleteUeContext(ueId);
}

void NgapTask::receiveContextModification(int amfId, ASN_NGAP_UEContextModificationRequest *msg)
{
    m_logger->debug("UE Context Modification Request received");

    auto *ue = findUeByNgapIdPair(amfId, ngap_utils::FindNgapIdPair(msg));
    if (ue == nullptr)
        return;

    if (m_pendingUeRate.count(ue->ctxId))
        return sendContextModificationOutcome(ue->ctxId, NgapCause::Protocol_message_not_compatible_with_receiver_state);

    std::optional<int64_t> newAmfId;
    if (const auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_NewAMF_UE_NGAP_ID))
        newAmfId = asn::GetSigned64(ie->AMF_UE_NGAP_ID_1);

    const auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_UEAggregateMaximumBitRate);
    if (!ie)
    {
        if (newAmfId)
            ue->amfUeNgapId = *newAmfId;
        return sendContextModificationOutcome(ue->ctxId, {});
    }

    const auto &value = ie->UEAggregateMaximumBitRate;
    const auto rate = ngap_utils::ReadAmbr(value.uEAggregateMaximumBitRateUL, value.uEAggregateMaximumBitRateDL);
    if (value.iE_Extensions || !rate)
        return sendContextModificationOutcome(ue->ctxId, NgapCause::Protocol_semantic_error);

    queueUeRate(*ue, *rate, UeRateProcedure::ContextModification, newAmfId);
}

void NgapTask::queueUeRate(NgapUeContext &ue, qos::RatePair rate, UeRateProcedure procedure,
                           std::optional<int64_t> newAmfId)
{
    auto transport = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::DATA_TRANSACTION);
    transport->ueId = ue.ctxId;
    transport->epoch = ue.radioEpoch;
    transport->transaction = ++m_nextDataToken;
    transport->ueRate = rate;
    m_pendingUeRate.emplace(ue.ctxId, PendingUeRate{transport->transaction, transport->epoch, rate, newAmfId, procedure});
    m_base->gtpTask->push(std::move(transport));
}

bool NgapTask::completeUeRate(const NmGnbGtpToNgap &result)
{
    const auto it = m_pendingUeRate.find(result.ueId);
    if (it == m_pendingUeRate.end() || it->second.token != result.transaction || it->second.epoch != result.epoch)
        return false;
    const auto pending = it->second;
    m_pendingUeRate.erase(it);
    auto *ue = findUeContext(result.ueId);
    if (!ue || ue->radioEpoch != result.epoch)
        return true;
    if (result.accepted)
    {
        ue->ueAmbr = pending.rate;
        if (pending.newAmfId)
            ue->amfUeNgapId = *pending.newAmfId;
    }
    if (pending.procedure == UeRateProcedure::ContextModification)
        sendContextModificationOutcome(ue->ctxId, result.accepted ? std::nullopt :
            std::optional{NgapCause::Protocol_message_not_compatible_with_receiver_state});
    else if (!result.accepted)
        sendContextRelease(ue->ctxId, NgapCause::RadioNetwork_failure_in_radio_interface_procedure);
    return true;
}

void NgapTask::sendContextModificationOutcome(int ueId, std::optional<NgapCause> failure)
{
    if (failure)
    {
        auto *cause = asn::New<ASN_NGAP_UEContextModificationFailureIEs>();
        cause->id = ASN_NGAP_ProtocolIE_ID_id_Cause;
        cause->criticality = ASN_NGAP_Criticality_ignore;
        cause->value.present = ASN_NGAP_UEContextModificationFailureIEs__value_PR_Cause;
        ngap_utils::ToCauseAsn_Ref(*failure, cause->value.choice.Cause);
        sendNgapUeAssociated(ueId, asn::ngap::NewMessagePdu<ASN_NGAP_UEContextModificationFailure>({cause}));
    }
    else
        sendNgapUeAssociated(ueId, asn::ngap::NewMessagePdu<ASN_NGAP_UEContextModificationResponse>({}));
}

void NgapTask::sendContextRelease(int ueId, NgapCause cause)
{
    m_logger->debug("Sending UE Context release request (NG-RAN node initiated)");

    auto *ue = findUeContext(ueId);
    if (ue == nullptr)
        return;

    std::vector<ASN_NGAP_UEContextReleaseRequest_IEs *> ies;

    if (!ue->pduSessions.empty())
    {
        auto *ieSessionList = asn::New<ASN_NGAP_UEContextReleaseRequest_IEs>();
        ieSessionList->id = ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceListCxtRelReq;
        ieSessionList->criticality = ASN_NGAP_Criticality_reject;
        ieSessionList->value.present = ASN_NGAP_UEContextReleaseRequest_IEs__value_PR_PDUSessionResourceListCxtRelReq;

        for (int psi : ue->pduSessions)
        {
            auto *sessionItem = asn::New<ASN_NGAP_PDUSessionResourceItemCxtRelReq>();
            sessionItem->pDUSessionID = static_cast<ASN_NGAP_PDUSessionID_t>(psi);
            asn::SequenceAdd(ieSessionList->value.choice.PDUSessionResourceListCxtRelReq, sessionItem);
        }

        ies.push_back(ieSessionList);
    }

    auto *ieCause = asn::New<ASN_NGAP_UEContextReleaseRequest_IEs>();
    ieCause->id = ASN_NGAP_ProtocolIE_ID_id_Cause;
    ieCause->criticality = ASN_NGAP_Criticality_ignore;
    ieCause->value.present = ASN_NGAP_UEContextReleaseRequest_IEs__value_PR_Cause;
    ngap_utils::ToCauseAsn_Ref(cause, ieCause->value.choice.Cause);
    ies.push_back(ieCause);

    auto *pdu = asn::ngap::NewMessagePdu<ASN_NGAP_UEContextReleaseRequest>(ies);
    sendNgapUeAssociated(ueId, pdu);
}

} // namespace nr::gnb
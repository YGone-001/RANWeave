#include "encode.hpp"
#include "task.hpp"
#include "utils.hpp"
#include <algorithm>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <vector>
#include <nr/gnb/gtp/task.hpp>
#include <nr/gnb/rrc/task.hpp>
#include <asn/ngap/ASN_NGAP_SecurityResult.h>
#include <asn/ngap/ASN_NGAP_AssociatedQosFlowItem.h>
#include <asn/ngap/ASN_NGAP_AssociatedQosFlowList.h>
#include <asn/ngap/ASN_NGAP_Dynamic5QIDescriptor.h>
#include <asn/ngap/ASN_NGAP_GTPTunnel.h>
#include <asn/ngap/ASN_NGAP_NonDynamic5QIDescriptor.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceFailedToSetupItemSURes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceReleaseCommand.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceReleaseResponse.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceReleaseResponseTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceReleasedItemRelRes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupItemSUReq.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupItemSURes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupRequest.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupRequestTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupResponse.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupResponseTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupUnsuccessfulTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceToReleaseItemRelCmd.h>
#include <asn/ngap/ASN_NGAP_ProtocolIE-Field.h>
#include <asn/ngap/ASN_NGAP_QosCharacteristics.h>
#include <asn/ngap/ASN_NGAP_QosFlowLevelQosParameters.h>
#include <asn/ngap/ASN_NGAP_QosFlowListWithCause.h>
#include <asn/ngap/ASN_NGAP_QosFlowPerTNLInformationItem.h>
#include <asn/ngap/ASN_NGAP_QosFlowPerTNLInformationList.h>
#include <asn/ngap/ASN_NGAP_QosFlowSetupRequestItem.h>
#include <asn/ngap/ASN_NGAP_QosFlowSetupRequestList.h>
#include <asn/ngap/ASN_NGAP_QosFlowWithCauseItem.h>

#ifdef RANWEAVE_NGAP_RELEASE_WITNESS
#include <cstdlib>
#include <fcntl.h>
#include <sstream>
#include <string>
#include <unistd.h>
namespace
{
// Same read-only witness sink as context.cpp (separate TU, internal linkage). Used to anchor the *setup* that the later
// release will be joined to: the local data token/epoch created at the real setup-registration point.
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

static bool IsGbrFiveQi(int64_t fiveQi)
{
    return (fiveQi >= 1 && fiveQi <= 4) || (fiveQi >= 65 && fiveQi <= 67) || (fiveQi >= 71 && fiveQi <= 76) ||
           (fiveQi >= 82 && fiveQi <= 85);
}

// Tells if the QoS flow described by the given QoS Flow Level QoS Parameters IE is a GBR QoS flow. For a dynamic
// 5QI, the Delay Critical and the Averaging Window IEs are signalled only for the GBR QoS flows.
// (See 3GPP TS 38.413, 9.3.1.12 and 9.3.1.19)
static bool IsGbrQosFlow(const ASN_NGAP_QosFlowLevelQosParameters &qosParameters)
{
    const auto &characteristics = qosParameters.qosCharacteristics;

    if (characteristics.present == ASN_NGAP_QosCharacteristics_PR_nonDynamic5QI)
        return characteristics.choice.nonDynamic5QI != nullptr &&
               IsGbrFiveQi(characteristics.choice.nonDynamic5QI->fiveQI);

    if (characteristics.present == ASN_NGAP_QosCharacteristics_PR_dynamic5QI)
    {
        const auto *descriptor = characteristics.choice.dynamic5QI;
        if (descriptor == nullptr)
            return false;
        if (descriptor->delayCritical != nullptr || descriptor->averagingWindow != nullptr)
            return true;
        return descriptor->fiveQI != nullptr && IsGbrFiveQi(*descriptor->fiveQI);
    }

    return false;
}

static ASN_NGAP_PDUSessionResourceFailedToSetupItemSURes *MakeFailedSession(int psi, NgapCause cause)
{
    ASN_NGAP_PDUSessionResourceSetupUnsuccessfulTransfer transfer{};
    ngap_utils::ToCauseAsn_Ref(cause, transfer.cause);
    auto encoded = ngap_encode::EncodeS(asn_DEF_ASN_NGAP_PDUSessionResourceSetupUnsuccessfulTransfer, &transfer);
    if (!encoded.length())
        throw std::runtime_error("PDU session failure encoding failed");
    auto *response = asn::New<ASN_NGAP_PDUSessionResourceFailedToSetupItemSURes>();
    response->pDUSessionID = psi;
    asn::SetOctetString(response->pDUSessionResourceSetupUnsuccessfulTransfer, encoded);
    return response;
}

void NgapTask::receiveSessionResourceSetupRequest(int amfId, ASN_NGAP_PDUSessionResourceSetupRequest *msg)
{
    std::vector<ASN_NGAP_PDUSessionResourceSetupItemSURes *> successList;
    std::vector<ASN_NGAP_PDUSessionResourceFailedToSetupItemSURes *> failedList;

    const bool full = m_base->config->rlsFullBearer;
    PendingData pending{};
    std::vector<OctetString> dedicatedNas;
    auto addFailedItem = [&](int psi, NgapCause cause) {
        if (full)
            pending.failures.emplace_back(psi, cause);
        else
            failedList.push_back(MakeFailedSession(psi, cause));
    };

    auto *ue = findUeByNgapIdPair(amfId, ngap_utils::FindNgapIdPair(msg));
    if (ue == nullptr)
        return;

    auto *ieList = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListSUReq);
    if (const auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_UEAggregateMaximumBitRate))
    {
        const auto &value = ie->UEAggregateMaximumBitRate;
        const auto rate = ngap_utils::ReadAmbr(value.uEAggregateMaximumBitRateUL, value.uEAggregateMaximumBitRateDL);
        if (!ieList || value.iE_Extensions || !rate)
            return sendErrorIndication(amfId, NgapCause::Protocol_semantic_error, ue->ctxId);
        if (full && !ue->asSecured)
            return sendErrorIndication(amfId, NgapCause::Protocol_message_not_compatible_with_receiver_state, ue->ctxId);
        if (const auto inFlight = m_pendingUeRate.find(ue->ctxId); inFlight != m_pendingUeRate.end())
        {
            if (inFlight->second.rate != *rate)
                return sendErrorIndication(amfId, NgapCause::RadioNetwork_interaction_with_other_procedure, ue->ctxId);
        }
        else if (ue->ueAmbr != rate)
        {
            // The GTP owner applies the UE-wide policy before processing this setup's tunnels.
            queueUeRate(*ue, *rate, UeRateProcedure::SessionSetup);
        }
    }

    if (ieList)
    {
        auto &list = ieList->PDUSessionResourceSetupListSUReq.list;

        std::map<int, int> psiCounts{};
        std::set<int> reportedDuplicates{};

        for (int i = 0; i < list.count; i++)
        {
            auto *item = list.array[i];
            if (item == nullptr)
                continue;

            psiCounts[static_cast<int>(item->pDUSessionID)]++;
        }

        for (int i = 0; i < list.count; i++)
        {
            auto *item = list.array[i];
            if (item == nullptr)
                continue;

            int psi = static_cast<int>(item->pDUSessionID);

            if (psiCounts[psi] > 1)
            {
                // The duplicated instances identify a single PDU session, therefore it is reported only once
                if (reportedDuplicates.insert(psi).second)
                {
                    m_logger->err("PDU session resource setup failed: duplicate PDU Session ID[%d] in setup request",
                                  psi);
                    addFailedItem(psi, NgapCause::RadioNetwork_multiple_PDU_session_ID_instances);
                }
                continue;
            }

            if (full && (!ue->asSecured || m_pendingData.count(ue->ctxId) ||
                         psi < 1 || psi > 15))
            {
                addFailedItem(psi, NgapCause::Protocol_message_not_compatible_with_receiver_state);
                continue;
            }
            if (ue->pduSessions.count(psi) != 0)
            {
                m_logger->err("PDU session resource setup failed: PDU Session ID[%d] is already active", psi);
                addFailedItem(psi, NgapCause::Protocol_message_not_compatible_with_receiver_state);
                continue;
            }

            auto *transfer = ngap_encode::Decode<ASN_NGAP_PDUSessionResourceSetupRequestTransfer>(
                asn_DEF_ASN_NGAP_PDUSessionResourceSetupRequestTransfer, item->pDUSessionResourceSetupRequestTransfer);
            if (transfer == nullptr)
            {
                m_logger->err(
                    "Unable to decode a PDU session resource setup request transfer. Ignoring the relevant item");
                if (full)
                    addFailedItem(psi, NgapCause::Protocol_transfer_syntax_error);
                continue;
            }

            auto freeTransfer = asn::WrapUnique(transfer, asn_DEF_ASN_NGAP_PDUSessionResourceSetupRequestTransfer);
            auto resource = std::make_unique<PduSessionResource>(ue->ctxId, psi);

            auto *ie = asn::ngap::GetProtocolIe(transfer, ASN_NGAP_ProtocolIE_ID_id_PDUSessionAggregateMaximumBitRate);
            bool sessionAmbrPresent = ie != nullptr;
            if (ie)
            {
                const auto &rate = ie->PDUSessionAggregateMaximumBitRate;
                resource->sessionAmbr = ngap_utils::ReadAmbr(rate.pDUSessionAggregateMaximumBitRateUL,
                                                              rate.pDUSessionAggregateMaximumBitRateDL);
                if (rate.iE_Extensions || !resource->sessionAmbr)
                {
                    addFailedItem(psi, NgapCause::Protocol_semantic_error);
                    continue;
                }
            }

            ie = asn::ngap::GetProtocolIe(transfer, ASN_NGAP_ProtocolIE_ID_id_DataForwardingNotPossible);
            if (ie)
                resource->dataForwardingNotPossible = true;

            ie = asn::ngap::GetProtocolIe(transfer, ASN_NGAP_ProtocolIE_ID_id_PDUSessionType);
            if (ie)
                resource->sessionType = ngap_utils::PduSessionTypeFromAsn(ie->PDUSessionType);

            ie = asn::ngap::GetProtocolIe(transfer, ASN_NGAP_ProtocolIE_ID_id_UL_NGU_UP_TNLInformation);
            if (ie && ie->UPTransportLayerInformation.present == ASN_NGAP_UPTransportLayerInformation_PR_gTPTunnel &&
                ie->UPTransportLayerInformation.choice.gTPTunnel)
            {
                resource->upTunnel.teid =
                    (uint32_t)asn::GetOctet4(ie->UPTransportLayerInformation.choice.gTPTunnel->gTP_TEID);

                resource->upTunnel.address =
                    asn::GetOctetString(ie->UPTransportLayerInformation.choice.gTPTunnel->transportLayerAddress);
            }

            if (full)
            {
                const auto *security = asn::ngap::GetProtocolIe(transfer, ASN_NGAP_ProtocolIE_ID_id_SecurityIndication);
                const auto maxRate = security ? security->SecurityIndication.maximumIntegrityProtectedDataRate_UL : nullptr;
                if (!security || security->SecurityIndication.iE_Extensions ||
                    security->SecurityIndication.integrityProtectionIndication != ASN_NGAP_IntegrityProtectionIndication_required ||
                    security->SecurityIndication.confidentialityProtectionIndication != ASN_NGAP_ConfidentialityProtectionIndication_required ||
                    (maxRate && *maxRate != ASN_NGAP_MaximumIntegrityProtectedDataRate_maximum_UE_rate))
                {
                    addFailedItem(psi, NgapCause::RadioNetwork_encryption_and_or_integrity_protection_algorithms_not_supported);
                    continue;
                }
            }
            std::vector<int> failedQosFlows{};
            bool nonGbrQosFlowPresent = false;

            ie = asn::ngap::GetProtocolIe(transfer, ASN_NGAP_ProtocolIE_ID_id_QosFlowSetupRequestList);
            if (ie)
            {
                auto &requestedFlows = ie->QosFlowSetupRequestList.list;
                if (full && (requestedFlows.count != 1 || !requestedFlows.array[0] ||
                             !sdap::ValidQfi(requestedFlows.array[0]->qosFlowIdentifier) ||
                             IsGbrQosFlow(requestedFlows.array[0]->qosFlowLevelQosParameters)))
                {
                    addFailedItem(psi, NgapCause::Protocol_semantic_error);
                    continue;
                }
                auto *ptr = asn::New<ASN_NGAP_QosFlowSetupRequestList>();

                for (int iQos = 0; iQos < requestedFlows.count; iQos++)
                {
                    auto *qosFlow = requestedFlows.array[iQos];
                    if (qosFlow == nullptr)
                        continue;

                    int qfi = static_cast<int>(qosFlow->qosFlowIdentifier);
                    bool isGbrQosFlow = IsGbrQosFlow(qosFlow->qosFlowLevelQosParameters);

                    if (isGbrQosFlow && qosFlow->qosFlowLevelQosParameters.gBR_QosInformation == nullptr)
                    {
                        m_logger->err("QoS flow[%d] of PDU session[%d] could not setup: GBR QoS information is missing "
                                      "for a GBR QoS flow",
                                      qfi, psi);
                        failedQosFlows.push_back(qfi);
                        continue;
                    }

                    if (!isGbrQosFlow)
                        nonGbrQosFlowPresent = true;
                    if (full)
                        resource->radioBinding.map.flow = static_cast<uint8_t>(qfi);

                    auto *qosFlowCopy = asn::New<ASN_NGAP_QosFlowSetupRequestItem>();
                    asn::DeepCopy(asn_DEF_ASN_NGAP_QosFlowSetupRequestItem, *qosFlow, qosFlowCopy);
                    asn::SequenceAdd(*ptr, qosFlowCopy);
                }

                resource->qosFlows = asn::WrapUnique(ptr, asn_DEF_ASN_NGAP_QosFlowSetupRequestList);
            }

            if (nonGbrQosFlowPresent && !sessionAmbrPresent)
            {
                m_logger->err("PDU session resource setup failed: PDU session AMBR is missing for PDU Session ID[%d] "
                              "having Non-GBR QoS flow(s)",
                              psi);
                addFailedItem(psi, NgapCause::Protocol_semantic_error);
                continue;
            }

            auto *resourcePtr = resource.get();
            auto error = preparePduSessionResource(ue, resourcePtr);

            if (error.has_value())
            {
                addFailedItem(resourcePtr->psi, error.value());
            }
            else
            {
                auto *tr = asn::New<ASN_NGAP_PDUSessionResourceSetupResponseTransfer>();
                auto &qosList = resourcePtr->qosFlows->list;

                for (int iQos = 0; iQos < qosList.count; iQos++)
                {
                    auto *associatedQosFlowItem = asn::New<ASN_NGAP_AssociatedQosFlowItem>();
                    associatedQosFlowItem->qosFlowIdentifier = qosList.array[iQos]->qosFlowIdentifier;
                    asn::SequenceAdd(tr->dLQosFlowPerTNLInformation.associatedQosFlowList, associatedQosFlowItem);
                }

                if (!failedQosFlows.empty())
                {
                    tr->qosFlowFailedToSetupList = asn::New<ASN_NGAP_QosFlowListWithCause>();

                    for (int qfi : failedQosFlows)
                    {
                        auto *failedQosFlowItem = asn::New<ASN_NGAP_QosFlowWithCauseItem>();
                        failedQosFlowItem->qosFlowIdentifier = qfi;
                        ngap_utils::ToCauseAsn_Ref(NgapCause::Protocol_semantic_error, failedQosFlowItem->cause);
                        asn::SequenceAdd(*tr->qosFlowFailedToSetupList, failedQosFlowItem);
                    }
                }

                if (full)
                {
                    tr->securityResult = asn::New<ASN_NGAP_SecurityResult>();
                    tr->securityResult->integrityProtectionResult = ASN_NGAP_IntegrityProtectionResult_performed;
                    tr->securityResult->confidentialityProtectionResult = ASN_NGAP_ConfidentialityProtectionResult_performed;
                }
                auto &upInfo = tr->dLQosFlowPerTNLInformation.uPTransportLayerInformation;
                upInfo.present = ASN_NGAP_UPTransportLayerInformation_PR_gTPTunnel;
                upInfo.choice.gTPTunnel = asn::New<ASN_NGAP_GTPTunnel>();

                asn::SetBitString(upInfo.choice.gTPTunnel->transportLayerAddress, resourcePtr->downTunnel.address);
                asn::SetOctetString4(upInfo.choice.gTPTunnel->gTP_TEID, (octet4)resourcePtr->downTunnel.teid);

                OctetString encodedTr =
                    ngap_encode::EncodeS(asn_DEF_ASN_NGAP_PDUSessionResourceSetupResponseTransfer, tr);

                if (encodedTr.length() == 0)
                    throw std::runtime_error("PDUSessionResourceSetupResponseTransfer encoding failed");

                asn::Free(asn_DEF_ASN_NGAP_PDUSessionResourceSetupResponseTransfer, tr);

                if (full)
                {
                    if (item->pDUSessionNAS_PDU)
                        dedicatedNas.push_back(asn::GetOctetString(*item->pDUSessionNAS_PDU));
                    pending.additions.push_back({resource->psi, std::move(resource), std::move(encodedTr)});
                    continue;
                }
                auto *res = asn::New<ASN_NGAP_PDUSessionResourceSetupItemSURes>();
                res->pDUSessionID = resourcePtr->psi;
                asn::SetOctetString(res->pDUSessionResourceSetupResponseTransfer, encodedTr);

                successList.push_back(res);
                commitPduSessionResource(ue, std::move(resource));

                if (item->pDUSessionNAS_PDU)
                    deliverDownlinkNas(ue->ctxId, asn::GetOctetString(*item->pDUSessionNAS_PDU));
            }

        }
    }

    auto *ieNasPdu = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_NAS_PDU);
    if (ieNasPdu)
        deliverDownlinkNas(ue->ctxId, asn::GetOctetString(ieNasPdu->NAS_PDU));

    if (full)
    {
        if (pending.additions.empty())
        {
            sendDataSetup(ue, pending, false);
            return;
        }
        pending.token = ++m_nextDataToken;
        pending.epoch = ue->radioEpoch;
        auto configure = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::CONFIGURE_DRBS);
        configure->ueId = ue->ctxId;
        configure->radioEpoch = pending.epoch;
        configure->transaction = pending.token;
        configure->dedicatedNas = std::move(dedicatedNas);
        for (const auto &session : pending.additions)
            configure->dataAdds.emplace_back(session.resource->psi, session.resource->radioBinding.map.flow);
#ifdef RANWEAVE_NGAP_RELEASE_WITNESS
        {
            // Independent setup anchor: the local setup data token/epoch created at this real registration point, with
            // the exact target PSI(s) and owner. The release-acceptance witness is later joined to THIS anchor, so the
            // acceptance snapshot is not used to prove "this is the original setup".
            std::ostringstream j;
            j << "{\"schema\":\"ngap-release-witness/4\",\"run_id\":\"" << WitnessRunId()
              << "\",\"event\":\"setup_anchored\",\"assoc\":" << ue->associatedAmfId
              << ",\"ran_id\":" << ue->ranUeNgapId << ",\"amf_id\":" << ue->amfUeNgapId
              << ",\"ctx_id\":" << ue->ctxId << ",\"data_token\":" << pending.token
              << ",\"data_epoch\":" << pending.epoch << ",\"psi\":[";
            bool first = true;
            for (const auto &session : pending.additions)
            {
                j << (first ? "" : ",") << session.psi;
                first = false;
            }
            j << "]}";
            EmitReleaseWitness(j.str());
        }
#endif
        m_pendingData.emplace(ue->ctxId, std::move(pending));
        m_base->rrcTask->push(std::move(configure));
        return;
    }
    sendSessionSetupResponse(ue->ctxId, successList, failedList);
}

void NgapTask::sendSessionSetupResponse(int ueId, const std::vector<ASN_NGAP_PDUSessionResourceSetupItemSURes *> &successList,
                                       const std::vector<ASN_NGAP_PDUSessionResourceFailedToSetupItemSURes *> &failedList)
{
    std::vector<ASN_NGAP_PDUSessionResourceSetupResponseIEs *> responseIes;

    if (!successList.empty())
    {
        auto *ie = asn::New<ASN_NGAP_PDUSessionResourceSetupResponseIEs>();
        ie->id = ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceSetupListSURes;
        ie->criticality = ASN_NGAP_Criticality_ignore;
        ie->value.present = ASN_NGAP_PDUSessionResourceSetupResponseIEs__value_PR_PDUSessionResourceSetupListSURes;

        for (auto &item : successList)
            asn::SequenceAdd(ie->value.choice.PDUSessionResourceSetupListSURes, item);

        responseIes.push_back(ie);
    }

    if (!failedList.empty())
    {
        auto *ie = asn::New<ASN_NGAP_PDUSessionResourceSetupResponseIEs>();
        ie->id = ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceFailedToSetupListSURes;
        ie->criticality = ASN_NGAP_Criticality_ignore;
        ie->value.present =
            ASN_NGAP_PDUSessionResourceSetupResponseIEs__value_PR_PDUSessionResourceFailedToSetupListSURes;

        for (auto &item : failedList)
            asn::SequenceAdd(ie->value.choice.PDUSessionResourceFailedToSetupListSURes, item);

        responseIes.push_back(ie);
    }

    auto *respPdu = asn::ngap::NewMessagePdu<ASN_NGAP_PDUSessionResourceSetupResponse>(responseIes);
    sendNgapUeAssociated(ueId, respPdu);

    if (failedList.empty())
        m_logger->info("PDU session resource(s) setup for UE[%d] count[%d]", ueId,
                       static_cast<int>(successList.size()));
    else if (successList.empty())
        m_logger->err("PDU session resource(s) setup was failed for UE[%d] count[%d]", ueId,
                      static_cast<int>(failedList.size()));
    else
        m_logger->err("PDU session establishment is partially successful for UE[%d], success[%d], failed[%d]",
                      static_cast<int>(successList.size()), static_cast<int>(failedList.size()));
}

void NgapTask::sendDataSetup(NgapUeContext *ue, PendingData &pending, bool accepted)
{
    std::vector<ASN_NGAP_PDUSessionResourceSetupItemSURes *> success;
    std::vector<ASN_NGAP_PDUSessionResourceFailedToSetupItemSURes *> failed;
    for (auto &session : pending.additions)
    {
        if (!accepted)
        {
            failed.push_back(MakeFailedSession(session.psi, NgapCause::RadioNetwork_failure_in_radio_interface_procedure));
            continue;
        }
        auto *item = asn::New<ASN_NGAP_PDUSessionResourceSetupItemSURes>();
        item->pDUSessionID = session.psi;
        asn::SetOctetString(item->pDUSessionResourceSetupResponseTransfer, session.responseTransfer);
        success.push_back(item);
        ue->pduSessions.insert(session.psi);
        ue->qosSessions.emplace(session.psi, QosSession{session.binding, {}, {}, false});
    }
    for (auto [psi, cause] : pending.failures)
        failed.push_back(MakeFailedSession(psi, cause));
    sendSessionSetupResponse(ue->ctxId, success, failed);
}

void NgapTask::completeData(const NmGnbRrcToNgap &result)
{
    auto *ue = findUeContext(result.ueId);
    const auto it = m_pendingData.find(result.ueId);
    if (!ue || it == m_pendingData.end() || it->second.token != result.transaction ||
        it->second.epoch != result.radioEpoch || ue->radioEpoch != result.radioEpoch)
        return;
    auto &pending = it->second;
    if (pending.awaitingGtp)
        return;
    if (pending.modification)
    {
        const auto &target = pending.modification->candidate;
        if (!result.securityAccepted || result.dataBindings.size() != 1 ||
            !target.sameBearer(result.dataBindings.front()) ||
            target.map.additionalFlow != result.dataBindings.front().map.additionalFlow)
        {
            auto session = ue->qosSessions.find(target.map.session);
            if (session != ue->qosSessions.end())
                session->second.uncertain = true;
            sendSessionModifyResponse(ue->ctxId, target.map.session, 0,
                                      NgapCause::RadioNetwork_failure_in_radio_interface_procedure);
            m_pendingData.erase(it);
            return;
        }
        applyFlowModification(*ue, pending);
        return;
    }
    bool accepted = result.securityAccepted && pending.additions.size() == result.dataBindings.size();
    if (accepted)
    {
        for (auto &session : pending.additions)
        {
            const auto binding = std::find_if(result.dataBindings.begin(), result.dataBindings.end(),
                [&](const auto &candidate) {
                    return candidate.map.session == session.psi &&
                           candidate.map.flow == session.resource->radioBinding.map.flow &&
                           candidate.map.valid() && candidate.epoch == result.radioEpoch && candidate.generation != 0;
                });
            if (binding == result.dataBindings.end())
            {
                accepted = false;
                break;
            }
            session.resource->radioBinding = *binding;
            session.binding = *binding;
        }
    }
    if (!accepted)
    {
        if (pending.releases.empty())
            sendDataSetup(ue, pending, false);
        else
            sendContextRelease(ue->ctxId, NgapCause::RadioNetwork_failure_in_radio_interface_procedure);
        m_pendingData.erase(it);
        return;
    }

    auto transport = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::DATA_TRANSACTION);
    transport->ueId = result.ueId;
    transport->epoch = result.radioEpoch;
    transport->transaction = result.transaction;
    for (auto &session : pending.additions)
        transport->additions.push_back(std::move(session.resource));
    transport->releases = pending.releases;
    pending.awaitingGtp = true;
    m_base->gtpTask->push(std::move(transport));
}

void NgapTask::completeDataTransport(const NmGnbGtpToNgap &result)
{
    if (completeUeRate(result))
        return;
    auto *ue = findUeContext(result.ueId);
    const auto it = m_pendingData.find(result.ueId);
    if (!ue || it == m_pendingData.end() || !it->second.awaitingGtp || it->second.token != result.transaction ||
        it->second.epoch != result.epoch || ue->radioEpoch != result.epoch)
    {
#if defined(RANWEAVE_D06_SEAM) && defined(RANWEAVE_NGAP_RELEASE_WITNESS)
        // D06: a late ordinary GTP data result for a cancelled transaction is consumed by the NGAP dispatcher but must
        // change no session state and emit no Setup Response. Record it (read-only) so an offline reader can prove the
        // old result was consumed and dropped.
        {
            std::ostringstream j;
            j << "{\"schema\":\"ngap-release-witness/4\",\"event\":\"old_result_dropped\",\"run_id\":\""
              << WitnessRunId() << "\",\"ue_id\":" << result.ueId << ",\"transaction\":" << result.transaction
              << ",\"epoch\":" << result.epoch << "}";
            EmitReleaseWitness(j.str());
        }
#endif
        return;
    }
    auto pending = std::move(it->second);
    m_pendingData.erase(it);
    if (pending.ratePsi)
    {
        if (!ue->qosSessions.count(pending.ratePsi) || !ue->pduSessions.count(pending.ratePsi))
            return;
        if (result.accepted && pending.rateNas.length())
            deliverDownlinkNas(ue->ctxId, std::move(pending.rateNas));
        sendSessionModifyResponse(ue->ctxId, pending.ratePsi, 0, result.accepted ? std::nullopt :
            std::optional{NgapCause::Protocol_message_not_compatible_with_receiver_state});
        if (pending.releaseAfterRate)
            startSessionRelease(*ue, std::move(pending.releaseAfterRate->sessions),
                                std::move(pending.releaseAfterRate->nas));
        return;
    }
    if (pending.modification)
    {
        const auto &change = *pending.modification;
        const auto psi = change.candidate.map.session;
        const auto session = ue->qosSessions.find(psi);
        if (session == ue->qosSessions.end())
            return;
        auto &active = session->second;
        if (result.accepted)
        {
            if (change.previous.map.additionalFlow && !change.candidate.map.additionalFlow)
                active.retiredQfis.set(change.previous.map.additionalFlow);
            active.binding = change.candidate;
            active.additionalAttributes = change.attributes;
            sendSessionModifyResponse(ue->ctxId, psi, change.confirmedQfi, {});
        }
        else
        {
            active.uncertain = true;
            sendSessionModifyResponse(ue->ctxId, psi, 0, NgapCause::RadioNetwork_failure_in_radio_interface_procedure);
        }
        return;
    }
    if (pending.releases.empty())
        sendDataSetup(ue, pending, result.accepted);
    else if (result.accepted)
        releaseSessions(ue, pending.releases, true);
    if (!result.accepted)
        sendContextRelease(ue->ctxId, NgapCause::RadioNetwork_failure_in_radio_interface_procedure);
}

std::optional<NgapCause> NgapTask::preparePduSessionResource(NgapUeContext *ue, PduSessionResource *resource)
{
    if (resource->sessionAmbr && !resource->sessionAmbr->valid())
        return NgapCause::Protocol_semantic_error;
    if (m_base->config->rlsFullBearer && (!sdap::ValidQfi(resource->radioBinding.map.flow) ||
        resource->upTunnel.address.length() != 4 || !resource->upTunnel.teid ||
        m_downlinkTeidCounter == UINT32_MAX))
        return NgapCause::Protocol_semantic_error;

    if (ue->pduSessions.count(resource->psi) != 0)
    {
        m_logger->err("PDU session resource could not setup: PDU Session ID[%d] is already active", resource->psi);
        return NgapCause::Protocol_message_not_compatible_with_receiver_state;
    }

    if (resource->sessionType != PduSessionType::IPv4 &&
        (!m_base->config->rlsFullBearer || (resource->sessionType != PduSessionType::IPv6 &&
         resource->sessionType != PduSessionType::IPv4v6)))
    {
        m_logger->err("PDU session resource could not setup: IP family is unsupported by the radio profile");
        return NgapCause::RadioNetwork_unspecified;
    }

    if (resource->upTunnel.address.length() == 0)
    {
        m_logger->err("PDU session resource could not setup: Uplink TNL information is missing");
        return NgapCause::Protocol_transfer_syntax_error;
    }

    if (resource->qosFlows == nullptr || resource->qosFlows->list.count == 0)
    {
        m_logger->err("PDU session resource could not setup: QoS flow list is null or empty");
        return NgapCause::Protocol_semantic_error;
    }

    std::string gtpIp = m_base->config->gtpAdvertiseIp.value_or(m_base->config->gtpIp);

    resource->downTunnel.address = utils::IpToOctetString(gtpIp);
    resource->downTunnel.teid = ++m_downlinkTeidCounter;

    return {};
}

void NgapTask::commitPduSessionResource(NgapUeContext *ue, std::unique_ptr<PduSessionResource> resource)
{
    ue->pduSessions.insert(resource->psi);
    auto w = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::SESSION_CREATE);
    w->resource = std::move(resource);
    m_base->gtpTask->push(std::move(w));
}

void NgapTask::receiveSessionResourceReleaseCommand(int amfId, ASN_NGAP_PDUSessionResourceReleaseCommand *msg)
{
    auto *ue = findUeByNgapIdPair(amfId, ngap_utils::FindNgapIdPair(msg));
    if (ue == nullptr)
        return;

    std::set<int> psIds{};

    auto *ieReq = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceToReleaseListRelCmd);
    if (ieReq)
    {
        auto &list = ieReq->PDUSessionResourceToReleaseListRelCmd.list;

        for (int i = 0; i < list.count; i++)
        {
            auto &item = list.array[i];
            if (item)
                psIds.insert(static_cast<int>(item->pDUSessionID));
        }
    }

    ieReq = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_NAS_PDU);
    if (m_base->config->rlsFullBearer)
    {
        if (const auto prior = m_pendingData.find(ue->ctxId); prior != m_pendingData.end() && prior->second.ratePsi)
        {
            auto &pending = prior->second;
            if (!psIds.count(pending.ratePsi) || pending.releaseAfterRate)
            {
                sendErrorIndication(amfId, NgapCause::RadioNetwork_interaction_with_other_procedure, ue->ctxId);
                return;
            }
            if (!std::includes(ue->pduSessions.begin(), ue->pduSessions.end(), psIds.begin(), psIds.end()))
            {
                sendErrorIndication(amfId, NgapCause::Protocol_semantic_error, ue->ctxId);
                return;
            }
            // GTP may already have published the rate. Settle its outcome
            // before releasing the binding instead of falsely rejecting a
            // committed update or losing the release while it is pending.
            pending.releaseAfterRate = DeferredRelease{std::move(psIds),
                ieReq ? asn::GetOctetString(ieReq->NAS_PDU) : OctetString{}};
            m_logger->debug("NR staged release behind pending Session-AMBR update UE[%d] PSI[%d]",
                            ue->ctxId, pending.ratePsi);
            return;
        }
        if (auto prior = m_pendingData.find(ue->ctxId); prior != m_pendingData.end() && prior->second.modification)
        {
            const auto psi = prior->second.modification->candidate.map.session;
            if (!psIds.count(psi))
            {
                sendErrorIndication(amfId, NgapCause::RadioNetwork_interaction_with_other_procedure, ue->ctxId);
                return;
            }
            sendSessionModifyResponse(ue->ctxId, psi, 0, NgapCause::RadioNetwork_interaction_with_other_procedure);
            m_pendingData.erase(prior);
        }
        if (auto prior = m_pendingData.find(ue->ctxId); prior != m_pendingData.end())
        {
            auto pending = std::move(prior->second);
            m_pendingData.erase(prior);
            if (pending.releases.empty())
                sendDataSetup(ue, pending, false);
            auto release = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::AN_RELEASE);
            release->ueId = ue->ctxId;
            release->radioEpoch = ue->radioEpoch;
            m_base->rrcTask->push(std::move(release));
            auto transport = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_CONTEXT_RELEASE);
            transport->ueId = ue->ctxId;
            m_base->gtpTask->push(std::move(transport));
            sendContextRelease(ue->ctxId, NgapCause::RadioNetwork_interaction_with_other_procedure);
            return;
        }
        if (psIds.empty() || !std::includes(ue->pduSessions.begin(), ue->pduSessions.end(), psIds.begin(), psIds.end()))
        {
            sendErrorIndication(amfId, NgapCause::Protocol_semantic_error, ue->ctxId);
            return;
        }
        startSessionRelease(*ue, std::move(psIds), ieReq ? asn::GetOctetString(ieReq->NAS_PDU) : OctetString{});
        return;
    }
    if (ieReq)
        deliverDownlinkNas(ue->ctxId, asn::GetOctetString(ieReq->NAS_PDU));
    releaseSessions(ue, psIds);
}

void NgapTask::startSessionRelease(NgapUeContext &ue, std::set<int> sessions, OctetString nas)
{
    PendingData pending{};
    pending.token = ++m_nextDataToken;
    pending.epoch = ue.radioEpoch;
    pending.releases = std::move(sessions);
    auto configure = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::CONFIGURE_DRBS);
    configure->ueId = ue.ctxId;
    configure->radioEpoch = pending.epoch;
    configure->transaction = pending.token;
    configure->dataReleases.assign(pending.releases.begin(), pending.releases.end());
    if (nas.length())
        configure->dedicatedNas.push_back(std::move(nas));
    m_pendingData.emplace(ue.ctxId, std::move(pending));
    m_base->rrcTask->push(std::move(configure));
}

void NgapTask::releaseSessions(NgapUeContext *ue, const std::set<int> &psIds, bool transportReleased)
{
    auto *ieResp = asn::New<ASN_NGAP_PDUSessionResourceReleaseResponseIEs>();
    ieResp->id = ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceReleasedListRelRes;
    ieResp->criticality = ASN_NGAP_Criticality_ignore;
    ieResp->value.present =
        ASN_NGAP_PDUSessionResourceReleaseResponseIEs__value_PR_PDUSessionResourceReleasedListRelRes;

    // Perform release
    for (auto &psi : psIds)
    {
        if (!transportReleased)
        {
            auto w = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::SESSION_RELEASE);
            w->ueId = ue->ctxId;
            w->psi = psi;
            m_base->gtpTask->push(std::move(w));
        }
        ue->pduSessions.erase(psi);
        ue->qosSessions.erase(psi);
    }

    for (auto &psi : psIds)
    {
        auto *tr = asn::New<ASN_NGAP_PDUSessionResourceReleaseResponseTransfer>();

        OctetString encodedTr = ngap_encode::EncodeS(asn_DEF_ASN_NGAP_PDUSessionResourceReleaseResponseTransfer, tr);

        if (encodedTr.length() == 0)
            throw std::runtime_error("PDUSessionResourceReleaseResponseTransfer encoding failed");

        asn::Free(asn_DEF_ASN_NGAP_PDUSessionResourceReleaseResponseTransfer, tr);

        auto *item = asn::New<ASN_NGAP_PDUSessionResourceReleasedItemRelRes>();
        item->pDUSessionID = static_cast<ASN_NGAP_PDUSessionID_t>(psi);
        asn::SetOctetString(item->pDUSessionResourceReleaseResponseTransfer, encodedTr);

        asn::SequenceAdd(ieResp->value.choice.PDUSessionResourceReleasedListRelRes, item);
    }

    auto *respPdu = asn::ngap::NewMessagePdu<ASN_NGAP_PDUSessionResourceReleaseResponse>({ieResp});
    sendNgapUeAssociated(ue->ctxId, respPdu);

    m_logger->info("PDU session resource(s) released for UE[%d] count[%d]", ue->ctxId, static_cast<int>(psIds.size()));
}

} // namespace nr::gnb
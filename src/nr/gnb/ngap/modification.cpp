#include "encode.hpp"
#include "task.hpp"
#include "utils.hpp"

#include <asn/ngap/ASN_NGAP_NonDynamic5QIDescriptor.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceFailedToModifyItemModRes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyItemModReq.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyItemModRes.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyRequest.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyResponse.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyRequestTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyResponseTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceModifyUnsuccessfulTransfer.h>
#include <asn/ngap/ASN_NGAP_ProtocolIE-Field.h>
#include <asn/ngap/ASN_NGAP_QosFlowAddOrModifyRequestItem.h>
#include <asn/ngap/ASN_NGAP_QosFlowAddOrModifyResponseItem.h>
#include <asn/ngap/ASN_NGAP_QosFlowAddOrModifyResponseList.h>
#include <asn/ngap/ASN_NGAP_QosFlowLevelQosParameters.h>
#include <asn/ngap/ASN_NGAP_QosFlowWithCauseItem.h>
#include <nr/common/sdap/qos_rules.hpp>
#include <nr/gnb/gtp/task.hpp>
#include <nr/gnb/rrc/task.hpp>

namespace nr::gnb
{
namespace
{

std::optional<QosFlowAttributes> ReadAttributes(const ASN_NGAP_QosFlowLevelQosParameters *parameters)
{
    if (!parameters || parameters->qosCharacteristics.present != ASN_NGAP_QosCharacteristics_PR_nonDynamic5QI ||
        parameters->gBR_QosInformation || parameters->reflectiveQosAttribute || parameters->additionalQosFlowInformation ||
        parameters->iE_Extensions)
        return {};
    const auto *descriptor = parameters->qosCharacteristics.choice.nonDynamic5QI;
    const auto &arp = parameters->allocationAndRetentionPriority;
    if (!descriptor || !sdap::SupportedNonGbr5Qi(descriptor->fiveQI) || descriptor->priorityLevelQos ||
        descriptor->averagingWindow || descriptor->maximumDataBurstVolume || descriptor->iE_Extensions ||
        arp.priorityLevelARP < 1 || arp.priorityLevelARP > 15 || arp.iE_Extensions ||
        arp.pre_emptionCapability < 0 || arp.pre_emptionCapability > 1 ||
        arp.pre_emptionVulnerability < 0 || arp.pre_emptionVulnerability > 1)
        return {};
    return QosFlowAttributes{static_cast<uint8_t>(descriptor->fiveQI), static_cast<uint8_t>(arp.priorityLevelARP),
                             arp.pre_emptionCapability != 0, arp.pre_emptionVulnerability != 0};
}

} // namespace

void NgapTask::receiveSessionResourceModifyRequest(int amfId, ASN_NGAP_PDUSessionResourceModifyRequest *msg)
{
    auto *ue = findUeByNgapIdPair(amfId, ngap_utils::FindNgapIdPair(msg));
    if (!ue)
        return;
    const auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceModifyListModReq);
    if (!ie || ie->PDUSessionResourceModifyListModReq.list.count != 1)
    {
        sendErrorIndication(amfId, NgapCause::Protocol_semantic_error, ue->ctxId);
        return;
    }
    const auto *item = ie->PDUSessionResourceModifyListModReq.list.array[0];
    if (!item)
        return;
    const int psi = static_cast<int>(item->pDUSessionID);
    const auto fail = [&](NgapCause cause) { sendSessionModifyResponse(ue->ctxId, psi, 0, cause); };
    const auto owned = ue->qosSessions.find(psi);
    if (!m_base->config->rlsFullBearer || !ue->asSecured || m_pendingData.count(ue->ctxId))
        return fail(NgapCause::Protocol_message_not_compatible_with_receiver_state);
    if (owned == ue->qosSessions.end() || !ue->pduSessions.count(psi))
        return fail(NgapCause::RadioNetwork_unknown_PDU_session_ID);
    auto &session = owned->second;
    if (session.uncertain || item->iE_Extensions || (item->nAS_PDU && item->nAS_PDU->size == 0))
        return fail(NgapCause::Protocol_message_not_compatible_with_receiver_state);

    auto transfer = asn::WrapUnique(ngap_encode::Decode<ASN_NGAP_PDUSessionResourceModifyRequestTransfer>(
        asn_DEF_ASN_NGAP_PDUSessionResourceModifyRequestTransfer, item->pDUSessionResourceModifyRequestTransfer),
        asn_DEF_ASN_NGAP_PDUSessionResourceModifyRequestTransfer);
    if (!transfer)
        return fail(NgapCause::Protocol_transfer_syntax_error);
    const auto &ies = transfer->protocolIEs.list;
    if (ies.count != 1 || !ies.array[0])
        return fail(NgapCause::Protocol_semantic_error);

    const auto &entry = *ies.array[0];
    if (entry.id == ASN_NGAP_ProtocolIE_ID_id_PDUSessionAggregateMaximumBitRate &&
        entry.value.present == ASN_NGAP_PDUSessionResourceModifyRequestTransferIEs__value_PR_PDUSessionAggregateMaximumBitRate)
    {
        const auto &value = entry.value.choice.PDUSessionAggregateMaximumBitRate;
        const auto rate = ngap_utils::ReadAmbr(value.pDUSessionAggregateMaximumBitRateUL,
                                               value.pDUSessionAggregateMaximumBitRateDL);
        if (value.iE_Extensions || !rate)
            return fail(NgapCause::Protocol_semantic_error);

        PendingData pending;
        pending.token = ++m_nextDataToken;
        pending.epoch = ue->radioEpoch;
        pending.awaitingGtp = true;
        pending.ratePsi = psi;
        if (item->nAS_PDU)
            pending.rateNas = asn::GetOctetString(*item->nAS_PDU);
        auto transport = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::DATA_TRANSACTION);
        transport->ueId = ue->ctxId;
        transport->epoch = pending.epoch;
        transport->transaction = pending.token;
        transport->sessionRate.emplace(session.binding, *rate);
        m_pendingData.emplace(ue->ctxId, std::move(pending));
        m_base->gtpTask->push(std::move(transport));
        return;
    }

    if (!item->nAS_PDU)
        return fail(NgapCause::Protocol_semantic_error);
    FlowModification change{session.binding, session.binding, 0, session.additionalAttributes};
    bearer::FlowUpdate updates{static_cast<uint8_t>(psi), session.binding.map.bearer, 0, 0};
    auto &candidate = change.candidate.map;
    if (entry.id == ASN_NGAP_ProtocolIE_ID_id_QosFlowAddOrModifyRequestList &&
        entry.value.present == ASN_NGAP_PDUSessionResourceModifyRequestTransferIEs__value_PR_QosFlowAddOrModifyRequestList)
    {
        const auto &list = entry.value.choice.QosFlowAddOrModifyRequestList.list;
        const auto *flow = list.count == 1 ? list.array[0] : nullptr;
        if (!flow || !sdap::ValidQfi(flow->qosFlowIdentifier) || flow->qosFlowIdentifier == candidate.flow ||
            flow->iE_Extensions || flow->e_RAB_ID ||
            (candidate.additionalFlow && candidate.additionalFlow != flow->qosFlowIdentifier) ||
            session.retiredQfis.test(flow->qosFlowIdentifier))
            return fail(NgapCause::Protocol_semantic_error);
        if (flow->qosFlowLevelQosParameters)
            change.attributes = ReadAttributes(flow->qosFlowLevelQosParameters);
        if (!change.attributes)
            return fail(NgapCause::RadioNetwork_not_supported_5QI_value);

        if (!candidate.additionalFlow)
            updates.add = static_cast<uint8_t>(flow->qosFlowIdentifier);
        candidate.additionalFlow = static_cast<uint8_t>(flow->qosFlowIdentifier);
        change.confirmedQfi = candidate.additionalFlow;
    }
    else if (entry.id == ASN_NGAP_ProtocolIE_ID_id_QosFlowToReleaseList &&
             entry.value.present == ASN_NGAP_PDUSessionResourceModifyRequestTransferIEs__value_PR_QosFlowListWithCause)
    {
        const auto &list = entry.value.choice.QosFlowListWithCause.list;
        const auto *flow = list.count == 1 ? list.array[0] : nullptr;
        if (!flow || !candidate.additionalFlow || candidate.additionalFlow != flow->qosFlowIdentifier ||
            flow->iE_Extensions)
            return fail(NgapCause::Protocol_semantic_error);
        updates.release = candidate.additionalFlow;
        candidate.additionalFlow = 0;
        change.attributes.reset();
    }
    else
        return fail(NgapCause::Protocol_semantic_error);

    PendingData pending;
    pending.token = ++m_nextDataToken;
    pending.epoch = ue->radioEpoch;
    pending.modification = std::move(change);
    auto &saved = m_pendingData.emplace(ue->ctxId, std::move(pending)).first->second;
    auto nas = asn::GetOctetString(*item->nAS_PDU);
    if (updates.valid())
    {
        auto configure = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::CONFIGURE_DRBS);
        configure->ueId = ue->ctxId;
        configure->radioEpoch = saved.epoch;
        configure->transaction = saved.token;
        configure->flowUpdate = updates;
        configure->dedicatedNas.push_back(std::move(nas));
        m_base->rrcTask->push(std::move(configure));
    }
    else
    {
        deliverDownlinkNas(ue->ctxId, std::move(nas));
        applyFlowModification(*ue, saved);
    }
}

void NgapTask::applyFlowModification(NgapUeContext &ue, PendingData &pending)
{
    auto transport = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::DATA_TRANSACTION);
    transport->ueId = ue.ctxId;
    transport->epoch = pending.epoch;
    transport->transaction = pending.token;
    transport->flowChange.emplace(pending.modification->previous, pending.modification->candidate);
    pending.awaitingGtp = true;
    m_base->gtpTask->push(std::move(transport));
}

void NgapTask::sendSessionModifyResponse(int ueId, int psi, uint8_t confirmedQfi, std::optional<NgapCause> failure)
{
    auto *ie = asn::New<ASN_NGAP_PDUSessionResourceModifyResponseIEs>();
    ie->criticality = ASN_NGAP_Criticality_ignore;
    if (failure)
    {
        ASN_NGAP_PDUSessionResourceModifyUnsuccessfulTransfer transfer{};
        ngap_utils::ToCauseAsn_Ref(*failure, transfer.cause);
        const auto bytes = ngap_encode::EncodeS(asn_DEF_ASN_NGAP_PDUSessionResourceModifyUnsuccessfulTransfer, &transfer);
        auto *item = asn::New<ASN_NGAP_PDUSessionResourceFailedToModifyItemModRes>();
        item->pDUSessionID = psi;
        asn::SetOctetString(item->pDUSessionResourceModifyUnsuccessfulTransfer, bytes);
        ie->id = ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceFailedToModifyListModRes;
        ie->value.present = ASN_NGAP_PDUSessionResourceModifyResponseIEs__value_PR_PDUSessionResourceFailedToModifyListModRes;
        asn::SequenceAdd(ie->value.choice.PDUSessionResourceFailedToModifyListModRes, item);
    }
    else
    {
        auto transfer = asn::WrapUnique(asn::New<ASN_NGAP_PDUSessionResourceModifyResponseTransfer>(),
                                        asn_DEF_ASN_NGAP_PDUSessionResourceModifyResponseTransfer);
        if (confirmedQfi)
        {
            auto &list = transfer->qosFlowAddOrModifyResponseList;
            list = asn::NewFor(list);
            auto *flow = asn::New<ASN_NGAP_QosFlowAddOrModifyResponseItem>();
            flow->qosFlowIdentifier = confirmedQfi;
            asn::SequenceAdd(*list, flow);
        }
        const auto bytes = ngap_encode::EncodeS(asn_DEF_ASN_NGAP_PDUSessionResourceModifyResponseTransfer, transfer.get());
        auto *item = asn::New<ASN_NGAP_PDUSessionResourceModifyItemModRes>();
        item->pDUSessionID = psi;
        asn::SetOctetString(item->pDUSessionResourceModifyResponseTransfer, bytes);
        ie->id = ASN_NGAP_ProtocolIE_ID_id_PDUSessionResourceModifyListModRes;
        ie->value.present = ASN_NGAP_PDUSessionResourceModifyResponseIEs__value_PR_PDUSessionResourceModifyListModRes;
        asn::SequenceAdd(ie->value.choice.PDUSessionResourceModifyListModRes, item);
    }
    sendNgapUeAssociated(ueId, asn::ngap::NewMessagePdu<ASN_NGAP_PDUSessionResourceModifyResponse>({ie}));
}

} // namespace nr::gnb

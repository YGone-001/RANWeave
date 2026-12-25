#include "task.hpp"
#include <nr/gnb/gtp/task.hpp>
#include <nr/gnb/overload.hpp>
#include "utils.hpp"

#include <algorithm>

#include <nr/gnb/app/task.hpp>
#include <nr/gnb/rrc/task.hpp>
#include <nr/gnb/sctp/task.hpp>

#include <asn/ngap/ASN_NGAP_AMFConfigurationUpdate.h>
#include <asn/ngap/ASN_NGAP_AMFConfigurationUpdateFailure.h>
#include <asn/ngap/ASN_NGAP_AMFName.h>
#include <asn/ngap/ASN_NGAP_BroadcastPLMNItem.h>
#include <asn/ngap/ASN_NGAP_ErrorIndication.h>
#include <asn/ngap/ASN_NGAP_GlobalGNB-ID.h>
#include <asn/ngap/ASN_NGAP_InitiatingMessage.h>
#include <asn/ngap/ASN_NGAP_NGAP-PDU.h>
#include <asn/ngap/ASN_NGAP_NGSetupRequest.h>
#include <asn/ngap/ASN_NGAP_OverloadStartNSSAIItem.h>
#include <asn/ngap/ASN_NGAP_PLMNSupportItem.h>
#include <asn/ngap/ASN_NGAP_ProtocolExtensionContainer.h>
#include <asn/ngap/ASN_NGAP_ProtocolExtensionField.h>
#include <asn/ngap/ASN_NGAP_ProtocolIE-Field.h>
#include <asn/ngap/ASN_NGAP_RAT-Information.h>
#include <asn/ngap/ASN_NGAP_ServedGUAMIItem.h>
#include <asn/ngap/ASN_NGAP_SliceSupportItem.h>
#include <asn/ngap/ASN_NGAP_SupportedTAItem.h>

namespace nr::gnb
{

// Maps the configured cell access type to the NGAP RAT-Information value
// (3GPP TS 38.413). Returns true and sets 'out' for NTN access types;
// returns false for terrestrial NR, where RAT-Information is not signalled.
static bool CellAccessTypeToRatInformation(ECellAccessType type, ASN_NGAP_RAT_Information_t &out)
{
    switch (type)
    {
    case ECellAccessType::NrLeo:
        out = ASN_NGAP_RAT_Information_nR_LEO;
        return true;
    case ECellAccessType::NrMeo:
        out = ASN_NGAP_RAT_Information_nR_MEO;
        return true;
    case ECellAccessType::NrGeo:
        out = ASN_NGAP_RAT_Information_nR_GEO;
        return true;
    case ECellAccessType::NrOthersat:
        out = ASN_NGAP_RAT_Information_nR_OTHERSAT;
        return true;
    default:
        return false;
    }
}

template <typename T>
static void AssignDefaultAmfConfigs(NgapAmfContext *amf, T *msg)
{
    auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_AMFName);
    if (ie)
        amf->amfName = asn::GetPrintableString(ie->AMFName);

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_RelativeAMFCapacity);
    if (ie)
        amf->relativeCapacity = ie->RelativeAMFCapacity;

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_ServedGUAMIList);
    if (ie)
    {
        utils::ClearAndDelete(amf->servedGuamiList);

        asn::ForeachItem(ie->ServedGUAMIList, [amf](ASN_NGAP_ServedGUAMIItem &item) {
            auto servedGuami = new ServedGuami();
            if (item.backupAMFName)
                servedGuami->backupAmfName = asn::GetPrintableString(*item.backupAMFName);
            ngap_utils::GuamiFromAsn_Ref(item.gUAMI, servedGuami->guami);
            amf->servedGuamiList.push_back(servedGuami);
        });
    }

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_PLMNSupportList);
    if (ie)
    {
        utils::ClearAndDelete(amf->plmnSupportList);

        asn::ForeachItem(ie->PLMNSupportList, [amf](ASN_NGAP_PLMNSupportItem &item) {
            auto plmnSupport = new PlmnSupport();
            ngap_utils::PlmnFromAsn_Ref(item.pLMNIdentity, plmnSupport->plmn);
            asn::ForeachItem(item.sliceSupportList, [plmnSupport](ASN_NGAP_SliceSupportItem &ssItem) {
                plmnSupport->sliceSupportList.slices.push_back(ngap_utils::SliceSupportFromAsn(ssItem));
            });
            amf->plmnSupportList.push_back(plmnSupport);
        });
    }
}

void NgapTask::handleAssociationSetup(int amfId, int ascId, int inCount, int outCount)
{
    auto *amf = findAmfContext(amfId);
    if (amf != nullptr)
    {
        amf->association.associationId = amfId;
        amf->association.inStreams = inCount;
        amf->association.outStreams = outCount;
        amf->retryAttempt = 0;
        amf->retryScheduled = false;
        // The association is up: any reconnect timer for this endpoint is moot and must not open a second attempt.
        cancelAmfTimer(amf->reconnectTimerId);

        sendNgSetupRequest(amf->ctxId);
    }
}

void NgapTask::handleAssociationShutdown(int amfId)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    m_logger->err("Association terminated for AMF[%d]", amfId);
    m_logger->debug("Removing AMF context[%d]", amfId);

    const bool wasReady = amf->ngapReady;
    amf->state = EAmfState::NOT_CONNECTED;
    amf->ngapReady = false;
    // The association is gone: cancel the Setup deadline arm so it cannot retire a future attempt, but leave any
    // already-pending reconnect arm alone (it stays the single pending retry for this endpoint).
    cancelAmfTimer(amf->setupTimerId);
    // Retire this attempt's partial-reset requests/waiters so no old ACK can be delivered into a newer attempt.
    clearResetStateForAmf(amfId);
    // Retire any gNB-initiated Full/Partial Reset record (finish its guard/timer); a new attempt must not inherit an old one.
    clearGnbResetForAmf(amfId);
    // AMF overload policy is attempt-owned too: association loss retires it before any reconnect/fresh NG Setup.
    const bool overloadCleared = clearAmfOverloadPolicy(amfId, "association-shutdown");
    if (overloadCleared)
    {
        ++m_overloadRevision;
        publishOverloadPolicy("association-shutdown");
    }
    else
        refreshOverloadPolicyPublication("association-shutdown");

    auto w = std::make_unique<NmGnbSctp>(NmGnbSctp::CONNECTION_CLOSE);
    w->clientId = amfId;
    w->generation = amf->generation;
    m_base->sctpTask->push(std::move(w));

    // Release every UE owned by this association, regardless of profile, so a legacy association shutdown cannot leave
    // orphaned NGAP UE contexts referencing a deleted AMF. Radio/user-plane teardown messages stay profile-specific.
    std::vector<int> detached;
    for (const auto &[id, ue] : m_ueCtx)
    {
        if (!ue || ue->associatedAmfId != amfId)
            continue;
        if (m_base->config->rlsBearerAware)
        {
            auto release = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::AN_RELEASE);
            release->ueId = id;
            release->radioEpoch = ue->radioEpoch;
            m_base->rrcTask->push(std::move(release));
            auto cleanup = std::make_unique<NmGnbNgapToGtp>(NmGnbNgapToGtp::UE_CONTEXT_RELEASE);
            cleanup->ueId = id;
            m_base->gtpTask->push(std::move(cleanup));
        }
        detached.push_back(id);
    }
    for (const int id : detached)
        deleteUeContext(id);

    if (wasReady)
    {
        auto down = std::make_unique<NmGnbStatusUpdate>(NmGnbStatusUpdate::NGAP_IS_UP);
        down->isNgapUp = false;
        m_base->appTask->push(std::move(down));
    }

    // Keep the configured endpoint context and schedule a bounded reconnect for the same AMF (no gNB restart).
    scheduleReconnect(amfId);
}

void NgapTask::connectAmf(int amfId)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    // A fresh transport attempt must never inherit the retired attempt's overload policy.
    if (clearAmfOverloadPolicy(amfId, "connect-new-attempt"))
    {
        ++m_overloadRevision;
        publishOverloadPolicy("connect-new-attempt");
    }
    else
        refreshOverloadPolicyPublication("connect-new-attempt");
    // Allocate a fresh, unmixable transport generation for this attempt BEFORE issuing the connect request; every SCTP
    // event of this attempt carries it, so a late event from a previous attempt is rejected by generation.
    amf->generation++;
    cancelAmfTimer(amf->setupTimerId); // an old attempt's Setup deadline must not survive into this generation
    auto msg = std::make_unique<NmGnbSctp>(NmGnbSctp::CONNECTION_REQUEST);
    msg->clientId = amf->ctxId;
    msg->generation = amf->generation;
    msg->localAddress = m_base->config->ngapIp;
    msg->localPort = 0;
    msg->remoteAddress = amf->address;
    msg->remotePort = amf->port;
    msg->ppid = sctp::PayloadProtocolId::NGAP;
    msg->associatedTask = this;
    m_base->sctpTask->push(std::move(msg));
}

void NgapTask::scheduleReconnect(int amfId)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr || amf->retryScheduled)
        return;
    // Bounded exponential backoff: 200ms, 400ms, 800ms, ... capped at 5000ms. One pending attempt per endpoint; the
    // loop never stops permanently (a long outage keeps retrying at the capped rate).
    int64_t delayMs = 200;
    for (int i = 0; i < amf->retryAttempt && delayMs < 5000; ++i)
        delayMs = delayMs * 2 > 5000 ? 5000 : delayMs * 2;
    amf->retryAttempt++;
    amf->retryScheduled = true;
    m_logger->info("AMF[%d] unreachable; reconnect attempt %d scheduled in %lld ms", amfId, amf->retryAttempt,
                   static_cast<long long>(delayMs));
    amf->reconnectTimerId = armAmfTimer(AmfTimerArm::Kind::Reconnect, amfId, amf->generation, delayMs);
}

void NgapTask::onReconnectTimer(int amfId)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    // The timer dispatch already confirmed this arm is current (registered + same generation); consume the pending
    // flag.
    amf->retryScheduled = false;
    amf->reconnectTimerId = 0;
    if (amf->state != EAmfState::CONNECTED)
        connectAmf(amfId);
}

void NgapTask::handleConnectionFailed(int amfId)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    m_logger->warn("AMF[%d] SCTP connection failed; scheduling bounded reconnect", amfId);
    // No transport was installed by a failed connect, so retire without emitting a close.
    retireAmfAttempt(amfId, false, "connection-failed");
}

void NgapTask::onSetupTimeout(int amfId)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    if (amf->state != EAmfState::WAITING_NG_SETUP)
        return; // already connected or already retired by another path
    m_logger->warn("AMF[%d] NG Setup not received within deadline; retiring attempt and retrying", amfId);
    retireAmfAttempt(amfId, true, "setup-timeout");
}

void NgapTask::retireAmfAttempt(int amfId, bool closeTransport, const char *reason)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    // Invalidate this attempt's Setup arm first, so its pending deadline can never fire against a later attempt.
    cancelAmfTimer(amf->setupTimerId);
    if (closeTransport)
    {
        // Retire the live transport for this exact attempt before any new one can be installed. The generation tag
        // makes the SCTP task ignore the close if the entry has already moved on to a newer attempt.
        auto w = std::make_unique<NmGnbSctp>(NmGnbSctp::CONNECTION_CLOSE);
        w->clientId = amfId;
        w->generation = amf->generation;
        m_base->sctpTask->push(std::move(w));
    }
    amf->state = EAmfState::NOT_CONNECTED;
    amf->ngapReady = false;
    // Retiring an attempt clears only this owner's policy and publishes a non-enforcing snapshot for any remaining
    // readiness state; a later READY attempt starts clean.
    if (clearAmfOverloadPolicy(amfId, reason))
    {
        ++m_overloadRevision;
        publishOverloadPolicy(reason);
    }
    else
        refreshOverloadPolicyPublication(reason);
    m_logger->debug("AMF[%d] attempt retired (%s); scheduling bounded retry", amfId, reason);
    scheduleReconnect(amfId);
}

int NgapTask::armAmfTimer(AmfTimerArm::Kind kind, int amfId, int generation, int64_t delayMs)
{
    const int timerId = m_nextAmfTimerId++;
    m_amfTimers[timerId] = AmfTimerArm{kind, amfId, generation};
    if (!setTimer(timerId, delayMs))
    {
        m_amfTimers.erase(timerId); // the task is stopping: the arm was never installed
        return 0;
    }
    return timerId;
}

void NgapTask::cancelAmfTimer(int &timerId)
{
    if (timerId == 0)
        return;
    m_amfTimers.erase(timerId); // a later expiry of this id becomes a no-op
    timerId = 0;
}

void NgapTask::sendNgSetupRequest(int amfId)
{
    m_logger->debug("Sending NG Setup Request");

    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    amf->state = EAmfState::WAITING_NG_SETUP;

    // Bounded Setup wait: a silent/failed peer must not leave the attempt stuck in WAITING forever. Each entry into
    // WAITING arms a fresh, uniquely-identified deadline; a re-arm at the same stage first invalidates the previous
    // arm so only the newest deadline can ever fire for this attempt.
    cancelAmfTimer(amf->setupTimerId);
    amf->setupTimerId = armAmfTimer(AmfTimerArm::Kind::SetupDeadline, amf->ctxId, amf->generation, 5000);

    // TODO: this procedure also re-initialises the NGAP UE-related contexts (if any)
    //  and erases all related signalling connections in the two nodes like an NG Reset procedure would do.
    //  More on 38.413 8.7.1.1

    auto *globalGnbId = asn::New<ASN_NGAP_GlobalGNB_ID>();
    globalGnbId->gNB_ID.present = ASN_NGAP_GNB_ID_PR_gNB_ID;
    auto gnbIdLength = m_base->config->gnbIdLength;
    auto bitsToShift = 32 - gnbIdLength;
    asn::SetBitString(globalGnbId->gNB_ID.choice.gNB_ID, octet4{m_base->config->getGnbId() << bitsToShift},
                      static_cast<size_t>(gnbIdLength));
    asn::SetOctetString3(globalGnbId->pLMNIdentity, ngap_utils::PlmnToOctet3(m_base->config->plmn));

    auto *ieGlobalGnbId = asn::New<ASN_NGAP_NGSetupRequestIEs>();
    ieGlobalGnbId->id = ASN_NGAP_ProtocolIE_ID_id_GlobalRANNodeID;
    ieGlobalGnbId->criticality = ASN_NGAP_Criticality_reject;
    ieGlobalGnbId->value.present = ASN_NGAP_NGSetupRequestIEs__value_PR_GlobalRANNodeID;
    ieGlobalGnbId->value.choice.GlobalRANNodeID.present = ASN_NGAP_GlobalRANNodeID_PR_globalGNB_ID;
    ieGlobalGnbId->value.choice.GlobalRANNodeID.choice.globalGNB_ID = globalGnbId;

    auto *ieRanNodeName = asn::New<ASN_NGAP_NGSetupRequestIEs>();
    ieRanNodeName->id = ASN_NGAP_ProtocolIE_ID_id_RANNodeName;
    ieRanNodeName->criticality = ASN_NGAP_Criticality_ignore;
    ieRanNodeName->value.present = ASN_NGAP_NGSetupRequestIEs__value_PR_RANNodeName;
    asn::SetPrintableString(ieRanNodeName->value.choice.RANNodeName, m_base->config->name);

    auto *broadcastPlmn = asn::New<ASN_NGAP_BroadcastPLMNItem>();
    asn::SetOctetString3(broadcastPlmn->pLMNIdentity, ngap_utils::PlmnToOctet3(m_base->config->plmn));
    for (auto &nssai : m_base->config->nssai.slices)
    {
        auto *item = asn::New<ASN_NGAP_SliceSupportItem>();
        asn::SetOctetString1(item->s_NSSAI.sST, static_cast<uint8_t>(nssai.sst));
        if (nssai.sd.has_value())
        {
            item->s_NSSAI.sD = asn::New<ASN_NGAP_SD_t>();
            asn::SetOctetString3(*item->s_NSSAI.sD, octet3{nssai.sd.value()});
        }
        asn::SequenceAdd(broadcastPlmn->tAISliceSupportList, item);
    }

    auto *supportedTa = asn::New<ASN_NGAP_SupportedTAItem>();
    asn::SetOctetString3(supportedTa->tAC, octet3{m_base->config->tac});
    asn::SequenceAdd(supportedTa->broadcastPLMNList, broadcastPlmn);

    // For NTN cells, advertise the RAT-Information (orbit class) of this TAC
    // via the SupportedTAItem extension (38.413). This is the per-TAC signal
    // an AMF uses to classify NR-NTN access; it complements the per-UE
    // NRNTN-TAI-Information extension carried in UserLocationInformation.
    ASN_NGAP_RAT_Information_t ratInformation;
    if (CellAccessTypeToRatInformation(m_base->config->cellAccessType, ratInformation))
    {
        // iE_Extensions is generically typed; asn1c emits a specific container
        // type (named after its SEQUENCE position in the schema) which must be
        // cast to the generic pointer.
        auto *extContainer = asn::New<ASN_NGAP_ProtocolExtensionContainer_174P317>();
        supportedTa->iE_Extensions = reinterpret_cast<ASN_NGAP_ProtocolExtensionContainer *>(extContainer);

        auto *ext = asn::New<ASN_NGAP_SupportedTAItem_ExtIEs>();
        ext->id = ASN_NGAP_ProtocolIE_ID_id_RAT_Information;
        // RAT-Information is defined CRITICALITY reject in SupportedTAItem-ExtIEs
        // (3GPP TS 38.413); a receiver that cannot comprehend it must reject the
        // NG Setup rather than silently treat the cell as terrestrial.
        ext->criticality = ASN_NGAP_Criticality_reject;
        ext->extensionValue.present = ASN_NGAP_SupportedTAItem_ExtIEs__extensionValue_PR_RAT_Information;
        ext->extensionValue.choice.RAT_Information = ratInformation;

        asn::SequenceAdd(*extContainer, ext);
    }

    auto *ieSupportedTaList = asn::New<ASN_NGAP_NGSetupRequestIEs>();
    ieSupportedTaList->id = ASN_NGAP_ProtocolIE_ID_id_SupportedTAList;
    ieSupportedTaList->criticality = ASN_NGAP_Criticality_reject;
    ieSupportedTaList->value.present = ASN_NGAP_NGSetupRequestIEs__value_PR_SupportedTAList;
    asn::SequenceAdd(ieSupportedTaList->value.choice.SupportedTAList, supportedTa);

    auto *iePagingDrx = asn::New<ASN_NGAP_NGSetupRequestIEs>();
    iePagingDrx->id = ASN_NGAP_ProtocolIE_ID_id_DefaultPagingDRX;
    iePagingDrx->criticality = ASN_NGAP_Criticality_ignore;
    iePagingDrx->value.present = ASN_NGAP_NGSetupRequestIEs__value_PR_PagingDRX;
    iePagingDrx->value.choice.PagingDRX = ngap_utils::PagingDrxToAsn(m_base->config->pagingDrx);

    auto *pdu = asn::ngap::NewMessagePdu<ASN_NGAP_NGSetupRequest>(
        {ieGlobalGnbId, ieRanNodeName, ieSupportedTaList, iePagingDrx});

    sendNgapNonUe(amfId, pdu);
}

void NgapTask::receiveNgSetupResponse(int amfId, ASN_NGAP_NGSetupResponse *msg)
{
    m_logger->debug("NG Setup Response received");

    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    // Only a decoded response that arrives while this exact attempt is waiting for it may settle the attempt. A
    // duplicate, a late response after the attempt was already settled, or a response in any other state is a no-op.
    if (amf->state != EAmfState::WAITING_NG_SETUP)
    {
        m_logger->warn("Ignoring NG Setup Response for AMF[%d] in state %d (not waiting)", amfId,
                       static_cast<int>(amf->state));
        return;
    }

    // Settle once: retire this attempt's Setup deadline and any pending reconnect arm, then flip to READY.
    cancelAmfTimer(amf->setupTimerId);
    cancelAmfTimer(amf->reconnectTimerId);

    AssignDefaultAmfConfigs(amf, msg);

    amf->state = EAmfState::CONNECTED;
    amf->ngapReady = true;
    amf->retryAttempt = 0;
    amf->retryScheduled = false;
    // Fresh READY attempt never inherits a policy (defensive: retirement/connect already cleared it); only re-evaluate
    // whether an existing policy on another AMF must stop being published as this association became READY.
    if (clearAmfOverloadPolicy(amfId, "fresh-ng-setup"))
        ++m_overloadRevision;
    refreshOverloadPolicyPublication("fresh-ng-setup");
    m_logger->info("NG Setup procedure is successful (generation %d)", amf->generation);

    if (!m_isInitialized && std::all_of(m_amfCtx.begin(), m_amfCtx.end(),
                                        [](auto &amfCtx) { return amfCtx.second->state == EAmfState::CONNECTED; }))
    {
        m_isInitialized = true;

        auto update = std::make_unique<NmGnbStatusUpdate>(NmGnbStatusUpdate::NGAP_IS_UP);
        update->isNgapUp = true;
        m_base->appTask->push(std::move(update));

        m_base->rrcTask->push(std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::RADIO_POWER_ON));
    }
    else if (m_isInitialized)
    {
        // Recovery of an already-initialized gNB: re-announce NGAP up without re-initialising RRC/resources.
        auto update = std::make_unique<NmGnbStatusUpdate>(NmGnbStatusUpdate::NGAP_IS_UP);
        update->isNgapUp = true;
        m_base->appTask->push(std::move(update));
    }
}

void NgapTask::receiveNgSetupFailure(int amfId, ASN_NGAP_NGSetupFailure *msg)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    // A decoded failure only settles the attempt that is actually waiting for a Setup outcome. Late/duplicate
    // failures in any other state change nothing.
    if (amf->state != EAmfState::WAITING_NG_SETUP)
    {
        m_logger->warn("Ignoring NG Setup Failure for AMF[%d] in state %d (not waiting)", amfId,
                       static_cast<int>(amf->state));
        return;
    }

    auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_Cause);
    if (ie)
        m_logger->err("NG Setup procedure is failed. Cause: %s", ngap_utils::CauseToString(ie->Cause).c_str());
    else
        m_logger->err("NG Setup procedure is failed.");

    // A decoded failure retires the live transport before scheduling the single retry, exactly like a silent timeout.
    retireAmfAttempt(amfId, true, "setup-failure");
}

void NgapTask::receiveErrorIndication(int amfId, ASN_NGAP_ErrorIndication *msg)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
    {
        m_logger->err("Error indication received with not found AMF context");
        return;
    }

    auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_Cause);
    if (ie)
        m_logger->err("Error indication received. Cause: %s", ngap_utils::CauseToString(ie->Cause).c_str());
    else
        m_logger->err("Error indication received.");
}

void NgapTask::sendErrorIndication(int amfId, NgapCause cause, int ueId)
{
    auto ieCause = asn::New<ASN_NGAP_ErrorIndicationIEs>();
    ieCause->id = ASN_NGAP_ProtocolIE_ID_id_Cause;
    ieCause->criticality = ASN_NGAP_Criticality_ignore;
    ieCause->value.present = ASN_NGAP_ErrorIndicationIEs__value_PR_Cause;
    ngap_utils::ToCauseAsn_Ref(cause, ieCause->value.choice.Cause);

    m_logger->warn("Sending an error indication with cause: %s",
                   ngap_utils::CauseToString(ieCause->value.choice.Cause).c_str());

    auto *pdu = asn::ngap::NewMessagePdu<ASN_NGAP_ErrorIndication>({ieCause});

    if (ueId > 0)
        sendNgapUeAssociated(ueId, pdu);
    else
        sendNgapNonUe(amfId, pdu);
}

void NgapTask::receiveAmfConfigurationUpdate(int amfId, ASN_NGAP_AMFConfigurationUpdate *msg)
{
    m_logger->debug("AMF configuration update received");

    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;

    bool tnlModified = false;

    auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_AMF_TNLAssociationToAddList);
    if (ie && ie->AMF_TNLAssociationToAddList.list.count > 0)
        tnlModified = true;

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_AMF_TNLAssociationToRemoveList);
    if (ie && ie->AMF_TNLAssociationToRemoveList.list.count > 0)
        tnlModified = true;

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_AMF_TNLAssociationToUpdateList);
    if (ie && ie->AMF_TNLAssociationToUpdateList.list.count > 0)
        tnlModified = true;

    // TODO: AMF TNL modification is not supported
    if (tnlModified)
    {
        m_logger->err("TNL modification is not supported, rejecting AMF configuration update");

        auto *ieCause = asn::New<ASN_NGAP_AMFConfigurationUpdateFailureIEs>();
        ieCause->id = ASN_NGAP_ProtocolIE_ID_id_Cause;
        ieCause->criticality = ASN_NGAP_Criticality_ignore;
        ieCause->value.present = ASN_NGAP_AMFConfigurationUpdateFailureIEs__value_PR_Cause;
        ngap_utils::ToCauseAsn_Ref(NgapCause::Transport_unspecified, ieCause->value.choice.Cause);

        auto *pdu = asn::ngap::NewMessagePdu<ASN_NGAP_AMFConfigurationUpdateFailure>({ieCause});
        sendNgapNonUe(amfId, pdu);
    }
    else
    {
        AssignDefaultAmfConfigs(amf, msg);

        auto *ieList = asn::New<ASN_NGAP_AMFConfigurationUpdateAcknowledgeIEs>();
        ieList->id = ASN_NGAP_ProtocolIE_ID_id_AMF_TNLAssociationSetupList;
        ieList->criticality = ASN_NGAP_Criticality_ignore;
        ieList->value.present = ASN_NGAP_AMFConfigurationUpdateAcknowledgeIEs__value_PR_AMF_TNLAssociationSetupList;

        auto *pdu = asn::ngap::NewMessagePdu<ASN_NGAP_AMFConfigurationUpdateAcknowledge>({ieList});
        sendNgapNonUe(amfId, pdu);
    }
}

bool NgapTask::clearAmfOverloadPolicy(int amfId, const char *reason)
{
    auto *amf = findAmfContext(amfId);
    if (amf == nullptr || amf->overloadInfo.kind == EOverloadPolicyKind::NONE)
        return false;
    const auto old = amf->overloadInfo;
    amf->overloadInfo = {};
    m_logger->info("AMF overload policy cleared owner=%d generation=%d previous_revision=%llu action=%s reason=%s",
                   old.ownerAmfId, old.generation, static_cast<unsigned long long>(old.revision),
                   OverloadActionName(old.indication.action), reason);
    return true;
}

OverloadAdmissionPolicy NgapTask::computeOverloadAdmissionPolicy() const
{
    OverloadAdmissionPolicy snapshot{};
    snapshot.revision = m_overloadRevision;

    int readyCount = 0;
    NgapAmfContext *soleReady = nullptr;
    bool anyPolicy = false;
    for (const auto &entry : m_amfCtx)
    {
        auto *amf = entry.second;
        if (amf == nullptr)
            continue;
        if (amf->overloadInfo.kind != EOverloadPolicyKind::NONE)
            anyPolicy = true;
        if (amf->state == EAmfState::CONNECTED && amf->ngapReady && amf->generation != 0)
        {
            ++readyCount;
            soleReady = amf;
        }
    }

    if (readyCount == 1 && soleReady != nullptr &&
        soleReady->overloadInfo.kind == EOverloadPolicyKind::SUPPORTED_AMF_WIDE)
    {
        snapshot.enforce = true;
        snapshot.ownerAmfId = soleReady->ctxId;
        snapshot.generation = soleReady->generation;
        snapshot.action = soleReady->overloadInfo.indication.action;
        snapshot.reason = EOverloadPolicyReason::SINGLE_READY_SUPPORTED;
    }
    else if (readyCount == 1 && soleReady != nullptr &&
             soleReady->overloadInfo.kind == EOverloadPolicyKind::UNSUPPORTED)
    {
        snapshot.ownerAmfId = soleReady->ctxId;
        snapshot.generation = soleReady->generation;
        snapshot.reason = EOverloadPolicyReason::SINGLE_READY_UNSUPPORTED;
    }
    else if (readyCount > 1 && anyPolicy)
    {
        snapshot.reason = EOverloadPolicyReason::MULTIPLE_READY_AMFS;
    }
    return snapshot;
}

void NgapTask::publishOverloadPolicy(const char *trigger)
{
    auto snapshot = computeOverloadAdmissionPolicy();
    m_overloadPublished = snapshot;

    m_logger->info("NR AMF overload policy revision=%llu owner=%d generation=%d enforce=%d action=%s reason=%s "
                   "trigger=%s",
                   static_cast<unsigned long long>(snapshot.revision), snapshot.ownerAmfId, snapshot.generation,
                   snapshot.enforce ? 1 : 0, OverloadActionName(snapshot.action),
                   OverloadPolicyReasonName(snapshot.reason), trigger);

    if (m_base->rrcTask != nullptr)
    {
        auto w = std::make_unique<NmGnbNgapToRrc>(NmGnbNgapToRrc::AMF_OVERLOAD_POLICY);
        w->overloadPolicy = snapshot;
        m_base->rrcTask->push(std::move(w));
    }
}

void NgapTask::refreshOverloadPolicyPublication(const char *trigger)
{
    auto candidate = computeOverloadAdmissionPolicy();
    const auto &old = m_overloadPublished;
    const bool sameMeaning = candidate.enforce == old.enforce && candidate.ownerAmfId == old.ownerAmfId &&
                             candidate.generation == old.generation && candidate.action == old.action &&
                             candidate.reason == old.reason;
    if (sameMeaning)
        return;
    ++m_overloadRevision;
    publishOverloadPolicy(trigger);
}

bool NgapTask::overloadRejectsNewAccess(const NgapAmfContext &amf, int64_t cause) const
{
    if (!m_overloadPublished.enforce)
        return false;
    if (m_overloadPublished.ownerAmfId != amf.ctxId || m_overloadPublished.generation != amf.generation)
        return false;
    if (amf.state != EAmfState::CONNECTED || !amf.ngapReady || amf.generation == 0 ||
        amf.overloadInfo.kind != EOverloadPolicyKind::SUPPORTED_AMF_WIDE ||
        amf.overloadInfo.generation != amf.generation)
        return false;
    return EvaluateOverloadAdmission(m_overloadPublished, cause) == EOverloadAccessDecision::REJECT_RRC_ESTABLISHMENT;
}

void NgapTask::receiveOverloadStart(int amfId, int generation, uint16_t stream, ASN_NGAP_OverloadStart *msg)
{
    m_logger->debug("AMF overload start received");

    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    if (stream != 0)
    {
        m_logger->warn("AMF overload start ignored owner=%d generation=%d stream=%u reason=non-ue-stream-not-zero", amfId,
                       generation, static_cast<unsigned>(stream));
        return;
    }
    if (generation == 0 || generation != amf->generation)
    {
        m_logger->debug("AMF overload start ignored owner=%d generation=%d current=%d reason=stale-generation", amfId,
                        generation, amf->generation);
        return;
    }
    if (amf->state != EAmfState::CONNECTED || !amf->ngapReady)
    {
        m_logger->warn("AMF overload start ignored owner=%d generation=%d stream=%u reason=not-ready", amfId,
                       generation, static_cast<unsigned>(stream));
        return;
    }

    OverloadInfo info{};
    info.status = EOverloadStatus::OVERLOADED;
    bool actionKnown = false;

    auto *ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_AMFOverloadResponse);
    if (ie && ie->OverloadResponse.present == ASN_NGAP_OverloadResponse_PR_overloadAction)
    {
        info.actionPresent = true;
        switch (ie->OverloadResponse.choice.overloadAction)
        {
        case ASN_NGAP_OverloadAction_reject_non_emergency_mo_dt:
            info.indication.action = EOverloadAction::REJECT_NON_EMERGENCY_MO_DATA;
            actionKnown = true;
            break;
        case ASN_NGAP_OverloadAction_reject_rrc_cr_signalling:
            info.indication.action = EOverloadAction::REJECT_SIGNALLING;
            actionKnown = true;
            break;
        case ASN_NGAP_OverloadAction_permit_emergency_sessions_and_mobile_terminated_services_only:
            info.indication.action = EOverloadAction::ONLY_EMERGENCY_AND_MT;
            actionKnown = true;
            break;
        case ASN_NGAP_OverloadAction_permit_high_priority_sessions_and_mobile_terminated_services_only:
            info.indication.action = EOverloadAction::ONLY_HIGH_PRI_AND_MT;
            actionKnown = true;
            break;
        default:
            m_logger->warn("AMF overload action [%d] could not understand",
                           static_cast<int>(ie->OverloadResponse.choice.overloadAction));
            break;
        }
    }

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_AMFTrafficLoadReductionIndication);
    if (ie)
    {
        info.hasLoadReduction = true;
        info.indication.loadReductionPerc = static_cast<int>(ie->TrafficLoadReductionIndication);
    }

    ie = asn::ngap::GetProtocolIe(msg, ASN_NGAP_ProtocolIE_ID_id_OverloadStartNSSAIList);
    if (ie)
        info.hasNssaiList = true;

    // The four AMF-wide action-only shapes are implemented. Missing/unknown action, a percentage, or a slice list is
    // a valid replacement that stores no enforceable action (never stale previous policy, never reject-all).
    const bool supported = info.actionPresent && actionKnown && !info.hasLoadReduction && !info.hasNssaiList;
    info.kind = supported ? EOverloadPolicyKind::SUPPORTED_AMF_WIDE : EOverloadPolicyKind::UNSUPPORTED;
    info.supported = supported;
    info.ownerAmfId = amf->ctxId;
    info.generation = amf->generation;
    info.revision = ++m_overloadRevision;
    amf->overloadInfo = std::move(info);

    publishOverloadPolicy("overload-start");
    m_logger->info("AMF overload start accepted owner=%d generation=%d revision=%llu stream=%u action=%s "
                   "action_present=%d supported=%d has_load_reduction=%d load_reduction_perc=%d has_nssai_list=%d "
                   "kind=%s",
                   amf->ctxId, amf->generation, static_cast<unsigned long long>(amf->overloadInfo.revision),
                   static_cast<unsigned>(stream), OverloadActionName(amf->overloadInfo.indication.action),
                   amf->overloadInfo.actionPresent ? 1 : 0, amf->overloadInfo.supported ? 1 : 0,
                   amf->overloadInfo.hasLoadReduction ? 1 : 0, amf->overloadInfo.indication.loadReductionPerc,
                   amf->overloadInfo.hasNssaiList ? 1 : 0, OverloadPolicyKindName(amf->overloadInfo.kind));
}

void NgapTask::receiveOverloadStop(int amfId, int generation, uint16_t stream, ASN_NGAP_OverloadStop *msg)
{
    (void)msg;
    m_logger->debug("AMF overload stop received");

    auto *amf = findAmfContext(amfId);
    if (amf == nullptr)
        return;
    if (stream != 0)
    {
        m_logger->warn("AMF overload stop ignored owner=%d generation=%d stream=%u reason=non-ue-stream-not-zero", amfId,
                       generation, static_cast<unsigned>(stream));
        return;
    }
    if (generation == 0 || generation != amf->generation)
    {
        m_logger->debug("AMF overload stop ignored owner=%d generation=%d current=%d reason=stale-generation", amfId,
                        generation, amf->generation);
        return;
    }
    if (amf->state != EAmfState::CONNECTED || !amf->ngapReady)
    {
        m_logger->warn("AMF overload stop ignored owner=%d generation=%d stream=%u reason=not-ready", amfId,
                       generation, static_cast<unsigned>(stream));
        return;
    }
    if (amf->overloadInfo.kind == EOverloadPolicyKind::NONE)
    {
        m_logger->info("AMF overload stop idempotent owner=%d generation=%d revision=%llu reason=no-active-policy",
                       amfId, generation, static_cast<unsigned long long>(m_overloadRevision));
        return;
    }

    const auto old = amf->overloadInfo;
    clearAmfOverloadPolicy(amfId, "overload-stop");
    ++m_overloadRevision;
    publishOverloadPolicy("overload-stop");
    m_logger->info("AMF overload stop cleared owner=%d generation=%d previous_revision=%llu revision=%llu stream=%u "
                   "previous_action=%s",
                   amfId, generation, static_cast<unsigned long long>(old.revision),
                   static_cast<unsigned long long>(m_overloadRevision), static_cast<unsigned>(stream),
                   OverloadActionName(old.indication.action));
}

} // namespace nr::gnb
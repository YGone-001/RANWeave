#include "task.hpp"
#include <asn/rrc/ASN_RRC_RRCReject.h>
#include <asn/rrc/ASN_RRC_RRCReject-IEs.h>
#include <asn/rrc/ASN_RRC_RejectWaitTime.h>
#include <nr/common/bearer/rrc_config.hpp>
#include <nr/gnb/overload.hpp>

#include <nr/gnb/ngap/task.hpp>
#include <lib/rrc/encode.hpp>

#include <asn/ngap/ASN_NGAP_FiveG-S-TMSI.h>
#include <asn/rrc/ASN_RRC_BCCH-BCH-Message.h>
#include <asn/rrc/ASN_RRC_BCCH-DL-SCH-Message.h>
#include <asn/rrc/ASN_RRC_CellGroupConfig.h>
#include <asn/rrc/ASN_RRC_DL-CCCH-Message.h>
#include <asn/rrc/ASN_RRC_DL-DCCH-Message.h>
#include <asn/rrc/ASN_RRC_DLInformationTransfer-IEs.h>
#include <asn/rrc/ASN_RRC_DLInformationTransfer.h>
#include <asn/rrc/ASN_RRC_PCCH-Message.h>
#include <asn/rrc/ASN_RRC_Paging.h>
#include <asn/rrc/ASN_RRC_PagingRecord.h>
#include <asn/rrc/ASN_RRC_PagingRecordList.h>
#include <asn/rrc/ASN_RRC_RRCRelease-IEs.h>
#include <asn/rrc/ASN_RRC_RRCRelease.h>
#include <asn/rrc/ASN_RRC_RRCSetup-IEs.h>
#include <asn/rrc/ASN_RRC_RRCSetup.h>
#include <asn/rrc/ASN_RRC_RRCSetupComplete-IEs.h>
#include <asn/rrc/ASN_RRC_RRCSetupComplete.h>
#include <asn/rrc/ASN_RRC_RRCSetupRequest.h>
#include <asn/rrc/ASN_RRC_UL-CCCH-Message.h>
#include <asn/rrc/ASN_RRC_UL-CCCH1-Message.h>
#include <asn/rrc/ASN_RRC_UL-DCCH-Message.h>
#include <asn/rrc/ASN_RRC_ULInformationTransfer-IEs.h>
#include <asn/rrc/ASN_RRC_ULInformationTransfer.h>

namespace nr::gnb
{

void GnbRrcTask::applyOverloadPolicy(const OverloadAdmissionPolicy &policy)
{
    if (policy.revision < m_overloadPolicy.revision)
    {
        m_logger->debug("NR RRC ignoring stale AMF overload policy revision=%llu current=%llu",
                        static_cast<unsigned long long>(policy.revision),
                        static_cast<unsigned long long>(m_overloadPolicy.revision));
        return;
    }
    m_overloadPolicy = policy;
    m_logger->info("NR RRC AMF overload policy revision=%llu owner=%d generation=%d enforce=%d action=%s reason=%s "
                   "wait_time_s=%d",
                   static_cast<unsigned long long>(policy.revision), policy.ownerAmfId, policy.generation,
                   policy.enforce ? 1 : 0, OverloadActionName(policy.action), OverloadPolicyReasonName(policy.reason),
                   kOverloadRejectWaitTimeSeconds);
}

void GnbRrcTask::sendRrcReject(int ueId, bool includeOverloadWaitTime)
{
    if (m_config->rlsBearerAware)
    {
        auto it = m_radio.find(ueId);
        if (it != m_radio.end() && it->second.srb0)
            it->second.lastEpoch = it->second.srb0->epoch();
    }

    auto *pdu = asn::New<ASN_RRC_DL_CCCH_Message>();
    pdu->message.present = ASN_RRC_DL_CCCH_MessageType_PR_c1;
    auto &c1 = pdu->message.choice.c1;
    c1 = asn::NewFor(c1);
    c1->present = ASN_RRC_DL_CCCH_MessageType__c1_PR_rrcReject;
    auto &reject = c1->choice.rrcReject;
    reject = asn::NewFor(reject);
    reject->criticalExtensions.present = ASN_RRC_RRCReject__criticalExtensions_PR_rrcReject;
    auto &ies = reject->criticalExtensions.choice.rrcReject;
    ies = asn::NewFor(ies);
    if (includeOverloadWaitTime)
    {
        ies->waitTime = asn::New<ASN_RRC_RejectWaitTime_t>();
        *ies->waitTime = kOverloadRejectWaitTimeSeconds;
    }
    sendRrcMessage(ueId, pdu);
    asn::Free(asn_DEF_ASN_RRC_DL_CCCH_Message, pdu);
}

void GnbRrcTask::receiveRrcSetupRequest(int ueId, const ASN_RRC_RRCSetupRequest &msg)
{
    auto *ue = tryFindUe(ueId);
    if (ue)
    {
        // TODO: handle this more properly
        m_logger->warn("Discarding RRC Setup Request, UE context already exists");
        return;
    }

    if (msg.rrcSetupRequest.ue_Identity.present == ASN_RRC_InitialUE_Identity_PR_NOTHING)
    {
        m_logger->err("Bad constructed RRC message ignored");
        return;
    }

    // Existing cell-level barring keeps its exact no-waitTime RRCReject semantics.
    if (m_config->rlsBearerAware && m_isBarred)
    {
        sendRrcReject(ueId, false);
        return;
    }

    // AMF overload admission is evaluated synchronously in this task FIFO before createUe(): a rejected request
    // leaves no RRC UE context, SRB1, NGAP delivery, or queued retroactive rejection behind.
    const auto cause = static_cast<int64_t>(msg.rrcSetupRequest.establishmentCause);
    if (EvaluateOverloadAdmission(m_overloadPolicy, cause) == EOverloadAccessDecision::REJECT_RRC_ESTABLISHMENT)
    {
        m_logger->info("NR RRC overload reject UE[%d] cause=%lld action=%s revision=%llu owner=%d generation=%d "
                       "wait_time_s=%d",
                       ueId, static_cast<long long>(cause), OverloadActionName(m_overloadPolicy.action),
                       static_cast<unsigned long long>(m_overloadPolicy.revision), m_overloadPolicy.ownerAmfId,
                       m_overloadPolicy.generation, kOverloadRejectWaitTimeSeconds);
        sendRrcReject(ueId, true);
        return;
    }

    ue = createUe(ueId);

    if (msg.rrcSetupRequest.ue_Identity.present == ASN_RRC_InitialUE_Identity_PR_ng_5G_S_TMSI_Part1)
    {
        ue->initialId = asn::GetBitStringLong<39>(msg.rrcSetupRequest.ue_Identity.choice.ng_5G_S_TMSI_Part1);
        ue->isInitialIdSTmsi = true;
    }
    else
    {
        ue->initialId = asn::GetBitStringLong<39>(msg.rrcSetupRequest.ue_Identity.choice.randomValue);
        ue->isInitialIdSTmsi = false;
    }

    ue->establishmentCause = static_cast<int64_t>(msg.rrcSetupRequest.establishmentCause);

    // Prepare RRC Setup
    auto *pdu = asn::New<ASN_RRC_DL_CCCH_Message>();
    pdu->message.present = ASN_RRC_DL_CCCH_MessageType_PR_c1;
    pdu->message.choice.c1 = asn::NewFor(pdu->message.choice.c1);
    pdu->message.choice.c1->present = ASN_RRC_DL_CCCH_MessageType__c1_PR_rrcSetup;
    auto &rrcSetup = pdu->message.choice.c1->choice.rrcSetup = asn::New<ASN_RRC_RRCSetup>();
    rrcSetup->rrc_TransactionIdentifier = getNextTid();
    rrcSetup->criticalExtensions.present = ASN_RRC_RRCSetup__criticalExtensions_PR_rrcSetup;
    auto &rrcSetupIEs = rrcSetup->criticalExtensions.choice.rrcSetup = asn::New<ASN_RRC_RRCSetup_IEs>();

    if (m_config->rlsBearerAware)
    {
        auto &radio = m_radio.at(ueId);
        if (!bearer::WriteInitialSrb1(*rrcSetupIEs))
        {
            asn::Free(asn_DEF_ASN_RRC_DL_CCCH_Message, pdu);
            closeBearer(ueId);
            return;
        }
        radio.setupTid = rrcSetup->rrc_TransactionIdentifier;
        radio.lastEpoch = radio.srb0->epoch();
        radio.srb1 = std::make_unique<bearer::Srb>(rls::SignallingBearer::Srb1, rls::BearerDirection::Downlink,
                                                  radio.lastEpoch);
        radio.deadline = bearer::Now() + 3000;
    }
    else
    {
        ASN_RRC_CellGroupConfig masterCellGroup{};
        asn::SetOctetString(rrcSetupIEs->masterCellGroup,
                            rrc::encode::EncodeS(asn_DEF_ASN_RRC_CellGroupConfig, &masterCellGroup));
    }

    m_logger->info("RRC Setup for UE[%d]", ueId);

    sendRrcMessage(ueId, pdu);
    asn::Free(asn_DEF_ASN_RRC_DL_CCCH_Message, pdu);
}

void GnbRrcTask::receiveRrcSetupComplete(int ueId, const ASN_RRC_RRCSetupComplete &msg)
{
    auto *ue = findUe(ueId);
    if (!ue)
        return;

    if (msg.criticalExtensions.present != ASN_RRC_RRCSetupComplete__criticalExtensions_PR_rrcSetupComplete ||
        !msg.criticalExtensions.choice.rrcSetupComplete)
        return;
    auto setupComplete = msg.criticalExtensions.choice.rrcSetupComplete;
    if (m_config->rlsBearerAware)
    {
        auto &radio = m_radio.at(ueId);
        if (!radio.srb1 || radio.established || radio.setupTid != msg.rrc_TransactionIdentifier)
            return;
        radio.established = true;
        radio.srb0.reset();
        radio.deadline = bearer::Now() + 5000;
        m_logger->info("NR SRB1 PDCP12 AM12 SetupComplete accepted UE[%d] tid=%d", ueId, radio.setupTid);
    }

    if (msg.criticalExtensions.choice.rrcSetupComplete)
    {
        // Handle received 5G S-TMSI if any
        if (msg.criticalExtensions.choice.rrcSetupComplete->ng_5G_S_TMSI_Value)
        {
            ue->sTmsi = std::nullopt;

            auto &sTmsiValue = msg.criticalExtensions.choice.rrcSetupComplete->ng_5G_S_TMSI_Value;
            if (sTmsiValue->present == ASN_RRC_RRCSetupComplete_IEs__ng_5G_S_TMSI_Value_PR_ng_5G_S_TMSI)
            {
                ue->sTmsi = GutiMobileIdentity::FromSTmsi(asn::GetBitStringLong<48>(sTmsiValue->choice.ng_5G_S_TMSI));
            }
            else if (sTmsiValue->present == ASN_RRC_RRCSetupComplete_IEs__ng_5G_S_TMSI_Value_PR_ng_5G_S_TMSI_Part2)
            {
                if (ue->isInitialIdSTmsi)
                {
                    int64_t part2 = asn::GetBitStringLong<9>(sTmsiValue->choice.ng_5G_S_TMSI_Part2);
                    ue->sTmsi = GutiMobileIdentity::FromSTmsi((part2 << 39) | (ue->initialId));
                }
            }
        }
    }

    auto w = std::make_unique<NmGnbRrcToNgap>(NmGnbRrcToNgap::INITIAL_NAS_DELIVERY);
    w->ueId = ueId;
    w->radioEpoch = m_config->rlsBearerAware ? m_radio.at(ueId).lastEpoch : 0;
    w->pdu = asn::GetOctetString(setupComplete->dedicatedNAS_Message);
    w->rrcEstablishmentCause = ue->establishmentCause;
    w->sTmsi = ue->sTmsi;

    m_base->ngapTask->push(std::move(w));
}

} // namespace nr::gnb

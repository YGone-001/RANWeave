#include "task.hpp"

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

void GnbRrcTask::handleDownlinkNasDelivery(int ueId, const OctetString &nasPdu)
{
    if (m_config->rlsBearerAware)
    {
        auto it = m_radio.find(ueId);
        if (it == m_radio.end() || !it->second.established || it->second.releasing || it->second.securityTransaction)
            return;
    }
    auto *pdu = asn::New<ASN_RRC_DL_DCCH_Message>();
    pdu->message.present = ASN_RRC_DL_DCCH_MessageType_PR_c1;
    pdu->message.choice.c1 =
        asn::New<ASN_RRC_DL_DCCH_MessageType_t::ASN_RRC_DL_DCCH_MessageType_u::ASN_RRC_DL_DCCH_MessageType__c1>();
    pdu->message.choice.c1->present = ASN_RRC_DL_DCCH_MessageType__c1_PR_dlInformationTransfer;
    pdu->message.choice.c1->choice.dlInformationTransfer = asn::New<ASN_RRC_DLInformationTransfer>();

    auto &c1 = pdu->message.choice.c1->choice.dlInformationTransfer->criticalExtensions;
    c1.present = ASN_RRC_DLInformationTransfer__criticalExtensions_PR_dlInformationTransfer;
    c1.choice.dlInformationTransfer = asn::New<ASN_RRC_DLInformationTransfer_IEs>();
    c1.choice.dlInformationTransfer->dedicatedNAS_Message = asn::New<ASN_RRC_DedicatedNAS_Message_t>();
    asn::SetOctetString(*c1.choice.dlInformationTransfer->dedicatedNAS_Message, nasPdu);

    sendRrcMessage(ueId, pdu);
    asn::Free(asn_DEF_ASN_RRC_DL_DCCH_Message, pdu);
}

void GnbRrcTask::deliverUplinkNas(int ueId, OctetString &&nasPdu)
{
    auto w = std::make_unique<NmGnbRrcToNgap>(NmGnbRrcToNgap::UPLINK_NAS_DELIVERY);
    w->ueId = ueId;
    if (m_config->rlsBearerAware)
        w->radioEpoch = m_radio.at(ueId).lastEpoch;
    w->pdu = std::move(nasPdu);
    m_base->ngapTask->push(std::move(w));
}

void GnbRrcTask::receiveUplinkInformationTransfer(int ueId, const ASN_RRC_ULInformationTransfer &msg)
{
    if (msg.criticalExtensions.present == ASN_RRC_ULInformationTransfer__criticalExtensions_PR_ulInformationTransfer &&
        msg.criticalExtensions.choice.ulInformationTransfer &&
        msg.criticalExtensions.choice.ulInformationTransfer->dedicatedNAS_Message &&
        (!m_config->rlsBearerAware || m_radio.at(ueId).established))
        deliverUplinkNas(
            ueId, asn::GetOctetString(*msg.criticalExtensions.choice.ulInformationTransfer->dedicatedNAS_Message));
}

void GnbRrcTask::notifyReleaseComplete(int ueId, uint64_t epoch, uint64_t transaction)
{
    auto w = std::make_unique<NmGnbRrcToNgap>(NmGnbRrcToNgap::AN_RELEASE_COMPLETE);
    w->ueId = ueId;
    w->radioEpoch = epoch;
    w->transaction = transaction;
    m_base->ngapTask->push(std::move(w));
}

void GnbRrcTask::releaseConnection(int ueId, uint64_t epoch, uint64_t transaction)
{
    m_logger->info("Releasing RRC connection for UE[%d]", ueId);

    if (m_config->rlsBearerAware)
    {
        auto it = m_radio.find(ueId);
        if (it == m_radio.end() || !it->second.srb1)
        {
            // No active radio resources to release: local cleanup is already complete.
            if (transaction != 0)
                notifyReleaseComplete(ueId, epoch, transaction);
            return;
        }
        if (it->second.releasing)
        {
            // A release is already in flight (for example from a DRB access failure). Attach this NGAP transaction to
            // the in-flight release so its eventual closeBearer() acknowledges the barrier instead of dropping the ack.
            if (transaction != 0)
            {
                it->second.releaseTransaction = transaction;
                it->second.releaseEpoch = epoch;
            }
            return;
        }
        if (transaction != 0)
        {
            it->second.releaseTransaction = transaction;
            it->second.releaseEpoch = epoch;
        }
        if (it->second.securityTransaction)
        {
            closeBearer(ueId); // closeBearer acknowledges the stored transaction
            return;
        }
        if (it->second.dataTransaction)
        {
            finishData(ueId, it->second.lastEpoch, it->second.dataTransaction->token, false);
            it->second.dataTransaction.reset();
        }
        it->second.releasing = true;
        it->second.deadline = bearer::Now() + 1500;
    }

    // Send RRC Release message
    auto *pdu = asn::New<ASN_RRC_DL_DCCH_Message>();
    pdu->message.present = ASN_RRC_DL_DCCH_MessageType_PR_c1;
    pdu->message.choice.c1 = asn::NewFor(pdu->message.choice.c1);
    pdu->message.choice.c1->present = ASN_RRC_DL_DCCH_MessageType__c1_PR_rrcRelease;
    auto &rrcRelease = pdu->message.choice.c1->choice.rrcRelease = asn::New<ASN_RRC_RRCRelease>();
    rrcRelease->rrc_TransactionIdentifier = getNextTid();
    rrcRelease->criticalExtensions.present = ASN_RRC_RRCRelease__criticalExtensions_PR_rrcRelease;
    rrcRelease->criticalExtensions.choice.rrcRelease = asn::New<ASN_RRC_RRCRelease_IEs>();

    sendRrcMessage(ueId, pdu);
    asn::Free(asn_DEF_ASN_RRC_DL_DCCH_Message, pdu);

    if (!m_config->rlsBearerAware)
    {
        m_ueCtx.erase(ueId);
        if (transaction != 0)
            notifyReleaseComplete(ueId, epoch, transaction);
    }
}

void GnbRrcTask::handleRadioLinkFailure(int ueId)
{
    if (m_config->rlsBearerAware)
    {
        const auto it = m_radio.find(ueId);
        if (it == m_radio.end() || !it->second.srb1)
            return;
        if (it->second.securityTransaction)
        {
            finishSecurity(ueId, it->second.lastEpoch, it->second.securityTransaction, false);
            closeBearer(ueId);
            return;
        }
        if (it->second.releasing)
        {
            closeBearer(ueId);
            return;
        }
    }
    // Notify NGAP task
    auto w = std::make_unique<NmGnbRrcToNgap>(NmGnbRrcToNgap::RADIO_LINK_FAILURE);
    w->ueId = ueId;
    if (m_config->rlsBearerAware)
        w->radioEpoch = m_radio.at(ueId).lastEpoch;
    m_base->ngapTask->push(std::move(w));
    if (m_config->rlsBearerAware)
        closeBearer(ueId);
    else
        m_ueCtx.erase(ueId);
}

void GnbRrcTask::handlePaging(const asn::Unique<ASN_NGAP_FiveG_S_TMSI> &tmsi,
                              const asn::Unique<ASN_NGAP_TAIListForPaging> &taiList)
{
    // Construct and send a Paging message
    auto *pdu = asn::New<ASN_RRC_PCCH_Message>();
    pdu->message.present = ASN_RRC_PCCH_MessageType_PR_c1;
    pdu->message.choice.c1 = asn::NewFor(pdu->message.choice.c1);
    pdu->message.choice.c1->present = ASN_RRC_PCCH_MessageType__c1_PR_paging;
    auto &paging = pdu->message.choice.c1->choice.paging = asn::New<ASN_RRC_Paging>();

    auto *record = asn::New<ASN_RRC_PagingRecord>();
    record->ue_Identity.present = ASN_RRC_PagingUE_Identity_PR_ng_5G_S_TMSI;

    OctetString tmsiOctets{};
    tmsiOctets.appendOctet2(bits::Ranged16({
        {10, asn::GetBitStringInt<10>(tmsi->aMFSetID)},
        {6, asn::GetBitStringInt<6>(tmsi->aMFPointer)},
    }));
    tmsiOctets.append(asn::GetOctetString(tmsi->fiveG_TMSI));

    asn::SetBitString(record->ue_Identity.choice.ng_5G_S_TMSI, tmsiOctets);

    paging->pagingRecordList = asn::NewFor(paging->pagingRecordList);
    asn::SequenceAdd(*paging->pagingRecordList, record);

    sendRrcMessage(pdu);
    asn::Free(asn_DEF_ASN_RRC_PCCH_Message, pdu);
}

} // namespace nr::gnb
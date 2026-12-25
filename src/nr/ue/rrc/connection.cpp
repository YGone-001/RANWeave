#include "task.hpp"
#include <nr/common/bearer/rrc_config.hpp>

#include <lib/rrc/encode.hpp>
#include <nr/ue/nas/task.hpp>
#include <nr/ue/nts.hpp>
#include <utils/random.hpp>
#include <utils/common.hpp>

#include <asn/rrc/ASN_RRC_RRCReject.h>
#include <asn/rrc/ASN_RRC_RRCReject-IEs.h>
#include <asn/rrc/ASN_RRC_RejectWaitTime.h>
#include <asn/rrc/ASN_RRC_RRCSetup-IEs.h>
#include <asn/rrc/ASN_RRC_RRCSetup.h>
#include <asn/rrc/ASN_RRC_RRCSetupComplete-IEs.h>
#include <asn/rrc/ASN_RRC_RRCSetupComplete.h>
#include <asn/rrc/ASN_RRC_RRCSetupRequest-IEs.h>
#include <asn/rrc/ASN_RRC_RRCSetupRequest.h>

namespace nr::ue
{

static ASN_RRC_UL_CCCH_Message *ConstructSetupRequest(ASN_RRC_InitialUE_Identity_t initialUeId,
                                                      ASN_RRC_EstablishmentCause_t establishmentCause)
{
    auto *pdu = asn::New<ASN_RRC_UL_CCCH_Message>();
    pdu->message.present = ASN_RRC_UL_CCCH_MessageType_PR_c1;
    pdu->message.choice.c1 = asn::NewFor(pdu->message.choice.c1);
    pdu->message.choice.c1->present = ASN_RRC_UL_CCCH_MessageType__c1_PR_rrcSetupRequest;

    auto &r = pdu->message.choice.c1->choice.rrcSetupRequest = asn::New<ASN_RRC_RRCSetupRequest>();
    asn::DeepCopy(asn_DEF_ASN_RRC_InitialUE_Identity, initialUeId, &r->rrcSetupRequest.ue_Identity);
    r->rrcSetupRequest.establishmentCause = establishmentCause;
    asn::SetSpareBits<1>(r->rrcSetupRequest.spare);

    return pdu;
}

void UeRrcTask::startConnectionEstablishment(OctetString &&nasPdu)
{
    /* Check the protocol state */
    if (m_state != ERrcState::RRC_IDLE)
    {
        m_logger->err("RRC establishment could not start, UE not in RRC-IDLE state");
        handleEstablishmentFailure();
        return;
    }

    // T302 is a real monotonic access gate: no immediate/forced retry while running, independent of the NAS
    // procedure's own T3511/backoff. The upper layer failure notification was already delivered on RRCReject.
    if (m_timers.t302.isRunning())
    {
        m_logger->info("RRC establishment blocked by T302 remaining_s=%d", m_timers.t302.getRemaining());
        return;
    }

    /* Check the current cell */
    int activeCell = m_base->shCtx.currentCell.get<int>([](auto &item) { return item.cellId; });
    if (activeCell == 0)
    {
        m_logger->err("RRC establishment could not start, no active cell");
        handleEstablishmentFailure();
        return;
    }

    /* Handle Initial UE Identity (S-TMSI or 39-bit random value) */
    std::optional<GutiMobileIdentity> gutiOrTmsi = m_base->shCtx.providedGuti.get();
    if (!gutiOrTmsi)
        gutiOrTmsi = m_base->shCtx.providedTmsi.get();

    if (gutiOrTmsi)
    {
        m_initialId.present = ASN_RRC_InitialUE_Identity_PR_ng_5G_S_TMSI_Part1;
        asn::SetBitStringLong<39>(static_cast<int64_t>(gutiOrTmsi->tmsi) |
                                      (static_cast<int64_t>(gutiOrTmsi->amfPointer & 0b1111111) << 32ull),
                                  m_initialId.choice.ng_5G_S_TMSI_Part1);
    }
    else
    {
        m_initialId.present = ASN_RRC_InitialUE_Identity_PR_randomValue;
        asn::SetBitStringLong<39>(Random::Mixed(m_base->config->getNodeName()).nextL(), m_initialId.choice.randomValue);
    }

    /* Set the Initial NAS PDU */
    m_initialNasPdu = std::move(nasPdu);

    /* Send the message */
    m_logger->debug("Sending RRC Setup Request");

    auto *rrcSetupRequest =
        ConstructSetupRequest(m_initialId, static_cast<ASN_RRC_EstablishmentCause_t>(m_establishmentCause));
    if (m_base->config->rlsBearerAware)
    {
        auto stagedAsKey = std::move(m_initialAsKey);
        resetBearers();
        m_initialAsKey = std::move(stagedAsKey);
        m_radioCell = activeCell;
        m_srb0 = std::make_unique<bearer::Srb>(rls::SignallingBearer::Srb0, rls::BearerDirection::Uplink,
                                              ++m_nextRadioEpoch);
        m_radioDeadline = bearer::Now() + 3000;
    }
    sendRrcMessage(activeCell, rrcSetupRequest);
    asn::Free(asn_DEF_ASN_RRC_UL_CCCH_Message, rrcSetupRequest);
}

void UeRrcTask::receiveRrcSetup(int cellId, const ASN_RRC_RRCSetup &msg)
{
    if (!isActiveCell(cellId))
        return;

    if (m_lastSetupReq != ERrcLastSetupRequest::SETUP_REQUEST)
    {
        // TODO
        return;
    }

    if (m_base->config->rlsBearerAware)
    {
        if (!m_srb0 || m_srb1 || msg.criticalExtensions.present != ASN_RRC_RRCSetup__criticalExtensions_PR_rrcSetup ||
            !bearer::HasInitialSrb1(*msg.criticalExtensions.choice.rrcSetup))
        {
            m_logger->warn("NR SRB1 RRCSetup configuration rejected");
            handleEstablishmentFailure();
            return;
        }
        m_srb1 = std::make_unique<bearer::Srb>(rls::SignallingBearer::Srb1, rls::BearerDirection::Uplink,
                                              m_srb0->epoch());
        m_srb0.reset();
        m_radioDeadline.reset();
        m_logger->info("NR SRB1 configured from RRCSetup LCID=1 PDCP12 AM12 epoch=%llu",
                       static_cast<unsigned long long>(m_srb1->epoch()));
    }

    auto *pdu = asn::New<ASN_RRC_UL_DCCH_Message>();
    pdu->message.present = ASN_RRC_UL_DCCH_MessageType_PR_c1;
    pdu->message.choice.c1 = asn::NewFor(pdu->message.choice.c1);
    pdu->message.choice.c1->present = ASN_RRC_UL_DCCH_MessageType__c1_PR_rrcSetupComplete;

    auto &setupComplete = pdu->message.choice.c1->choice.rrcSetupComplete = asn::New<ASN_RRC_RRCSetupComplete>();
    setupComplete->rrc_TransactionIdentifier = msg.rrc_TransactionIdentifier;
    setupComplete->criticalExtensions.present = ASN_RRC_RRCSetupComplete__criticalExtensions_PR_rrcSetupComplete;

    auto &ies = setupComplete->criticalExtensions.choice.rrcSetupComplete = asn::New<ASN_RRC_RRCSetupComplete_IEs>();
    ies->selectedPLMN_Identity = 1;
    asn::SetOctetString(ies->dedicatedNAS_Message, m_initialNasPdu);

    /* Send S-TMSI if available */
    std::optional<GutiMobileIdentity> gutiOrTmsi = m_base->shCtx.providedGuti.get();
    if (!gutiOrTmsi)
        gutiOrTmsi = m_base->shCtx.providedTmsi.get();
    if (gutiOrTmsi)
    {
        auto &sTmsi = setupComplete->criticalExtensions.choice.rrcSetupComplete->ng_5G_S_TMSI_Value =
            asn::New<ASN_RRC_RRCSetupComplete_IEs::ASN_RRC_RRCSetupComplete_IEs__ng_5G_S_TMSI_Value>();
        sTmsi->present = ASN_RRC_RRCSetupComplete_IEs__ng_5G_S_TMSI_Value_PR_ng_5G_S_TMSI;
        asn::SetBitStringLong<48>(gutiOrTmsi->toTmsiValue(), sTmsi->choice.ng_5G_S_TMSI);
    }

    m_initialNasPdu = {};
    sendRrcMessage(pdu);
    asn::Free(asn_DEF_ASN_RRC_UL_DCCH_Message, pdu);

    if (m_base->config->rlsBearerAware && !m_srb1)
        return;
    m_logger->info("RRC connection established");
    switchState(ERrcState::RRC_CONNECTED);
    auto established = std::make_unique<NmUeRrcToNas>(NmUeRrcToNas::RRC_CONNECTION_SETUP);
    established->radioEpoch = m_srb1 ? m_srb1->epoch() : 0;
    m_base->nasTask->push(std::move(established));
}

void UeRrcTask::receiveRrcReject(int cellId, const ASN_RRC_RRCReject &msg)
{
    if (!isActiveCell(cellId))
        return;

    bool hasWaitTime = false;
    int waitSeconds = 0;
    const auto &ce = msg.criticalExtensions;
    if (ce.present == ASN_RRC_RRCReject__criticalExtensions_PR_rrcReject && ce.choice.rrcReject &&
        ce.choice.rrcReject->waitTime)
    {
        const auto value = static_cast<int>(*ce.choice.rrcReject->waitTime);
        if (value >= 1 && value <= 16)
        {
            hasWaitTime = true;
            waitSeconds = value;
            m_logger->err("RRC Reject received waitTime=%d seconds", waitSeconds);
        }
        else
        {
            m_logger->warn("RRC Reject received waitTime=%d out of range ignored", value);
        }
    }
    else
    {
        m_logger->err("RRC Reject received waitTime=absent");
    }

    handleEstablishmentFailure();
    if (hasWaitTime)
        armT302(waitSeconds);
}

void UeRrcTask::receiveRrcRelease(const ASN_RRC_RRCRelease &msg)
{
    m_logger->debug("RRC Release received");
    resetBearers();
    m_state = ERrcState::RRC_IDLE;
    m_base->nasTask->push(std::make_unique<NmUeRrcToNas>(NmUeRrcToNas::RRC_CONNECTION_RELEASE));
}

void UeRrcTask::handleEstablishmentFailure()
{
    resetBearers();
    m_initialNasPdu = {};
    m_lastSetupReq = {};
    m_base->nasTask->push(std::make_unique<NmUeRrcToNas>(NmUeRrcToNas::RRC_ESTABLISHMENT_FAILURE));
}

bool UeRrcTask::isAccessBarredByT302() const
{
    return m_timers.t302.isRunning();
}

int UeRrcTask::t302RemainingSeconds() const
{
    return m_timers.t302.getRemaining();
}

void UeRrcTask::armT302(int waitSeconds)
{
    if (waitSeconds < 1 || waitSeconds > 16)
        return;
    m_timers.t302.startWithInterval(waitSeconds);
    setTimer(TIMER_ID_T302, waitSeconds * 1000LL);
    m_logger->info("RRC T302 started waitTime=%d seconds remaining_s=%d", waitSeconds,
                   m_timers.t302.getRemaining());
}

void UeRrcTask::onT302TimerExpired()
{
    if (!m_timers.t302.isRunning())
    {
        m_logger->debug("RRC T302 stale timer event ignored reason=not-running");
        return;
    }
    if (m_timers.t302.performTick())
    {
        m_logger->info("RRC T302 expired access eligible expiry_count=%d", m_timers.t302.getExpiryCount());
    }
    else
    {
        // An early/obsolete timer event from a prior lifecycle must not shorten the current monotonic T302.
        m_logger->debug("RRC T302 stale timer event ignored remaining_s=%d", m_timers.t302.getRemaining());
    }
}

void UeRrcTask::stopT302(const char *reason)
{
    if (!m_timers.t302.isRunning())
        return;
    m_timers.t302.stop();
    m_logger->info("RRC T302 stopped reason=%s", reason);
}

} // namespace nr::ue

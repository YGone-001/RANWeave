#include "task.hpp"

#include <sstream>

#include <nr/gnb/app/task.hpp>
#include <nr/gnb/sctp/task.hpp>

namespace nr::gnb
{

extern "C" void ngap_partial_reset_aper_length_fix(void);

NgapTask::NgapTask(TaskBase *base) : m_base{base}, m_ueNgapIdCounter{}, m_downlinkTeidCounter{}, m_isInitialized{}
{
    m_logger = base->logBase->makeUniqueLogger("ngap");
    // Apply the standard X.691 §11.9.3 length-determinant fix before any inbound NG Reset is decoded (the SCTP payload is
    // decoded in handleSctpMessage, before receiveNgReset runs), so the correct branch is active for this process.
    ngap_partial_reset_aper_length_fix();
}

void NgapTask::onStart()
{
    for (auto &amfConfig : m_base->config->amfConfigs)
        createAmfContext(amfConfig);
    if (m_amfCtx.empty())
        m_logger->warn("No AMF configuration is provided");

    for (auto &amfCtx : m_amfCtx)
        connectAmf(amfCtx.second->ctxId);
}

void NgapTask::onLoop()
{
    auto msg = take();
    if (!msg)
        return;

    switch (msg->msgType)
    {
    case NtsMessageType::GNB_RRC_TO_NGAP: {
        auto &w = dynamic_cast<NmGnbRrcToNgap &>(*msg);
        switch (w.present)
        {
        case NmGnbRrcToNgap::INITIAL_NAS_DELIVERY: {
            handleInitialNasTransport(w.ueId, w.pdu, w.rrcEstablishmentCause, w.sTmsi, w.radioEpoch);
            break;
        }
        case NmGnbRrcToNgap::UPLINK_NAS_DELIVERY: {
            auto *ue = findUeContext(w.ueId);
            if (ue && ue->radioEpoch == w.radioEpoch)
                handleUplinkNasTransport(w.ueId, w.pdu);
            break;
        }
        case NmGnbRrcToNgap::DRB_RESULT:
            completeData(w);
            break;
        case NmGnbRrcToNgap::SECURITY_RESULT:
            securityResult(w);
            break;
        case NmGnbRrcToNgap::AN_RELEASE_COMPLETE:
            completeReleaseFromRrc(w);
            break;
        case NmGnbRrcToNgap::RADIO_LINK_FAILURE: {
            auto *ue = findUeContext(w.ueId);
            if (ue && ue->radioEpoch == w.radioEpoch)
                handleRadioLinkFailure(w.ueId);
            break;
        }
        }
        break;
    }
    case NtsMessageType::GNB_GTP_TO_NGAP: {
        auto &w = static_cast<NmGnbGtpToNgap &>(*msg);
        if (w.ueReleased)
            completeReleaseFromGtp(w);
        else
            completeDataTransport(w);
        break;
    }
    case NtsMessageType::GNB_SCTP: {
        auto &w = dynamic_cast<NmGnbSctp &>(*msg);
        auto *amf = findAmfContext(w.clientId);
        if (amf == nullptr || (w.generation != 0 && w.generation != amf->generation))
        {
            if (amf != nullptr)
                m_logger->debug("Dropping stale SCTP event (generation %d, current %d) for AMF[%d]", w.generation,
                                amf->generation, w.clientId);
            break;
        }
        switch (w.present)
        {
        case NmGnbSctp::ASSOCIATION_SETUP:
            handleAssociationSetup(w.clientId, w.associationId, w.inStreams, w.outStreams);
            break;
        case NmGnbSctp::RECEIVE_MESSAGE:
            // Inbound wire traffic must carry the exact current attempt generation: the generic generation-0
            // compatibility bypass must never let an unattributed/late message settle a gNB-initiated Reset ACK.
            if (w.generation == 0 || w.generation != amf->generation)
            {
                m_logger->debug("Dropping inbound SCTP message with unbound/stale generation %d (current %d) for AMF[%d]",
                                w.generation, amf->generation, w.clientId);
                break;
            }
            handleSctpMessage(w.clientId, w.stream, w.buffer);
            break;
        case NmGnbSctp::ASSOCIATION_SHUTDOWN:
            handleAssociationShutdown(w.clientId);
            break;
        case NmGnbSctp::CONNECTION_FAILED:
            handleConnectionFailed(w.clientId);
            break;
        default:
            m_logger->unhandledNts(*msg);
            break;
        }
        break;
    }
    case NtsMessageType::TIMER_EXPIRED: {
        auto &t = static_cast<NmTimerExpired &>(*msg);
        // Act only on an arm that is currently registered, and only once. A cancelled (retired/superseded) arm was
        // erased from the registry, so its late expiry is a no-op no matter what the shared context fields say.
        auto armIt = m_amfTimers.find(t.timerId);
        if (armIt == m_amfTimers.end())
            break;
        auto arm = armIt->second;
        m_amfTimers.erase(armIt); // consume this notification exactly once
        auto *amf = findAmfContext(arm.amfId);
        if (amf == nullptr || arm.generation != amf->generation)
            break; // the attempt this arm belonged to is gone or has been replaced by a newer generation
        if (arm.kind == AmfTimerArm::Kind::SetupDeadline)
            onSetupTimeout(arm.amfId);
        else if (arm.kind == AmfTimerArm::Kind::GnbResetDeadline)
            onGnbResetTimeout(arm.amfId);
        else
            onReconnectTimer(arm.amfId);
        break;
    }
    case NtsMessageType::GNB_NGAP_MGMT: {
        auto &w = dynamic_cast<NmGnbNgapMgmt &>(*msg);
        handleGnbMgmt(w);
        break;
    }
    default: {
        m_logger->unhandledNts(*msg);
        break;
    }
    }
}

void NgapTask::onQuit()
{
    for (auto &i : m_ueCtx)
        delete i.second;
    for (auto &i : m_amfCtx)
        delete i.second;
    m_ueCtx.clear();
    m_amfCtx.clear();
}

} // namespace nr::gnb

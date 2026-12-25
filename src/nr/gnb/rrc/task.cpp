#include "task.hpp"

#include <nr/gnb/nts.hpp>
#include <nr/gnb/rls/task.hpp>
#include <lib/rrc/encode.hpp>

#include <asn/rrc/ASN_RRC_DLInformationTransfer-IEs.h>
#include <asn/rrc/ASN_RRC_DLInformationTransfer.h>

static constexpr const int TIMER_ID_SI_BROADCAST = 1;
static constexpr const int TIMER_PERIOD_SI_BROADCAST = 10'000;

namespace nr::gnb
{

GnbRrcTask::GnbRrcTask(TaskBase *base) : m_base{base}, m_ueCtx{}, m_tidCounter{}
{
    m_logger = base->logBase->makeUniqueLogger("rrc");
    m_config = m_base->config;
}

void GnbRrcTask::onStart()
{
    setTimer(TIMER_ID_SI_BROADCAST, TIMER_PERIOD_SI_BROADCAST);
}

void GnbRrcTask::onQuit()
{
    m_radio.clear();
    m_ueCtx.clear();
}

void GnbRrcTask::onLoop()
{
    auto msg = take();
    if (!msg)
        return;

    switch (msg->msgType)
    {
    case NtsMessageType::GNB_RLS_TO_RRC: {
        handleRlsSapMessage(dynamic_cast<NmGnbRlsToRrc &>(*msg));
        break;
    }
    case NtsMessageType::GNB_NGAP_TO_RRC: {
        auto &w = dynamic_cast<NmGnbNgapToRrc &>(*msg);
        switch (w.present)
        {
        case NmGnbNgapToRrc::RADIO_POWER_ON: {
            m_isBarred = false;
            triggerSysInfoBroadcast();
            break;
        }
        case NmGnbNgapToRrc::NAS_DELIVERY: {
            const auto it = m_radio.find(w.ueId);
            if (!m_config->rlsBearerAware || (it != m_radio.end() && it->second.lastEpoch == w.radioEpoch))
                handleDownlinkNasDelivery(w.ueId, w.pdu);
            break;
        }
        case NmGnbNgapToRrc::CONFIGURE_DRBS:
            configureData(w);
            break;
        case NmGnbNgapToRrc::ACTIVATE_SECURITY:
            startSecurity(w);
            break;
        case NmGnbNgapToRrc::AN_RELEASE: {
            const auto it = m_radio.find(w.ueId);
            if (!m_config->rlsBearerAware || (it != m_radio.end() && it->second.lastEpoch == w.radioEpoch))
                releaseConnection(w.ueId, w.radioEpoch, w.transaction);
            else if (w.transaction != 0)
                // Nothing on the radio for this epoch: acknowledge immediately so the NGAP barrier cannot hang.
                notifyReleaseComplete(w.ueId, w.radioEpoch, w.transaction);
            break;
        }
        case NmGnbNgapToRrc::PAGING:
            handlePaging(w.uePagingTmsi, w.taiListForPaging);
            break;
        case NmGnbNgapToRrc::AMF_OVERLOAD_POLICY:
            applyOverloadPolicy(w.overloadPolicy);
            break;
        }
        break;
    }
    case NtsMessageType::TIMER_EXPIRED: {
        auto w = dynamic_cast<NmTimerExpired &>(*msg);
        if (w.timerId == TIMER_ID_SI_BROADCAST)
        {
            setTimer(TIMER_ID_SI_BROADCAST, TIMER_PERIOD_SI_BROADCAST);
            onBroadcastTimerExpired();
        }
        else if (m_radioWake.consume(w.timerId))
            processBearerWake();
        break;
    }
    default:
        m_logger->unhandledNts(*msg);
        break;
    }
}

} // namespace nr::gnb

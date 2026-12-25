#include "task.hpp"

#include <lib/rrc/encode.hpp>
#include <nr/ue/nas/task.hpp>
#include <nr/ue/nts.hpp>
#include <nr/ue/rls/task.hpp>

namespace nr::ue
{

void UeRrcTask::handleRlsSapMessage(NmUeRlsToRrc &msg)
{
    switch (msg.present)
    {
    case NmUeRlsToRrc::SIGNAL_CHANGED: {
        handleCellSignalChange(msg.cellId, msg.dbm);
        break;
    }
    case NmUeRlsToRrc::DOWNLINK_RRC_DELIVERY: {
        handleDownlinkRrc(msg.cellId, msg.channel, msg.pdu);
        break;
    }
    case NmUeRlsToRrc::RADIO_LINK_FAILURE: {
        handleRadioLinkFailure(msg.rlfCause);
        break;
    }
    }
}

void UeRrcTask::handleNasSapMessage(NmUeNasToRrc &msg)
{
    switch (msg.present)
    {
    case NmUeNasToRrc::DRB_UPLINK:
        submitData(msg);
        break;
    case NmUeNasToRrc::DRB_RESULT:
        dataConfigResult(msg);
        break;
    case NmUeNasToRrc::UPLINK_NAS_DELIVERY: {
        if (m_base->config->rlsBearerAware && msg.radioEpoch &&
            (!m_srb1 || m_srb1->epoch() != msg.radioEpoch))
            break;
        if (msg.initialAsKey.get())
        {
            if (m_asActive || m_initialAsKey.get())
                break;
            m_initialAsKey = std::move(msg.initialAsKey);
            m_radioDeadline = bearer::Now() + 3000;
        }
        else if (m_initialAsKey.get())
        {
            if (m_pendingNas.size() < 4 && msg.nasPdu.length() < 8192)
                m_pendingNas.push_back(std::move(msg.nasPdu));
            else
                handleRadioLinkFailure(rls::ERlfCause::SIGNALLING_BEARER_FAILURE);
            break;
        }
        deliverUplinkNas(msg.pduId, std::move(msg.nasPdu));
        break;
    }
    case NmUeNasToRrc::LOCAL_RELEASE_CONNECTION: {
        // TODO: handle treat barred
        (void)msg.treatBarred;

        stopT302("local-release");
        resetBearers();
        switchState(ERrcState::RRC_IDLE);
        m_base->rlsTask->push(std::make_unique<NmUeRrcToRls>(NmUeRrcToRls::RESET_STI));
        m_base->nasTask->push(std::make_unique<NmUeRrcToNas>(NmUeRrcToNas::RRC_CONNECTION_RELEASE));
        break;
    }
    case NmUeNasToRrc::RRC_NOTIFY: {
        triggerCycle();
        break;
    }
    case NmUeNasToRrc::PERFORM_UAC: {
        if (!msg.uacCtl->isExpiredForProducer())
            performUac(msg.uacCtl);
        break;
    }
    }
}

} // namespace nr::ue
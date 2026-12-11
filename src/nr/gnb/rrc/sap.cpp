#include "task.hpp"

#include <nr/gnb/ngap/task.hpp>
#include <lib/rrc/encode.hpp>

namespace nr::gnb
{

void GnbRrcTask::handleRlsSapMessage(NmGnbRlsToRrc &msg)
{
    switch (msg.present)
    {
    case NmGnbRlsToRrc::SIGNAL_DETECTED: {
        m_logger->debug("UE[%d] new signal detected", msg.ueId);
        triggerSysInfoBroadcast();
        break;
    }
    case NmGnbRlsToRrc::SIGNAL_LOST: {
        handleRadioLinkFailure(msg.ueId);
        m_radio.erase(msg.ueId);
        break;
    }
    case NmGnbRlsToRrc::DOWNLINK_DRB:
        submitData(msg);
        break;
    case NmGnbRlsToRrc::UPLINK_RRC: {
        handleUplinkRrc(msg.ueId, msg.rrcChannel, msg.data);
        break;
    }
    }
}

} // namespace nr::gnb

#include "task.hpp"

#include <lib/rrc/encode.hpp>
#include <nr/ue/nas/task.hpp>
#include <nr/ue/nts.hpp>

namespace nr::ue
{

void UeRrcTask::declareRadioLinkFailure(rls::ERlfCause cause)
{
    handleRadioLinkFailure(cause);
}

void UeRrcTask::handleRadioLinkFailure(rls::ERlfCause cause)
{
    resetBearers();
    m_state = ERrcState::RRC_IDLE;
    m_base->nasTask->push(std::make_unique<NmUeRrcToNas>(NmUeRrcToNas::RADIO_LINK_FAILURE));
}

} // namespace nr::ue
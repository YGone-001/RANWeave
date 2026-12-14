#include "sm.hpp"

#include <algorithm>

#include <lib/nas/proto_conf.hpp>
#include <nr/ue/app/task.hpp>
#include <nr/ue/nas/mm/mm.hpp>
#include <nr/ue/rls/task.hpp>
#include <nr/ue/rrc/task.hpp>

namespace nr::ue
{

void NasSm::handleNasEvent(const NmUeNasToNas &msg)
{
    if (m_mm->m_mmState == EMmState::MM_NULL)
        return;

    switch (msg.present)
    {
    case NmUeNasToNas::NAS_TIMER_EXPIRE:
        onTimerExpire(*msg.timer);
        break;
    default:
        break;
    }
}

void NasSm::onTimerTick()
{
    if (m_mm->m_mmState == EMmState::MM_NULL)
        return;

    int pti = 0;
    for (auto &pt : m_procedureTransactions)
    {
        if (pt.timer && pt.timer->performTick())
            onTransactionTimerExpire(pti);
        pti++;
    }
}

void NasSm::handleUplinkDataRequest(int psi, OctetString &&data)
{
    auto state = m_mm->m_mmSubState;
    if (state != EMmSubState::MM_REGISTERED_INITIATED_PS && state != EMmSubState::MM_REGISTERED_NORMAL_SERVICE &&
        state != EMmSubState::MM_REGISTERED_NON_ALLOWED_SERVICE &&
        state != EMmSubState::MM_REGISTERED_LIMITED_SERVICE && state != EMmSubState::MM_DEREGISTERED_INITIATED_PS &&
        state != EMmSubState::MM_SERVICE_REQUEST_INITIATED_PS)
        return;

    if (psi < PduSession::MIN_ID || psi > PduSession::MAX_ID || m_pduSessions[psi]->psState != EPsState::ACTIVE)
        return;
    const auto packet = platform::ip::Parse(data.data(), data.length());
    if (!packet || !platform::ip::MatchesSessionEndpoint(m_pduSessions[psi]->address, *packet, true))
        return;

    if (m_mm->m_cmState == ECmState::CM_CONNECTED)
    {
        // TODO: We should also check if radio resources are established by RRC.
        //  Checking CM state is not sufficient

        if (m_pduSessions[psi]->uplinkPending)
        {
            m_pduSessions[psi]->uplinkPending = false;
            handleUplinkStatusChange(psi, false);
        }

        if (m_base->config->rlsFullBearer)
        {
            const auto binding = m_drbBindings.find(psi);
            if (binding == m_drbBindings.end())
            {
                m_logger->debug("NR uplink PSI[%d] has no DRB binding", psi);
                return;
            }
            if (binding->second.epoch != m_mm->m_connectedRadioEpoch)
            {
                m_logger->debug("NR uplink PSI[%d] binding epoch %llu != connected epoch %llu", psi,
                                static_cast<unsigned long long>(binding->second.epoch),
                                static_cast<unsigned long long>(m_mm->m_connectedRadioEpoch));
                return;
            }
            const auto policy = m_qosPolicies.find(psi);
            if (policy == m_qosPolicies.end())
            {
                m_logger->debug("NR uplink PSI[%d] has no QoS policy", psi);
                return;
            }
            const auto qfi = policy->second.rules.classify(*packet, data, true);
            if (!binding->second.map.contains(qfi))
            {
                m_logger->debug("NR uplink PSI[%d] QFI[%d] is not in the restored DRB mapping", psi, qfi);
                return;
            }
            auto delivery = std::make_unique<NmUeNasToRrc>(NmUeNasToRrc::DRB_UPLINK);
            delivery->drb = binding->second;
            delivery->qfi = qfi;
            delivery->nasPdu = std::move(data);
            m_base->rrcTask->push(std::move(delivery));
            return;
        }
        auto m = std::make_unique<NmUeNasToRls>(NmUeNasToRls::DATA_PDU_DELIVERY);
        m->psi = psi;
        m->pdu = std::move(data);
        m_base->rlsTask->push(std::move(m));
    }
    else
    {
        if (!m_pduSessions[psi]->uplinkPending)
        {
            m_pduSessions[psi]->uplinkPending = true;
            handleUplinkStatusChange(psi, true);
        }
    }
}

void NasSm::handleDownlinkDataRequest(int psi, OctetString &&data)
{
    if (m_mm->m_cmState == ECmState::CM_IDLE)
        return;

    auto state = m_mm->m_mmSubState;
    if (state != EMmSubState::MM_REGISTERED_INITIATED_PS && state != EMmSubState::MM_REGISTERED_NORMAL_SERVICE &&
        state != EMmSubState::MM_REGISTERED_NON_ALLOWED_SERVICE &&
        state != EMmSubState::MM_REGISTERED_LIMITED_SERVICE && state != EMmSubState::MM_DEREGISTERED_INITIATED_PS &&
        state != EMmSubState::MM_SERVICE_REQUEST_INITIATED_PS)
        return;

    if (psi < PduSession::MIN_ID || psi > PduSession::MAX_ID || m_pduSessions[psi]->psState != EPsState::ACTIVE ||
        (m_base->config->rlsFullBearer && !m_drbBindings.count(psi)))
        return;
    const auto packet = platform::ip::Parse(data.data(), data.length());
    if (!packet || !platform::ip::AcceptDownlink(m_pduSessions[psi]->address, *packet, data.data(), data.length()))
        return;
    auto w = std::make_unique<NmUeNasToApp>(NmUeNasToApp::DOWNLINK_DATA_DELIVERY);
    w->psi = psi;
    w->data = std::move(data);

    m_base->appTask->push(std::move(w));
}

} // namespace nr::ue

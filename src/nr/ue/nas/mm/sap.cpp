#include "mm.hpp"
#include <nr/ue/nas/sm/sm.hpp>
#include <nr/ue/rrc/task.hpp>

#include <utils/common.hpp>

namespace nr::ue
{

void NasMm::receiveRadioNas(const OctetString &pdu, uint64_t epoch)
{
    if (epoch != m_connectedRadioEpoch || !pdu.length())
        return;
    std::unique_ptr<nas::NasMessage> decoded;
    try
    {
        decoded = nas::DecodeNasMessage(OctetView{pdu});
    }
    catch (const nas::NasDecodeError &e)
    {
        receiveUndecodableMessage(e);
        return;
    }
    m_receivingRadioEpoch = epoch;
    receiveNasMessage(*decoded);
    m_receivingRadioEpoch = 0;
}

void NasMm::configureDrbs(const NmUeRrcToNas &msg)
{
    if (!m_base->config->rlsFullBearer || !m_connectedRadioEpoch || msg.radioEpoch != m_connectedRadioEpoch)
        return;

    auto result = std::make_unique<NmUeNasToRrc>(NmUeNasToRrc::DRB_RESULT);
    result->radioEpoch = msg.radioEpoch;
    result->dataTransaction = msg.dataTransaction;
    if (msg.drbModification)
    {
        m_sm->m_modificationProposal = msg.drbModification;
        m_sm->m_modificationToken = msg.dataTransaction;
        if (msg.dedicatedNas.size() == 1)
            receiveRadioNas(msg.dedicatedNas.front(), msg.radioEpoch);
        result->dataAccepted = m_sm->m_stagedModification &&
                               m_sm->m_stagedModification->token == msg.dataTransaction;
        m_sm->m_modificationProposal.reset();
        m_sm->m_modificationToken = 0;
    }
    else if (!msg.drbAdd.empty())
    {
        for (auto binding : msg.drbAdd)
            m_sm->m_drbProposals[binding.map.session] = binding;
        for (const auto &pdu : msg.dedicatedNas)
            receiveRadioNas(pdu, msg.radioEpoch);

        bool accepted = true;
        std::size_t restoredCount = 0;
        for (const auto &[psi, binding] : m_sm->m_drbProposals)
        {
            if (m_sm->m_stagedAccepts.count(psi))
                continue;
            auto *session = psi >= PduSession::MIN_ID && psi <= PduSession::MAX_ID
                                ? m_sm->m_pduSessions[psi]
                                : nullptr;
            const auto policy = m_sm->m_qosPolicies.find(psi);
            const bool existing = m_sm->m_drbBindings.count(psi) != 0;
            if (!session || session->psState != EPsState::ACTIVE || existing ||
                policy == m_sm->m_qosPolicies.end() ||
                binding.map.flow != policy->second.rules.defaultQfi() ||
                (binding.map.additionalFlow != 0 &&
                 binding.map.additionalFlow != policy->second.additional5Qi.value_or(0)))
            {
                m_logger->warn("NR NAS refused restored DRB for PSI[%d]", psi);
                accepted = false;
                continue;
            }
            ++restoredCount;
        }
        result->dataAccepted = accepted &&
                               m_sm->m_drbProposals.size() ==
                                   m_sm->m_stagedAccepts.size() + restoredCount &&
                               msg.dedicatedNas.size() == m_sm->m_stagedAccepts.size();
        if (result->dataAccepted)
        {
            m_sm->m_drbBindings.merge(m_sm->m_drbProposals);
            for (const auto &[psi, message] : m_sm->m_stagedAccepts)
                m_sm->finishEstablishment(static_cast<const nas::PduSessionEstablishmentAccept &>(*message));
            if (restoredCount)
                m_logger->info("NR restored %zu PDU session DRB binding(s) after CM-IDLE", restoredCount);
        }
        m_sm->m_drbProposals.clear();
        m_sm->m_stagedAccepts.clear();
    }
    else
    {
        result->dataAccepted = !msg.drbRelease.empty();
        for (auto binding : msg.drbRelease)
        {
            const auto it = m_sm->m_drbBindings.find(binding.map.session);
            if (it == m_sm->m_drbBindings.end() || binding.epoch != msg.radioEpoch ||
                it->second.epoch != binding.epoch || it->second.generation != binding.generation)
                result->dataAccepted = false;
        }
        if (result->dataAccepted)
        {
            for (const auto &binding : msg.drbRelease)
                m_sm->m_drbReleases.insert(binding.map.session);
            for (const auto &pdu : msg.dedicatedNas)
                receiveRadioNas(pdu, msg.radioEpoch);
            result->dataAccepted = msg.dedicatedNas.size() == m_sm->m_stagedReleases.size();
            if (result->dataAccepted)
            {
                for (int psi : m_sm->m_drbReleases)
                {
                    const auto command = m_sm->m_stagedReleases.find(psi);
                    if (command != m_sm->m_stagedReleases.end())
                        m_sm->receiveReleaseCommand(static_cast<const nas::PduSessionReleaseCommand &>(*command->second));
                    else
                        m_sm->localReleaseSession(psi);
                }
            }
            m_sm->m_stagedReleases.clear();
            m_sm->m_drbReleases.clear();
        }
    }
    m_base->rrcTask->push(std::move(result));
}

void NasMm::handleRrcEvent(const NmUeRrcToNas &msg)
{
    if (m_mmState == EMmState::MM_NULL)
        return;

    switch (msg.present)
    {
    case NmUeRrcToNas::RRC_CONNECTION_SETUP: {
        m_connectedRadioEpoch = msg.radioEpoch;
        handleRrcConnectionSetup();
        break;
    }
    case NmUeRrcToNas::DRB_CONFIGURATION:
        configureDrbs(msg);
        break;
    case NmUeRrcToNas::DRB_MODIFICATION_ABORTED:
        if (msg.radioEpoch == m_connectedRadioEpoch && m_sm->m_stagedModification &&
            m_sm->m_stagedModification->token == msg.dataTransaction)
            m_sm->m_stagedModification.reset();
        break;
    case NmUeRrcToNas::DRB_MODIFICATION_APPLIED:
        m_sm->finishModification(msg);
        break;
    case NmUeRrcToNas::DRB_DOWNLINK:
    {
        const auto &binding = msg.drb;
        const auto it = m_sm->m_drbBindings.find(binding.map.session);
        if (binding.epoch == m_connectedRadioEpoch && it != m_sm->m_drbBindings.end() &&
            it->second.sameBearer(binding) && it->second.map.contains(msg.qfi))
            m_sm->handleDownlinkDataRequest(binding.map.session, msg.nasPdu.copy());
        break;
    }
    case NmUeRrcToNas::NAS_DELIVERY:
        receiveRadioNas(msg.nasPdu, msg.radioEpoch);
        break;
    case NmUeRrcToNas::RRC_CONNECTION_RELEASE: {
        if (m_base->config->rlsFullBearer)
            m_sm->releaseAccess();
        m_connectedRadioEpoch = 0;
        handleRrcConnectionRelease();
        break;
    }
    case NmUeRrcToNas::RADIO_LINK_FAILURE: {
        if (m_base->config->rlsFullBearer)
            m_sm->releaseAccess();
        m_connectedRadioEpoch = 0;
        handleRadioLinkFailure();
        break;
    }
    case NmUeRrcToNas::PAGING: {
        handlePaging(msg.pagingTmsi);
        break;
    }
    case NmUeRrcToNas::NAS_NOTIFY: {
        triggerMmCycle();
        break;
    }
    case NmUeRrcToNas::ACTIVE_CELL_CHANGED: {
        handleActiveCellChange(msg.previousTai);
        break;
    }
    case NmUeRrcToNas::RRC_ESTABLISHMENT_FAILURE: {
        if (m_base->config->rlsFullBearer)
            m_sm->releaseAccess();
        m_connectedRadioEpoch = 0;
        handleRrcEstablishmentFailure();
        break;
    }
    case NmUeRrcToNas::RRC_FALLBACK_INDICATION: {
        handleRrcFallbackIndication();
        break;
    }
    }
}

void NasMm::handleNasEvent(const NmUeNasToNas &msg)
{
    if (m_mmState == EMmState::MM_NULL)
        return;

    switch (msg.present)
    {
    case NmUeNasToNas::PERFORM_MM_CYCLE:
        performMmCycle();
        break;
    case NmUeNasToNas::NAS_TIMER_EXPIRE:
        onTimerExpire(*msg.timer);
        break;
    default:
        break;
    }
}

} // namespace nr::ue

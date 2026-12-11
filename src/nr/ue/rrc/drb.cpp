#include "task.hpp"

#include <nr/common/bearer/drb_config.hpp>
#include <nr/ue/nas/task.hpp>

namespace nr::ue
{

void UeRrcTask::receiveDataConfig(const ASN_RRC_RRCReconfiguration &message)
{
    if (!m_base->config->rlsFullBearer || !m_asActive || !m_srb1 || m_dataTransaction)
        return;
    auto config = bearer::DecodeDataConfig(message);
    if (!config)
    {
        m_logger->warn("NR UE refused unsupported DRB configuration");
        return;
    }
    const auto epoch = m_srb1->epoch();
    const auto token = ++m_dataToken;
    DataTransaction staged{config->tid, token, bearer::Now() + 1200, {}, {}};
    auto toNas = std::make_unique<NmUeRrcToNas>(NmUeRrcToNas::DRB_CONFIGURATION);
    if (config->flowUpdate)
    {
        const auto &update = *config->flowUpdate;
        const auto active = m_drb.find(update.bearer);
        if (active == m_drb.end() || !update.appliesTo(active->second->binding()))
            return;
        staged.modification = active->second->binding();
        staged.modification->map.additionalFlow = update.add;
        toNas->drbModification = staged.modification;
    }
    for (auto map : config->add)
    {
        if (m_spentDrb.count(map.bearer) || std::any_of(m_drb.begin(), m_drb.end(), [&](const auto &item) {
                const auto &active = item.second->binding().map;
                return active.channel == map.channel || active.session == map.session;
            }))
        {
            m_logger->warn("NR UE refused reused DRB identity or conflicting mapping");
            return;
        }
        // In profile 2 the never-recycled DRB identity is also its lifecycle generation.
        toNas->drbAdd.push_back({map, epoch, map.bearer});
    }
    for (int id : config->release)
    {
        const auto it = m_drb.find(id);
        if (it == m_drb.end() ||
            std::find(config->releaseChannels.begin(), config->releaseChannels.end(),
                      it->second->binding().map.channel) == config->releaseChannels.end())
            return;
        staged.releases.push_back(it->second->binding());
    }
    for (const auto &binding : toNas->drbAdd)
    {
        m_spentDrb.insert(binding.map.bearer);
        staged.additions.emplace(binding.map.bearer,
            std::make_unique<bearer::Drb>(binding, rls::BearerDirection::Uplink, m_upKeys));
    }
    toNas->drbRelease = staged.releases;
    toNas->dedicatedNas = std::move(config->nas);
    toNas->radioEpoch = epoch;
    toNas->dataTransaction = token;
    m_dataTransaction = std::move(staged);
    m_base->nasTask->push(std::move(toNas));
    driveBearers();
}

void UeRrcTask::dataConfigResult(const NmUeNasToRrc &message)
{
    if (!m_srb1 || !m_dataTransaction || message.radioEpoch != m_srb1->epoch() ||
        message.dataTransaction != m_dataTransaction->token)
        return;
    auto transaction = std::move(*m_dataTransaction);
    m_dataTransaction.reset();
    if (!message.dataAccepted)
    {
        m_logger->warn("NR UE refused inconsistent NAS and SDAP configuration");
        return;
    }
    if (!m_srb1->submit(bearer::EncodeDataConfigComplete(transaction.tid)))
    {
        handleRadioLinkFailure(rls::ERlfCause::SIGNALLING_BEARER_FAILURE);
        return;
    }
    for (const auto &binding : transaction.releases)
        m_drb.erase(binding.map.bearer);
    for (const auto &[id, drb] : transaction.additions)
    {
        const auto &m = drb->binding().map;
        m_logger->info("NR UE DRB active PSI=%u QFI=%u DRB=%u LCID=%u", m.session, m.flow, m.bearer, m.channel);
    }
    m_drb.merge(transaction.additions);
    if (transaction.modification)
    {
        const auto &binding = *transaction.modification;
        const auto active = m_drb.find(binding.map.bearer);
        if (active == m_drb.end() || !binding.sameBearer(active->second->binding()) ||
            !active->second->setAdditionalFlow(binding.map.additionalFlow))
        {
            handleRadioLinkFailure(rls::ERlfCause::SIGNALLING_BEARER_FAILURE);
            return;
        }
        auto applied = std::make_unique<NmUeRrcToNas>(NmUeRrcToNas::DRB_MODIFICATION_APPLIED);
        applied->radioEpoch = message.radioEpoch;
        applied->dataTransaction = transaction.token;
        applied->drb = active->second->binding();
        m_base->nasTask->push(std::move(applied));
    }
    driveBearers();
}

void UeRrcTask::submitData(const NmUeNasToRrc &message)
{
    const auto &binding = message.drb;
    const auto it = m_drb.find(binding.map.bearer);
    if (!m_asActive || !m_srb1 || binding.epoch != m_srb1->epoch() || it == m_drb.end())
        return;
    if (!it->second->submit(binding.map.session, message.qfi, binding.generation, message.nasPdu))
    {
        m_logger->debug("NR UE DRB admission refused PSI=%u", binding.map.session);
        return;
    }
    driveBearers();
}

void UeRrcTask::receiveData(rls::BearerFrame &&frame, pdcp::Tick now)
{
    const auto it = m_drb.find(frame.drb);
    if (!m_base->config->rlsFullBearer || !m_asActive || it == m_drb.end())
    {
        m_logger->debug("NR UE rejected unbound DRB frame");
        return;
    }
    const auto result = it->second->receive(std::move(frame), now);
    if (result == pdcp::RxResult::IntegrityFailure || result == pdcp::RxResult::Invalid)
        m_logger->debug("NR UE rejected DRB PDU");
    driveBearers();
}

void UeRrcTask::drainData(bearer::Drb &drb)
{
    while (auto ip = drb.takePacket())
    {
        auto delivery = std::make_unique<NmUeRrcToNas>(NmUeRrcToNas::DRB_DOWNLINK);
        delivery->radioEpoch = drb.binding().epoch;
        delivery->drb = drb.binding();
        delivery->qfi = ip->qfi;
        delivery->nasPdu = std::move(ip->data);
        m_base->nasTask->push(std::move(delivery));
    }
}

} // namespace nr::ue

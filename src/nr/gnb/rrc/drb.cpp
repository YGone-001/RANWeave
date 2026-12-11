#include "task.hpp"

#include <algorithm>

#include <asn/rrc/ASN_RRC_RRCReconfigurationComplete.h>
#include <set>
#include <nr/common/bearer/drb_config.hpp>
#include <nr/gnb/gtp/task.hpp>
#include <nr/gnb/ngap/task.hpp>

namespace nr::gnb
{

void GnbRrcTask::finishData(int ueId, uint64_t epoch, uint64_t token, bool accepted,
                            std::vector<bearer::Binding> bindings)
{
    auto result = std::make_unique<NmGnbRrcToNgap>(NmGnbRrcToNgap::DRB_RESULT);
    result->ueId = ueId;
    result->radioEpoch = epoch;
    result->transaction = token;
    result->securityAccepted = accepted;
    result->dataBindings = std::move(bindings);
    m_base->ngapTask->push(std::move(result));
}

void GnbRrcTask::configureData(NmGnbNgapToRrc &request)
{
    const auto reject = [&]() { finishData(request.ueId, request.radioEpoch, request.transaction, false); };
    const auto it = m_radio.find(request.ueId);
    if (!m_config->rlsFullBearer || it == m_radio.end() || it->second.lastEpoch != request.radioEpoch ||
        !it->second.secured || it->second.releasing ||
        (static_cast<int>(!request.dataAdds.empty()) + static_cast<int>(!request.dataReleases.empty()) +
         static_cast<int>(request.flowUpdate.has_value()) != 1))
    {
        reject();
        return;
    }
    auto &radio = it->second;
    if (radio.dataTransaction)
    {
        const auto &old = *radio.dataTransaction;
        if (!old.modification || std::find(request.dataReleases.begin(), request.dataReleases.end(),
                                           old.modification->map.session) == request.dataReleases.end())
        {
            reject();
            return;
        }
        finishData(request.ueId, radio.lastEpoch, old.token, false);
        radio.dataTransaction.reset();
    }
    uint8_t nextDrb{};
    if (!request.dataAdds.empty())
    {
        std::set<int> sessions;
        for (const auto &[psi, qfi] : request.dataAdds)
        {
            if (psi < 1 || psi > 15 || !sdap::ValidQfi(qfi) || radio.data.count(psi) ||
                !sessions.insert(psi).second)
            {
                reject();
                return;
            }
        }
        const auto first = radio.drbIdentities.reserve(request.dataAdds.size());
        if (!first)
        {
            m_logger->warn("NR DRB identities exhausted in AS context UE[%d]", request.ueId);
            reject();
            return;
        }
        nextDrb = *first;
    }

    const int tid = getNextTid();
    bearer::DataConfig config{tid, {}, {}, std::move(request.dedicatedNas), {}};
    DataTransaction pending{request.transaction, tid, bearer::Now() + 1500, {}, {}};
    if (request.flowUpdate)
    {
        const auto &update = *request.flowUpdate;
        const auto active = radio.data.find(update.session);
        if (active == radio.data.end() || !update.appliesTo(active->second->binding()))
        {
            reject();
            return;
        }
        config.flowUpdate = update;
        pending.modification = active->second->binding();
        pending.modification->map.additionalFlow = update.add;
    }
    for (const auto &[psi, qfi] : request.dataAdds)
    {
        const uint8_t id = nextDrb++;
        const sdap::Mapping map{static_cast<uint8_t>(psi), static_cast<uint8_t>(qfi), id, static_cast<uint8_t>(33 - id)};
        const bearer::Binding binding{map, radio.lastEpoch, id};
        config.add.push_back(map);
        pending.additions.emplace(psi, std::make_unique<bearer::Drb>(binding, rls::BearerDirection::Downlink, radio.upKeys));
    }
    for (const int psi : request.dataReleases)
    {
        const auto active = radio.data.find(psi);
        if (active == radio.data.end())
        {
            reject();
            return;
        }
        config.release.push_back(active->second->binding().map.bearer);
        config.releaseChannels.push_back(active->second->binding().map.channel);
        pending.releases.push_back(psi);
    }

    if (!radio.srb1 || !radio.srb1->submit(bearer::EncodeDataConfig(config)))
    {
        reject();
        return;
    }
    m_logger->info("NR DRB RRCReconfiguration sent UE[%d] tid=%d add=%zu release=%zu",
                   request.ueId, tid, config.add.size(), config.release.size());
    radio.dataTransaction = std::move(pending);
    driveBearer(request.ueId);
}

void GnbRrcTask::completeData(int ueId, const ASN_RRC_RRCReconfigurationComplete &message)
{
    const auto it = m_radio.find(ueId);
    if (!m_config->rlsFullBearer || it == m_radio.end() || !it->second.secured || !it->second.dataTransaction)
        return;
    auto &radio = it->second;
    if (!bearer::ValidDataConfigComplete(message) ||
        message.rrc_TransactionIdentifier != radio.dataTransaction->tid)
    {
        m_logger->warn("NR DRB RRCReconfigurationComplete transaction mismatch UE[%d]", ueId);
        return;
    }
    auto completed = std::move(*radio.dataTransaction);
    radio.dataTransaction.reset();
    std::vector<bearer::Binding> bindings;
    for (const auto &[psi, drb] : completed.additions)
        bindings.push_back(drb->binding());
    if (completed.modification)
    {
        const auto &binding = *completed.modification;
        const auto active = radio.data.find(binding.map.session);
        if (active == radio.data.end() || !binding.sameBearer(active->second->binding()) ||
            !active->second->setAdditionalFlow(binding.map.additionalFlow))
        {
            finishData(ueId, radio.lastEpoch, completed.token, false);
            return;
        }
        bindings.push_back(active->second->binding());
    }
    radio.data.merge(completed.additions);
    for (int psi : completed.releases)
        radio.data.erase(psi);
    m_logger->info("NR DRB RRCReconfigurationComplete accepted UE[%d] tid=%d", ueId, completed.tid);
    finishData(ueId, radio.lastEpoch, completed.token, true, std::move(bindings));
}

void GnbRrcTask::submitData(const NmGnbRlsToRrc &message)
{
    auto it = m_radio.find(message.ueId);
    const auto &binding = message.drb;
    if (it == m_radio.end() || !it->second.secured || it->second.releasing || binding.epoch != it->second.lastEpoch)
        return;
    auto &radio = it->second;
    const auto drb = radio.data.find(binding.map.session);
    if (drb == radio.data.end() ||
        !drb->second->submit(binding.map.session, message.qfi, binding.generation, message.data))
    {
        m_logger->debug("NR gNB DRB downlink admission refused");
        return;
    }
    driveBearer(message.ueId);
}

void GnbRrcTask::receiveData(int ueId, rls::BearerFrame &&frame, pdcp::Tick now)
{
    const auto it = m_radio.find(ueId);
    if (!m_config->rlsFullBearer || it == m_radio.end() || !it->second.secured || it->second.releasing)
        return;
    for (auto &[psi, drb] : it->second.data)
    {
        if (drb->binding().map.bearer != frame.drb)
            continue;
        const auto result = drb->receive(std::move(frame), now);
        if (result == pdcp::RxResult::IntegrityFailure || result == pdcp::RxResult::Invalid)
            m_logger->debug("NR gNB rejected DRB PDU UE[%d] PSI[%d]", ueId, psi);
        driveBearer(ueId);
        return;
    }
    m_logger->debug("NR gNB refused unbound DRB frame UE[%d]", ueId);
}

void GnbRrcTask::driveData(int ueId, Radio &radio, pdcp::Tick now)
{
    for (auto &[psi, drb] : radio.data)
    {
        drb->drive(now, [this, ueId](auto &&frame) { sendBearer(ueId, std::move(frame)); });
        while (auto ip = drb->takePacket())
        {
            auto delivery = std::make_unique<NmGnbRlsToGtp>(NmGnbRlsToGtp::DATA_PDU_DELIVERY);
            delivery->ueId = ueId;
            delivery->psi = psi;
            delivery->drb = drb->binding();
            delivery->qfi = ip->qfi;
            delivery->pdu = std::move(ip->data);
            m_base->gtpTask->push(std::move(delivery));
        }
    }
}

} // namespace nr::gnb

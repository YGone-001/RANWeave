#include "task.hpp"

#include <nr/common/bearer/rrc_security.hpp>
#include <nr/gnb/ngap/task.hpp>
#include <nr/gnb/rls/task.hpp>

namespace nr::gnb
{

void GnbRrcTask::sendBearer(int ueId, rls::BearerFrame &&frame)
{
    auto w = std::make_unique<NmGnbRrcToRls>(NmGnbRrcToRls::RRC_PDU_DELIVERY);
    w->ueId = ueId;
    w->channel = rrc::RrcChannel::SIMULATED_BEARER;
    w->pdu = rls::EncodeBearerFrame(frame);
    m_base->rlsTask->push(std::move(w));
}

void GnbRrcTask::closeBearer(int ueId)
{
    std::optional<uint64_t> releaseTransaction;
    uint64_t releaseEpoch = 0;
    auto it = m_radio.find(ueId);
    if (it != m_radio.end())
    {
        releaseTransaction = it->second.releaseTransaction;
        releaseEpoch = it->second.releaseEpoch;
        if (it->second.dataTransaction)
            finishData(ueId, it->second.lastEpoch, it->second.dataTransaction->token, false);
        Radio closed;
        closed.lastEpoch = it->second.lastEpoch;
        it->second = std::move(closed);
    }
    m_ueCtx.erase(ueId);
    m_logger->debug("NR signalling bearer resources cleared UE[%d]", ueId);
    if (releaseTransaction.has_value())
        notifyReleaseComplete(ueId, releaseEpoch, *releaseTransaction);
}

void GnbRrcTask::driveBearer(int ueId)
{
    auto it = m_radio.find(ueId);
    if (it == m_radio.end())
        return;
    auto &radio = it->second;
    const auto now = bearer::Now();
    if (radio.dataTransaction && now >= radio.dataTransaction->deadline)
    {
        m_logger->warn("NR DRB RRCReconfiguration timed out UE[%d]", ueId);
        finishData(ueId, radio.lastEpoch, radio.dataTransaction->token, false);
        const bool flowOnly = radio.dataTransaction->modification.has_value();
        radio.dataTransaction.reset();
        if (flowOnly)
        {
            armBearerWake();
            return;
        }
        auto failure = std::make_unique<NmGnbRrcToNgap>(NmGnbRrcToNgap::RADIO_LINK_FAILURE);
        failure->ueId = ueId;
        failure->radioEpoch = radio.lastEpoch;
        m_base->ngapTask->push(std::move(failure));
        releaseConnection(ueId);
    }
    else if (radio.deadline && now >= *radio.deadline)
    {
        if (radio.securityTransaction)
            m_logger->warn("NR AS security procedure timed out UE[%d]", ueId);
        handleRadioLinkFailure(ueId);
    }
    else
    {
        for (auto *rb : {radio.srb0.get(), radio.srb1.get()})
            if (rb)
                rb->drive(now, [this, ueId](auto &&frame) { sendBearer(ueId, std::move(frame)); });
        if (!radio.releasing)
            driveData(ueId, radio, now);
        if (radio.srb1 && radio.srb1->failed())
            handleRadioLinkFailure(ueId);
        else if (radio.releasing && radio.srb1 && radio.srb1->idle())
            closeBearer(ueId);
    }
    armBearerWake();
}

void GnbRrcTask::armBearerWake()
{
    std::optional<pdcp::Tick> next;
    for (const auto &[id, radio] : m_radio)
    {
        bearer::KeepEarliest(next, radio.deadline);
        if (radio.dataTransaction)
            bearer::KeepEarliest(next, radio.dataTransaction->deadline);
        if (!radio.releasing)
            for (const auto &[drbId, drb] : radio.data)
                bearer::KeepEarliest(next, drb->deadline());
        for (auto *rb : {radio.srb0.get(), radio.srb1.get()})
            if (rb)
                bearer::KeepEarliest(next, rb->deadline());
    }
    if (const auto timer = m_radioWake.arm(next, bearer::Now()))
        setTimer(timer->first, timer->second);
}

void GnbRrcTask::processBearerWake()
{
    const auto now = bearer::Now();
    for (auto &[id, radio] : m_radio)
    {
        auto due = radio.deadline;
        if (radio.dataTransaction)
            bearer::KeepEarliest(due, radio.dataTransaction->deadline);
        if (!radio.releasing)
            for (const auto &[drbId, drb] : radio.data)
                bearer::KeepEarliest(due, drb->deadline());
        for (auto *rb : {radio.srb0.get(), radio.srb1.get()})
            if (rb)
                bearer::KeepEarliest(due, rb->deadline());
        if (due && *due <= now)
            driveBearer(id);
    }
    armBearerWake();
}

void GnbRrcTask::receiveBearer(int ueId, const OctetString &wire)
{
    auto frame = rls::DecodeBearerFrame(wire);
    if (!frame || frame->direction != rls::BearerDirection::Uplink)
    {
        m_logger->debug("NR RLS rejected invalid bearer frame");
        return;
    }

    const auto now = bearer::Now();
    if (frame->data())
    {
        receiveData(ueId, std::move(*frame), now);
        return;
    }
    if (frame->bearer == rls::SignallingBearer::Srb0)
    {
        auto &radio = m_radio[ueId];
        if (radio.srb1)
        {
            m_logger->debug("NR RLS ignored duplicate SRB0 with existing SRB1 UE[%d]", ueId);
            return;
        }
        if (frame->epoch <= radio.lastEpoch)
        {
            m_logger->debug("NR RLS rejected stale SRB0 epoch UE[%d]", ueId);
            return;
        }
        radio.srb0 = std::make_unique<bearer::Srb>(rls::SignallingBearer::Srb0, rls::BearerDirection::Downlink,
                                                  frame->epoch);
        if (radio.srb0->receive(std::move(*frame), now))
            if (auto sdu = radio.srb0->takeSdu())
            {
                m_logger->debug("NR SRB0 TM received CCCH UE[%d] bytes=%d", ueId, sdu->length());
                handleUplinkRrc(ueId, rrc::RrcChannel::UL_CCCH, *sdu);
            }
        if (!radio.srb1)
            radio.srb0.reset();
        return;
    }

    auto it = m_radio.find(ueId);
    if (it == m_radio.end() || !it->second.srb1 || !it->second.srb1->receive(std::move(*frame), now))
    {
        m_logger->debug("NR RLS rejected stale or misbound SRB1 frame UE[%d]", ueId);
        return;
    }
    if (auto sealed = it->second.srb1->takeRlc())
        receiveSrb1(ueId, it->second, *sealed, now);
    driveBearer(ueId);
}

void GnbRrcTask::finishSecurity(int ueId, uint64_t epoch, uint64_t transaction, bool accepted)
{
    auto result = std::make_unique<NmGnbRrcToNgap>(NmGnbRrcToNgap::SECURITY_RESULT);
    result->ueId = ueId;
    result->radioEpoch = epoch;
    result->transaction = transaction;
    result->securityAccepted = accepted;
    m_base->ngapTask->push(std::move(result));
}

void GnbRrcTask::startSecurity(NmGnbNgapToRrc &request)
{
    const auto it = m_radio.find(request.ueId);
    if (it == m_radio.end() || it->second.lastEpoch != request.radioEpoch || !it->second.srb1 ||
        !it->second.established || it->second.secured || it->second.securityTransaction ||
        !request.initialAsKey.get())
    {
        finishSecurity(request.ueId, request.radioEpoch, request.transaction, false);
        return;
    }
    const auto unusedKey = m_initialKeys.unused(request.initialAsKey);
    if (!unusedKey)
    {
        m_logger->warn("NR AS initial key reuse or history limit UE[%d]", request.ueId);
        finishSecurity(request.ueId, request.radioEpoch, request.transaction, false);
        return;
    }
    m_initialKeys.spend(*unusedKey);
    auto &radio = it->second;
    radio.securityTransaction = request.transaction;
    radio.securityTid = getNextTid();
    radio.initialKey = std::move(request.initialAsKey);
    auto tx = bearer::MakeContext(*radio.initialKey.get(), radio.srb1->identity(true), bearer::Srb::Protection::Integrity);
    const auto command = bearer::EncodeSecurityCommand(radio.securityTid);
    const auto count = radio.srb1->nextTxCount();
    if (!tx || !radio.srb1->promoteTx(std::move(*tx)) || !radio.srb1->submit(command))
    {
        handleRadioLinkFailure(request.ueId);
        return;
    }
    m_logger->info("NR AS downlink Command sealed UE[%d] tid=%d DL COUNT=%llu with integrity only",
                   request.ueId, radio.securityTid, static_cast<unsigned long long>(count));
    radio.deadline = bearer::Now() + 1500;
    driveBearer(request.ueId);
}

void GnbRrcTask::receiveSrb1(int ueId, Radio &radio, const OctetString &sealed, pdcp::Tick now)
{
    auto &srb = *radio.srb1;
    if (radio.releasing)
        return;
    if (radio.securityTransaction)
    {
        const auto response = bearer::PeekSecurityResponse(sealed);
        if (!response || response->transaction != radio.securityTid)
        {
            m_logger->warn("NR AS security response transaction mismatch UE[%d]", ueId);
            return;
        }
        if (response->kind == bearer::SecurityResponseKind::Failure)
        {
            pdcp::PduLayout layout;
            if (bearer::HasBootstrapTrailer(sealed) &&
                pdcp::DecodeLayout(pdcp::Profile::Srb12, false, sealed.data(), sealed.length(), layout) == pdcp::WireResult::Data &&
                layout.sn == (srb.nextRxCount() & 0xfff))
            {
                m_logger->warn("NR SecurityModeFailure UE[%d]", ueId);
                srb.drive(now, [this, ueId](auto &&frame) { sendBearer(ueId, std::move(frame)); });
                handleRadioLinkFailure(ueId);
            }
            return;
        }
        const auto &key = *radio.initialKey.get();
        auto verify = bearer::MakeContext(key, srb.identity(false), bearer::Srb::Protection::Integrity);
        if (!verify || srb.decode(sealed, now, &*verify) != pdcp::RxResult::Accepted || !srb.takeSdu())
        {
            m_logger->warn("NR SecurityModeComplete integrity check failed UE[%d]", ueId);
            handleRadioLinkFailure(ueId);
            return;
        }
        auto txFull = bearer::MakeContext(key, srb.identity(true), bearer::Srb::Protection::Full);
        auto rxFull = bearer::MakeContext(key, srb.identity(false), bearer::Srb::Protection::Full);
        if (!txFull || !rxFull || !srb.promoteTx(std::move(*txFull)) || !srb.promoteRx(std::move(*rxFull)))
        {
            handleRadioLinkFailure(ueId);
            return;
        }
        m_logger->info("NR AS active UE[%d] tid=%d UL COUNT=%llu DL COUNT next=%llu",
                       ueId, radio.securityTid, static_cast<unsigned long long>(srb.nextRxCount() - 1),
                       static_cast<unsigned long long>(srb.nextTxCount()));
        if (m_config->rlsFullBearer && !radio.upKeys.establish(key, radio.lastEpoch))
        {
            handleRadioLinkFailure(ueId);
            return;
        }
        finishSecurity(ueId, radio.lastEpoch, radio.securityTransaction, true);
        radio.securityTransaction = 0;
        radio.initialKey.clear();
        radio.secured = true;
        radio.deadline.reset();
        return;
    }

    if (!radio.secured && !bearer::HasBootstrapTrailer(sealed))
        return;
    if (srb.decode(sealed, now) == pdcp::RxResult::IntegrityFailure)
        m_logger->warn("NR SRB1 uplink integrity check failed UE[%d]", ueId);
    while (auto sdu = srb.takeSdu())
    {
        m_logger->debug("NR SRB1 UL DCCH delivered UE[%d] protected=%d COUNT next=%llu", ueId, radio.secured,
                        static_cast<unsigned long long>(srb.nextRxCount()));
        handleUplinkRrc(ueId, rrc::RrcChannel::UL_DCCH, *sdu);
    }
}

} // namespace nr::gnb

#include "task.hpp"

#include <nr/ue/nas/task.hpp>

#include <nr/common/bearer/rrc_security.hpp>
#include <nr/ue/rls/task.hpp>

namespace nr::ue
{

void UeRrcTask::sendBearer(rls::BearerFrame &&frame)
{
    auto message = std::make_unique<NmUeRrcToRls>(NmUeRrcToRls::RRC_PDU_DELIVERY);
    message->cellId = m_radioCell;
    message->channel = rrc::RrcChannel::SIMULATED_BEARER;
    message->pdu = rls::EncodeBearerFrame(frame);
    m_base->rlsTask->push(std::move(message));
}

void UeRrcTask::resetBearers()
{
    m_drb.clear();
    m_dataTransaction.reset();
    m_spentDrb.clear();
    m_upKeys.clear();
    m_srb0.reset();
    m_srb1.reset();
    m_pendingNas.clear();
    m_initialAsKey.clear();
    m_radioDeadline.reset();
    m_radioCell = 0;
    m_radioFailed = m_asActive = m_asRejected = false;
}

void UeRrcTask::driveBearers()
{
    const auto now = bearer::Now();
    if (m_radioFailed || (m_srb1 && m_srb1->failed()) ||
        (m_asRejected && m_srb1 && m_srb1->idle()) || (m_radioDeadline && now >= *m_radioDeadline))
    {
        m_logger->warn("NR signalling bearer closed after failure or deadline");
        if (m_srb1)
            handleRadioLinkFailure(rls::ERlfCause::SIGNALLING_BEARER_FAILURE);
        else
            handleEstablishmentFailure();
        return;
    }

    if (m_dataTransaction && now >= m_dataTransaction->deadline)
    {
        m_logger->warn("NR DRB configuration timed out at UE");
        if (m_dataTransaction->modification && m_srb1)
        {
            auto aborted = std::make_unique<NmUeRrcToNas>(NmUeRrcToNas::DRB_MODIFICATION_ABORTED);
            aborted->radioEpoch = m_srb1->epoch();
            aborted->dataTransaction = m_dataTransaction->token;
            m_dataTransaction.reset();
            m_base->nasTask->push(std::move(aborted));
        }
        else
        {
            handleRadioLinkFailure(rls::ERlfCause::SIGNALLING_BEARER_FAILURE);
            return;
        }
    }
    auto next = m_radioDeadline;
    if (m_dataTransaction)
        bearer::KeepEarliest(next, m_dataTransaction->deadline);
    for (auto *rb : {m_srb0.get(), m_srb1.get()})
    {
        if (!rb)
            continue;
        rb->drive(now, [this](auto &&frame) { sendBearer(std::move(frame)); });
        bearer::KeepEarliest(next, rb->failed() ? std::optional<pdcp::Tick>{now} : rb->deadline());
    }
    for (auto &[id, drb] : m_drb)
    {
        drb->drive(now, [this](auto &&frame) { sendBearer(std::move(frame)); });
        drainData(*drb);
        bearer::KeepEarliest(next, drb->deadline());
    }
    if (const auto timer = m_radioWake.arm(next, now))
        setTimer(timer->first, timer->second);
}

void UeRrcTask::receiveBearer(int cellId, const OctetString &wire)
{
    auto frame = rls::DecodeBearerFrame(wire);
    if (!frame || cellId != m_radioCell)
        return;
    const auto now = bearer::Now();
    if (frame->data())
    {
        receiveData(std::move(*frame), now);
        return;
    }
    auto *rb = frame->bearer == rls::SignallingBearer::Srb0 ? m_srb0.get() : m_srb1.get();
    if (!rb || !rb->receive(std::move(*frame), now))
    {
        m_logger->debug("NR RLS rejected stale or misbound bearer frame");
        return;
    }

    if (rb == m_srb0.get())
    {
        if (auto sdu = rb->takeSdu())
        {
            m_logger->debug("NR SRB0 TM received CCCH bytes=%d", sdu->length());
            handleDownlinkRrc(cellId, rrc::RrcChannel::DL_CCCH, *sdu);
        }
    }
    else if (auto sealed = rb->takeRlc())
        receiveSrb1(*sealed, now);
    else
        driveBearers();
}

void UeRrcTask::receiveSrb1(const OctetString &sealed, pdcp::Tick now)
{
    if (m_asRejected)
        return;
    if (!m_asActive)
    {
        if (const auto command = bearer::PeekSecurityCommand(sealed))
        {
            const auto *key = m_initialAsKey.get();
            const auto unusedKey = m_initialKeys.unused(m_initialAsKey);
            auto verify = unusedKey ? bearer::MakeContext(*key, m_srb1->identity(false), bearer::Srb::Protection::Integrity)
                                    : std::nullopt;
            const bool supported = command->supported && m_base->config->supportedAlgs.nia2 &&
                                   m_base->config->supportedAlgs.nea2;
            if (!supported || !verify || m_srb1->decode(sealed, now, &*verify) != pdcp::RxResult::Accepted)
            {
                m_logger->warn("NR SecurityModeCommand refused before activation reason=%s",
                               supported ? "integrity-or-context" : "unsupported-algorithms");
                const auto failure = bearer::EncodeSecurityResponse(command->transaction, bearer::SecurityResponseKind::Failure);
                m_radioFailed = !m_srb1->submit(failure);
                m_asRejected = true;
                m_initialAsKey.clear();
                m_radioDeadline = now + 1000;
                driveBearers();
                return;
            }

            m_initialKeys.spend(*unusedKey);
            // The activating SDU has been authenticated and belongs to the candidate decoded above.
            const auto verified = m_srb1->takeSdu();
            auto txIntegrity = bearer::MakeContext(*key, m_srb1->identity(true), bearer::Srb::Protection::Integrity);
            auto txFull = bearer::MakeContext(*key, m_srb1->identity(true), bearer::Srb::Protection::Full);
            auto rxFull = bearer::MakeContext(*key, m_srb1->identity(false), bearer::Srb::Protection::Full);
            const auto complete = bearer::EncodeSecurityResponse(command->transaction, bearer::SecurityResponseKind::Complete);
            const auto count = m_srb1->nextTxCount();
            if (!verified || !txIntegrity || !txFull || !rxFull || !m_srb1->promoteTx(std::move(*txIntegrity)) ||
                !m_srb1->submit(complete) || !m_srb1->promoteTx(std::move(*txFull)) ||
                !m_srb1->promoteRx(std::move(*rxFull)))
            {
                m_radioFailed = true;
                driveBearers();
                return;
            }
            if (m_base->config->rlsFullBearer && !m_upKeys.establish(*key, m_srb1->epoch()))
            {
                m_radioFailed = true;
                driveBearers();
                return;
            }
            m_initialAsKey.clear();
            m_asActive = true;
            m_radioDeadline.reset();
            m_logger->info("NR AS uplink Complete sealed tid=%d UL COUNT=%llu DL COUNT=%llu with integrity only",
                           command->transaction, static_cast<unsigned long long>(count),
                           static_cast<unsigned long long>(m_srb1->nextRxCount() - 1));
            driveBearers();
            return;
        }
        if (m_initialAsKey.get() || !bearer::HasBootstrapTrailer(sealed))
        {
            m_logger->warn("NR SRB1 refused DCCH while waiting for AS activation");
            driveBearers();
            return;
        }
    }

    const auto result = m_srb1->decode(sealed, now);
    if (result == pdcp::RxResult::IntegrityFailure)
        m_logger->warn("NR SRB1 downlink integrity check failed");
    driveBearers(); // Send RLC feedback before application dispatch can release the entity.
    while (m_srb1)
    {
        auto sdu = m_srb1->takeSdu();
        if (!sdu)
            break;
        m_logger->debug("NR SRB1 DL DCCH delivered protected=%d COUNT next=%llu", m_asActive,
                        static_cast<unsigned long long>(m_srb1->nextRxCount()));
        handleDownlinkRrc(m_radioCell, rrc::RrcChannel::DL_DCCH, *sdu);
        if (m_asActive && !m_pendingNas.empty())
        {
            auto pending = std::move(m_pendingNas);
            m_pendingNas.clear();
            for (auto &nas : pending)
                if (m_srb1)
                    deliverUplinkNas(0, std::move(nas));
        }
    }
}

} // namespace nr::ue

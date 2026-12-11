#include "sm.hpp"
#include <lib/nas/proto_conf.hpp>
#include <lib/nas/utils.hpp>
#include <optional>
#include <nr/ue/app/task.hpp>
#include <nr/ue/nas/mm/mm.hpp>

namespace nr::ue
{

void NasSm::sendReleaseRequest(int psi, nas::ESmCause cause)
{
    /* Control the protocol state */
    if (m_mm->m_mmSubState == EMmSubState::MM_REGISTERED_NON_ALLOWED_SERVICE && !m_mm->hasEmergency() && !m_mm->isHighPriority())
    {
        m_logger->err("PDU session release could not start, non allowed service condition");
        return;
    }

    /* Control the PDU session state */
    if (psi < PduSession::MIN_ID || psi > PduSession::MAX_ID)
        return;
    auto &ps = m_pduSessions[psi];
    if (ps->psState != EPsState::ACTIVE)
    {
        m_logger->warn("PDU session release procedure could not start: PS[%d] is not active already", psi);
        return;
    }

    if (pendingReleasePti(psi))
        return;

    m_logger->debug("Sending PDU Session Release Request for PSI[%d]", psi);

    /* Allocate PTI */
    int pti = allocateProcedureTransactionId();
    if (pti == 0)
        return;

    /* Construct the message */
    auto req = std::make_unique<nas::PduSessionReleaseRequest>();
    req->pti = pti;
    req->pduSessionId = psi;
    req->smCause = nas::IE5gSmCause{};
    req->smCause->value = cause;

    /* Set relevant fields of the PT, and start T3582 */
    auto &pt = m_procedureTransactions[pti];
    pt.state = EPtState::PENDING;
    pt.timer = newTransactionTimer(3582);
    pt.message = std::move(req);
    pt.psi = psi;

    /* Send SM message */
    sendSmMessage(psi, *pt.message);
}

void NasSm::sendReleaseRequestForAll()
{
    for (auto &ps : m_pduSessions)
        if (ps->psState == EPsState::ACTIVE)
            sendReleaseRequest(ps->psi);
}

int NasSm::pendingReleasePti(int psi) const
{
    for (int pti = ProcedureTransaction::MIN_ID; pti <= ProcedureTransaction::MAX_ID; ++pti)
    {
        const auto &pt = m_procedureTransactions[pti];
        if (pt.state == EPtState::PENDING && pt.psi == psi && pt.message &&
            pt.message->messageType == nas::EMessageType::PDU_SESSION_RELEASE_REQUEST)
            return pti;
    }
    return 0;
}

void NasSm::holdReleasePti(int pti, int completedPsi)
{
    // TS 24.501 §6.3.3.3 recommends withholding the PTI for at least the default T3592 interval.
    constexpr int ReleasePtiHoldSeconds = 16;
    auto &pt = m_procedureTransactions[pti];
    pt = {};
    pt.state = EPtState::RELEASE_PTI_HELD;
    pt.psi = completedPsi;
    pt.timer = std::make_unique<UeTimer>(3592, false, ReleasePtiHoldSeconds);
    pt.timer->start();
}

void NasSm::sendReleaseComplete(int psi, int pti)
{
    nas::PduSessionReleaseComplete response;
    response.pduSessionId = psi;
    response.pti = pti;
    sendSmMessage(psi, response);
}

void NasSm::receiveReleaseReject(const nas::PduSessionReleaseReject &msg)
{
    auto cause = msg.smCause.value;

    m_logger->err("PDU Session Release Reject received [%s]", nas::utils::EnumToString(cause));

    if (!checkPtiAndPsi(msg))
        return;
    if (pendingReleasePti(msg.pduSessionId) != msg.pti)
    {
        sendSmCause(nas::ESmCause::PTI_MISMATCH, msg.pti, msg.pduSessionId);
        return;
    }

    freeProcedureTransactionId(msg.pti);

    if (cause != nas::ESmCause::PTI_ALREADY_IN_USE && cause != nas::ESmCause::INVALID_PDU_SESSION_IDENTITY)
    {
        auto &pduSession = m_pduSessions[msg.pduSessionId];

        if (pduSession->psState != EPsState::ACTIVE && pduSession->psState != EPsState::INACTIVE_PENDING)
        {
            m_logger->err("PS release reject received without being requested");
            sendSmCause(nas::ESmCause::MESSAGE_TYPE_NOT_COMPATIBLE_WITH_THE_PROTOCOL_STATE, msg.pti, msg.pduSessionId);
            return;
        }

        pduSession->psState = EPsState::ACTIVE;
    }
    else
    {
        localReleaseSession(msg.pduSessionId);
    }
}

void NasSm::receiveReleaseCommand(const nas::PduSessionReleaseCommand &msg)
{
    m_logger->debug("PDU Session Release Command received");

    int psi = msg.pduSessionId;
    int pti = msg.pti;

    if (pti != 0)
    {
        if (pti < ProcedureTransaction::MIN_ID || pti > ProcedureTransaction::MAX_ID)
            return;

        const auto &pt = m_procedureTransactions[pti];
        if (pt.state == EPtState::RELEASE_PTI_HELD && pt.psi == psi)
        {
            sendReleaseComplete(psi, pti);
            return;
        }

        // TS 24.501 §6.3.3: a nonzero PTI must answer this session's pending Release Request.
        if (pendingReleasePti(psi) != pti)
        {
            sendSmCause(nas::ESmCause::PTI_MISMATCH, pti, psi);
            return;
        }
    }

    /* Abnormal case handling 6.3.3.6/a */
    if (m_pduSessions[msg.pduSessionId]->psState == EPsState::INACTIVE)
    {
        m_logger->err("PS[%d] is already in inactive state, ignoring release command", msg.pduSessionId);
        sendSmCause(nas::ESmCause::INVALID_PDU_SESSION_IDENTITY, msg.pti, msg.pduSessionId);
        return;
    }

    /* Abnormal case handling 6.4.1.6/c */
    if (m_pduSessions[psi]->psState == EPsState::ACTIVE_PENDING)
    {
        m_logger->warn("PDU Session Release Command ignored for PSI[%d] due to collision with establishment procedure.",
                       psi);
        return;
    }

    /* Handle reactivation case (take the fields before releasing the PS) */
    std::optional<SessionConfig> reactivation{};
    if (msg.smCause.value == nas::ESmCause::REACTIVATION_REQUESTED)
    {
        reactivation = SessionConfig{};
        reactivation->type = m_pduSessions[psi]->sessionType;
        reactivation->apn = m_pduSessions[psi]->apn;
        reactivation->sNssai = m_pduSessions[psi]->sNssai;
    }

    if (pti != 0)
        holdReleasePti(pti, psi);
    localReleaseSession(psi);
    sendReleaseComplete(psi, pti);

    /* Handle reactivation */
    if (reactivation.has_value())
    {
        m_logger->debug("Re-initiating a PDU session establishment procedure due to reactivation request");
        sendEstablishmentRequest(*reactivation);
    }
}

} // namespace nr::ue

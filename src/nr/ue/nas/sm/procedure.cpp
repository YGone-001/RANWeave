#include "sm.hpp"
#include <lib/nas/utils.hpp>
#include <set>
#include <nr/ue/app/task.hpp>
#include <nr/ue/nas/mm/mm.hpp>

namespace nr::ue
{

bool NasSm::checkPtiAndPsi(const nas::SmMessage &msg)
{
    if (msg.pti < ProcedureTransaction::MIN_ID || msg.pti > ProcedureTransaction::MAX_ID)
    {
        m_logger->err("Received PTI [%d] value is invalid", msg.pti);
        sendSmCause(nas::ESmCause::INVALID_PTI_VALUE, msg.pti, msg.pduSessionId);
        return false;
    }

    if (m_procedureTransactions[msg.pti].state != EPtState::PENDING)
    {
        sendSmCause(nas::ESmCause::PTI_MISMATCH, msg.pti, msg.pduSessionId);
        return false;
    }

    if (m_procedureTransactions[msg.pti].psi != msg.pduSessionId)
    {
        m_logger->err("Received PSI value [%d] is invalid, expected was [%d]", msg.pduSessionId,
                      m_procedureTransactions[msg.pti].psi);
        sendSmCause(nas::ESmCause::INVALID_PTI_VALUE, msg.pti, msg.pduSessionId);
        return false;
    }

    return true;
}

// Whether the UE awaits the answer to the request for establishing PDU session psi that it sent with the given PTI.
bool NasSm::isEstablishing(int pti, int psi)
{
    if (pti < ProcedureTransaction::MIN_ID || pti > ProcedureTransaction::MAX_ID)
        return false;

    auto &pt = m_procedureTransactions[pti];
    return pt.state == EPtState::PENDING && pt.psi == psi && pt.message != nullptr &&
           pt.message->messageType == nas::EMessageType::PDU_SESSION_ESTABLISHMENT_REQUEST &&
           m_pduSessions[psi]->psState == EPsState::ACTIVE_PENDING;
}

void NasSm::abortProcedureByPti(int pti)
{
    // The PTI can come from the network, as that of a 5GSM STATUS.
    if (pti < ProcedureTransaction::MIN_ID || pti > ProcedureTransaction::MAX_ID)
        return;

    auto &pt = m_procedureTransactions[pti];
    if (pt.state != EPtState::PENDING)
        return;

    if (pt.message == nullptr)
    {
        m_logger->err("Procedure abortion failure, stored SM message is null");
        return;
    }

    auto msgType = pt.message->messageType;

    int psi = m_procedureTransactions[pti].psi;

    m_logger->debug("Aborting SM procedure for PTI[%d], PSI[%d]", pti, psi);

    if (msgType == nas::EMessageType::PDU_SESSION_ESTABLISHMENT_REQUEST)
    {
        freeProcedureTransactionId(pti);
        freePduSessionId(psi);
    }
    else if (msgType == nas::EMessageType::PDU_SESSION_RELEASE_REQUEST)
    {
        localReleaseSession(psi);
    }

    // todo: others
}

void NasSm::abortProcedureByPtiOrPsi(int pti, int psi)
{
    std::set<int> ptiToAbort{};
    int i = 0;
    for (auto &pt : m_procedureTransactions)
    {
        if (pt.state == EPtState::PENDING && pt.psi == psi)
            ptiToAbort.insert(i);
        i++;
    }

    ptiToAbort.insert(pti);

    for (int id : ptiToAbort)
        abortProcedureByPti(id);
}

} // namespace nr::ue
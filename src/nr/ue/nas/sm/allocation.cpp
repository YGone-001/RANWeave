#include "sm.hpp"
#include <lib/nas/utils.hpp>

namespace nr::ue
{

int NasSm::allocatePduSessionId()
{
    auto &arr = m_pduSessions;

    int id = -1;
    for (int i = PduSession::MIN_ID; i <= PduSession::MAX_ID; i++)
    {
        if (arr[i]->psState == EPsState::INACTIVE)
        {
            id = i;
            break;
        }
    }

    if (id == -1)
    {
        m_logger->err("PDU session allocation failed");
        return 0;
    }

    return id;
}

int NasSm::allocateProcedureTransactionId()
{
    auto &arr = m_procedureTransactions;

    int id = -1;
    for (int i = ProcedureTransaction::MIN_ID; i <= ProcedureTransaction::MAX_ID; i++)
    {
        if (arr[i].state == EPtState::INACTIVE)
        {
            id = i;
            break;
        }
    }

    if (id == -1)
    {
        m_logger->err("PTI allocation failed");
        return 0;
    }

    arr[id] = {};

    return id;
}

void NasSm::freeProcedureTransactionId(int pti)
{
    m_procedureTransactions[pti] = {};
}

void NasSm::freePduSessionId(int psi)
{
    m_pduSessions[psi]->psState = EPsState::INACTIVE;
}

} // namespace nr::ue
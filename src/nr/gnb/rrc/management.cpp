#include "task.hpp"

namespace nr::gnb
{

int GnbRrcTask::getNextTid()
{
    m_tidCounter++;
    m_tidCounter %= 4;
    return m_tidCounter;
}

} // namespace nr::gnb

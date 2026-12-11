#include "task.hpp"

#include <nr/gnb/ngap/task.hpp>
#include <lib/rrc/encode.hpp>

namespace nr::gnb
{

RrcUeContext *GnbRrcTask::createUe(int id)
{
    auto context = std::make_unique<RrcUeContext>(id);
    auto *ue = context.get();
    m_ueCtx[id] = std::move(context);
    return ue;
}

RrcUeContext *GnbRrcTask::tryFindUe(int id)
{
    auto ue = m_ueCtx.find(id);
    return ue == m_ueCtx.end() ? nullptr : ue->second.get();
}

RrcUeContext *GnbRrcTask::findUe(int id)
{
    auto *ue = tryFindUe(id);
    if (ue == nullptr)
    {
        m_logger->err("UE context with ID[%d] not found", id);
        return ue;
    }
    return ue;
}

} // namespace nr::gnb

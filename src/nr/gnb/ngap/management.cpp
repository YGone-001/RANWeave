#include "task.hpp"

#include <utils/common.hpp>

namespace nr::gnb
{

UeResolution resolveUe(int amfCtxId, const NgapIdPair &idPair,
                       const std::unordered_map<int, NgapUeContext *> &contexts)
{
    const auto &amfId = idPair.amfUeNgapId;
    const auto &ranId = idPair.ranUeNgapId;

    if (!amfId.has_value() && !ranId.has_value())
        return {UeLookupStatus::EmptyIdPair, nullptr};

    auto byRan = [&contexts](int64_t ran) -> NgapUeContext * {
        if (ran <= 0)
            return nullptr;
        for (auto &entry : contexts)
            if (entry.second && entry.second->ranUeNgapId == ran)
                return entry.second;
        return nullptr;
    };
    auto byAmfScoped = [&contexts, amfCtxId](int64_t amf) -> NgapUeContext * {
        if (amf < 0) // -1 is the unassigned sentinel; zero is a valid identifier
            return nullptr;
        for (auto &entry : contexts)
            if (entry.second && entry.second->associatedAmfId == amfCtxId && entry.second->amfUeNgapId == amf)
                return entry.second;
        return nullptr;
    };

    // Case A — RAN UE NGAP ID only: resolve, then require the AMF association to own the UE.
    if (!amfId.has_value())
    {
        auto *ue = byRan(ranId.value());
        if (ue == nullptr)
            return {UeLookupStatus::UnknownRanId, nullptr};
        if (ue->associatedAmfId != amfCtxId)
            return {UeLookupStatus::WrongAssociation, nullptr};
        return {UeLookupStatus::Found, ue};
    }

    // Case B — AMF UE NGAP ID only: resolve strictly inside the incoming AMF association.
    if (!ranId.has_value())
    {
        auto *ue = byAmfScoped(amfId.value());
        if (ue == nullptr)
            return {UeLookupStatus::UnknownAmfId, nullptr};
        return {UeLookupStatus::Found, ue};
    }

    // Case C — both identifiers: RAN ID + association must match, then the AMF ID must agree with (or first-bind) the UE.
    auto *ue = byRan(ranId.value());
    if (ue == nullptr)
        return {UeLookupStatus::UnknownRanId, nullptr};
    if (ue->associatedAmfId != amfCtxId)
        return {UeLookupStatus::WrongAssociation, nullptr};
    if (ue->amfUeNgapId == -1)
        return {UeLookupStatus::FoundUnboundAmfId, ue};
    if (ue->amfUeNgapId != amfId.value())
        return {UeLookupStatus::AmfIdMismatch, nullptr};
    return {UeLookupStatus::Found, ue};
}

NgapAmfContext *NgapTask::findAmfContext(int ctxId)
{
    NgapAmfContext *ctx = nullptr;
    if (m_amfCtx.count(ctxId))
        ctx = m_amfCtx[ctxId];
    if (ctx == nullptr)
        m_logger->err("AMF context not found with id: %d", ctxId);
    return ctx;
}

void NgapTask::createAmfContext(const GnbAmfConfig &conf)
{
    auto *ctx = new NgapAmfContext();
    ctx->ctxId = utils::NextId();
    ctx->state = EAmfState::NOT_CONNECTED;
    ctx->address = conf.address;
    ctx->port = conf.port;
    m_amfCtx[ctx->ctxId] = ctx;
}

void NgapTask::createUeContext(int ueId, int32_t requestedSliceType, const std::optional<GutiMobileIdentity> &sTmsi)
{
    auto *ctx = new NgapUeContext(ueId);
    ctx->amfUeNgapId = -1;
    ctx->ranUeNgapId = ++m_ueNgapIdCounter;

    m_ueCtx[ctx->ctxId] = ctx;

    // Perform AMF selection
    auto *amf = selectAmf(ueId, requestedSliceType, sTmsi);
    if (amf == nullptr)
        m_logger->err("AMF selection for UE[%d] failed. Could not find a suitable AMF.", ueId);
    else
        ctx->associatedAmfId = amf->ctxId;
}

NgapUeContext *NgapTask::findUeContext(int ctxId)
{
    NgapUeContext *ctx = nullptr;
    if (m_ueCtx.count(ctxId))
        ctx = m_ueCtx[ctxId];
    if (ctx == nullptr)
        m_logger->err("UE context not found with id: %d", ctxId);
    return ctx;
}

NgapUeContext *NgapTask::findUeByRanId(int64_t ranUeNgapId)
{
    if (ranUeNgapId <= 0)
        return nullptr;
    // TODO: optimize
    for (auto &ue : m_ueCtx)
        if (ue.second->ranUeNgapId == ranUeNgapId)
            return ue.second;
    return nullptr;
}

NgapUeContext *NgapTask::findUeByAmfId(int amfCtxId, int64_t amfUeNgapId)
{
    if (amfUeNgapId < 0) // -1 is the unassigned sentinel; zero is a valid identifier
        return nullptr;
    // Always scoped to the incoming AMF association, so the same numeric AMF UE NGAP ID may exist under two AMFs.
    for (auto &ue : m_ueCtx)
        if (ue.second && ue.second->associatedAmfId == amfCtxId && ue.second->amfUeNgapId == amfUeNgapId)
            return ue.second;
    return nullptr;
}

NgapUeContext *NgapTask::findUeByNgapIdPair(int amfCtxId, const NgapIdPair &idPair)
{
    auto resolution = resolveUe(amfCtxId, idPair, m_ueCtx);
    switch (resolution.status)
    {
    case UeLookupStatus::Found:
        return resolution.ue;
    case UeLookupStatus::FoundUnboundAmfId:
        // First assignment binds only after the RAN id and the incoming AMF association both match.
        resolution.ue->amfUeNgapId = idPair.amfUeNgapId.value();
        return resolution.ue;
    case UeLookupStatus::EmptyIdPair:
        sendErrorIndication(amfCtxId, NgapCause::Protocol_abstract_syntax_error_falsely_constructed_message);
        return nullptr;
    case UeLookupStatus::UnknownRanId:
        sendErrorIndication(amfCtxId, NgapCause::RadioNetwork_unknown_local_UE_NGAP_ID);
        return nullptr;
    case UeLookupStatus::UnknownAmfId:
    case UeLookupStatus::WrongAssociation:
    case UeLookupStatus::AmfIdMismatch:
        sendErrorIndication(amfCtxId, NgapCause::RadioNetwork_inconsistent_remote_UE_NGAP_ID);
        return nullptr;
    }
    return nullptr;
}

void NgapTask::deleteUeContext(int ueId)
{
    m_pendingContext.erase(ueId);
    m_pendingData.erase(ueId);
    m_pendingUeRate.erase(ueId);
    m_pendingRelease.erase(ueId);
    // find/erase only: never operator[] here, or an unknown id would insert a null entry and poison later checks.
    auto it = m_ueCtx.find(ueId);
    if (it != m_ueCtx.end())
    {
        delete it->second;
        m_ueCtx.erase(it);
    }
}

void NgapTask::deleteAmfContext(int amfId)
{
    auto it = m_amfCtx.find(amfId);
    if (it != m_amfCtx.end())
    {
        delete it->second;
        m_amfCtx.erase(it);
    }
}

} // namespace nr::gnb
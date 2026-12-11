#include "entity.hpp"

#include <algorithm>
#include <utility>

namespace nr::pdcp
{

Tx::Tx(Profile profile, security::Context &&security, Lower lower, SdapHeader sdap)
    : m_profile(profile), m_sdap(sdap), m_security(std::move(security)), m_lower(std::move(lower))
{
    if (!detail::ValidBinding(profile, m_security, m_sdap) || !m_lower)
        throw std::invalid_argument("invalid NR PDCP transmit binding");
}

TxResult Tx::submit(const uint8_t *sdu, size_t size)
{
    if (!m_security.valid())
        return TxResult::Released;
    if (hasPending())
        return TxResult::Busy;
    const auto sdap = ClearSdapBytes(m_sdap);
    if (!detail::ValidPayloadExtent(sdu, size, m_sdap, m_security))
        return TxResult::Invalid;
    if (m_next == CountLimit)
        return TxResult::Exhausted;

    const auto count = static_cast<uint32_t>(m_next);
    const uint32_t sn = count & ((1u << SnBits(m_profile)) - 1);
    const bool integrity = m_security.protection().integrityActive;
    const size_t header = HeaderSize(m_profile);
    const size_t clearSize = header + size;
    Bytes protectedPdu(clearSize + TrailerSize(m_profile, integrity));
    if (!EncodeHeader(m_profile, sn, protectedPdu.data(), header))
        return TxResult::Invalid;
    std::copy_n(sdu, size, protectedPdu.data() + header);
    if (integrity)
    {
        const auto tag = m_security.authenticate(count, protectedPdu.data(), clearSize);
        if (!tag)
            return TxResult::Invalid;
        std::copy(tag->begin(), tag->end(), protectedPdu.data() + clearSize);
    }
    const auto offset = header + sdap;
    if (!m_security.cipher(count, protectedPdu.data() + offset, protectedPdu.size() - offset))
        return TxResult::Invalid;

    m_pending = std::move(protectedPdu);
    ++m_next;
    return retry() ? TxResult::Submitted : TxResult::Pending;
}

bool Tx::retry()
{
    if (!hasPending() || !m_lower(m_pending))
        return false;
    m_pending.clear();
    return true;
}

void Tx::release() noexcept
{
    m_security.invalidate();
    Bytes{}.swap(m_pending);
}

} // namespace nr::pdcp

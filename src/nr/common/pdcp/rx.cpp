#include "entity.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace nr::pdcp
{
namespace
{

std::optional<uint32_t> ReconstructCount(uint64_t deliver, uint32_t sn, unsigned bits)
{
    if (deliver >= CountLimit)
        return std::nullopt;

    const auto modulus = int64_t{1} << bits;
    const auto window = modulus / 2;
    auto base = static_cast<int64_t>(deliver & ~(modulus - 1));
    const auto shift = static_cast<int64_t>(sn) - (static_cast<int64_t>(deliver) - base);
    if (shift < -window)
        base += modulus;
    else if (shift >= window)
        base -= modulus;
    const auto count = base + sn;
    if (count < 0 || count >= static_cast<int64_t>(CountLimit))
        return std::nullopt;
    return static_cast<uint32_t>(count);
}

bool SameMac(const uint8_t *received, const security::Mac &expected)
{
    uint8_t difference = 0;
    for (size_t i = 0; i < expected.size(); ++i)
        difference |= received[i] ^ expected[i];
    return difference == 0;
}

} // namespace

Rx::Rx(RxConfig config, security::Context &&security, Upper upper)
    : m_config(config), m_security(std::move(security)), m_upper(std::move(upper))
{
    if (!detail::ValidBinding(config.profile, m_security, config.sdap) || !m_upper ||
        !config.bufferBytes || config.bufferBytes > MaxRxBufferBytes)
        throw std::invalid_argument("invalid NR PDCP receive binding");
}

RxResult Rx::receive(const uint8_t *pdu, size_t size, Tick now)
{
    return receiveUsing(pdu, size, now, nullptr);
}

RxResult Rx::receiveActivatingSrb(const uint8_t *pdu, size_t size, Tick now, security::Context &&candidate)
{
    if (!m_security.canPromoteTo(candidate) || m_security.protection().integrityActive ||
        candidate.protection().cipherActive || !m_buffer.empty())
        return RxResult::Invalid;
    return receiveUsing(pdu, size, now, &candidate);
}

bool Rx::promote(security::Context &&candidate)
{
    return m_buffer.empty() && m_security.promote(std::move(candidate));
}

RxResult Rx::receiveUsing(const uint8_t *pdu, size_t size, Tick now, security::Context *candidate)
{
    if (!m_security.valid())
        return RxResult::Released;
    if (now < m_now)
        return RxResult::InvalidTime;

    PduLayout layout;
    const auto &security = candidate ? *candidate : m_security;
    const bool integrity = security.protection().integrityActive;
    const auto wire = DecodeLayout(m_config.profile, integrity, pdu, size, layout);
    if (wire == WireResult::UnsupportedControl)
        return RxResult::UnsupportedControl;
    if (wire != WireResult::Data)
        return RxResult::Invalid;
    const auto count = ReconstructCount(m_state.deliver, layout.sn, SnBits(m_config.profile));
    if (!count)
        return RxResult::CountOutOfRange;

    if (candidate && *count != m_state.deliver)
        return RxResult::Stale;
    const auto sdap = ClearSdapBytes(m_config.sdap);
    if (!detail::ValidPayloadExtent(pdu + layout.headerSize, layout.payloadSize, m_config.sdap, security))
        return RxResult::Invalid;
    const auto offset = layout.headerSize + sdap;
    Bytes clear(pdu, pdu + size);
    if (!security.cipher(*count, clear.data() + offset, size - offset))
        return RxResult::Invalid;
    if (integrity)
    {
        const auto macStart = layout.headerSize + layout.payloadSize;
        const auto tag = security.authenticate(*count, clear.data(), macStart);
        if (!tag || !SameMac(clear.data() + macStart, *tag))
            return RxResult::IntegrityFailure;
    }

    if (*count < m_state.deliver)
        return RxResult::Stale;
    if (m_buffer.find(*count) != m_buffer.end())
        return RxResult::Duplicate;
    if (*count != m_state.deliver && layout.payloadSize > m_config.bufferBytes - m_state.bufferedBytes)
        return RxResult::BufferFull;

    Bytes payload(clear.begin() + layout.headerSize, clear.begin() + layout.headerSize + layout.payloadSize);
    if (candidate && !m_security.promote(std::move(*candidate)))
        return RxResult::Invalid;
    if (*count == m_state.deliver)
    {
        m_state.next = std::max(m_state.next, uint64_t{*count} + 1);
        m_now = now;
        ++m_state.deliver;
        m_upper(*count, payload);
        deliverBuffered();
    }
    else
    {
        m_buffer.emplace(*count, std::move(payload));
        m_state.bufferedBytes += layout.payloadSize;
        m_state.next = std::max(m_state.next, uint64_t{*count} + 1);
        m_now = now;
    }
    updateTimer(now);
    return RxResult::Accepted;
}

void Rx::deliverFirst()
{
    auto first = m_buffer.extract(m_buffer.begin());
    m_state.bufferedBytes -= first.mapped().size();
    m_state.deliver = uint64_t{first.key()} + 1;
    m_upper(first.key(), first.mapped());
}

void Rx::deliverBuffered()
{
    while (!m_buffer.empty() && m_buffer.begin()->first == m_state.deliver)
        deliverFirst();
}

void Rx::updateTimer(Tick now)
{
    if (m_state.reordering && m_state.deliver >= m_state.reorder)
    {
        m_state.reordering = false;
        m_state.deadline.reset();
    }
    if (m_state.reordering || m_state.deliver >= m_state.next)
        return;

    m_state.reorder = m_state.next;
    m_state.reordering = true;
    if (m_config.reorderingMs)
        m_state.deadline = now + std::min(*m_config.reorderingMs, std::numeric_limits<Tick>::max() - now);
}

bool Rx::expire(Tick now)
{
    if (!m_security.valid() || now < m_now)
        return false;
    m_now = now;
    if (!m_state.deadline || now < *m_state.deadline)
        return false;

    m_state.reordering = false;
    m_state.deadline.reset();
    while (!m_buffer.empty() && m_buffer.begin()->first < m_state.reorder)
        deliverFirst();
    m_state.deliver = m_state.reorder;
    deliverBuffered();
    updateTimer(now);
    return true;
}

void Rx::release() noexcept
{
    m_security.invalidate();
    m_buffer.clear();
    m_state.bufferedBytes = 0;
    m_state.reordering = false;
    m_state.deadline.reset();
}

} // namespace nr::pdcp

#include "drb.hpp"

#include <nr/common/security/secret_octets.hpp>
#include <platform/ip/packet.hpp>

namespace nr::bearer
{
namespace
{

security::Direction Direction(rls::BearerDirection tx, bool sending)
{
    return ((tx == rls::BearerDirection::Uplink) == sending) ? security::Direction::Uplink
                                                            : security::Direction::Downlink;
}

} // namespace

UpKeys::UpKeys(UpKeys &&other) noexcept
{
    *this = std::move(other);
}

UpKeys &UpKeys::operator=(UpKeys &&other) noexcept
{
    if (this != &other)
    {
        clear();
        m_enc = other.m_enc;
        m_int = other.m_int;
        m_epoch = other.m_epoch;
        other.clear();
    }
    return *this;
}

bool UpKeys::establish(const security::RootKey &root, uint64_t epoch)
{
    if (!epoch || m_epoch)
        return false;
    m_enc = security::DeriveAlgorithmKey(root, security::Purpose::UpEncryption, security::Algorithm::Aes);
    m_int = security::DeriveAlgorithmKey(root, security::Purpose::UpIntegrity, security::Algorithm::Aes);
    if (!m_enc || !m_int)
    {
        clear();
        return false;
    }
    m_epoch = epoch;
    return true;
}

void UpKeys::clear() noexcept
{
    if (m_enc)
        security::Wipe(m_enc->bytes.data(), m_enc->bytes.size());
    if (m_int)
        security::Wipe(m_int->bytes.data(), m_int->bytes.size());
    m_enc.reset();
    m_int.reset();
    m_epoch = 0;
}

std::optional<security::Context> UpKeys::context(uint8_t drb, security::Direction direction, uint64_t epoch) const
{
    if (!m_epoch || m_epoch != epoch)
        return std::nullopt;
    return security::Context::Create({m_epoch, security::BearerClass::Data, drb, direction},
                                     {security::Algorithm::Aes, security::Algorithm::Aes, true, true},
                                     &*m_enc, &*m_int);
}

Drb::Drb(Binding binding, rls::BearerDirection tx, const UpKeys &keys)
    : m_binding(binding), m_sdap(binding.map, sdap::Header::Present, sdap::Header::Present),
      m_tx(tx == rls::BearerDirection::Uplink ? sdap::Direction::Uplink : sdap::Direction::Downlink),
      m_radio(tx, binding.epoch, binding.map.bearer, binding.map.channel, binding.generation,
              keys.context(binding.map.bearer, Direction(tx, true), binding.epoch).value(),
              keys.context(binding.map.bearer, Direction(tx, false), binding.epoch).value())
{
}

bool Drb::submit(int psi, int qfi, uint32_t generation, const OctetString &data)
{
    if (generation != m_binding.generation || m_pendingEndMarker || !platform::ip::Parse(data.data(), data.length()))
        return false;
    auto pdu = m_sdap.encode(m_tx, psi, qfi, data);
    return pdu && m_radio.submit(*pdu);
}

void Drb::drive(pdcp::Tick now, const RadioBearer::Emit &emit)
{
    m_radio.drive(now, emit);
    if (m_pendingEndMarker && m_radio.submit(OctetString::FromOctet(*m_pendingEndMarker)))
    {
        m_pendingEndMarker.reset();
        m_radio.drive(now, emit);
    }
}

pdcp::RxResult Drb::receive(rls::BearerFrame &&frame, pdcp::Tick now)
{
    if (!m_radio.receive(std::move(frame), now))
        return pdcp::RxResult::Invalid;
    if (auto sealed = m_radio.takeRlc())
        return m_radio.decode(*sealed, now);
    return pdcp::RxResult::Accepted;
}

std::optional<Drb::Packet> Drb::takePacket()
{
    const auto direction = m_tx == sdap::Direction::Uplink ? sdap::Direction::Downlink : sdap::Direction::Uplink;
    while (auto data = m_radio.takeSdu())
    {
        // SDAP control is local to this radio bearer. It carries no IP and
        // cannot commit a tunnel or modify the authorized QFI set.
        if (direction == sdap::Direction::Uplink && sdap::EndMarkerQfi(*data))
            continue;
        uint8_t qfi{};
        auto ip = m_sdap.decode(direction, m_binding.map.bearer, *data, &qfi);
        if (ip && platform::ip::Parse(ip->data(), ip->length()))
            return Packet{qfi, std::move(*ip)};
    }
    return std::nullopt;
}

std::optional<OctetString> Drb::takeIp()
{
    auto packet = takePacket();
    return packet ? std::optional<OctetString>{std::move(packet->data)} : std::nullopt;
}

bool Drb::setAdditionalFlow(uint8_t qfi)
{
    const bool mapOnUe = m_tx == sdap::Direction::Uplink && qfi && !m_binding.map.additionalFlow;
    if ((mapOnUe && m_pendingEndMarker) || !m_sdap.setAdditionalFlow(qfi))
        return false;
    if (mapOnUe)
        m_pendingEndMarker = qfi;
    m_binding.map.additionalFlow = qfi;
    return true;
}

} // namespace nr::bearer

#include "security_context.hpp"
#include "secret_octets.hpp"

#include <algorithm>
#include <limits>
#include <lib/crypt/crypt.hpp>

namespace nr::security
{
namespace
{

bool ValidSelection(Algorithm algorithm, bool active, const AlgorithmKey *key, Purpose purpose)
{
    switch (algorithm)
    {
    case Algorithm::Null:
        return !active && !key;
    case Algorithm::Aes:
        return key && key->purpose == purpose && key->algorithm == algorithm;
    default:
        return false;
    }
}

} // namespace

std::optional<Context> Context::Create(Identity identity, Protection protection,
                                       const AlgorithmKey *cipherKey, const AlgorithmKey *integrityKey)
{
    if (!identity.generation || !identity.radioBearer ||
        (identity.direction != Direction::Uplink && identity.direction != Direction::Downlink))
        return std::nullopt;

    const bool signalling = identity.bearerClass == BearerClass::Signalling;
    if (identity.bearerClass != BearerClass::Data && !signalling)
        return std::nullopt;
    if (identity.radioBearer > (signalling ? 3 : 32))
        return std::nullopt;
    if (signalling && protection.cipherActive && !protection.integrityActive)
        return std::nullopt;
    if (!signalling && ((protection.integrity == Algorithm::Aes) != protection.integrityActive))
        return std::nullopt;

    if (!ValidSelection(protection.cipher, protection.cipherActive, cipherKey,
                        signalling ? Purpose::RrcEncryption : Purpose::UpEncryption) ||
        !ValidSelection(protection.integrity, protection.integrityActive, integrityKey,
                        signalling ? Purpose::RrcIntegrity : Purpose::UpIntegrity))
        return std::nullopt;

    Context context{identity, protection};
    if (cipherKey)
        context.m_cipherKey = cipherKey->bytes;
    if (integrityKey)
        context.m_integrityKey = integrityKey->bytes;
    return context;
}

Context::Context(Identity identity, Protection protection) : m_identity(identity), m_protection(protection)
{
}

Context::Context(Context &&other) noexcept
    : m_identity(other.m_identity), m_protection(other.m_protection), m_cipherKey(other.m_cipherKey),
      m_integrityKey(other.m_integrityKey), m_valid(other.m_valid)
{
    other.invalidate();
}

Context::~Context()
{
    invalidate();
}

void Context::invalidate() noexcept
{
    Wipe(m_cipherKey.data(), m_cipherKey.size());
    Wipe(m_integrityKey.data(), m_integrityKey.size());
    m_valid = false;
}

bool Context::canPromoteTo(const Context &candidate) const noexcept
{
    const auto &identity = candidate.m_identity;
    return m_valid && candidate.m_valid && m_identity.bearerClass == BearerClass::Signalling &&
           identity.bearerClass == m_identity.bearerClass && identity.generation == m_identity.generation &&
           identity.radioBearer == m_identity.radioBearer && identity.direction == m_identity.direction &&
           candidate.m_protection.integrityActive && !m_protection.cipherActive &&
           (!m_protection.integrityActive || candidate.m_protection.cipherActive) &&
           (m_protection.integrity == Algorithm::Null || candidate.m_integrityKey == m_integrityKey) &&
           (m_protection.cipher == Algorithm::Null || candidate.m_cipherKey == m_cipherKey);
}

bool Context::promote(Context &&candidate) noexcept
{
    if (!canPromoteTo(candidate))
        return false;
    m_protection = candidate.m_protection;
    Wipe(m_cipherKey.data(), m_cipherKey.size());
    Wipe(m_integrityKey.data(), m_integrityKey.size());
    m_cipherKey = candidate.m_cipherKey;
    m_integrityKey = candidate.m_integrityKey;
    candidate.invalidate();
    return true;
}

bool Context::cipher(uint32_t count, uint8_t *data, size_t size) const
{
    if (!m_valid || !data || !size || size > std::numeric_limits<int>::max() / 8)
        return false;
    if (!m_protection.cipherActive)
        return true;

    SecretOctets key{OctetString::FromArray(m_cipherKey.data(), m_cipherKey.size())};
    SecretOctets payload{OctetString::FromArray(data, size)};
    crypto::EncryptEea2(count, m_identity.radioBearer - 1, static_cast<int>(m_identity.direction), payload.value,
                        key.value);
    std::copy_n(payload.value.data(), size, data);
    return true;
}

std::optional<Mac> Context::authenticate(uint32_t count, const uint8_t *data, size_t size) const
{
    if (!m_valid || !m_protection.integrityActive || !data || !size ||
        size > std::numeric_limits<int>::max() / 8 - 8)
        return std::nullopt;

    SecretOctets key{OctetString::FromArray(m_integrityKey.data(), m_integrityKey.size())};
    SecretOctets message{OctetString::FromArray(data, size)};
    uint32_t mac = crypto::ComputeMacEia2(count, m_identity.radioBearer - 1,
                                           static_cast<int>(m_identity.direction), message.value, key.value);
    return Mac{static_cast<uint8_t>(mac >> 24), static_cast<uint8_t>(mac >> 16),
               static_cast<uint8_t>(mac >> 8), static_cast<uint8_t>(mac)};
}

} // namespace nr::security

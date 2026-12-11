#include "key_derivation.hpp"
#include "secret_octets.hpp"

#include <algorithm>
#include <lib/crypt/crypt.hpp>

namespace nr::security
{

std::optional<RootKey> DeriveGnbKey(const RootKey &kamf, uint32_t uplinkNasCount, AccessType access)
{
    if (access != AccessType::ThreeGpp || uplinkNasCount > 0x00ffffffu)
        return std::nullopt;

    OctetString parameters[] = {OctetString::FromOctet4(uplinkNasCount),
                                OctetString::FromOctet(static_cast<uint8_t>(access))};
    SecretOctets key{OctetString::FromArray(kamf.data(), kamf.size())};
    SecretOctets result{crypto::CalculateKdfKey(key.value, 0x6e, parameters, 2)};
    RootKey output{};
    std::copy_n(result.value.data(), output.size(), output.begin());
    return output;
}

std::optional<AlgorithmKey> DeriveAlgorithmKey(const RootKey &kgnb, Purpose purpose, Algorithm algorithm)
{
    if (algorithm != Algorithm::Aes ||
        (purpose != Purpose::RrcEncryption && purpose != Purpose::RrcIntegrity &&
         purpose != Purpose::UpEncryption && purpose != Purpose::UpIntegrity))
        return std::nullopt;

    OctetString parameters[] = {OctetString::FromOctet(static_cast<uint8_t>(purpose)),
                                OctetString::FromOctet(static_cast<uint8_t>(algorithm))};
    SecretOctets key{OctetString::FromArray(kgnb.data(), kgnb.size())};
    SecretOctets result{crypto::CalculateKdfKey(key.value, 0x69, parameters, 2)};
    AlgorithmKey output{purpose, algorithm, {}};
    std::copy_n(result.value.data() + output.bytes.size(), output.bytes.size(), output.bytes.begin());
    return output;
}

} // namespace nr::security

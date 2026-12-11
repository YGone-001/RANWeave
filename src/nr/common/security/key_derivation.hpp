#pragma once

#include <array>
#include <cstdint>
#include <optional>

namespace nr::security
{

using RootKey = std::array<uint8_t, 32>;
using KeyBytes = std::array<uint8_t, 16>;

enum class AccessType : uint8_t { ThreeGpp = 1, NonThreeGpp = 2 };
enum class Purpose : uint8_t { RrcEncryption = 3, RrcIntegrity = 4, UpEncryption = 5, UpIntegrity = 6 };
enum class Algorithm : uint8_t { Null = 0, Aes = 2 };

// Upstream key material. The bearer context imports only the selected keys.
struct AlgorithmKey
{
    Purpose purpose;
    Algorithm algorithm;
    KeyBytes bytes;
};

std::optional<RootKey> DeriveGnbKey(const RootKey &kamf, uint32_t uplinkNasCount, AccessType access);
std::optional<AlgorithmKey> DeriveAlgorithmKey(const RootKey &kgnb, Purpose purpose, Algorithm algorithm);

} // namespace nr::security

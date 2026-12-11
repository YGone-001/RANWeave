#pragma once

#include "key_derivation.hpp"

#include <cstddef>

namespace nr::security
{

enum class BearerClass : uint8_t { Signalling, Data };
enum class Direction : uint8_t { Uplink = 0, Downlink = 1 };

struct Identity
{
    uint64_t generation;
    BearerClass bearerClass;
    uint8_t radioBearer; // RRC identity, one-based
    Direction direction;
};

struct Protection
{
    // Null with no key and inactive explicitly configures the absence of protection.
    Algorithm cipher = Algorithm::Null;
    Algorithm integrity = Algorithm::Null;
    bool cipherActive = false;
    bool integrityActive = false;
};

using Mac = std::array<uint8_t, 4>;

class Context
{
  public:
    static std::optional<Context> Create(Identity identity, Protection protection,
                                         const AlgorithmKey *cipherKey, const AlgorithmKey *integrityKey);

    Context(const Context &) = delete;
    Context &operator=(const Context &) = delete;
    Context(Context &&other) noexcept;
    Context &operator=(Context &&other) = delete;
    ~Context();

    const Identity &identity() const { return m_identity; }
    const Protection &protection() const { return m_protection; }
    bool valid() const { return m_valid; }
    void invalidate() noexcept;
    bool canPromoteTo(const Context &candidate) const noexcept;
    bool promote(Context &&candidate) noexcept;

    // Byte-aligned NEA2 and NIA2. The PDCP caller supplies each protocol-specific range.
    bool cipher(uint32_t count, uint8_t *data, size_t size) const;
    std::optional<Mac> authenticate(uint32_t count, const uint8_t *data, size_t size) const;

  private:
    Context(Identity identity, Protection protection);

    Identity m_identity;
    Protection m_protection;
    KeyBytes m_cipherKey{};
    KeyBytes m_integrityKey{};
    bool m_valid = true;
};

} // namespace nr::security

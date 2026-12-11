#pragma once

#include "codec.hpp"

#include <functional>
#include <map>
#include <optional>
#include <stdexcept>
#include <vector>
#include <nr/common/security/security_context.hpp>

namespace nr::pdcp
{

using Bytes = std::vector<uint8_t>;
using Tick = uint64_t; // monotonically increasing milliseconds

// A one-past-end sentinel for the bookkeeping variables. It is never a security input.
constexpr uint64_t CountLimit = uint64_t{1} << 32;
constexpr size_t MaxRxBufferBytes = 4 * 1024 * 1024;

namespace testing
{
struct StateSeed;
}

// A configured data header only. SDAP control PDUs are outside this PDCP profile.
enum class SdapHeader { Absent, Present };
inline size_t ClearSdapBytes(SdapHeader header) { return header == SdapHeader::Present ? 1 : 0; }

enum class TxResult { Submitted, Pending, Busy, Invalid, Exhausted, Released };

class Tx
{
  public:
    // true means the lower layer has taken a copy. The view is valid only during the call.
    using Lower = std::function<bool(const Bytes &)>;

    Tx(Profile profile, security::Context &&security, Lower lower, SdapHeader sdap = SdapHeader::Absent);
    Tx(const Tx &) = delete;
    Tx &operator=(const Tx &) = delete;

    TxResult submit(const uint8_t *sdu, size_t size);
    bool retry();
    bool promote(security::Context &&candidate) { return m_security.promote(std::move(candidate)); }
    void release() noexcept;
    uint64_t nextCount() const { return m_next; }
    bool hasPending() const { return !m_pending.empty(); }

  private:
    friend struct testing::StateSeed;

    Profile m_profile;
    const SdapHeader m_sdap;
    security::Context m_security;
    Lower m_lower;
    uint64_t m_next = 0;
    Bytes m_pending;
};

struct RxConfig
{
    Profile profile;
    std::optional<Tick> reorderingMs; // nullopt means infinity, zero permits immediate expiry
    size_t bufferBytes;
    SdapHeader sdap = SdapHeader::Absent;
};

struct RxState
{
    uint64_t next = 0;
    uint64_t deliver = 0;
    uint64_t reorder = 0;
    size_t bufferedBytes = 0;
    bool reordering = false;
    std::optional<Tick> deadline;
};

enum class RxResult { Accepted, Duplicate, Stale, CountOutOfRange, Invalid, UnsupportedControl,
                      IntegrityFailure, BufferFull, Released, InvalidTime };

class Rx
{
  public:
    // The delivery view is valid only during the call; use the return status for integrity failure indication.
    using Upper = std::function<void(uint32_t count, const Bytes &)>;

    Rx(RxConfig config, security::Context &&security, Upper upper);
    Rx(const Rx &) = delete;
    Rx &operator=(const Rx &) = delete;

    RxResult receive(const uint8_t *pdu, size_t size, Tick now);
    bool expire(Tick now);
    RxResult receiveActivatingSrb(const uint8_t *pdu, size_t size, Tick now, security::Context &&candidate);
    bool promote(security::Context &&candidate);
    void release() noexcept;
    RxState state() const { return m_state; }

  private:
    friend struct testing::StateSeed;

    RxResult receiveUsing(const uint8_t *pdu, size_t size, Tick now, security::Context *candidate);
    void deliverBuffered();
    void deliverFirst();
    void updateTimer(Tick now);

    RxConfig m_config;
    security::Context m_security;
    Upper m_upper;
    RxState m_state;
    std::map<uint32_t, Bytes> m_buffer;
    Tick m_now = 0;
};

namespace detail
{

inline bool ValidPayloadExtent(const uint8_t *payload, size_t size, SdapHeader header,
                               const security::Context &context)
{
    if (!payload || size > MaxSduSize)
        return false;
    const auto clear = ClearSdapBytes(header);
    if (size > clear)
        return true;
    // The one-octet UL SDAP End-Marker is the only admitted header-only SDU.
    // It is not a PDCP Control PDU. Its clear octet is authenticated.
    return clear == 1 && size == 1 && context.identity().direction == security::Direction::Uplink &&
           context.protection().integrityActive && !(payload[0] & 0x80) && (payload[0] & 0x3f);
}

inline bool ValidBinding(Profile profile, const security::Context &context, SdapHeader sdap)
{
    return SnBits(profile) && context.valid() &&
           (sdap == SdapHeader::Absent || (sdap == SdapHeader::Present && profile != Profile::Srb12)) &&
           (profile == Profile::Srb12) == (context.identity().bearerClass == security::BearerClass::Signalling);
}

} // namespace detail
} // namespace nr::pdcp

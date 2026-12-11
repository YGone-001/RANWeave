#pragma once

#include <cstdint>
#include <optional>
#include <utils/octet_string.hpp>

namespace nr::sdap
{

enum class Direction : uint8_t { Uplink, Downlink };
enum class Header : uint8_t { Absent, Present };

struct Mapping
{
    uint8_t session{};
    uint8_t flow{};
    uint8_t bearer{};
    uint8_t channel{};
    uint8_t additionalFlow{};

    bool valid() const;
    bool contains(int qfi) const { return qfi != 0 && (qfi == flow || qfi == additionalFlow); }
};

bool ValidQfi(unsigned qfi);
std::optional<uint8_t> EndMarkerQfi(const OctetString &pdu);
std::optional<int> DefaultQfi(const OctetString &rules);

// One explicitly authorised default flow, scoped to its PDU session.
class Entity
{
  public:
    Entity(Mapping mapping, Header ul, Header dl);
    const Mapping &mapping() const { return m_mapping; }

    std::optional<OctetString> encode(Direction direction, int session, int flow, const OctetString &payload) const;
    std::optional<OctetString> decode(Direction direction, int bearer, const OctetString &pdu,
                                      uint8_t *qfi = nullptr) const;
    bool setAdditionalFlow(uint8_t qfi);

  private:
    Mapping m_mapping;
    Header m_uplink;
    Header m_downlink;
};

} // namespace nr::sdap

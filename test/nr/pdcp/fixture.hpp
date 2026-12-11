#pragma once

#include <algorithm>
#include <stdexcept>
#include <string>
#include <nr/common/pdcp/entity.hpp>

namespace nr::pdcp::testing
{

// Boundary seeds represent a fresh test entity after a known COUNT prefix. No code can reset an active entity.
struct StateSeed
{
    static void Set(Tx &tx, uint32_t next)
    {
        if (tx.m_next || tx.hasPending() || !tx.m_security.valid())
            throw std::logic_error("TX seed requires an unused entity");
        tx.m_next = next;
    }

    static void Set(Rx &rx, uint32_t next)
    {
        if (rx.m_state.next || rx.m_now || !rx.m_security.valid())
            throw std::logic_error("RX seed requires an unused entity");
        rx.m_state.next = rx.m_state.deliver = next;
    }
};

inline Bytes Hex(const std::string &text)
{
    Bytes bytes;
    for (size_t i = 0; i < text.size(); i += 2)
        bytes.push_back(static_cast<uint8_t>(std::stoul(text.substr(i, 2), nullptr, 16)));
    return bytes;
}

template <size_t N>
std::array<uint8_t, N> HexArray(const char *text)
{
    const auto bytes = Hex(text);
    if (bytes.size() != N)
        throw std::logic_error("invalid fixed vector");
    std::array<uint8_t, N> output{};
    std::copy(bytes.begin(), bytes.end(), output.begin());
    return output;
}

inline security::Context FixtureContext(Profile profile, security::Direction direction, uint8_t radioBearer = 1,
                                        uint64_t generation = 1, int cipherPerturbation = 0,
                                        int integrityPerturbation = 0, bool cipher = true, bool integrity = true)
{
    using namespace security;
    const bool srb = profile == Profile::Srb12;
    AlgorithmKey enc{srb ? Purpose::RrcEncryption : Purpose::UpEncryption, Algorithm::Aes,
                     HexArray<16>(srb ? "7c61fb9dcdb16174b4790c1a8d5e6bd0" : "39ad4f4ab44ff686f6c2cd269ed1929a")};
    AlgorithmKey mac{srb ? Purpose::RrcIntegrity : Purpose::UpIntegrity, Algorithm::Aes,
                     HexArray<16>(srb ? "947d7434de498bc788f8d2793953ba4c" : "1d9467c403603c8c57c6a8491668d3d7")};
    enc.bytes[0] ^= static_cast<uint8_t>(cipherPerturbation);
    mac.bytes[0] ^= static_cast<uint8_t>(integrityPerturbation);
    auto context = Context::Create({generation, srb ? BearerClass::Signalling : BearerClass::Data, radioBearer, direction},
                                   {cipher ? Algorithm::Aes : Algorithm::Null,
                                    integrity ? Algorithm::Aes : Algorithm::Null, cipher, integrity},
                                   cipher ? &enc : nullptr, integrity ? &mac : nullptr);
    return std::move(context.value());
}

} // namespace nr::pdcp::testing

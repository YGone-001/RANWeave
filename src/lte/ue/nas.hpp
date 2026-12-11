// EPS NAS and ESM primitives used by the LTE UE vertical slice.
#pragma once

#include <platform/ip/packet.hpp>
#include <platform/qos/rate.hpp>
#include <lte/qos.hpp>

#include "types.hpp"
#include <lte/common/tft/tft.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <vector>

namespace lte::ue::nas
{

class DecodeError : public std::runtime_error
{
  public:
    using std::runtime_error::runtime_error;
};

struct AuthenticationRequest
{
    uint8_t ksi{};
    std::array<uint8_t, 16> rand{};
    std::array<uint8_t, 16> autn{};
};

enum class AkaFailure
{
    NONE,
    MALFORMED,
    MAC_FAILURE,
    SYNCHRONIZATION_FAILURE
};

struct AkaResult
{
    AkaFailure failure{AkaFailure::MALFORMED};
    std::array<uint8_t, 8> res{};
    SecurityContext context{};
};

std::vector<uint8_t> EncodeImsi(const std::string &imsi);
std::vector<uint8_t> EncodeAttachRequest(const Config &config);
AuthenticationRequest DecodeAuthenticationRequest(const uint8_t *data, size_t size);
std::vector<uint8_t> EncodeAuthenticationResponse(const std::array<uint8_t, 8> &res);
std::vector<uint8_t> EncodeAuthenticationFailureMac();
bool IsSecurityModeCommand(const uint8_t *data, size_t size);
AkaResult Authenticate(const Config &config, const AuthenticationRequest &request);

// --- Phase 2: Security Mode Command -----------------------------------------

// Plain Security Mode Command body (TS 24.301 8.2.10), after the outer
// security header has been stripped and the message body recovered.
struct SecurityModeCommand
{
    IntegrityAlgorithm integrity{IntegrityAlgorithm::EIA0};
    CipheringAlgorithm ciphering{CipheringAlgorithm::EEA0};
    uint8_t ksi{};
    bool nativeContext{true};
    // Exact replayed UE security capability octets (EEA/EIA, and UEA/UIA/GEA
    // when the network echoes a longer form).
    std::vector<uint8_t> replayedCapabilities;
    bool imeisvRequested{};
    bool hashMmePresent{};
    // TS 24.301 9.9.3.50 HashMME is 8 octets.
    std::array<uint8_t, 8> hashMme{};
};

// Decodes the still-plain body of a Security Mode Command. The caller has
// already verified the message identity; this only parses the IEs.
SecurityModeCommand DecodeSecurityModeCommand(const uint8_t *data, size_t size);

// Validates the SMC against the live context and configuration: selected
// algorithms must be supported (EIA0 is rejected), the KSI must be usable, and
// the replayed UE security capabilities must match what the UE advertised.
// Throws DecodeError on any violation. On success the context's algorithm and
// KSI fields are updated (but not yet marked securityActive).
void ValidateSecurityModeCommand(const Config &config, const SecurityModeCommand &command, SecurityContext &context);

// Builds the plain Security Mode Complete body (TS 24.301 8.2.9), including the
// IMEISV when the network requested one.
std::vector<uint8_t> EncodeSecurityModeComplete(const Config &config, bool includeImeisv);

// --- Phase 2: ESM and Attach Accept ----------------------------------------

struct ActivateDefaultEpsBearerContextRequest
{
    uint8_t epsBearerIdentity{};
    uint8_t procedureTransactionId{};
    uint8_t qci{};
    std::string apn;
    std::array<uint8_t, 4> pdnAddress{};
    platform::ip::Families pdnType{platform::ip::Families::IPv4};
    platform::ip::SessionAddress sessionAddress{};
    std::optional<qos::RatePair> apnAmbr;
    std::vector<uint8_t> epsQos;
    std::vector<uint8_t> raw;
};

struct EsmInformationRequest
{
    uint8_t procedureTransactionId{};
    std::optional<std::string> apn;
};

struct AttachAccept
{
    uint8_t attachResult{};
    uint8_t t3412{};
    std::vector<uint8_t> taiList;
    std::vector<uint8_t> esmContainer;
    std::optional<std::array<uint8_t, 11>> guti;
    // Embedded default bearer activation, when the ESM container carried one.
    std::optional<ActivateDefaultEpsBearerContextRequest> bearer;
};

struct TauAccept
{
    uint8_t updateResult{};
    std::optional<uint8_t> t3412;
    std::optional<std::vector<uint8_t>> taiList;
    std::optional<std::array<uint8_t, 11>> guti;
    std::optional<uint16_t> bearerContextStatus;
};

// Activate Dedicated EPS Bearer Context Request (TS 24.301 8.3.3). The TFT is
// kept as the raw value field; the UE validates it with the shared decoder
// rather than trusting a partially parsed copy.
struct ActivateDedicatedEpsBearerContextRequest
{
    uint8_t epsBearerIdentity{};
    uint8_t procedureTransactionId{};
    uint8_t linkedEpsBearerIdentity{};
    uint8_t qci{};
    std::vector<uint8_t> epsQos;
    std::vector<uint8_t> tft;
    std::vector<uint8_t> raw;
};

// Deactivate EPS Bearer Context Request (TS 24.301 8.3.5).
struct DeactivateEpsBearerContextRequest
{
    uint8_t epsBearerIdentity{};
    uint8_t procedureTransactionId{};
    uint8_t esmCause{};
};

class EsmError : public DecodeError
{
  public:
    EsmError(uint8_t value, const std::string &message) : DecodeError(message), cause(value)
    {
    }
    uint8_t cause;
};

struct ModifyEpsBearerContextRequest
{
    uint8_t epsBearerIdentity{}, procedureTransactionId{};
    // Full negotiated EPS QoS value, including bitrate extension octets.
    std::optional<std::vector<uint8_t>> epsQos;
    std::optional<std::vector<uint8_t>> tft;
    std::optional<qos::RatePair> apnAmbr;
};

struct EpsBearerConfiguration
{
    uint8_t ebi{}, qci{}, linkedEbi{};
    std::vector<uint8_t> epsQos;
    lte::tft::TftState tft;
    std::optional<qos::RatePair> apnAmbr;
};

std::optional<GbrQos> DecodeEpsQosRates(const std::vector<uint8_t> &value);

ModifyEpsBearerContextRequest DecodeModifyEpsBearerContextRequest(const uint8_t *data, size_t size);
// Atomic candidate update. Caller resolves the existing per-UE bearer first.
void ApplyBearerModification(EpsBearerConfiguration &bearer, const ModifyEpsBearerContextRequest &request);
std::vector<uint8_t> EncodeModifyEpsBearerContextAccept(uint8_t ebi, uint8_t pti);
std::vector<uint8_t> EncodeModifyEpsBearerContextReject(uint8_t ebi, uint8_t pti, uint8_t cause);

// Decoded form of the protected downlink EMM message the UE must react to.
enum class DownlinkEmm
{
    SECURITY_MODE_COMMAND,
    ATTACH_ACCEPT,
    ATTACH_REJECT,
    DETACH_ACCEPT,
    SERVICE_REJECT,
    TAU_ACCEPT,
    TAU_REJECT,
    ESM_INFORMATION_REQUEST,
    ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT,
    DEACTIVATE_EPS_BEARER_CONTEXT,
    MODIFY_EPS_BEARER_CONTEXT,
    OTHER
};

struct DownlinkMessage
{
    DownlinkEmm type{DownlinkEmm::OTHER};
    uint8_t messageType{};
    SecurityModeCommand securityModeCommand{};
    AttachAccept attachAccept{};
    TauAccept tauAccept{};
    EsmInformationRequest esmInformationRequest{};
    ActivateDedicatedEpsBearerContextRequest dedicatedBearer{};
    DeactivateEpsBearerContextRequest deactivateBearer{};
    ModifyEpsBearerContextRequest modifyBearer{};
    uint8_t emmCause{};
};

// Parses a plain EMM/ESM message that has already been security-unprotected.
DownlinkMessage DecodeDownlink(const uint8_t *data, size_t size);

// Encodes the plain Activate Default EPS Bearer Context Accept (TS 24.301
// 8.3.2) for inclusion in the Attach Complete ESM container.
std::vector<uint8_t> EncodeActivateDefaultEpsBearerContextAccept(uint8_t epsBearerIdentity, uint8_t procedureTransactionId);

// Encodes the plain Attach Complete (TS 24.301 8.2.3) carrying the default
// bearer acceptance inside the ESM message container.
std::vector<uint8_t> EncodeAttachComplete(const std::vector<uint8_t> &esmAccept);

// Encodes the plain ESM Information Response (TS 24.301 8.3.11).
std::vector<uint8_t> EncodeEsmInformationResponse(uint8_t procedureTransactionId, const std::optional<std::string> &apn);

// True when the message is an ESM Information Request (used to keep the happy
// path optional while still supporting the procedure).
bool IsEsmInformationRequest(const uint8_t *data, size_t size);

// Plain ESM responses for a network-initiated dedicated bearer. They are
// protected by the existing EPS security context before transmission.
std::vector<uint8_t> EncodeActivateDedicatedEpsBearerContextAccept(uint8_t epsBearerIdentity,
                                                                   uint8_t procedureTransactionId);
std::vector<uint8_t> EncodeActivateDedicatedEpsBearerContextReject(uint8_t epsBearerIdentity,
                                                                   uint8_t procedureTransactionId, uint8_t esmCause);
std::vector<uint8_t> EncodeDeactivateEpsBearerContextAccept(uint8_t epsBearerIdentity,
                                                            uint8_t procedureTransactionId);

std::vector<uint8_t> EncodeDetachRequest(uint8_t ksi, const std::array<uint8_t, 11> &guti, bool switchOff);

// Decoded UE-initiated EPS Detach Request (TS 24.301 8.2.11). The decoder
// refuses every detach type this project does not perform, so a peer cannot
// mistake a combined or GPRS-only detach for the EPS detach it expects.
struct DetachRequest
{
    uint8_t detachType{};
    uint8_t ksi{};
    bool switchOff{};
    std::array<uint8_t, 11> guti{};
};

DetachRequest DecodeDetachRequest(const uint8_t *data, size_t size);

// Plain EPS Detach Accept (TS 24.301 8.2.12). It carries no mandatory IE, so
// the body is the two-octet EPS EMM header; the caller protects it.
std::vector<uint8_t> EncodeDetachAccept();

// EPS bearer context status information element value (TS 24.301 9.9.2.1):
// two octets in which bit n of the first octet reports EBI n for n in 0..7 and
// bit n of the second reports EBI n for n in 8..15. Every EPS bearer context
// the UE still holds must be reported; reporting only the default bearer would
// tell the network that a retained dedicated context no longer exists.
// Throws DecodeError when the set is empty, contains an identity outside
// 5..15, or reports the same identity twice.
std::array<uint8_t, 2> EncodeEpsBearerContextStatus(const std::vector<uint8_t> &bearerIdentities);

std::vector<uint8_t> EncodeTauRequest(uint8_t ksi, const std::array<uint8_t, 11> &guti,
                                      const std::vector<uint8_t> &bearerIdentities, bool periodic);
std::vector<uint8_t> EncodeTauComplete();

} // namespace lte::ue::nas

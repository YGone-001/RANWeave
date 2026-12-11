// Phase 18-F-B6-B2/B6-C: the LTE RRC connection runtime on SRB1.
//
// One UE and one eNB endpoint, each owning its RRC state, its SRB1 RLC AM
// entity and its SRB1 PDCP entity, exchanging real bytes over the simulated Uu:
//
//   RRC SDU -> PDCP -> RLC AM -> Uu -> RLC AM -> PDCP -> RRC decoder
//
// SRB0 (RRCConnectionRequest / Setup) still travels through RLC TM on CCCH. The
// SRB1 PDCP starts on the pre-security profile and switches to the B5 security
// profile when the AS Security Mode procedure runs; the entities that carry the
// SecurityModeCommand and the SecurityModeComplete are the ones that continue
// afterwards, so their COUNT is never reset.
#pragma once

#include "lte_am_bearer.hpp"
#include "rlc_tick_scheduler.hpp"
#include "rlc_tm.hpp"
#include "rrc_connection_release.hpp"
#include "rrc_connection_setup_complete.hpp"
#include "rrc_drb_config.hpp"
#include "rrc_information_transfer.hpp"
#include "rrc_paging.hpp"
#include "rrc_initial_access.hpp"
#include "srb1_pdcp.hpp"
#include "srb1_rlc_config.hpp"
#include "uu_transport.hpp"

#include <lte/common/security/as_security_procedure.hpp>
#include <lte/common/security/enb_as_security_context.hpp>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace lte::rrc
{

using rlc::am::EndpointRole;
using rlc::am::LteAmBearer;

enum class Srb1RuntimeError : uint8_t
{
    NOT_ESTABLISHED,
    NO_SETUP_CONFIGURED,
    UNEXPECTED_STATE,
    ENCODE_FAILED,
    SECURITY_NOT_PREPARED,
    SECURITY_ALREADY_ACTIVE,
    SECURITY_REQUIRED,
};

const char *ToString(Srb1RuntimeError error);

class Srb1RuntimeException : public std::runtime_error
{
  public:
    explicit Srb1RuntimeException(Srb1RuntimeError reason);

    [[nodiscard]] Srb1RuntimeError Reason() const noexcept
    {
        return reason_;
    }

  private:
    Srb1RuntimeError reason_;
};

// What the UE saw and did, so a test can state the wire facts instead of
// guessing them.
struct Srb1Evidence
{
    std::vector<uint8_t> lastPdcpPdu{};
    std::vector<uint8_t> lastRrcPdu{};
    uint8_t lastPdcpSn{0};
    size_t pdcpPdus{0};
    size_t rrcMessages{0};
    size_t uplinkNas{0};
    size_t downlinkNas{0};
    size_t releases{0};
    size_t pagingsReceived{0};
    size_t pagingsMatched{0};
    size_t reconfigurations{0};
};

class UeSrb1Runtime
{
  public:
    struct Config
    {
        uint32_t association{0};
        uint8_t mmec{0};
        uint32_t mTmsi{0};
        uint8_t selectedPlmnIdentity{1};
    };

    using NasCallback = std::function<void(const std::vector<uint8_t> &)>;
    // The network released the RRC connection. The NAS callback and the
    // configured identity survive; the SRB1, PDCP and AS security state do not.
    using ReleaseCallback = std::function<void()>;
    // A PCCH page whose S-TMSI names this UE.
    using PagingCallback = std::function<void(uint8_t mmec, uint32_t mTmsi)>;
    // Phase 18-F-B6-D6: a DTCH frame that belongs to no RRC entity. The owner
    // demultiplexes it to the DRB bearer it names. Without a handler the frame
    // is refused, never reinterpreted as SRB1.
    using UserPlaneCallback = std::function<void(const uu::Frame &)>;
    // A decoded RRCConnectionReconfiguration that configures DRBs. The owner
    // establishes them and then calls SubmitReconfigurationComplete.
    using DrbReconfigurationCallback = std::function<void(const DrbReconfiguration &)>;

    UeSrb1Runtime(uu::Socket &socket, uint16_t enbPort, Config config);

    void StartAccess();
    // Returns true when a frame was received, so an idle caller can stop
    // instead of issuing a fixed number of empty non-blocking receives.
    bool Pump(int timeoutMs);
    void Tick();
    // R1B: activity-aware advance. An idle SRB/DRB entity is not ticked; an
    // active one is advanced to now with the bearer's bounded catch-up.
    void AdvanceTo(int64_t nowMs);

    // Encodes RRCConnectionSetupComplete, runs it through SRB1 PDCP and hands
    // the result to RLC AM. Reaches RRC_CONNECTED only when RLC acknowledges it.
    void SubmitSetupComplete(const std::vector<uint8_t> &nas);

    // Connected-mode NAS uplink: ULInformationTransfer through the current PDCP
    // profile (pre-security or secured).
    void SubmitNas(const std::vector<uint8_t> &nas);

    // The NAS layer telling the RRC layer that NAS security is active: the next
    // downlink SRB1 PDU is expected to carry an RRC SecurityModeCommand.
    void PrepareAsSecurity(const security::Key256 &kasme, uint32_t ulNasCount, uint64_t nasGeneration);

    [[nodiscard]] RrcState State() const
    {
        return state_;
    }
    [[nodiscard]] bool Srb1Established() const
    {
        return bearer_ != nullptr;
    }
    [[nodiscard]] bool AsSecurityActive() const;
    [[nodiscard]] const std::optional<RrcConnectionSetupMessage> &Setup() const
    {
        return setup_;
    }
    [[nodiscard]] const Srb1ResolvedConfig &Configuration() const
    {
        return resolved_;
    }
    [[nodiscard]] const pdcp::SrbPdcpEntity &Pdcp() const
    {
        return pdcp_;
    }
    [[nodiscard]] const LteAmBearer *Srb1() const
    {
        return bearer_.get();
    }
    [[nodiscard]] const Srb1Evidence &Evidence() const
    {
        return evidence_;
    }
    [[nodiscard]] size_t RefusedFrames() const
    {
        return refused_;
    }
    // Leaves the RRC connection on the network's request. Everything above RRC
    // - the EPS registration and the NAS security context - belongs to the
    // application and is untouched here.
    void EnterIdle();
    void SetReleaseCallback(ReleaseCallback callback);
    void SetPagingCallback(PagingCallback callback);
    // The S-TMSI the network assigned in the Attach Accept becomes the identity
    // this UE uses in RRC and matches a page against. It applies to the next
    // access and to every page received while idle.
    void SetIdentity(uint8_t mmec, uint32_t mTmsi);
    [[nodiscard]] const security::UeAsSecurityProcedure *SecurityProcedure() const
    {
        return procedure_.has_value() ? &*procedure_ : nullptr;
    }
    [[nodiscard]] const security::AsSecurityContext *SecurityContext() const
    {
        return asContext_.has_value() ? &*asContext_ : nullptr;
    }
    void SetNasCallback(NasCallback callback);
    void SetUserPlaneCallback(UserPlaneCallback callback);
    void SetDrbReconfigurationCallback(DrbReconfigurationCallback callback);
    // The DL-DCCH RRCConnectionReconfigurationComplete for the configuration
    // the callback above received.
    void SubmitReconfigurationComplete(uint8_t transactionId);
    void Release();

  private:
    void OnAccessAnswer(const uu::Frame &frame);
    void EstablishSrb1(const RrcConnectionSetupMessage &setup);
    void OnSrb1Pdu(std::vector<uint8_t> pdu);
    void OnRrc(const std::vector<uint8_t> &rrc);
    std::vector<uint8_t> Protect(const std::vector<uint8_t> &rrc);
    std::vector<uint8_t> Unprotect(const std::vector<uint8_t> &pdu);
    void ProcessState();

    uu::Socket &socket_;
    uint16_t enbPort_{0};
    Config config_{};
    rlc::TmEntity srb0_;
    UeInitialAccess access_;
    RrcState state_{RrcState::RRC_IDLE};
    std::optional<RrcConnectionSetupMessage> setup_{};
    Srb1ResolvedConfig resolved_{};
    pdcp::SrbPdcpEntity pdcp_{};
    std::unique_ptr<LteAmBearer> bearer_{};
    Srb1Evidence evidence_{};
    uint16_t expectedAck_{0};
    size_t refused_{0};
    // An RRCConnectionReconfiguration can arrive in the same downlink batch as
    // the PDUs that complete the connection, before this UE's own
    // SetupComplete was acknowledged. It is held here and delivered by Tick
    // once RRC_CONNECTED is reached; it is never applied while unconnected.
    std::optional<DrbReconfiguration> pendingReconfiguration_{};

    std::optional<security::AsSecurityContext> asContext_{};
    std::optional<security::UeAsSecurityProcedure> procedure_{};
    std::optional<security::PdcpSecurityEntity> secureTx_{};
    std::optional<security::PdcpSecurityEntity> secureRx_{};
    bool secured_{false};
    bool expectingCommand_{false};
    // Set when the bearer delivered an RRCConnectionRelease. The teardown runs
    // from Tick, after the bearer's own receive call has returned: releasing
    // the bearer from inside its callback would destroy the object whose
    // method is still on the stack.
    bool releasePending_{false};
    NasCallback onNas_{};
    ReleaseCallback onRelease_{};
    PagingCallback onPaging_{};
    UserPlaneCallback onUserPlane_{};
    DrbReconfigurationCallback onDrbReconfiguration_{};
};

// The eNB side keeps one pending context per association and refuses anything
// that does not belong to one.
class EnbSrb1Runtime
{
  public:
    struct Config
    {
        uint8_t expectedPlmnIdentity{1};
        uint8_t setupTransactionId{0};
        RrcConnectionSetupMessage setup{};
    };

    using NasCallback = std::function<void(uint32_t association, const RrcConnectionSetupCompleteMessage &message)>;
    // Opaque connected-mode NAS, exactly as it arrives from the UE.
    using UplinkNasCallback = std::function<void(uint32_t association, const std::vector<uint8_t> &nas)>;
    // Phase 18-F-B6-D6: DTCH frames are routed to the owner, which demuxes the
    // DRB identity they carry. They never reach an RRC decoder.
    using UserPlaneCallback = std::function<void(uint32_t association, const uu::Frame &frame)>;
    // The UE acknowledged the DRB configuration it was sent.
    using DrbCompleteCallback = std::function<void(uint32_t association, uint8_t transactionId)>;
    // A frame of any channel arrived from this association. The owner uses it
    // to bound how long a Uu peer may be silent before it is treated as lost.
    using LivenessCallback = std::function<void(uint32_t association, bool keepalive)>;

    EnbSrb1Runtime(uu::Socket &socket, Config config, NasCallback onNas);

    // Returns true when one frame was received and dispatched. R1B uses this to
    // tell the eNB scheduler that the Uu endpoint, not only the legacy radio or
    // S1-U endpoint, made progress.
    bool Pump(int timeoutMs);
    void Tick();
    // The same service with an explicit clock, so a deterministic test can
    // advance 1 ms per round without sleeping. Production uses Tick().
    void Tick(int64_t nowMs);

    // DLInformationTransfer carrying an opaque NAS PDU, protected with whatever
    // profile the context is using.
    void SendDownlinkNas(uint32_t association, const std::vector<uint8_t> &nas);

    // RRCConnectionReconfiguration carrying drb-ToAddModList on SRB1.
    bool SendDrbReconfiguration(uint32_t association, const DrbReconfiguration &configuration);

    // RRCConnectionRelease on SRB1, protected with the profile the context is
    // using. The context stays until the owner releases it, so the S1AP release
    // complete can still be produced.
    void SendRrcRelease(uint32_t association);
    // Drops the radio context after the network released it. The caller keeps
    // whatever it needs for paging.
    void ReleaseContext(uint32_t association);

    // Sends one real PCCH Paging frame carrying this S-TMSI to the endpoint of
    // the given association. The association is routing metadata of this
    // simulated link, not an LTE field.
    void SendPaging(uint16_t peerPort, uint32_t association, uint8_t mmec, uint32_t mTmsi);

    // Starts the RRC AS security procedure from the KeNB the MME sent. The
    // command is emitted on SRB1 and the context waits for the completion.
    void StartAsSecurity(uint32_t association, const security::Key256 &kenb,
                         const security::UeAlgorithmCapabilities &capabilities,
                         const security::AsAlgorithmConfiguration &configuration, uint64_t s1Generation,
                         uint8_t transactionId);

    [[nodiscard]] bool HasContext(uint32_t association) const;
    [[nodiscard]] size_t ContextCount() const
    {
        return contexts_.size();
    }
    [[nodiscard]] uint64_t SchedulerPushes() const
    {
        return schedulerPushes_;
    }
    [[nodiscard]] uint64_t SchedulerTicks() const
    {
        return schedulerTicks_;
    }
    [[nodiscard]] RrcState StateOf(uint32_t association) const;
    // The radio endpoint this association was learned from, or zero when the
    // association has no context. The eNB owner uses it to bind its registry
    // slot to the same endpoint the SRB1 bearer answers on.
    [[nodiscard]] uint16_t PeerPortOf(uint32_t association) const;
    [[nodiscard]] const std::optional<RrcConnectionRequestMessage> &RequestOf(uint32_t association) const;
    [[nodiscard]] size_t Deliveries(uint32_t association) const;
    [[nodiscard]] const std::vector<uint8_t> &DeliveredNas(uint32_t association) const;
    [[nodiscard]] const std::optional<RrcConnectionSetupCompleteMessage> &ReceivedOf(uint32_t association) const;
    [[nodiscard]] const Srb1ResolvedConfig &ConfigurationOf(uint32_t association) const;
    [[nodiscard]] const pdcp::SrbPdcpEntity *PdcpOf(uint32_t association) const;
    [[nodiscard]] const std::vector<std::vector<uint8_t>> &PdcpPdusOf(uint32_t association) const;
    [[nodiscard]] bool AsSecurityActive(uint32_t association) const;
    [[nodiscard]] const security::EnbAsSecurityContext *SecurityContextOf(uint32_t association) const;
    [[nodiscard]] security::AsSecurityState AsSecurityStateOf(uint32_t association) const;
    [[nodiscard]] size_t UplinkNasCount(uint32_t association) const;
    [[nodiscard]] size_t DownlinkNasCount(uint32_t association) const;
    [[nodiscard]] const std::vector<std::vector<uint8_t>> &UplinkNasOf(uint32_t association) const;
    [[nodiscard]] size_t RefusedFrames() const
    {
        return refused_;
    }
    [[nodiscard]] size_t RefusedSetupComplete() const
    {
        return refusedSetupComplete_;
    }
    [[nodiscard]] size_t RefusedRrc() const
    {
        return refusedRrc_;
    }
    void SetUplinkNasCallback(UplinkNasCallback callback);
    void SetUserPlaneCallback(UserPlaneCallback callback);
    void SetDrbCompleteCallback(DrbCompleteCallback callback);
    void SetLivenessCallback(LivenessCallback callback);

    void Release(uint32_t association) noexcept;

  private:
    struct Context
    {
        RrcState state{RrcState::RRC_IDLE};
        uint16_t peerPort{0};
        uint8_t transactionId{0};
        Srb1ResolvedConfig resolved{};
        pdcp::SrbPdcpEntity pdcp{};
        std::unique_ptr<LteAmBearer> bearer{};
        std::vector<std::vector<uint8_t>> pdcpPdus{};
        std::optional<RrcConnectionSetupCompleteMessage> received{};
        std::optional<RrcConnectionRequestMessage> request{};
        std::vector<uint8_t> deliveredNas{};
        std::vector<std::vector<uint8_t>> uplinkNas{};
        size_t deliveries{0};
        size_t downlinkNas{0};

        std::optional<security::EnbAsSecurityContext> asContext{};
        std::optional<security::EnbAsSecurityProcedure> procedure{};
        std::optional<security::PdcpSecurityEntity> secureTx{};
        std::optional<security::PdcpSecurityEntity> secureRx{};
        bool secured{false};
        uint64_t generation{0};
    };

    void OnContextActivity(uint32_t association);
    void ScheduleContext(uint32_t association, Context &context);
    void OnRequestFrame(uint32_t association, const uu::Frame &frame, uint16_t sourcePort);
    void OnSrb1Frame(uint32_t association, const uu::Frame &frame);
    void OnPdcpPdu(Context &context, uint32_t association, const std::vector<uint8_t> &pdu);
    void OnRrc(Context &context, uint32_t association, const std::vector<uint8_t> &rrc);
    std::vector<uint8_t> Protect(Context &context, const std::vector<uint8_t> &rrc);
    std::vector<uint8_t> Unprotect(Context &context, const std::vector<uint8_t> &pdu);

    uu::Socket &socket_;
    Config config_{};
    NasCallback onNas_;
    UplinkNasCallback onUplinkNas_;
    UserPlaneCallback onUserPlane_;
    DrbCompleteCallback onDrbComplete_;
    LivenessCallback onLiveness_;
    rlc::TmEntity srb0_;
    EnbInitialAccess access_{};
    std::map<uint32_t, Context> contexts_{};
    rlc::RlcTickScheduler tickScheduler_{};
    uint64_t nextGeneration_{0};
    // The clock the activity callback uses: the most recent Tick(nowMs). A
    // deterministic test advances it explicitly; production Tick() supplies the
    // monotonic clock.
    int64_t clockMs_{0};
    uint64_t schedulerPushes_{0};
    uint64_t schedulerTicks_{0};
    size_t refused_{0};
    size_t refusedSetupComplete_{0};
    size_t refusedRrc_{0};
};

} // namespace lte::rrc

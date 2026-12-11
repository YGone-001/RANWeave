// Phase 18-F-B6-C: the eNB composition that joins the SRB1 radio runtime to the
// existing S1AP codec.
//
// It owns no SCTP association: an S1AP PDU leaves through the sink the owner
// supplies and arrives through the two On... entry points. That keeps the
// existing S1 association epoch, sender binding and E-RAB allocation in the
// multiplexer, which is where they already live, while the NAS that S1AP
// carries reaches the UE over the real SRB1 path.
#pragma once

#include "codec.hpp"
#include "types.hpp"

#include <lte/common/rrc-runtime/rrc_srb1_runtime.hpp>
#include <lte/common/rrc-runtime/uu_transport.hpp>

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <vector>

namespace lte::enb::s1ap
{

using lte::rrc::EnbSrb1Runtime;
using lte::rrc::RrcConnectionSetupCompleteMessage;
using lte::rrc::RrcState;

class EnbRrcBridge
{
  public:
    struct Config
    {
        EnbConfig enb{};
        EnbSrb1Runtime::Config srb1{};
        // The operator's AS algorithm policy for this cell.
        lte::security::AsAlgorithmConfiguration algorithms{};
    };

    using S1apSink = std::function<void(const std::vector<uint8_t> &pdu)>;
    // The owner's own identity allocator. An eNB that owns its UE registry must
    // supply it, so the bridge's Initial UE Message carries an identifier the
    // registry already knows; without one the bridge allocates its own.
    using IdAllocator = std::function<uint32_t()>;
    // Called once the RRC connection is up, with the identifier that was
    // allocated and the radio endpoint the setup arrived from, so the owner can
    // bind its registry slot to this association before any S1AP message about
    // it arrives.
    using SetupHandler =
        std::function<void(uint32_t association, uint32_t enbUeS1apId, uint16_t peerPort, const std::vector<uint8_t> &nas)>;
    // The sink that also receives the identifier, so an owner can select the
    // SCTP stream the existing binding uses for that UE.
    using IdentifiedSink = std::function<void(uint32_t enbUeS1apId, const std::vector<uint8_t> &pdu)>;

    EnbRrcBridge(uu::Socket &socket, Config config, S1apSink sink);
    // The production form: the owner allocates the identifier, sends through its
    // existing association binding, and learns of the binding before any S1AP
    // message is answered.
    EnbRrcBridge(uu::Socket &socket, Config config, IdentifiedSink sink, IdAllocator allocator,
                 SetupHandler onSetup);

    bool Pump(int timeoutMs);
    void Tick();

    // S1AP messages that carry NAS towards the UE, or start AS security.
    void OnDownlinkNasTransport(const std::vector<uint8_t> &pdu);
    void OnInitialContextSetupRequest(const std::vector<uint8_t> &pdu);
    // The MME releases the UE's S1 context (for example to put it in ECM-IDLE):
    // the bridge sends the RRC connection release, answers with the Release
    // Complete and retains the S-TMSI and radio endpoint for paging.
    void OnUeContextReleaseCommand(const std::vector<uint8_t> &pdu);

    // Starts the radio AS security procedure from an Initial Context Setup
    // Request the owner already decoded and validated. The command is emitted on
    // SRB1; the owner must not answer the MME before AsSecurityActive().
    void StartAsSecurity(uint32_t association, const InitialContextSetupRequest &request);

    // DLInformationTransfer carrying opaque NAS on an established association.
    void SendDownlinkNas(uint32_t association, const std::vector<uint8_t> &nas);

    // Phase 18-F-B6-D6: RRCConnectionReconfiguration carrying the DRB list, and
    // the DTCH user-plane transport of the same association.
    bool SendDrbConfiguration(uint32_t association, const lte::rrc::DrbReconfiguration &configuration);
    bool SendUserPlane(uint32_t association, const std::vector<uint8_t> &payload);
    [[nodiscard]] const lte::security::EnbAsSecurityContext *SecurityContextOf(uint32_t association) const;

    using UserPlaneHandler = std::function<void(uint32_t association, const uu::Frame &frame)>;
    using DrbCompleteHandler = std::function<void(uint32_t association, uint8_t transactionId)>;
    void SetUserPlaneHandler(UserPlaneHandler handler);
    void SetLivenessCallback(std::function<void(uint32_t, bool)> callback);
    void SetDrbCompleteHandler(DrbCompleteHandler handler);

    // Called by the owner once the E-RABs of a pending Initial Context Setup are
    // established. Nothing is reported before this, and nothing is reported at
    // all if AS security did not activate.
    void CompleteInitialContextSetup(uint32_t association, const std::vector<ErabSetupItem> &erabs);

    // The S1 association is gone: access-bound state is invalidated and no
    // pending transaction may be answered afterwards.
    void OnS1AssociationLost();

    // One real PCCH Paging message for the retained idle UE with this S-TMSI.
    // Returns false when no such UE is retained; nothing is broadcast.
    bool PageUe(const STmsi &sTmsi);
    [[nodiscard]] size_t IdleUes() const
    {
        return idleEndpoints_.size();
    }
    [[nodiscard]] size_t ReleaseCompletes() const
    {
        return releaseCompletes_;
    }
    [[nodiscard]] size_t PagesSent() const
    {
        return pagesSent_;
    }

    [[nodiscard]] bool HasContext(uint32_t association) const;
    [[nodiscard]] RrcState StateOf(uint32_t association) const;
    [[nodiscard]] std::optional<uint32_t> EnbUeS1apIdOf(uint32_t association) const;
    [[nodiscard]] std::optional<uint32_t> MmeUeS1apIdOf(uint32_t association) const;
    [[nodiscard]] std::optional<uint32_t> AssociationOf(uint32_t enbUeS1apId) const;
    [[nodiscard]] bool AsSecurityActive(uint32_t association) const;
    [[nodiscard]] size_t InitialUeMessages() const
    {
        return initialUeMessages_;
    }
    [[nodiscard]] size_t UplinkNasTransports() const
    {
        return uplinkNasTransports_;
    }
    [[nodiscard]] size_t DownlinkNasTransports() const
    {
        return downlinkNasTransports_;
    }
    [[nodiscard]] size_t SetupResponses() const
    {
        return setupResponses_;
    }
    [[nodiscard]] size_t Refused() const
    {
        return refused_;
    }
    [[nodiscard]] const EnbSrb1Runtime &Runtime() const
    {
        return runtime_;
    }
    [[nodiscard]] EnbSrb1Runtime &Runtime()
    {
        return runtime_;
    }

  private:
    struct Association
    {
        uint32_t enbUeS1apId{0};
        uint32_t mmeUeS1apId{0};
        bool icsPending{false};
        bool icsCompleted{false};
        InitialContextSetupRequest request{};
    };

    void OnSetupComplete(uint32_t association, const RrcConnectionSetupCompleteMessage &message);
    void Emit(uint32_t enbUeS1apId, const std::vector<uint8_t> &pdu);
    void OnUplinkNas(uint32_t association, const std::vector<uint8_t> &nas);

    uu::Socket &socket_;
    Config config_;
    S1apSink sink_;
    IdentifiedSink identifiedSink_;
    IdAllocator allocator_;
    SetupHandler onSetup_;
    EnbSrb1Runtime runtime_;
    std::map<uint32_t, Association> associations_{};
    std::map<uint32_t, uint32_t> byEnbId_{};
    UserPlaneHandler userPlaneHandler_{};
    DrbCompleteHandler drbCompleteHandler_{};
    uint32_t nextEnbUeS1apId_{1};
    size_t initialUeMessages_{0};
    size_t uplinkNasTransports_{0};
    size_t downlinkNasTransports_{0};
    size_t setupResponses_{0};
    size_t refused_{0};
    size_t releaseCompletes_{0};
    size_t pagesSent_{0};
    // Radio endpoints of UEs the network released but the MME still knows.
    // A real eNB broadcasts a page to its whole cell and each UE matches its
    // own S-TMSI; this software link has no broadcast medium, so the bounded
    // set of retained idle endpoints is the cell. The UE does the matching.
    struct IdleEndpoint
    {
        uint32_t association{0};
        uint16_t port{0};
    };
    std::vector<IdleEndpoint> idleEndpoints_{};
};

} // namespace lte::enb::s1ap

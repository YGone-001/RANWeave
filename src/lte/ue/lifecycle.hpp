#pragma once

#include <platform/ip/packet.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <vector>

#include "tai.hpp"

namespace lte::ue
{

enum class EmmState
{
    DEREGISTERED,
    REGISTERED
};

enum class EcmState
{
    IDLE,
    CONNECTED
};

enum class EpsBearerState
{
    INACTIVE,
    SIGNALING_ESTABLISHED,
    USER_PLANE_READY
};

enum class PendingProcedure
{
    NONE,
    DETACH,
    SERVICE_REQUEST,
    TAU_NORMAL,
    TAU_PERIODIC
};

// Where a connected-mode handover execution has got to. It is deliberately not
// a PendingProcedure: no NAS procedure is running, nothing is being requested
// of the MME, and an Attach or a Service Request would be exactly the wrong
// answer at every one of these points.
//
// RELOCATING is entered when a source command has been accepted and the radio
// transport has been redirected to the authorized target endpoint. The UE is
// then serving the new endpoint of one ECM connection: it holds its
// registration, its PDN address, its bearer identities and its NAS security
// context, and it is waiting for the network to finish what the move started.
//
// There is deliberately no "completed" value. Nothing this UE can observe means
// a handover has finished: the two steps that would mean it — the MME moving
// the downlink bearer path and the MME releasing the source context — are
// deferred to later stages and are not reported over this radio link. Adding a
// state here that claims otherwise would report an end-to-end completion the
// system does not have, so the execution stays RELOCATING until the access
// itself ends, whichever cell is carrying it.
enum class HandoverExecution
{
    NONE,
    RELOCATING
};

const char *ToString(HandoverExecution execution);

// Whether the radio endpoint this UE is currently speaking to has to be told
// which E-RAB is its default bearer and which are dedicated, or already holds
// those roles confirmed from an earlier access of this EPS session.
//
// This is deliberately not the access-generation counter. That counter numbers
// a cell's access epochs and is shared with the eNB so generation-bound
// confirmations can be refused when they are stale; it says nothing about what
// the cell still retains. The first epoch of the cell that carried this UE's
// Attach and has since released it is epoch one on both sides and yet the cell
// keeps the confirmed bearer roles, while a cell reached by an ECM-IDLE
// reselection also restarts the epoch and holds none of them. Choosing the
// radio form from the counter conflates those two, so the form is chosen from
// this classification instead.
//
// The classification is built only from transitions the network has actually
// confirmed to this UE: a bearer-establishing access sets it, an access release
// leaves it alone because that is what retains the roles, and arriving at a
// cell or starting a new Attach clears it. Nothing about QCI, E-RAB order, TEID
// values or a radio claim is consulted.
enum class AccessBootstrap
{
    // This endpoint has not completed a confirmed bearer access of this
    // session, or its bearer roles were deleted. A Service Request from here
    // has to carry the bearer inventory beside the protected NAS.
    DECLARE_REQUIRED,
    // This endpoint completed a confirmed bearer-establishing access of this
    // session and has retained the roles through the access release. A compact
    // EPS Service Request is enough.
    ROLES_RETAINED
};

const char *ToString(EmmState state);
const char *ToString(EcmState state);
const char *ToString(EpsBearerState state);
const char *ToString(PendingProcedure procedure);
const char *ToString(AccessBootstrap bootstrap);

class LifecycleError : public std::runtime_error
{
  public:
    using std::runtime_error::runtime_error;
};

// Long-lived single-UE EPS mobility context. S1AP identifiers and transport
// TEIDs belong to one ECM connection; the identity, PDN address and logical
// default bearer survive a normal transition to ECM-IDLE.
struct MobilityContext
{
    EmmState emm{EmmState::DEREGISTERED};
    EcmState ecm{EcmState::IDLE};
    EpsBearerState bearer{EpsBearerState::INACTIVE};
    PendingProcedure pending{PendingProcedure::NONE};

    bool securityContextValid{};
    std::optional<std::array<uint8_t, 11>> guti;
    // The tracking areas this UE is authorized to occupy. Only a fully parsed
    // and validated assignment ever reaches this field, so a malformed TAI
    // list cannot be stored and can never later be consulted as proof that a
    // tracking area code is authorized.
    std::vector<Tai> taiList;
    uint8_t t3412{};
    uint8_t defaultEbi{};
    uint32_t accessGeneration{};
    // What the radio endpoint currently serving this UE has to be told about
    // its bearer roles. See AccessBootstrap above for why it is not the
    // access-generation counter.
    AccessBootstrap accessBootstrap{AccessBootstrap::DECLARE_REQUIRED};
    std::array<uint8_t, 4> assignedIpv4{};

    std::optional<uint32_t> enbUeS1apId;
    std::optional<uint32_t> mmeUeS1apId;
    std::optional<uint32_t> enbTeid;
    std::optional<uint32_t> sgwTeid;
    // The connected-mode handover execution this UE is in, if any. See
    // HandoverExecution above.
    HandoverExecution handover{HandoverExecution::NONE};

    void onAttachComplete(uint8_t ebi, const std::array<uint8_t, 4> &ipv4,
                          std::optional<std::array<uint8_t, 11>> assignedGuti,
                          const std::vector<uint8_t> &assignedTaiList, uint8_t periodicTimer,
                          std::optional<platform::ip::Iid> ipv6Iid = {});
    void onS1ContextEstablished(uint32_t enbId, uint32_t mmeId);
    // The network accepted a Service Request and restored this UE's access. The
    // S1AP identity pair belongs to the eNB/MME exchange and is not carried to
    // the UE over RRC, so only the state transition is applied here; the EPS
    // registration, security context, GUTI and bearer identities all survive.
    void onServiceRequestAccepted();
    void onBearerTransportEstablished(uint32_t localTeid, uint32_t remoteTeid);
    void onUserPlaneReady();
    void onS1ContextReleased();
    void acceptAccessRelease(uint8_t ebi, uint32_t generation);
    void validateAccessRestoration(uint8_t ebi, uint32_t generation, bool dedicated) const;
    // A fresh Attach begins a new logical EPS session and a new radio
    // incarnation. The access-generation counter is shared with the eNB and
    // must restart on both sides at the same point, otherwise a later
    // legitimate S1 release reaches this UE already out of step.
    void beginNewAttach();
    // Phase 18-F-B6-D6: an RRC connection release over the Uu path carries no
    // generation field (it is not the simulator's generation-bound release
    // frame), so the UE advances its own access epoch when the released access
    // ends. The eNB advances its epoch at the same transition when that access
    // carried a confirmed bearer transport, which is exactly the case a DRB
    // exists in. Zero is never a real epoch and is skipped.
    void advanceAccessGeneration();
    // The UE has reselected a different cell while ECM-IDLE. The S1AP
    // identities, the access TEIDs and the access generation belong to the
    // cell being left and are retired here; the target cell allocates its own
    // and the old ones must never be presented there. The EPS registration,
    // security context, GUTI, tracking areas and logical EPS bearer identities
    // belong to the session rather than to any one cell, so they survive. The
    // access generation restarts alongside the target cell's own counter.
    void onCellReselected();
    // The UE executes a connected-mode handover its serving cell authorised.
    // This is the one transition that changes the radio endpoint without
    // touching the EPS session, and it is deliberately the opposite of
    // `onCellReselected` in every respect but the endpoint: the UE is still
    // ECM-CONNECTED throughout, so the registration, the PDN address, the
    // default and dedicated bearer identities, the NAS security context, the
    // GUTI, the tracking areas and the MME's identity for this UE all survive
    // unchanged.
    //
    // What does move is the access. The source cell's eNB-UE-S1AP-ID is that
    // cell's own identifier for this UE and does not belong to the cell being
    // entered, so it is dropped and the target allocates its own; the SGW-side
    // TEID is the bearer's rather than the access's and is kept. The access
    // generation restarts alongside the target cell's own counter, exactly as a
    // reselection does, because the epoch is shared with the serving cell. The
    // bearer-role bootstrap resets for the same reason a reselection resets it:
    // the new endpoint has never been told which E-RAB plays which role, and
    // the roles themselves are not deleted.
    //
    // `mmeUeS1apId` is the identity the command states and is checked against
    // the one this UE already holds; a disagreement is refused here rather than
    // recorded as a session move. Nothing in this transition starts an Attach,
    // a Service Request or any NAS procedure.
    void onConnectedHandover(uint32_t commandMmeUeS1apId);
    void startServiceRequest();
    void onServiceRestored(bool userPlaneReady = true);
    void onServiceRestored(uint32_t enbId, uint32_t mmeId, uint32_t localTeid, uint32_t remoteTeid);
    // Access transport restored while a Tracking Area Update is still
    // outstanding. Unlike a Service Request restoration this does not complete
    // any procedure: the Update is answered by its own Accept, and inventing an
    // outcome here would report an update that has not happened.
    void onTauAccessRestored(bool userPlaneReady);
    void startDetach();
    void onDetachAccepted();
    void startTau(bool periodic);
    // The complete effect one Tracking Area Update Accept would have. It is
    // produced only after every part of the Accept has been checked against the
    // live context, and it holds the assignments rather than applying them, so
    // a partially valid Accept cannot be half-applied: either the plan exists
    // and committing it cannot fail, or nothing has changed at all.
    struct TauAcceptancePlan
    {
        std::optional<std::array<uint8_t, 11>> guti;
        std::optional<std::vector<Tai>> taiList;
        std::optional<uint8_t> t3412;
        // A newly assigned GUTI is only taken into use once the network has the
        // protected TAU Complete that acknowledges it.
        bool completeRequired{};
    };
    // Validates a Tracking Area Update Accept in full without touching any
    // state. Throws on anything this UE would refuse to record.
    [[nodiscard]] TauAcceptancePlan planTauAccepted(uint8_t updateResult,
                                                    std::optional<std::array<uint8_t, 11>> newGuti,
                                                    std::optional<std::vector<uint8_t>> newTaiList,
                                                    std::optional<uint8_t> newT3412) const;
    // Applies a previously planned acceptance. This cannot fail.
    void commitTauAccepted(const TauAcceptancePlan &plan);
    // Completes a Tracking Area Update. `updateResult` is the EPS update result
    // the Accept carried, and only "TA updated" is an EPS-only update this UE
    // performs: one announcing a combined TA/LA update or a pre-Release 8 ISDN
    // number allocation is refused here rather than recorded as an update that
    // never happened.
    void onTauAccepted(uint8_t updateResult,
                       std::optional<std::array<uint8_t, 11>> newGuti,
                       std::optional<std::vector<uint8_t>> newTaiList,
                       std::optional<uint8_t> newT3412);
    void onProcedureRejected();
    [[nodiscard]] bool canForwardUserPlane() const;
};

// Why a newly observed serving tracking area does or does not call for a
// Normal Tracking Area Update.
enum class TauDecision
{
    // The serving TAI is in the registered list. Moving within it is not, on
    // its own, a reason to update the network.
    NO_CHANGE,
    // The serving TAI is outside the registered list and the context can
    // support a Normal TAU.
    NORMAL_TAU,
    NOT_REGISTERED,
    NO_SECURITY,
    NO_IDENTITY,
    PROCEDURE_PENDING,
    // No tracking area list was ever assigned. Fail closed rather than treat
    // an unknown registration area as if it authorized this one.
    NO_ASSIGNED_TAI
};

const char *ToString(TauDecision decision);

// Decides whether arriving in `serving` calls for a Normal Tracking Area
// Update. This is purely a question about the registered tracking area list:
// it never fires on an application timer, and periodic TAU keeps its own
// distinct trigger. Malformed or absent assignment information yields
// NO_ASSIGNED_TAI instead of a guess.
TauDecision EvaluateServingTai(const MobilityContext &context, const Tai &serving);

} // namespace lte::ue

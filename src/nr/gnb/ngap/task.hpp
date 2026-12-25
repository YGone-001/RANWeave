#pragma once

#include <deque>
#include <map>
#include <optional>
#include <unordered_map>

#include <nr/gnb/nts.hpp>
#include <nr/gnb/types.hpp>
#include <lib/app/monitor.hpp>
#include <utils/logger.hpp>
#include <utils/nts.hpp>

extern "C"
{
    struct ASN_NGAP_NGAP_PDU;
    struct ASN_NGAP_NGSetupResponse;
    struct ASN_NGAP_NGSetupFailure;
    struct ASN_NGAP_ErrorIndication;
    struct ASN_NGAP_DownlinkNASTransport;
    struct ASN_NGAP_RerouteNASRequest;
    struct ASN_NGAP_PDUSessionResourceSetupRequest;
    struct ASN_NGAP_PDUSessionResourceModifyRequest;
    struct ASN_NGAP_PDUSessionResourceSetupItemSURes;
    struct ASN_NGAP_PDUSessionResourceFailedToSetupItemSURes;
    struct ASN_NGAP_InitialContextSetupRequest;
    struct ASN_NGAP_UEContextReleaseCommand;
    struct ASN_NGAP_UEContextModificationRequest;
    struct ASN_NGAP_AMFConfigurationUpdate;
    struct ASN_NGAP_OverloadStart;
    struct ASN_NGAP_OverloadStop;
    struct ASN_NGAP_PDUSessionResourceReleaseCommand;
    struct ASN_NGAP_Paging;
    struct ASN_NGAP_NGReset;
    struct ASN_NGAP_NGResetAcknowledge;
}

namespace nr::gnb
{

// Owned copy of the supported AMF application metadata. Used to stage a Configuration Update without touching the
// published context until the whole request has been validated and its response has been encoded.
struct NgapAmfConfigSnapshot
{
    std::string amfName{};
    int64_t relativeCapacity{};
    std::vector<ServedGuami> servedGuamiList{};
    std::vector<PlmnSupport> plmnSupportList{};
};

// Already-validated/APER-encoded non-UE NGAP response waiting for the queue. The buffer is owned; xer is the same PDU
// for the optional node listener only. Queue acceptance is not socket send and not peer receipt.
struct NgapPreparedNonUe
{
    UniqueBuffer buffer{};
    std::string xer{};
};

// An unrecognized IE/extension reported in Criticality Diagnostics (ignore-and-notify or reject criticality).
struct NgapConfigNotice
{
    long id{};
    long criticality{};
};

class SctpTask;
class GnbRrcTask;
class GtpTask;
class GnbAppTask;

int32_t extractSliceInfoAndModifyPdu(OctetString &nasPdu, Logger &logger);

// Pure (side-effect free) classification of a UE-associated NGAP identity against the AMF association on which the
// message arrived. Resolving without side effects keeps the ownership rules unit-testable and lets the caller decide
// which error indication (if any) to emit.
enum class UeLookupStatus
{
    Found,            // resolved and fully consistent with the incoming association
    FoundUnboundAmfId, // RAN id + association match, AMF UE NGAP ID is still unassigned (-1) and may now be bound
    EmptyIdPair,      // neither identifier present
    UnknownRanId,     // RAN UE NGAP ID not present
    UnknownAmfId,     // AMF UE NGAP ID not present within this association
    WrongAssociation, // RAN UE NGAP ID exists but is owned by a different AMF association
    AmfIdMismatch,    // AMF UE NGAP ID does not match the value already bound to the UE
};

struct UeResolution
{
    UeLookupStatus status{};
    NgapUeContext *ue{};
};

UeResolution resolveUe(int amfCtxId, const NgapIdPair &idPair,
                       const std::unordered_map<int, NgapUeContext *> &contexts);

class NgapTask : public NtsTask
{
  private:
    TaskBase *m_base;
    std::unique_ptr<Logger> m_logger;

    std::unordered_map<int, NgapAmfContext *> m_amfCtx;
    std::unordered_map<int, NgapUeContext *> m_ueCtx;
    struct PendingContext
    {
        uint64_t token;
        asn::Unique<ASN_NGAP_InitialContextSetupRequest> request;
        std::deque<OctetString> downlink;
    };
    struct StagedSession
    {
        int psi;
        std::unique_ptr<PduSessionResource> resource;
        OctetString responseTransfer;
        bearer::Binding binding{};
    };
    struct FlowModification
    {
        bearer::Binding previous;
        bearer::Binding candidate;
        uint8_t confirmedQfi{};
        std::optional<QosFlowAttributes> attributes;
    };
    struct DeferredRelease
    {
        std::set<int> sessions;
        OctetString nas;
    };
    struct PendingData
    {
        uint64_t token{};
        uint64_t epoch{};
        std::vector<StagedSession> additions;
        std::vector<std::pair<int, NgapCause>> failures;
        std::set<int> releases;
        bool awaitingGtp{};
        std::optional<FlowModification> modification{};
        int ratePsi{};
        OctetString rateNas;
        std::optional<DeferredRelease> releaseAfterRate;
    };
    std::unordered_map<int, PendingData> m_pendingData;
    uint64_t m_nextDataToken{};
    enum class UeRateProcedure
    {
        ContextModification,
        SessionSetup,
    };

    struct PendingUeRate
    {
        uint64_t token;
        uint64_t epoch;
        qos::RatePair rate;
        std::optional<int64_t> newAmfId;
        UeRateProcedure procedure;
    };
    std::unordered_map<int, PendingUeRate> m_pendingUeRate;

    // Per-UE UE Context Release transaction: Release Complete is sent only after BOTH the RRC and GTP cleanup
    // acknowledgements for this exact token/epoch arrive. A stale or duplicated acknowledgement cannot complete a
    // different (or newer) release.
    struct PendingRelease
    {
        uint64_t token{};
        uint64_t epoch{};
        int amfId{};
        bool rrcDone{};
        bool gtpDone{};
        // Set when an AMF-initiated Partial NG Reset adopts this in-progress release: the UE is being reset, not
        // normally released, so finishReleaseIfComplete retires the context without a UE Context Release Complete.
        bool resetSuppressed{};
        // Nonzero when a gNB-initiated Full/Partial Reset adopted this release: its completion settles that outbound
        // operation (still no UE Context Release Complete, still no inbound Reset Acknowledge). The immutable attempt
        // generation and radio epoch ride along so a stale completion cannot settle a newer operation or context.
        uint64_t outboundResetToken{};
        int outboundGeneration{};
    };
    std::unordered_map<int, PendingRelease> m_pendingRelease;
    uint64_t m_nextReleaseTransaction{};

    // AMF-initiated Partial NG Reset. The on-wire ACK list (ordered echo of every request item carrying at least one
    // ID) is kept separate from the set of live UEs actually targeted. Each targeted UE runs its own cleanup
    // transaction; the NG Reset Acknowledge is sent only after every matched target's NG resources and UE NGAP IDs are
    // removed, and is
    // independent of radio-resource cleanup completing.
    struct ResetEcho
    {
        bool hasAmf{};
        int64_t amf{};
        bool hasRan{};
        int64_t ran{};
    };
    struct PendingReset
    {
        uint64_t token{};
        int amfId{};
        int generation{};              // immutable SCTP attempt token captured at receipt; the ACK may only use this
        bool full{};                   // true = Full (nG-Interface/reset-all): implicit target = all old UEs of this AMF
        std::vector<ResetEcho> ack;    // ordered echo of request items that carried at least one ID (unknown included)
        std::set<int> pendingTargets;  // distinct live UEs still awaiting NG-resource / NGAP-ID retirement
        bool sent{};
    };
    struct ResetCleanup
    {
        uint64_t txn{};   // reset-owned cleanup transaction identity (distinct from normal release tokens)
        uint64_t epoch{}; // radio epoch captured at reset acceptance
        // Reset-owned cleanup runs for both roles:
        //  - inbound (AMF-initiated, outboundToken == 0): ACK is gated on NG (GTP) retirement only and ignores radio
        //    cleanup; settlement wakes m_resetWaiters via resetTargetNgDone.
        //  - outbound (gNB-initiated Full/Partial, outboundToken != 0): the operation owns settlement via its frozen
        //    targets/epochs; local retirement needs RRC (if the UE has RRC) and GTP completion. Settlement never uses
        //    the inbound waiter list; if an inbound reset also names this UE, resetTargetNgDone still runs at the end.
        bool rrcDone{};
        bool gtpDone{};
        uint64_t outboundToken{};
        int amfId{};
        int generation{}; // immutable attempt generation of the owning outbound operation
    };
    std::unordered_map<uint64_t, PendingReset> m_pendingResets;
    std::unordered_map<int, std::vector<uint64_t>> m_resetWaiters; // ueId -> reset tokens waiting for its NG done
    std::unordered_map<int, ResetCleanup> m_resetCleanup;          // ueId -> active reset-owned cleanup transaction
    uint64_t m_nextResetToken{};
    uint64_t m_nextResetTransaction{};

    // gNB-initiated NG Reset (explicitly-authorized local management operation; Full or Partial). At most ONE explicit
    // gNB-initiated operation is permitted per transport attempt (sent, or conservatively treated as sent) — Full and
    // Partial share this single quota. The record persists as a terminal guard until the attempt retires, so a
    // late/duplicate peer ACK or a second request on the same association can never re-settle or start a new operation.
    // There is no wire request id: the token is purely local. A Full ACK carries NO list IE; a Partial ACK must carry
    // the exact ordered echo of the frozen request items (presence/value per item, unknown connections included).
    struct GnbResetOp
    {
        enum class Kind
        {
            Full,    // nG-Interface/reset-all, implicit targets = all old UEs owned by this AMF
            Partial, // partOfNG-Interface, one explicitly selected target frozen by dual UE NGAP IDs
        };
        enum class Phase
        {
            WaitingAck,  // request sent (or treated as sent); awaiting the peer's NG Reset Acknowledge
            Completed,   // wire ACK received AND every target's local NGAP/GTP/RRC retired -> recovery ready
            Unconfirmed, // bounded deadline elapsed / crossed: terminal failure, never auto-resent
        };
        uint64_t token{};
        Kind kind{Kind::Full};
        int generation{};            // immutable attempt token captured when the operation was launched
        Phase phase{Phase::WaitingAck};
        std::vector<ResetEcho> request;      // frozen ordered Partial request contract (empty for Full)
        std::map<int, uint64_t> targetEpochs; // selected targets: ueId -> frozen radio epoch (ownership/epoch guard)
        std::set<int> localSettled;           // targets whose NGAP/GTP AND RRC cleanup both completed
        bool wireAcked{};                     // peer NG Reset Acknowledge accepted for this kind
        int timerId{};                        // bounded ACK-wait deadline arm
    };
    std::unordered_map<int, GnbResetOp> m_gnbReset; // amfId -> the current/last operation for this attempt

    std::unordered_map<int, PendingContext> m_pendingContext;
    uint64_t m_nextSecurityTransaction{};

    int64_t m_ueNgapIdCounter;
    uint32_t m_downlinkTeidCounter;
    bool m_isInitialized;

    // Per-arm timer registry. Every Setup-deadline and reconnect arm gets a fresh task-level timerId; the registry
    // remembers which attempt (generation) and role the arm belongs to. A TIMER_EXPIRED dispatch only acts on an id
    // that is currently registered and whose generation is still the current one, then removes it so a notification
    // is consumed at most once. A cancelled or superseded arm is erased here, so its late expiry is a no-op regardless
    // of the shared context fields.
    struct AmfTimerArm
    {
        enum class Kind
        {
            SetupDeadline,
            Reconnect,
            GnbResetDeadline,
        };
        Kind kind{};
        int amfId{};
        int generation{};
    };
    std::unordered_map<int, AmfTimerArm> m_amfTimers;
    int m_nextAmfTimerId{1};

    // Current AMF-overload policy revision and the last immutable snapshot published to the RRC task. Owned solely by
    // the NGAP task FIFO; RRC never reads these mutable containers.
    uint64_t m_overloadRevision{};
    OverloadAdmissionPolicy m_overloadPublished{};

    friend class GnbCmdHandler;
    friend struct NgapContextProbe;

  public:
    explicit NgapTask(TaskBase *base);
    ~NgapTask() override = default;

  protected:
    void onStart() override;
    void onLoop() override;
    void onQuit() override;

  private:
    /* Utility functions */
    void createAmfContext(const GnbAmfConfig &config);
    NgapAmfContext *findAmfContext(int ctxId);
    // Creates the NGAP UE context only for an already-selected, admitted target AMF; returns nullptr otherwise so no
    // half-created/orphan UE index is left behind.
    NgapUeContext *createUeContext(int ueId, int amfId);
    NgapUeContext *findUeContext(int ctxId);
    NgapUeContext *findUeByRanId(int64_t ranUeNgapId);
    NgapUeContext *findUeByAmfId(int amfCtxId, int64_t amfUeNgapId);
    NgapUeContext *findUeByNgapIdPair(int amfCtxId, const NgapIdPair &idPair);
    void deleteUeContext(int ueId);
    void deleteAmfContext(int amfId);

    /* Interface management */
    void handleAssociationSetup(int amfId, int ascId, int inCount, int outCount);
    void handleAssociationShutdown(int amfId);
    void sendNgSetupRequest(int amfId);
    void connectAmf(int amfId);
    void scheduleReconnect(int amfId);
    void onReconnectTimer(int amfId);
    void handleConnectionFailed(int amfId);
    void onSetupTimeout(int amfId);
    // Retire the current attempt (idempotent): invalidate its Setup arm, drop ready/state, optionally close the live
    // transport, then schedule at most one bounded retry. Every failure path (silent timeout, decoded NG Setup Failure,
    // association loss) funnels through here so the transport is retired before a new attempt can be installed.
    void retireAmfAttempt(int amfId, bool closeTransport, const char *reason);
    // Register a fresh unique timer arm and arm the underlying task timer. Returns the timerId (0 if the task is
    // stopping and the arm was not installed).
    int armAmfTimer(AmfTimerArm::Kind kind, int amfId, int generation, int64_t delayMs);
    // Forget an arm (late expiry of a forgotten id is a no-op). Does not yield work back to any other attempt.
    void cancelAmfTimer(int &timerId);
    void sendErrorIndication(int amfId, NgapCause cause = NgapCause::Protocol_unspecified, int ueId = 0);
    void receiveNgSetupResponse(int amfId, ASN_NGAP_NGSetupResponse *msg);
    void receiveNgSetupFailure(int amfId, ASN_NGAP_NGSetupFailure *msg);
    void receiveErrorIndication(int amfId, ASN_NGAP_ErrorIndication *msg);
    void receiveAmfConfigurationUpdate(int amfId, int generation, uint16_t stream,
                                       ASN_NGAP_AMFConfigurationUpdate *msg);
    bool stageAmfConfigurationUpdate(const NgapAmfContext &amf, ASN_NGAP_AMFConfigurationUpdate *msg,
                                     NgapAmfConfigSnapshot &staged, NgapCause &cause, const char *&reason,
                                     std::vector<NgapConfigNotice> &notices,
                                     std::optional<NgapConfigNotice> &failureNotice);
    bool publishAmfConfigUpdate(int amfId, int generation, NgapAmfConfigSnapshot &&staged,
                                NgapPreparedNonUe &&prepared);
    void receiveOverloadStart(int amfId, int generation, uint16_t stream, ASN_NGAP_OverloadStart *msg);
    void receiveOverloadStop(int amfId, int generation, uint16_t stream, ASN_NGAP_OverloadStop *msg);
    // Publish the current immutable policy snapshot to RRC when (and only when) its enforced meaning changes; a real
    // policy transition always takes a fresh revision.
    OverloadAdmissionPolicy computeOverloadAdmissionPolicy() const;
    void publishOverloadPolicy(const char *trigger);
    void refreshOverloadPolicyPublication(const char *trigger);
    bool clearAmfOverloadPolicy(int amfId, const char *reason);
    bool overloadRejectsNewAccess(const NgapAmfContext &amf, int64_t cause) const;

    /* Message transport */
    void sendNgapNonUe(int amfId, ASN_NGAP_NGAP_PDU *pdu);
    // Narrow prepare/enqueue boundary for a non-UE response whose acceptance must be ordered with a local commit.
    // prepare validates/encodes and consumes pdu; enqueue pushes the already-encoded bytes with an immutable attempt
    // generation and reports whether the task queue accepted them (not socket send or peer receipt).
    bool prepareNgapNonUeAttempt(int amfId, ASN_NGAP_NGAP_PDU *pdu, NgapPreparedNonUe &prepared);
    bool enqueuePreparedNgapNonUeAttempt(int amfId, NgapPreparedNonUe &&prepared, int generation);
    // Non-UE send that carries an explicit immutable attempt generation (0 == use the current context generation) so
    // the outbound SEND_MESSAGE keeps its original attempt identity through the SCTP send guard.
    void sendNgapNonUeAttempt(int amfId, ASN_NGAP_NGAP_PDU *pdu, int generation);
    void sendNgapUeAssociated(int ueId, ASN_NGAP_NGAP_PDU *pdu);
    void handleSctpMessage(int amfId, uint16_t stream, const UniqueBuffer &buffer);
    bool handleSctpStreamId(int amfId, int stream, const ASN_NGAP_NGAP_PDU &pdu);

    /* NAS transport */
    void handleInitialNasTransport(int ueId, OctetString &nasPdu, int64_t rrcEstablishmentCause,
                                   const std::optional<GutiMobileIdentity> &sTmsi, uint64_t epoch = 0);
    void handleUplinkNasTransport(int ueId, const OctetString &nasPdu);
    void receiveDownlinkNasTransport(int amfId, ASN_NGAP_DownlinkNASTransport *msg);
    void deliverDownlinkNas(int ueId, OctetString &&nasPdu);
    void sendNasNonDeliveryIndication(int ueId, const OctetString &nasPdu, NgapCause cause);
    void receiveRerouteNasRequest(int amfId, ASN_NGAP_RerouteNASRequest *msg);

    /* PDU session management */
    void receiveSessionResourceModifyRequest(int amfId, ASN_NGAP_PDUSessionResourceModifyRequest *msg);
    void sendSessionModifyResponse(int ueId, int psi, uint8_t confirmedQfi, std::optional<NgapCause> failure);
    void applyFlowModification(NgapUeContext &ue, PendingData &pending);
    void receiveSessionResourceSetupRequest(int amfId, ASN_NGAP_PDUSessionResourceSetupRequest *msg);
    void receiveSessionResourceReleaseCommand(int amfId, ASN_NGAP_PDUSessionResourceReleaseCommand *msg);
    std::optional<NgapCause> preparePduSessionResource(NgapUeContext *ue, PduSessionResource *resource);
    void commitPduSessionResource(NgapUeContext *ue, std::unique_ptr<PduSessionResource> resource);

    void completeData(const NmGnbRrcToNgap &result);
    void completeDataTransport(const NmGnbGtpToNgap &result);
    void sendDataSetup(NgapUeContext *ue, PendingData &pending, bool accepted);
    void startSessionRelease(NgapUeContext &ue, std::set<int> sessions, OctetString nas);
    void releaseSessions(NgapUeContext *ue, const std::set<int> &psIds, bool transportReleased = false);
    void sendSessionSetupResponse(int id, const std::vector<ASN_NGAP_PDUSessionResourceSetupItemSURes *> &success,
                                  const std::vector<ASN_NGAP_PDUSessionResourceFailedToSetupItemSURes *> &failed);

    /* UE context management */
    void receiveInitialContextSetup(int amfId, ASN_NGAP_InitialContextSetupRequest *msg);
    void completeInitialContext(NgapUeContext *ue, ASN_NGAP_InitialContextSetupRequest *msg);
    void securityResult(const NmGnbRrcToNgap &result);
    void failInitialSecurity(NgapUeContext *ue, bool incompatibleAlgorithms);
    void receiveContextRelease(int amfId, ASN_NGAP_UEContextReleaseCommand *msg);
    void beginContextRelease(NgapUeContext *ue);

    /* AMF-initiated NG Reset (Full nG-Interface/reset-all and Partial partOfNG-Interface) */
    void receiveNgReset(int amfId, ASN_NGAP_NGReset *msg);
    // Inbound (AMF-initiated) reset: the waiter token is registered in m_resetWaiters and its ACK is gated on NG
    // (GTP) retirement only; radio cleanup is independent.
    void beginResetCleanup(NgapUeContext *ue, uint64_t token, bool full);
    // Outbound (gNB-initiated Full/Partial) reset: ownership/epoch is tracked by the operation record itself (never
    // the inbound waiter list); local settlement needs RRC and GTP retirement of the frozen context/epoch.
    void beginOutboundResetCleanup(NgapUeContext *ue, const GnbResetOp &op, int amfId);
    void startResetCleanupTransaction(NgapUeContext *ue, uint64_t outboundToken, int amfId, int generation);
    void resetTargetNgDone(int ueId);
    void sendResetAck(uint64_t token);
    // Drop every pending partial-reset request / waiter that belonged to a retired association, so a late ACK or
    // aggregation cannot be delivered into a newer attempt or to a new UE-A.
    void clearResetStateForAmf(int amfId);

    /* gNB-initiated NG Reset (explicitly-authorized local management operation; Full and Partial share the quota) */
    void handleGnbMgmt(NmGnbNgapMgmt &msg);
    void handleGnbFullResetRequest(int amfId, const InetAddress &address);
    void handleGnbPartialResetRequest(int amfId, int64_t ranUeNgapId, int64_t amfUeNgapId, const InetAddress &address);
    void handleGnbResetStatusQuery(int amfId, const InetAddress &address);
    bool launchGnbReset(int amfId, GnbResetOp op, std::string &error);
    void receiveNgResetAcknowledge(int amfId, ASN_NGAP_NGResetAcknowledge *msg);
    void onGnbResetCleanupSettled(int ueId, int amfId, int generation, uint64_t token, uint64_t epoch);
    void maybeFinalizeGnbReset(int amfId);
    void onGnbResetTimeout(int amfId);
    void clearGnbResetForAmf(int amfId);
    bool isAmfAdmissionFrozen(int amfId) const;
    void replyCli(const InetAddress &address, const std::string &output, bool isError);
    void completeReleaseFromRrc(const NmGnbRrcToNgap &result);
    void completeReleaseFromGtp(const NmGnbGtpToNgap &result);
    void finishReleaseIfComplete(int ueId);
    void receiveContextModification(int amfId, ASN_NGAP_UEContextModificationRequest *msg);
    void queueUeRate(NgapUeContext &ue, qos::RatePair rate, UeRateProcedure procedure,
                     std::optional<int64_t> newAmfId = {});
    bool completeUeRate(const NmGnbGtpToNgap &result);
    void sendContextModificationOutcome(int ueId, std::optional<NgapCause> failure);
    void sendContextRelease(int ueId, NgapCause cause);

    /* NAS Node Selection */
    static bool servesTmsi(const NgapAmfContext *amf, const GutiMobileIdentity &sTmsi);
    static bool supportsSlice(const NgapAmfContext *amf, int32_t requestedSliceType);
    NgapAmfContext *selectAmf(int ueId, int32_t requestedSliceType, const std::optional<GutiMobileIdentity> &sTmsi);
    NgapAmfContext *selectNewAmfForReAllocation(int ueId, int initiatedAmfId, int amfSetId);

    /* Radio resource control */
    void handleRadioLinkFailure(int ueId);
    void receivePaging(int amfId, ASN_NGAP_Paging *msg);
};

} // namespace nr::gnb
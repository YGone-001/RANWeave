#pragma once

#include "types.hpp"
#include "overload.hpp"

#include <utility>

#include <lib/app/cli_base.hpp>
#include <lib/app/cli_cmd.hpp>
#include <lib/asn/utils.hpp>
#include <lib/rls/rls_base.hpp>
#include <lib/rrc/rrc.hpp>
#include <lib/sctp/sctp.hpp>
#include <nr/common/bearer/srb.hpp>
#include <utils/network.hpp>
#include <utils/nts.hpp>
#include <utils/octet_string.hpp>
#include <utils/unique_buffer.hpp>

extern "C"
{
    struct ASN_NGAP_FiveG_S_TMSI;
    struct ASN_NGAP_TAIListForPaging;
}

namespace nr::gnb
{

struct NmGnbRlsToRrc : NtsMessage
{
    enum PR
    {
        SIGNAL_DETECTED,
        SIGNAL_LOST,
        UPLINK_RRC,
        DOWNLINK_DRB,
    } present;

    // SIGNAL_DETECTED
    // SIGNAL_LOST
    // UPLINK_RRC
    int ueId{};

    // UPLINK_RRC
    OctetString data;
    bearer::Binding drb{};
    uint8_t qfi{};
    rrc::RrcChannel rrcChannel{};

    explicit NmGnbRlsToRrc(PR present) : NtsMessage(NtsMessageType::GNB_RLS_TO_RRC), present(present)
    {
    }
};

struct NmGnbRlsToGtp : NtsMessage
{
    enum PR
    {
        DATA_PDU_DELIVERY,
    } present;

    // DATA_PDU_DELIVERY
    int ueId{};
    int psi{};
    bearer::Binding drb{};
    uint8_t qfi{};
    OctetString pdu;

    explicit NmGnbRlsToGtp(PR present) : NtsMessage(NtsMessageType::GNB_RLS_TO_GTP), present(present)
    {
    }
};

struct NmGnbGtpToRls : NtsMessage
{
    enum PR
    {
        DATA_PDU_DELIVERY,
    } present;

    // DATA_PDU_DELIVERY
    int ueId{};
    int psi{};
    bearer::Binding drb{};
    uint8_t qfi{};
    OctetString pdu{};

    explicit NmGnbGtpToRls(PR present) : NtsMessage(NtsMessageType::GNB_GTP_TO_RLS), present(present)
    {
    }
};

struct NmGnbRlsToRls : NtsMessage
{
    enum PR
    {
        SIGNAL_DETECTED,
        SIGNAL_LOST,
        RECEIVE_RLS_MESSAGE,
        DOWNLINK_RRC,
        DOWNLINK_DATA,
        UPLINK_RRC,
        UPLINK_DATA,
        RADIO_LINK_FAILURE,
        TRANSMISSION_FAILURE,
    } present;

    // SIGNAL_DETECTED
    // SIGNAL_LOST
    // DOWNLINK_RRC
    // DOWNLINK_DATA
    // UPLINK_DATA
    // UPLINK_RRC
    int ueId{};

    // RECEIVE_RLS_MESSAGE
    std::unique_ptr<rls::RlsMessage> msg{};

    // DOWNLINK_DATA
    // UPLINK_DATA
    int psi{};

    // DOWNLINK_DATA
    // DOWNLINK_RRC
    // UPLINK_DATA
    // UPLINK_RRC
    OctetString data;

    // DOWNLINK_RRC
    uint32_t pduId{};

    // DOWNLINK_RRC
    // UPLINK_RRC
    rrc::RrcChannel rrcChannel{};

    // RADIO_LINK_FAILURE
    rls::ERlfCause rlfCause{};

    // TRANSMISSION_FAILURE
    std::vector<rls::PduInfo> pduList;

    explicit NmGnbRlsToRls(PR present) : NtsMessage(NtsMessageType::GNB_RLS_TO_RLS), present(present)
    {
    }
};

struct NmGnbRrcToRls : NtsMessage
{
    enum PR
    {
        RRC_PDU_DELIVERY,
    } present;

    // RRC_PDU_DELIVERY
    int ueId{};
    rrc::RrcChannel channel{};
    OctetString pdu{};

    explicit NmGnbRrcToRls(PR present) : NtsMessage(NtsMessageType::GNB_RRC_TO_RLS), present(present)
    {
    }
};

struct NmGnbNgapToRrc : NtsMessage
{
    enum PR
    {
        RADIO_POWER_ON,
        NAS_DELIVERY,
        AN_RELEASE,
        PAGING,
        ACTIVATE_SECURITY,
        CONFIGURE_DRBS,
        AMF_OVERLOAD_POLICY,
    } present;

    // NAS_DELIVERY
    // AN_RELEASE
    int ueId{};
    uint64_t radioEpoch{};
    uint64_t transaction{};
    bearer::AsKey initialAsKey;
    std::vector<std::pair<int, int>> dataAdds;
    std::vector<int> dataReleases;
    std::optional<bearer::FlowUpdate> flowUpdate;
    std::vector<OctetString> dedicatedNas;

    // NAS_DELIVERY
    OctetString pdu{};

    // PAGING
    asn::Unique<ASN_NGAP_FiveG_S_TMSI> uePagingTmsi{};
    asn::Unique<ASN_NGAP_TAIListForPaging> taiListForPaging{};

    // AMF_OVERLOAD_POLICY (immutable snapshot owned by the NGAP task; stamped with its policy revision)
    OverloadAdmissionPolicy overloadPolicy{};

    explicit NmGnbNgapToRrc(PR present) : NtsMessage(NtsMessageType::GNB_NGAP_TO_RRC), present(present)
    {
    }
};

struct NmGnbRrcToNgap : NtsMessage
{
    enum PR
    {
        INITIAL_NAS_DELIVERY,
        UPLINK_NAS_DELIVERY,
        RADIO_LINK_FAILURE,
        SECURITY_RESULT,
        DRB_RESULT,
        AN_RELEASE_COMPLETE
    } present;

    // INITIAL_NAS_DELIVERY
    // UPLINK_NAS_DELIVERY
    // RADIO_LINK_FAILURE
    int ueId{};
    uint64_t radioEpoch{};
    uint64_t transaction{};
    bool securityAccepted{};
    std::vector<bearer::Binding> dataBindings;

    // INITIAL_NAS_DELIVERY
    // UPLINK_NAS_DELIVERY
    OctetString pdu{};

    // INITIAL_NAS_DELIVERY
    int64_t rrcEstablishmentCause{};
    std::optional<GutiMobileIdentity> sTmsi{};

    explicit NmGnbRrcToNgap(PR present) : NtsMessage(NtsMessageType::GNB_RRC_TO_NGAP), present(present)
    {
    }
};

struct NmGnbNgapToGtp : NtsMessage
{
    enum PR
    {
        UE_CONTEXT_UPDATE,
        UE_CONTEXT_RELEASE,
        SESSION_CREATE,
        SESSION_RELEASE,
        DATA_TRANSACTION,
    } present;

    // UE_CONTEXT_UPDATE
    std::unique_ptr<GtpUeContextUpdate> update{};

    // SESSION_CREATE
    std::unique_ptr<PduSessionResource> resource{};

    // UE_CONTEXT_RELEASE
    // SESSION_RELEASE
    int ueId{};

    // SESSION_RELEASE
    int psi{};

    uint64_t epoch{};
    uint64_t transaction{};
    std::vector<std::unique_ptr<PduSessionResource>> additions;
    std::set<int> releases;
    std::optional<std::pair<bearer::Binding, bearer::Binding>> flowChange;
    std::optional<std::pair<bearer::Binding, qos::RatePair>> sessionRate;
    AggregateMaximumBitRate ueRate;

    explicit NmGnbNgapToGtp(PR present) : NtsMessage(NtsMessageType::GNB_NGAP_TO_GTP), present(present)
    {
    }
};

struct NmGnbGtpToNgap : NtsMessage
{
    int ueId{};
    uint64_t epoch{};
    uint64_t transaction{};
    bool accepted{};
    // Set for a UE Context Release acknowledgement (the UE/user-plane context has been fully deleted); otherwise this
    // carries a data/rate transaction result.
    bool ueReleased{};

    NmGnbGtpToNgap() : NtsMessage(NtsMessageType::GNB_GTP_TO_NGAP) {}
};

struct NmGnbSctp : NtsMessage
{
    enum PR
    {
        CONNECTION_REQUEST,
        CONNECTION_CLOSE,
        CONNECTION_FAILED,
        ASSOCIATION_SETUP,
        ASSOCIATION_SHUTDOWN,
        RECEIVE_MESSAGE,
        SEND_MESSAGE,
        UNHANDLED_NOTIFICATION,
    } present;

    // CONNECTION_REQUEST
    // CONNECTION_CLOSE
    // ASSOCIATION_SETUP
    // ASSOCIATION_SHUTDOWN
    // RECEIVE_MESSAGE
    // SEND_MESSAGE
    // UNHANDLED_NOTIFICATION
    int clientId{};
    int generation{}; // transport-generation of the attempt this event belongs to (task-internal; never on the wire)

    // CONNECTION_REQUEST
    std::string localAddress{};
    uint16_t localPort{};
    std::string remoteAddress{};
    uint16_t remotePort{};
    sctp::PayloadProtocolId ppid{};
    NtsTask *associatedTask{};

    // ASSOCIATION_SETUP
    int associationId{};
    int inStreams{};
    int outStreams{};

    // RECEIVE_MESSAGE
    // SEND_MESSAGE
    UniqueBuffer buffer{};
    uint16_t stream{};

    explicit NmGnbSctp(PR present) : NtsMessage(NtsMessageType::GNB_SCTP), present(present)
    {
    }
};

// Local, explicitly-authorized management event delivered to the NGAP task's own FIFO so the NGAP task can serially
// advance a gNB-initiated operation without the CLI blocking on NGAP/RRC/GTP responses. The reply address lets the NGAP
// task answer the CLI from within its single-threaded loop (thread-safe: never touches NGAP state from the app thread).
struct NmGnbNgapMgmt : NtsMessage
{
    enum PR
    {
        FULL_RESET_REQUEST,    // start a gNB-initiated Full NG Reset on the named READY AMF
        PARTIAL_RESET_REQUEST, // start a gNB-initiated Partial NG Reset for one selected UE on the named READY AMF
        RESET_STATUS,          // read-only query of the current/last gNB-initiated operation phase
    } present;

    int amfId{};
    // PARTIAL_RESET_REQUEST: the exact dual UE NGAP ID selection (frozen into the ordered request list by the NGAP
    // task). Both must be present and legal; no wildcard/partial selection is accepted.
    int64_t ranUeNgapId{-1};
    int64_t amfUeNgapId{-1};
    InetAddress address{};

    explicit NmGnbNgapMgmt(PR present) : NtsMessage(NtsMessageType::GNB_NGAP_MGMT), present(present)
    {
    }
};

struct NmGnbStatusUpdate : NtsMessage
{
    static constexpr const int NGAP_IS_UP = 1;

    const int what;

    // NGAP_IS_UP
    bool isNgapUp{};

    explicit NmGnbStatusUpdate(const int what) : NtsMessage(NtsMessageType::GNB_STATUS_UPDATE), what(what)
    {
    }
};

struct NmGnbCliCommand : NtsMessage
{
    std::unique_ptr<app::GnbCliCommand> cmd;
    InetAddress address;

    NmGnbCliCommand(std::unique_ptr<app::GnbCliCommand> cmd, InetAddress address)
        : NtsMessage(NtsMessageType::GNB_CLI_COMMAND), cmd(std::move(cmd)), address(address)
    {
    }
};

} // namespace nr::gnb

#pragma once

#include <arpa/inet.h>
#include <netinet/sctp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <functional>
#include <iostream>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include <asn/ngap/ASN_NGAP_NGAP-PDU.h>
#include <asn/ngap/ASN_NGAP_OverloadStart.h>
#include <asn/ngap/ASN_NGAP_OverloadStop.h>
#include <asn/ngap/ASN_NGAP_OverloadResponse.h>
#include <asn/ngap/ASN_NGAP_InitiatingMessage.h>
#include <asn/ngap/ASN_NGAP_SuccessfulOutcome.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceReleaseCommandTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupRequestTransfer.h>
#include <asn/ngap/ASN_NGAP_PDUSessionResourceSetupResponseTransfer.h>
#include <asn/ngap/ASN_NGAP_ProtocolIE-Field.h>
#include <asn/ngap/ASN_NGAP_PLMNSupportItem.h>
#include <asn/ngap/ASN_NGAP_ServedGUAMIItem.h>
#include <asn/ngap/ASN_NGAP_SliceSupportItem.h>
#include <lib/asn/ngap.hpp>
#include <nr/gnb/ngap/encode.hpp>

namespace nr_fixture
{
using namespace std::chrono_literals;
using Pdu = asn::Unique<ASN_NGAP_NGAP_PDU>;
namespace codec = nr::gnb::ngap_encode;

inline void require(bool condition, const char *message)
{
    if (!condition)
        throw std::runtime_error(message);
}

class Socket
{
    int fd;

  public:
    explicit Socket(int fd) : fd(fd) { require(fd >= 0, "socket creation failed"); }
    ~Socket() { close(fd); }
    Socket(const Socket &) = delete;
    Socket &operator=(const Socket &) = delete;
    operator int() const { return fd; }
};

inline sockaddr_in endpoint(const char *address, uint16_t port)
{
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    require(inet_pton(AF_INET, address, &addr.sin_addr) == 1, "invalid fixture address");
    return addr;
}

inline void bindSocket(int fd, const sockaddr_in &addr)
{
    require(bind(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) == 0, "socket bind failed");
}

inline bool readable(int fd, int timeoutMs)
{
    pollfd pollFd{fd, POLLIN, 0};
    int ready = poll(&pollFd, 1, timeoutMs);
    require(ready >= 0, "socket poll failed");
    if (!ready)
        return false;
    require((pollFd.revents & POLLIN) != 0, "socket closed or failed");
    return true;
}

template <typename Message> Pdu makePdu()
{
    return asn::WrapUnique(asn::ngap::NewMessagePdu<Message>({}), asn_DEF_ASN_NGAP_NGAP_PDU);
}

template <typename T, typename Fill>
void addIe(ASN_NGAP_NGAP_PDU &pdu, const asn_TYPE_descriptor_t &type, long id, long criticality, Fill fill)
{
    require(asn::ngap::AddProtocolIeIfUsable(pdu, type, id, criticality,
        [&](void *field) { fill(*static_cast<T *>(field)); }), "unable to add fixture NGAP IE");
}

struct AmfResetItem
{
    bool hasAmf{};
    uint64_t amfUeNgapId{};
    bool hasRan{};
    uint32_t ranUeNgapId{};
};

struct AmfSessionResource
{
    int psi{};
    int qfi{};
    uint32_t ulTeid{};
    uint32_t dlTeid{};
};

// One synthetic-AMF UE-associated logical NG connection and its PDU session / tunnel mapping. Registered from real
// registration / PDU session signalling and removed only by a real retirement action (release, reset, or re-access).
struct AmfUeResource
{
    uint64_t amfUeNgapId{};
    uint32_t ranUeNgapId{};
    uint16_t stream{};
    bool active{};
    std::map<int, AmfSessionResource> sessions;
};

struct AmfRetiredResource
{
    AmfUeResource resource;
    std::string reason;
};

class N2
{
    const int fd;
    uint16_t ueStream{};
    uint32_t ranId{};
    uint64_t amfUeId{301};
    static constexpr uint64_t amfId = 301;
    mutable std::map<uint64_t, AmfUeResource> m_resources;        // active AMF-role NG connections by AMF-UE-NGAP-ID
    mutable std::vector<AmfRetiredResource> m_retiredResources;   // actual retirement receipts (before-state kept)
    struct Deferred
    {
        uint8_t category, procedure;
        uint16_t stream;
        Pdu pdu;
    };
    mutable std::optional<Deferred> deferred;
    mutable bool modifying{};
    // Set by sessionSetup(reject=true) to the PSI actually decoded from the failed-to-setup item, so the peer can emit
    // the real decoded value (never a constant) for a fail-closed negative control.
    mutable int m_lastFailedPsi{-1};

    void send(const Pdu &pdu, uint16_t stream) const
    {
        auto data = codec::EncodeS(asn_DEF_ASN_NGAP_NGAP_PDU, pdu.get());
        require(data.length() >= 4, "unable to encode fixture NGAP message");
        require(sctp_sendmsg(fd, data.data(), data.length(), nullptr, 0, htonl(60), 0, stream, 0, 0)
                    == data.length(), "N2 send failed");
    }

    std::string sendCaptured(const Pdu &pdu, uint16_t stream) const
    {
        auto data = codec::EncodeS(asn_DEF_ASN_NGAP_NGAP_PDU, pdu.get());
        require(data.length() >= 4, "unable to encode fixture NGAP message");
        require(sctp_sendmsg(fd, data.data(), data.length(), nullptr, 0, htonl(60), 0, stream, 0, 0)
                    == data.length(), "N2 send failed");
        return OctetString::FromArray(data.data(), data.length()).toHexString();
    }

    Pdu receive(uint8_t category, uint8_t procedure, uint16_t &stream) const
    {
        if (deferred && deferred->category == category && deferred->procedure == procedure)
        {
            auto record = std::move(*deferred);
            deferred.reset();
            stream = record.stream;
            return std::move(record.pdu);
        }
        require(readable(fd, 20000), "N2 receive deadline");
        uint8_t data[8192];
        sctp_sndrcvinfo info{};
        int flags{};
        auto length = sctp_recvmsg(fd, data, sizeof(data), nullptr, nullptr, &info, &flags);
        require(length >= 4 && (flags & MSG_EOR) && ntohl(info.sinfo_ppid) == 60, "invalid N2 SCTP record");
        stream = info.sinfo_stream;
        auto pdu = asn::WrapUnique(codec::Decode<ASN_NGAP_NGAP_PDU>(asn_DEF_ASN_NGAP_NGAP_PDU, data, length),
                                   asn_DEF_ASN_NGAP_NGAP_PDU);
        require(pdu != nullptr, "production NGAP decode failed");
        if (data[0] != category || data[1] != procedure)
        {
            if (!modifying || deferred || !((data[0] == 0x20 && data[1] == 26) ||
                                              (data[0] == 0x00 && data[1] == 46)))
                throw std::runtime_error("unexpected NGAP envelope category=" + std::to_string(data[0]) +
                    " procedure=" + std::to_string(data[1]) + " expected=" + std::to_string(category) +
                    "/" + std::to_string(procedure));
            deferred.emplace(Deferred{data[0], data[1], stream, std::move(pdu)});
            return receive(category, procedure, stream);
        }
        return pdu;
    }

    void addIds(ASN_NGAP_NGAP_PDU &pdu) const
    {
        addIe<ASN_NGAP_AMF_UE_NGAP_ID_t>(pdu, asn_DEF_ASN_NGAP_AMF_UE_NGAP_ID,
            ASN_NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID, ASN_NGAP_Criticality_reject,
            [this](auto &value) { asn::SetUnsigned64(amfUeId, value); });
        addIe<ASN_NGAP_RAN_UE_NGAP_ID_t>(pdu, asn_DEF_ASN_NGAP_RAN_UE_NGAP_ID,
            ASN_NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID, ASN_NGAP_Criticality_reject,
            [&](auto &value) { value = ranId; });
    }

    static void addNas(ASN_NGAP_NGAP_PDU &pdu, const OctetString &nas)
    {
        addIe<ASN_NGAP_NAS_PDU_t>(pdu, asn_DEF_ASN_NGAP_NAS_PDU, ASN_NGAP_ProtocolIE_ID_id_NAS_PDU,
            ASN_NGAP_Criticality_reject, [&](auto &value) { asn::SetOctetString(value, nas); });
    }

    template <typename Message> void checkIds(Message &msg) const
    {
        const auto *amf = asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_AMF_UE_NGAP_ID);
        const auto *ran = asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID);
        require(amf && ran && asn::GetUnsigned64(amf->AMF_UE_NGAP_ID) == amfUeId && ran->RAN_UE_NGAP_ID == ranId,
                "NGAP UE identifiers do not match the registered context");
    }

    Pdu outcome(uint8_t procedure) const
    {
        uint16_t stream{};
        auto pdu = receive(0x20, procedure, stream);
        require(stream == ueStream, "UE-associated response on wrong SCTP stream");
        return pdu;
    }

    // Non-UE-associated successfulOutcome (e.g. NGResetAcknowledge) on the non-UE signalling stream 0.
    Pdu outcomeNonUe(uint8_t procedure) const
    {
        uint16_t stream{};
        auto pdu = receive(0x20, procedure, stream);
        require(stream == 0, "non-UE response arrived on a non-zero SCTP stream");
        return pdu;
    }

    // Build the exact NG Setup Response the fixture sends in the normal and lifecycle scenarios (single source of
    // truth).
    Pdu makeNgSetupResponse() const
    {
        auto response = makePdu<ASN_NGAP_NGSetupResponse>();
        addIe<ASN_NGAP_AMFName_t>(*response, asn_DEF_ASN_NGAP_AMFName, ASN_NGAP_ProtocolIE_ID_id_AMFName,
            ASN_NGAP_Criticality_reject, [](auto &v) { asn::SetPrintableString(v, "isolated-test-amf"); });
        addIe<ASN_NGAP_ServedGUAMIList_t>(*response, asn_DEF_ASN_NGAP_ServedGUAMIList,
            ASN_NGAP_ProtocolIE_ID_id_ServedGUAMIList, ASN_NGAP_Criticality_reject, [](auto &v) {
                auto *item = asn::New<ASN_NGAP_ServedGUAMIItem>();
                asn::SetOctetString3(item->gUAMI.pLMNIdentity, octet3{0x99f907});
                asn::SetBitStringInt<8>(1, item->gUAMI.aMFRegionID);
                asn::SetBitStringInt<10>(1, item->gUAMI.aMFSetID);
                asn::SetBitStringInt<6>(1, item->gUAMI.aMFPointer);
                asn::SequenceAdd(v, item);
            });
        addIe<ASN_NGAP_RelativeAMFCapacity_t>(*response, asn_DEF_ASN_NGAP_RelativeAMFCapacity,
            ASN_NGAP_ProtocolIE_ID_id_RelativeAMFCapacity, ASN_NGAP_Criticality_ignore, [](auto &v) { v = 100; });
        addIe<ASN_NGAP_PLMNSupportList_t>(*response, asn_DEF_ASN_NGAP_PLMNSupportList,
            ASN_NGAP_ProtocolIE_ID_id_PLMNSupportList, ASN_NGAP_Criticality_reject, [](auto &v) {
                auto *item = asn::New<ASN_NGAP_PLMNSupportItem>();
                asn::SetOctetString3(item->pLMNIdentity, octet3{0x99f907});
                auto *slice = asn::New<ASN_NGAP_SliceSupportItem>();
                asn::SetOctetString1(slice->s_NSSAI.sST, 1);
                asn::SequenceAdd(item->sliceSupportList, slice);
                asn::SequenceAdd(v, item);
            });
        return response;
    }

  public:
    explicit N2(int fd) : fd(fd)
    {
        int enabled = 1;
        require(setsockopt(fd, IPPROTO_SCTP, SCTP_NODELAY, &enabled, sizeof(enabled)) == 0,
                "SCTP_NODELAY unavailable");
        sctp_event_subscribe events{};
        events.sctp_data_io_event = 1;
        require(setsockopt(fd, IPPROTO_SCTP, SCTP_EVENTS, &events, sizeof(events)) == 0, "SCTP events unavailable");
    }

    // Send exact externally encoded NGAP APER bytes on this accepted association and return the sent hex.
    std::string sendRawCaptured(const std::string &hex, uint16_t stream) const
    {
        auto data = OctetString::FromHex(hex);
        require(data.length() >= 4, "raw NGAP request too short");
        require(sctp_sendmsg(fd, data.data(), data.length(), nullptr, 0, htonl(60), 0, stream, 0, 0)
                    == static_cast<int>(data.length()), "raw NGAP send failed");
        return OctetString::FromArray(data.data(), data.length()).toHexString();
    }

    // Receive exactly one peer-visible AMF Configuration Update outcome (ACK or Failure) on non-UE stream 0,
    // returning both the decoded production PDU and the exact received wire hex.
    Pdu receiveConfigOutcome(uint16_t &stream, std::string &rawHex, uint8_t &category) const
    {
        require(readable(fd, 20000), "N2 config outcome deadline");
        uint8_t data[8192];
        sctp_sndrcvinfo info{};
        int flags{};
        auto length = sctp_recvmsg(fd, data, sizeof(data), nullptr, nullptr, &info, &flags);
        require(length >= 4 && (flags & MSG_EOR) && ntohl(info.sinfo_ppid) == 60, "invalid N2 config outcome record");
        stream = info.sinfo_stream;
        category = data[0];
        require((data[0] == 0x20 && data[1] == 0x00) || (data[0] == 0x40 && data[1] == 0x00),
                "unexpected NGAP response envelope for AMF Configuration Update");
        auto pdu = asn::WrapUnique(codec::Decode<ASN_NGAP_NGAP_PDU>(asn_DEF_ASN_NGAP_NGAP_PDU, data, length),
                                   asn_DEF_ASN_NGAP_NGAP_PDU);
        require(pdu != nullptr, "production config outcome decode failed");
        rawHex = OctetString::FromArray(data, length).toHexString();
        return pdu;
    }

    void setup(bool hold = false) const
    {
        uint16_t stream{};
        auto request = receive(0x00, 21, stream);
        auto &msg = request->choice.initiatingMessage->value.choice.NGSetupRequest;
        require(stream == 0 && asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_GlobalRANNodeID) &&
                    asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_SupportedTAList) &&
                    asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_DefaultPagingDRX),
                "NG Setup lacks mandatory information");
        if (hold)
        {
            std::cout << "NG-SETUP-HELD" << std::endl;
            require(std::cin.get() == 'q', "barred-cell fixture did not receive cleanup acknowledgement");
            return;
        }
        auto response = makeNgSetupResponse();
        send(response, 0);
        std::cout << "NG-SETUP" << std::endl;
    }

    // NG Setup lifecycle acceptance helpers (additive; the normal scenarios above are unchanged).
    // Receive and fully decode exactly one NG Setup Request (procedure 21) without responding.
    void receiveNgSetupRequest() const
    {
        uint16_t stream{};
        auto request = receive(0x00, 21, stream);
        auto &msg = request->choice.initiatingMessage->value.choice.NGSetupRequest;
        require(stream == 0 && asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_GlobalRANNodeID) &&
                    asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_SupportedTAList) &&
                    asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_DefaultPagingDRX),
                "NG Setup lacks mandatory information");
        std::cout << "NG-SETUP-REQUEST-DECODED" << std::endl;
    }
    // Send a valid NG Setup Response so the gNB settles the current attempt to ready.
    void sendNgSetupResponse() const
    {
        auto response = makeNgSetupResponse();
        send(response, 0);
        std::cout << "NG-SETUP-RESPONSE-SENT" << std::endl;
    }
    // Poll up to timeoutMs and report whether the gNB tore this association down (EOF/HUP/ERR or reset).
    bool associationClosed(int timeoutMs) const
    {
        pollfd pfd{fd, POLLIN, 0};
        int ready = poll(&pfd, 1, timeoutMs);
        require(ready >= 0, "socket poll failed");
        if (ready == 0)
            return false;
        if ((pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0)
            return true;
        if ((pfd.revents & POLLIN) != 0)
        {
            uint8_t buffer[64];
            sctp_sndrcvinfo info{};
            int flags{};
            auto length = sctp_recvmsg(fd, buffer, sizeof(buffer), nullptr, nullptr, &info, &flags);
            return length <= 0; // EOF or an error means the association is gone
        }
        return false;
    }

    OctetString initial()
    {
        auto pdu = receive(0x00, 15, ueStream);
        auto &msg = pdu->choice.initiatingMessage->value.choice.InitialUEMessage;
        const auto *ran = asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_RAN_UE_NGAP_ID);
        const auto *nas = asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_NAS_PDU);
        require(ueStream != 0 && ran && ran->RAN_UE_NGAP_ID && nas &&
                    asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_UserLocationInformation) &&
                    asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_RRCEstablishmentCause),
                "Initial UE Message is missing required fields");
        ranId = ran->RAN_UE_NGAP_ID;
        recordUeConnection(amfUeId, ranId, ueStream);
        return asn::GetOctetString(nas->NAS_PDU);
    }

    OctetString uplink() const
    {
        uint16_t stream{};
        auto pdu = receive(0x00, 46, stream);
        auto &msg = pdu->choice.initiatingMessage->value.choice.UplinkNASTransport;
        checkIds(msg);
        const auto *nas = asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_NAS_PDU);
        require(stream == ueStream && nas &&
                    asn::ngap::GetProtocolIe(&msg, ASN_NGAP_ProtocolIE_ID_id_UserLocationInformation),
                "Uplink NAS transport does not match expected stream or fields");
        return asn::GetOctetString(nas->NAS_PDU);
    }

    void downlink(const OctetString &nas) const
    {
        auto pdu = makePdu<ASN_NGAP_DownlinkNASTransport>();
        addIds(*pdu);
        addNas(*pdu, nas);
        send(pdu, ueStream);
    }

    bool waitForUplink(int timeout) const { return readable(fd, timeout); }
    bool waitForInitial(int timeout) const { return readable(fd, timeout); }
    // Non-consuming check for unexpected inbound NGAP traffic (e.g. an Overload ACK that must not exist, or an
    // Early B InitialUEMessage during a rejected attempt) on the current association.
    bool inboundPending(int timeout) const { return readable(fd, timeout); }

    void initialContext(const OctetString &securityKey, const OctetString &nas, const std::string &scenario) const;
    uint32_t sessionSetup(int psi, const OctetString &nas, bool reject = false, bool full = false,
                          bool requireProtection = true, bool releaseWhilePending = false, int ipType = 1,
                          bool deferResponse = false, uint32_t ulTeidValue = 0) const;
    void sendSessionModify(int psi, int qfi, bool release, int fiveQi, const OctetString &nas,
                           bool duplicate = false, uint64_t rate = 0) const;
    void receiveSessionModify(int psi, int qfi, bool failure) const;
    void modifyUeRate(uint64_t rate) const;
    void sendSessionRelease(int psi, const OctetString &nas = {}) const;
    void receiveSessionRelease(int psi) const;
    void paging() const;
    void paging(uint32_t tmsi, uint16_t amfSetId, uint8_t amfPointer) const;
    void waitForContextReleaseRequest() const;
    void releaseContext() const;

    // Multi-AMF isolation helpers: expose the assigned RAN id, drive a UE-associated release on a NON-owning
    // association, and confirm the gNB rejects it with an Error Indication.
    uint32_t ranIdValue() const { return ranId; }
    static uint64_t fixtureAmfId() { return amfId; }
    uint16_t ueStreamValue() const { return ueStream; }
    uint64_t amfUeIdValue() const { return amfUeId; }
    void setAmfUeId(uint64_t value) { amfUeId = value; }
    // Release-stage helper: retarget the active UE association for decoding that UE's messages (additive; used by the
    // explicitly-enabled dual-UE release path; has no effect on the default single-UE callers).
    void bindUe(uint32_t ran, uint64_t amf, uint16_t stream) { ranId = ran; amfUeId = amf; ueStream = stream; }
    int lastFailedPsi() const { return m_lastFailedPsi; }
    bool dataReady(int timeout) const { return readable(fd, timeout); }
    void sendReleaseCommandFor(uint32_t ran, uint64_t amf, uint16_t stream) const;
    void expectReleaseComplete() const;
    void expectReleaseCompleteTolerant() const;
    // Partial NG Reset helpers (additive; used only by the explicitly-enabled dual-UE partial-reset path). Send a
    // standard partOfNG-Interface NGReset (Cause + ResetType, non-UE stream 0) selecting one UE, and decode the gNB's
    // NGResetAcknowledge verifying it echoes that UE.
    void sendNgResetFor(uint32_t ran, uint64_t amf) const;
    void expectNgResetAcknowledgeFor(uint32_t ran, uint64_t amf) const;
    // Full (nG-Interface / reset-all) NG Reset: implicit target = all UEs of this association; ACK must carry no list.
    void sendNgResetFull() const;
    void expectNgResetAcknowledgeFull() const;
    // gNB-initiated Full Reset: receive the gNB's own NG RESET (Cause + nG-Interface/reset-all on non-UE stream 0),
    // returning its raw on-wire hex for independent decode, then send the Full NG Reset Acknowledge (no list IE),
    // returning the ACK raw hex.
    void receiveNgResetFull(std::string &rawHex) const;
    std::string sendNgResetAckFull() const;
    // AMF Overload Start/Stop (TS 38.413 §8.7.7): normal non-UE-associated initiating messages on SCTP stream 0, no
    // protocol ACK. Returns the exact APER bytes successfully sent so the harness can decode them independently.
    std::string sendOverloadStart(ASN_NGAP_OverloadAction_t action) const;
    std::string sendOverloadStop() const;
    // Actual local/remote transport endpoints of the accepted SCTP association (for source/owner evidence).
    std::string transportEndpoints() const;
    // Synthetic-AMF resource table (real registration/session signalling populates it; releases/resets actually remove
    // entries from it before the corresponding ACK/Complete is emitted).
    void recordUeConnection(uint64_t amfUe, uint32_t ran, uint16_t stream) const;
    void recordSession(uint64_t amfUe, int psi, int qfi, uint32_t ulTeid, uint32_t dlTeid) const;
    bool retireResourceByAmf(uint64_t amfUe, const char *reason, bool requireFound) const;
    std::string activeResourceOf(uint64_t amfUe) const;
    bool hasActiveResource(uint64_t amfUe) const;
    std::string resourceTableDigest() const;
    size_t activeResourceCount() const { return m_resources.size(); }
    void requireActiveSessionByTeid(int psi, int qfi, uint32_t ulTeid, uint32_t dlTeid) const;
    // gNB-initiated Partial NG Reset: receive the gNB's own NG RESET (Cause + partOfNG-Interface on non-UE stream 0),
    // returning its ordered item list (presence/value preserved) and raw on-wire hex for independent decode.
    void receiveNgResetPartial(std::vector<AmfResetItem> &items, std::string &rawHex) const;
    // Send a standard NGResetAcknowledge (same association, non-UE stream 0) echoing the ordered item list exactly.
    std::string sendNgResetAckItems(const std::vector<AmfResetItem> &items) const;
    // Actually retire the resources named by a received Partial request from the table; returns a receipt summary.
    std::string retireRequestedResources(const std::vector<AmfResetItem> &items) const;
    std::string retireAllResources(const char *reason = "full_reset") const;
    // Strict full-window audit of the UE Context Release outcome on this association: exactly one Release Complete,
    // interleaved UE Context Release Requests classified and counted, no second Complete, and no successful PDU
    // Session Setup Response from the cancelled transaction. Returns a compact "key=value ..." audit summary.
    std::string awaitUniqueReleaseComplete() const;
    void expectErrorIndication() const;
    void drainPending(int timeout) const;
};
} // namespace nr_fixture

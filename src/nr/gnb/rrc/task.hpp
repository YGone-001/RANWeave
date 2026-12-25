#pragma once

#include <memory>
#include <thread>
#include <unordered_map>
#include <vector>

#include <nr/gnb/nts.hpp>
#include <utils/logger.hpp>
#include <utils/nts.hpp>

extern "C"
{
    struct ASN_RRC_BCCH_BCH_Message;
    struct ASN_RRC_BCCH_DL_SCH_Message;
    struct ASN_RRC_DL_CCCH_Message;
    struct ASN_RRC_DL_DCCH_Message;
    struct ASN_RRC_PCCH_Message;
    struct ASN_RRC_UL_CCCH_Message;
    struct ASN_RRC_UL_CCCH1_Message;
    struct ASN_RRC_UL_DCCH_Message;
    struct ASN_RRC_RRCReconfigurationComplete;

    struct ASN_RRC_RRCSetupRequest;
    struct ASN_RRC_RRCSetupComplete;
    struct ASN_RRC_ULInformationTransfer;
}

namespace nr::gnb
{

class NgapTask;

class GnbRrcTask : public NtsTask
{
  private:
    TaskBase *m_base;
    GnbConfig *m_config;
    std::unique_ptr<Logger> m_logger;

    std::unordered_map<int, std::unique_ptr<RrcUeContext>> m_ueCtx;
    int m_tidCounter;

    struct DataTransaction
    {
        uint64_t token;
        int tid;
        pdcp::Tick deadline;
        std::map<int, std::unique_ptr<bearer::Drb>> additions;
        std::vector<int> releases;
        std::optional<bearer::Binding> modification{};
    };

    struct Radio
    {
        uint64_t lastEpoch{};
        std::unique_ptr<bearer::Srb> srb0;
        std::unique_ptr<bearer::Srb> srb1;
        std::optional<pdcp::Tick> deadline;
        int setupTid = -1;
        int securityTid = -1;
        uint64_t securityTransaction{};
        bearer::AsKey initialKey;
        bool established{};
        bool secured{};
        bool releasing{};
        std::optional<uint64_t> releaseTransaction; // pending NGAP release transaction, if any
        uint64_t releaseEpoch{};
        bearer::UpKeys upKeys;
        bearer::DrbIdentitySpace drbIdentities;
        std::map<int, std::unique_ptr<bearer::Drb>> data;
        std::optional<DataTransaction> dataTransaction;
    };

    std::unordered_map<int, Radio> m_radio;
    bearer::Wake m_radioWake;
    bearer::AsKeyHistory m_initialKeys;

    bool m_isBarred = true;
    bool m_cellReserved = false;
    UacAiBarringSet m_aiBarringSet = {};
    bool m_intraFreqReselectAllowed = true;

    // Last immutable AMF-overload admission snapshot received from NGAP (owned by the RRC task FIFO after delivery).
    OverloadAdmissionPolicy m_overloadPolicy{};

    friend class GnbCmdHandler;

  public:
    explicit GnbRrcTask(TaskBase *base);
    ~GnbRrcTask() override = default;

  protected:
    void onStart() override;
    void onLoop() override;
    void onQuit() override;

  private:
    /* Management */
    int getNextTid();

    /* Handlers */
    void handleUplinkRrc(int ueId, rrc::RrcChannel channel, const OctetString &rrcPdu);
    void handleDownlinkNasDelivery(int ueId, const OctetString &nasPdu);
    void deliverUplinkNas(int ueId, OctetString &&nasPdu);
    void releaseConnection(int ueId, uint64_t epoch = 0, uint64_t transaction = 0);
    void notifyReleaseComplete(int ueId, uint64_t epoch, uint64_t transaction);
    void handleRadioLinkFailure(int ueId);
    void handlePaging(const asn::Unique<ASN_NGAP_FiveG_S_TMSI> &tmsi,
                      const asn::Unique<ASN_NGAP_TAIListForPaging> &taiList);

    void receiveUplinkInformationTransfer(int ueId, const ASN_RRC_ULInformationTransfer &msg);

    /* RRC channel send message */
    void sendRrcMessage(ASN_RRC_BCCH_BCH_Message *msg);
    void sendRrcMessage(ASN_RRC_BCCH_DL_SCH_Message *msg);
    void sendRrcMessage(int ueId, ASN_RRC_DL_CCCH_Message *msg);
    void sendRrcMessage(int ueId, ASN_RRC_DL_DCCH_Message *msg);
    void sendRrcMessage(ASN_RRC_PCCH_Message *msg);

    /* RRC channel receive message */
    void receiveRrcMessage(int ueId, ASN_RRC_BCCH_BCH_Message *msg);
    void receiveRrcMessage(int ueId, ASN_RRC_UL_CCCH_Message *msg);
    void receiveRrcMessage(int ueId, ASN_RRC_UL_CCCH1_Message *msg);
    void receiveRrcMessage(int ueId, ASN_RRC_UL_DCCH_Message *msg);

    /* System Information Broadcast related */
    void onBroadcastTimerExpired();
    void triggerSysInfoBroadcast();

    /* Service Access Point */
    void handleRlsSapMessage(NmGnbRlsToRrc &msg);

    /* UE Management */
    RrcUeContext *createUe(int id);
    RrcUeContext *tryFindUe(int id);
    RrcUeContext *findUe(int id);

    void receiveBearer(int ueId, const OctetString &wire);
    void configureData(NmGnbNgapToRrc &request);
    void completeData(int ueId, const ASN_RRC_RRCReconfigurationComplete &message);
    void finishData(int ueId, uint64_t epoch, uint64_t token, bool accepted,
                    std::vector<bearer::Binding> bindings = {});
    void submitData(const NmGnbRlsToRrc &message);
    void receiveData(int ueId, rls::BearerFrame &&frame, pdcp::Tick now);
    void driveData(int ueId, Radio &radio, pdcp::Tick now);

    void receiveSrb1(int ueId, Radio &radio, const OctetString &sealed, pdcp::Tick now);
    void sendBearer(int ueId, rls::BearerFrame &&frame);
    void driveBearer(int ueId);
    void armBearerWake();
    void processBearerWake();
    void closeBearer(int ueId);
    void startSecurity(NmGnbNgapToRrc &request);
    void finishSecurity(int ueId, uint64_t epoch, uint64_t transaction, bool accepted);

    /* Connection Control */
    void applyOverloadPolicy(const OverloadAdmissionPolicy &policy);
    void sendRrcReject(int ueId, bool includeOverloadWaitTime);
    void receiveRrcSetupRequest(int ueId, const ASN_RRC_RRCSetupRequest &msg);
    void receiveRrcSetupComplete(int ueId, const ASN_RRC_RRCSetupComplete &msg);
};

} // namespace nr::gnb

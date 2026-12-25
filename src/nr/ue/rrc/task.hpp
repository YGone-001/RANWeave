#pragma once

#include <memory>
#include <thread>
#include <unordered_map>
#include <vector>

#include <nr/ue/nts.hpp>
#include <nr/ue/types.hpp>
#include <utils/logger.hpp>
#include <utils/nts.hpp>

#include <asn/rrc/ASN_RRC_InitialUE-Identity.h>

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

    struct ASN_RRC_RRCSetupRequest;
    struct ASN_RRC_DLInformationTransfer;
    struct ASN_RRC_ULInformationTransfer;
    struct ASN_RRC_RRCSetup;
    struct ASN_RRC_RRCReject;
    struct ASN_RRC_RRCRelease;
    struct ASN_RRC_RRCReconfiguration;
    struct ASN_RRC_Paging;
    struct ASN_RRC_MIB;
    struct ASN_RRC_SIB1;
}

namespace nr::ue
{

class UeRrcTask : public NtsTask
{
  private:
    static constexpr int TIMER_ID_T302 = 2;

    TaskBase *m_base;
    std::unique_ptr<Logger> m_logger;

    int64_t m_startedTime;
    ERrcState m_state;
    RrcTimers m_timers;

    /* Cell and PLMN related */
    std::unordered_map<int, UeCellDesc> m_cellDesc{};
    int64_t m_lastTimePlmnSearchFailureLogged{};

    /* Procedure related */
    ERrcLastSetupRequest m_lastSetupReq{};

    /* Establishment procedure related */
    int m_establishmentCause{};
    ASN_RRC_InitialUE_Identity_t m_initialId{};
    OctetString m_initialNasPdu{};

    int m_radioCell{};
    uint64_t m_nextRadioEpoch{};
    std::unique_ptr<bearer::Srb> m_srb0;
    std::unique_ptr<bearer::Srb> m_srb1;
    bearer::AsKey m_initialAsKey;
    std::deque<OctetString> m_pendingNas;
    bearer::Wake m_radioWake;
    bearer::AsKeyHistory m_initialKeys;
    std::optional<pdcp::Tick> m_radioDeadline;
    bool m_radioFailed{};
    bool m_asActive{};
    bool m_asRejected{};

    struct DataTransaction
    {
        int tid;
        uint64_t token;
        pdcp::Tick deadline;
        std::map<int, std::unique_ptr<bearer::Drb>> additions;
        std::vector<bearer::Binding> releases;
        std::optional<bearer::Binding> modification{};
    };
    uint64_t m_dataToken{};
    bearer::UpKeys m_upKeys;
    std::set<int> m_spentDrb;
    std::map<int, std::unique_ptr<bearer::Drb>> m_drb;
    std::optional<DataTransaction> m_dataTransaction;

    friend class UeCmdHandler;

  public:
    explicit UeRrcTask(TaskBase *base);
    ~UeRrcTask() override;

    // Fixture-only: drives the same RRC-to-NAS event as a real serving-cell change.
    void simulateServingCellChange(int tac);

    [[nodiscard]] bool isAccessBarredByT302() const;
    [[nodiscard]] int t302RemainingSeconds() const;

  protected:
    void onStart() override;
    void onLoop() override;
    void onQuit() override;

  private:
    /* Handlers */
    void receivePaging(const ASN_RRC_Paging &msg);

    /* RRC Message Transmission and Receive */
    void handleDownlinkRrc(int cellId, rrc::RrcChannel channel, const OctetString &pdu);
    void sendRrcMessage(int cellId, ASN_RRC_UL_CCCH_Message *msg);
    void sendRrcMessage(int cellId, ASN_RRC_UL_CCCH1_Message *msg);
    void sendRrcMessage(ASN_RRC_UL_DCCH_Message *msg);
    void receiveRrcMessage(int cellId, ASN_RRC_BCCH_BCH_Message *msg);
    void receiveRrcMessage(int cellId, ASN_RRC_BCCH_DL_SCH_Message *msg);
    void receiveRrcMessage(int cellId, ASN_RRC_DL_CCCH_Message *msg);
    void receiveRrcMessage(ASN_RRC_DL_DCCH_Message *msg);
    void receiveRrcMessage(ASN_RRC_PCCH_Message *msg);

    /* Service Access Point */
    void handleRlsSapMessage(NmUeRlsToRrc &msg);
    void handleNasSapMessage(NmUeNasToRrc &msg);

    /* State Management */
    void triggerCycle();
    void performCycle();
    void switchState(ERrcState state);
    void onSwitchState(ERrcState oldState, ERrcState newState);

    /* Idle Mode Operations */
    void performCellSelection();
    bool lookForSuitableCell(ActiveCellInfo &cellInfo, CellSelectionReport &report);
    bool lookForAcceptableCell(ActiveCellInfo &cellInfo, CellSelectionReport &report);

    /* Cell Management */
    void handleCellSignalChange(int cellId, int dbm);
    void notifyCellDetected(int cellId, int dbm);
    void notifyCellLost(int cellId);
    bool hasSignalToCell(int cellId);
    bool isActiveCell(int cellId);
    void updateAvailablePlmns();

    /* System Information and Broadcast */
    void receiveMib(int cellId, const ASN_RRC_MIB &msg);
    void receiveSib1(int cellId, const ASN_RRC_SIB1 &msg);

    /* NAS Transport */
    void deliverUplinkNas(uint32_t pduId, OctetString &&nasPdu);
    void receiveDownlinkInformationTransfer(const ASN_RRC_DLInformationTransfer &msg);

    /* Connection Control */
    void startConnectionEstablishment(OctetString &&nasPdu);
    void handleEstablishmentFailure();
    void receiveRrcSetup(int cellId, const ASN_RRC_RRCSetup &msg);
    void receiveRrcReject(int cellId, const ASN_RRC_RRCReject &msg);
    void receiveRrcRelease(const ASN_RRC_RRCRelease &msg);
    void armT302(int waitSeconds);
    void onT302TimerExpired();
    void stopT302(const char *reason);

    void receiveBearer(int cellId, const OctetString &wire);
    void receiveDataConfig(const ASN_RRC_RRCReconfiguration &message);
    void dataConfigResult(const NmUeNasToRrc &message);
    void submitData(const NmUeNasToRrc &message);
    void receiveData(rls::BearerFrame &&frame, pdcp::Tick now);
    void drainData(bearer::Drb &drb);

    void receiveSrb1(const OctetString &sealed, pdcp::Tick now);
    void driveBearers();
    void resetBearers();
    void sendBearer(rls::BearerFrame &&frame);

    /* Failures */
    void declareRadioLinkFailure(rls::ERlfCause cause);
    void handleRadioLinkFailure(rls::ERlfCause cause);

    /* Access Control */
    void performUac(std::shared_ptr<LightSync<UacInput, UacOutput>> &uacCtl);
};

} // namespace nr::ue

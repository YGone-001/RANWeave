#include "task.hpp"

#include <lib/rrc/encode.hpp>
#include <nr/ue/nas/task.hpp>

namespace nr::ue
{

void UeRrcTask::simulateServingCellChange(int tac)
{
    auto previous = m_base->shCtx.currentCell.get();
    if (!previous.hasValue())
        return;

    // Fixture-only: model a TAI change on the current serving cell. Keep the existing, already-known cellId so that
    // UAC (which rejects any currentCell.cellId absent from m_cellDesc) evaluates the real cell immediately instead of
    // blocking access until performCellSelection re-selects. The mobility update is driven by the TAC change detected
    // in NasMm::performMmCycle, not by a synthetic cellId bump. Bumping the cellId here made access barring depend on
    // the cell-selection timer and turned the registration scenarios into a load-dependent race.
    ActiveCellInfo cell = previous;
    cell.tac = tac;
    m_base->shCtx.fixtureTacOverride.set(tac);
    m_base->shCtx.currentCell.set(cell);

    auto notification = std::make_unique<NmUeRrcToNas>(NmUeRrcToNas::ACTIVE_CELL_CHANGED);
    notification->previousTai = Tai{previous.plmn, previous.tac};
    m_base->nasTask->push(std::move(notification));
    m_logger->info("Fixture serving cell changed to tac[%d]", tac);
}

void UeRrcTask::handleCellSignalChange(int cellId, int dbm)
{
    bool considerLost = dbm < -120;

    if (!m_cellDesc.count(cellId))
    {
        if (!considerLost)
            notifyCellDetected(cellId, dbm);
    }
    else
    {
        if (considerLost)
            notifyCellLost(cellId);
        else
            m_cellDesc[cellId].dbm = dbm;
    }
}

void UeRrcTask::notifyCellDetected(int cellId, int dbm)
{
    m_cellDesc[cellId] = {};
    m_cellDesc[cellId].dbm = dbm;

    m_logger->debug("New signal detected for cell[%d], total [%d] cells in coverage", cellId,
                    static_cast<int>(m_cellDesc.size()));

    updateAvailablePlmns();
}

void UeRrcTask::notifyCellLost(int cellId)
{
    if (!m_cellDesc.count(cellId))
        return;

    bool isActiveCell = false;
    ActiveCellInfo lastActiveCell;
    m_base->shCtx.currentCell.mutate([&isActiveCell, &lastActiveCell, cellId](auto &value) {
        if (value.cellId == cellId)
        {
            lastActiveCell = value;
            value = {};
            isActiveCell = true;
        }
    });

    m_cellDesc.erase(cellId);

    m_logger->debug("Signal lost for cell[%d], total [%d] cells in coverage", cellId,
                    static_cast<int>(m_cellDesc.size()));

    if (isActiveCell)
    {
        if (m_state != ERrcState::RRC_IDLE)
            declareRadioLinkFailure(rls::ERlfCause::SIGNAL_LOST_TO_CONNECTED_CELL);
        else
        {
            auto w = std::make_unique<NmUeRrcToNas>(NmUeRrcToNas::ACTIVE_CELL_CHANGED);
            w->previousTai = Tai{lastActiveCell.plmn, lastActiveCell.tac};
            m_base->nasTask->push(std::move(w));
        }
    }

    updateAvailablePlmns();
}

bool UeRrcTask::hasSignalToCell(int cellId)
{
    return m_cellDesc.count(cellId);
}

bool UeRrcTask::isActiveCell(int cellId)
{
    return m_base->shCtx.currentCell.get<int>([](auto &value) { return value.cellId; }) == cellId;
}

void UeRrcTask::updateAvailablePlmns()
{
    m_base->shCtx.availablePlmns.mutate([this](std::unordered_set<Plmn> &value) {
        value.clear();
        for (auto &cellDesc : m_cellDesc)
            if (cellDesc.second.sib1.hasSib1)
                value.insert(cellDesc.second.sib1.plmn);
    });

    m_base->nasTask->push(std::make_unique<NmUeRrcToNas>(NmUeRrcToNas::NAS_NOTIFY));
}

} // namespace nr::ue

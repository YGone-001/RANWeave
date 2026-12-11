#pragma once

#include <nr/ue/nas/usim/usim.hpp>
#include <lib/crypt/milenage.hpp>
#include <lib/nas/nas.hpp>
#include <nr/ue/nas/mm/mm.hpp>
#include <nr/ue/nas/sm/sm.hpp>
#include <nr/ue/nts.hpp>
#include <nr/ue/types.hpp>
#include <utils/nts.hpp>

class UeNasHarness;

namespace nr::ue
{

class NasTask : public NtsTask
{
  private:
    TaskBase *base;
    std::unique_ptr<Logger> logger;

    NasTimers timers;
    NasMm *mm;
    NasSm *sm;
    Usim *usim;

    friend class UeCmdHandler;
    friend class ::UeNasHarness;

  public:
    explicit NasTask(TaskBase *base);
    ~NasTask() override;

  protected:
    void onStart() override;
    void onLoop() override;
    void onQuit() override;

  private:
    void performTick();
};

} // namespace nr::ue
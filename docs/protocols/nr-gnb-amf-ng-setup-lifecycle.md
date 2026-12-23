# NR gNB Single-AMF NG Setup Lifecycle

Status: isolated single-AMF NG Setup retirement and cancellable stop accepted
under `ACCEPTED_IN_ISOLATED_MULTIPROCESS`-level control-plane evidence; real
core remains `NOT_RUN` / `BLOCKED_AUTHORIZATION`. This record covers the gNB
side of the NG Setup attempt lifecycle in `src/nr/gnb/sctp/` and
`src/nr/gnb/ngap/`.

## Objective

For the single configured AMF endpoint, an attempt must start normally, settle
its NG Setup outcome (success, decoded failure, or silent deadline) exactly once,
retire the failed attempt's transport before at most one bounded retry, and be
stoppable while a connect or a Setup wait is in progress — never relying on the
full budget elapsing or on a hard kill.

## Three distinct identities

- **Configured owner** — the endpoint/`ctxId` (`NgapAmfContext::ctxId`). Stable
  selection key; not an attempt identity.
- **SCTP association id** — `NgapAmfContext::association.associationId`, decoded
  from the real association for observation only. It is never used as the
  lifecycle-ownership key.
- **Immutable attempt token** — `NgapAmfContext::generation`. Incremented once
  per `connectAmf()`. Every SCTP event, `SEND_MESSAGE`, `CONNECTION_CLOSE` and
  timer arm carries the generation of the attempt that produced it, so a late
  event from an old attempt is rejected by `NgapTask::onLoop`.

## States (existing `EAmfState` + metadata)

`CONNECTING` = `NOT_CONNECTED` while a connection is in flight; `WAITING_NG_SETUP`
= association up, awaiting the Setup outcome; `READY` = `CONNECTED` and
`ngapReady`; `RETIRING`/`BACKOFF` = `NOT_CONNECTED` with a reconnect timer
pending (`retryScheduled`). Only one attempt can advance state at a time; the
others are barred by generation + arm selection.

## Per-arm unique timers

`NgapTask::armAmfTimer()` allocates a fresh task-level `timerId` per arm and
registers it in `m_amfTimers` with its kind, endpoint and generation.
`NgapTask::onLoop`'s `TIMER_EXPIRED` branch only acts on a registered id whose
generation still matches the current attempt, then removes it (one notification
consumed once). `cancelAmfTimer()` erases an arm, so a superseded or same-stage
re-arm cannot fire against the current attempt. This replaces the previous
"compare the current `setupDeadlineGen` field" guard, which could not tell which
arm a notification came from.

- Setup deadline: 5000 ms, armed on entering `WAITING_NG_SETUP`; re-arming first
  cancels the previous arm (`sendNgSetupRequest`).
- Reconnect timer: 200 ms start, doubled, capped at 5000 ms, one pending per
  endpoint (`scheduleReconnect`).

## Settlement and retirement

- `receiveNgSetupResponse` only accepts a decoded response while the attempt is
  `WAITING_NG_SETUP`; it cancels the Setup and reconnect arms, flips to
  `CONNECTED`/`ngapReady`, and performs the first radio initialisation once. A
  duplicate or late response in any other state is a no-op.
- `receiveNgSetupFailure` and `onSetupTimeout` both funnel through
  `retireAmfAttempt(closeTransport=true)`: cancel the Setup arm, set
  `NOT_CONNECTED`/`ngapReady=false`, emit a generation-tagged `CONNECTION_CLOSE`
  (the failed attempt's transport is retired), then schedule exactly one bounded
  retry. A connection failure retires with `closeTransport=false` (no transport
  was installed).
- `handleAssociationShutdown` cancels the Setup arm, closes the transport,
  releases the AMF's UEs, and schedules the single reconnect.

The retry `CONNECTION_REQUEST` is queued after the retire `CONNECTION_CLOSE` in
the SCTP FIFO, so the SCTP task closes the old entry before a new connect is
installed. `installClient` additionally fails closed (frees the new client,
reports `CONNECTION_FAILED`) if an entry is already installed for the endpoint —
a newer attempt never overwrites a live owner.

## Cancellable connect (SctpTask)

`receiveSctpConnectionSetupRequest` starts a non-blocking connect and, when it is
pending, tracks it in `m_pendingConnects` and arms a short poll timer instead of
spinning inside `onLoop`. `onConnectPollTimer` advances the connect one
non-blocking step, installs a completed attempt, fails it once on error or budget
exhaustion, and re-arms while pending. A same-generation `CONNECTION_CLOSE`
cancels the pending attempt (frees its bound FD, installs nothing, reports no
failure); a stale close (different generation) leaves the current pending attempt
alone. `onQuit` frees all pending attempts before tearing down installed entries,
so a stop while `CONNECTING` is bounded and leak-free.

Budgets (monotonic `utils::CurrentTimeMillis`): connect 3000 ms, Setup 5000 ms.
A stop is a separate bounded lifecycle — not a wait for either budget. Known
limitation: `getaddrinfo()`/`bind()` in the connect start are synchronous; with
the configured IP-address peers (the supported configuration) they do not block,
but a hostname peer would sit outside the cancellable window and is not claimed
to be within a hard stop bound.

## Reproduction

- Component (real `NgapTask`/`SctpTask` + fake clock, production dispatch):
  `./cmake-build-release/nr-tests --no-version --test-case="nr/gnb/ngap:*,nr/gnb/sctp:*"`.
- Isolated single-AMF multiprocess (private netns, synthetic AMF fixture):
  `python3 tools/nr-ngsetup-lifecycle-acceptance.py cmake-build-release <out> --mode silent-recover --repeat 3`
  and the same with `--mode waiting-stop --repeat 3`.
- Real core / real phone: out of scope here.

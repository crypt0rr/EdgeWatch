package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/scanner"
	"github.com/crypt0rr/edgewatch/internal/store"
)

// scanCycleMaxUnitAttempts bounds retryable execution failures for a single
// resumable work unit. Claims are tracked separately from failures because a
// process restart can reclaim a unit without completing a failed execution.
// A transient failure is left pending for the next scheduled/manual trigger;
// the final failure stalls the cycle so an operator can inspect the error and
// choose whether to discard progress.
const scanCycleMaxUnitAttempts = 3

// scanCycleMaxFinalizationFailures permits one recovery retry after a
// completed cycle's result could not be finalized. A second persisted
// finalization failure discards its saved work so the next trigger plans a
// fresh scan instead of repeatedly merging the same result.
const scanCycleMaxFinalizationFailures = 2

// retryableResumableError distinguishes execution failures from errors that
// indicate an invalid or unusable scanner configuration. Process exits,
// malformed output, and network-level failures are retryable. Validation and
// deployment errors are surfaced immediately so they do not produce repeated
// scheduled no-op scans. The scanner deliberately returns sanitized, human
// readable errors, so classification must rely on the typed marker rather than
// parsing messages that may also describe transient runtime failures.
func retryableResumableError(err error) bool {
	if err == nil {
		return false
	}
	return !scanner.IsConfigurationError(err)
}

// runResumableAttempt executes one time-bounded portion of a broad scan. It
// returns handled=false when the scanner's plan fits in one invocation and the
// caller should use the ordinary Scanner path. Every other outcome is handled
// here, including persistence of an intermediate timeout/cancellation record.
// ts is the store of the job's tenant: the job's cycles and runtime state are
// read through it, and cycle changes are written through the system store.
func (a *App) runResumableAttempt(ctx, scanCtx context.Context, ts *store.TenantStore, job config.Job, jobID string, scan *model.Scan, run *activeRun, rs scanner.ResumableScanner, manual bool) (handled bool, snapshot model.Snapshot, runErr error) {
	if jobID == "" {
		return false, model.Snapshot{}, nil
	}
	system := a.Store.System()
	// Persistence must outlive scanCtx: a timed-out/canceled Nmap process still
	// needs to checkpoint its result and cycle state. SQLite's busy timeout
	// bounds each operation, while the caller's daemon context remains free to
	// stop future work.
	stateCtx := context.WithoutCancel(ctx)
	// Capture the active cycle before expiry housekeeping. If this trigger is
	// the first one to notice an expired resume window, retain that fact as a
	// terminal failed scan so the operator receives the promised failure
	// notification. The following trigger will see no active cycle and start a
	// fresh plan.
	previousCycle, previousCycleErr := ts.GetActiveScanCycle(stateCtx, jobID)
	if previousCycleErr != nil && !errors.Is(previousCycleErr, store.ErrNoScanCycle) {
		scan.Status = "failed"
		scan.Error = previousCycleErr.Error()
		return true, model.Snapshot{}, previousCycleErr
	}
	now := time.Now().UTC()
	baselineEpoch, epochErr := ts.RuntimeBaselineEpoch(stateCtx, jobID)
	if epochErr != nil {
		scan.Status = "failed"
		scan.Error = epochErr.Error()
		return true, model.Snapshot{}, epochErr
	}
	if _, expiryErr := system.ExpireScanCycles(stateCtx, now); expiryErr != nil {
		scan.Status = "failed"
		scan.Error = expiryErr.Error()
		return true, model.Snapshot{}, expiryErr
	}
	if previousCycleErr == nil {
		if expiredCycle, cycleErr := ts.GetScanCycle(stateCtx, previousCycle.ID); cycleErr == nil && expiredCycle.Status == "expired" {
			return expiredCycleAttempt(scan, expiredCycle)
		}
	}
	// The daemon also performs expiry housekeeping once per day. If it expired
	// the cycle before this trigger arrived, surface the expiry once now rather
	// than silently starting a new cycle; the following trigger can then begin
	// fresh after the terminal record is persisted.
	if latestCycle, latestErr := ts.GetLatestScanCycle(stateCtx, jobID); latestErr == nil && latestCycle.Status == "expired" {
		notified, notifyErr := ts.ScanCycleExpiryNotified(stateCtx, latestCycle.ID)
		if notifyErr != nil {
			scan.Status = "failed"
			scan.Error = notifyErr.Error()
			return true, model.Snapshot{}, notifyErr
		}
		if !notified {
			return expiredCycleAttempt(scan, latestCycle)
		}
	} else if latestErr != nil && !errors.Is(latestErr, store.ErrNoScanCycle) {
		scan.Status = "failed"
		scan.Error = latestErr.Error()
		return true, model.Snapshot{}, latestErr
	}

	cycle, err := ts.GetActiveScanCycle(stateCtx, jobID)
	if err != nil && !errors.Is(err, store.ErrNoScanCycle) {
		scan.Status = "failed"
		scan.Error = err.Error()
		return true, model.Snapshot{}, err
	}
	if errors.Is(err, store.ErrNoScanCycle) {
		// Completing the cycle and promoting its merged snapshot to scan history
		// are separate transactions. If the process stopped between them, recover
		// that already-complete cycle before planning a new one; otherwise a full
		// range could be scanned twice while its first result never reaches the
		// baseline engine.
		if latest, latestErr := ts.GetLatestScanCycle(stateCtx, jobID); latestErr == nil && latest.Status == "completed" {
			if latest.BaselineEpoch == baselineEpoch {
				hasScan, scanErr := ts.ScanCycleHasScan(stateCtx, latest.ID)
				if scanErr != nil {
					scan.Status = "failed"
					scan.Error = scanErr.Error()
					return true, model.Snapshot{}, scanErr
				}
				if !hasScan {
					if cycleResumeWindowElapsed(latest, time.Now().UTC()) {
						if discardErr := ts.DiscardScanCycle(stateCtx, latest.ID); discardErr != nil {
							scan.Status = "failed"
							scan.Error = discardErr.Error()
							return true, model.Snapshot{}, discardErr
						}
						if a.Logger != nil {
							a.Logger.Warn("expired completed scan cycle discarded; planning a fresh scan", "job", job.Name, "cycle_id", latest.ID, "expired_at", latest.ExpiresAt)
						}
					} else {
						discarded, discardErr := ts.DiscardCompletedScanCycleAfterFinalizationFailures(stateCtx, latest.ID, baselineEpoch, scanCycleMaxFinalizationFailures)
						if discardErr != nil {
							scan.Status = "failed"
							scan.Error = discardErr.Error()
							return true, model.Snapshot{}, discardErr
						}
						if !discarded {
							return a.recoverCompletedCycle(stateCtx, scan, run, latest)
						}
						if a.Logger != nil {
							a.Logger.Warn("completed scan cycle discarded after repeated result finalization failures; planning a fresh scan",
								"job", job.Name,
								"cycle_id", latest.ID,
								"finalization_failures", scanCycleMaxFinalizationFailures,
							)
						}
					}
				}
			} else {
				// A completed but unpromoted cycle from an older baseline is
				// historical debris, never a source for the current baseline.
				_ = ts.DiscardScanCycle(stateCtx, latest.ID)
			}
		} else if latestErr != nil && !errors.Is(latestErr, store.ErrNoScanCycle) {
			scan.Status = "failed"
			scan.Error = latestErr.Error()
			return true, model.Snapshot{}, latestErr
		}
		plan, planErr := rs.Plan(scanCtx, job)
		if planErr != nil {
			if errors.Is(scanCtx.Err(), context.Canceled) {
				scan.Status = "canceled"
				scan.Error = "scan canceled while creating the scan plan"
				if run.interruptedByShutdown(ctx, scanCtx) {
					scan.Error = ScanInterruptedMessage + " while creating the scan plan"
					scan.Interrupted = true
				}
			} else if errors.Is(scanCtx.Err(), context.DeadlineExceeded) || errors.Is(planErr, context.DeadlineExceeded) {
				scan.Status = "timed_out"
				scan.Error = "scan timed out while creating the scan plan"
			} else {
				scan.Status = "failed"
				scan.Error = planErr.Error()
			}
			return true, model.Snapshot{}, planErr
		}
		// The plan is the first point at which DNS names and CIDRs have been
		// expanded into concrete addresses. Enforce the probe budgets here,
		// before a one-unit plan can fall back to the legacy scanner path or a
		// multi-unit plan can be persisted for execution.
		discoveryProbes, nmapProbes := resolvedPlanProbeTotals(plan)
		budget, budgetErr := a.tenantProbeBudget(stateCtx, ts)
		if budgetErr == nil {
			budgetErr = checkResolvedProbeBudget(budget, job, discoveryProbes, nmapProbes)
		}
		if budgetErr != nil {
			scan.Status = "failed"
			scan.Error = budgetErr.Error()
			return true, model.Snapshot{}, budgetErr
		}
		// Ordinary one-unit plans are cheaper through the legacy Scanner path,
		// preserving compatibility with lightweight scanner implementations. A
		// single Naabu pipeline unit still represents a complete 1–65535 pass;
		// persist it so timeouts/cancellation get the same checkpoint and retry
		// semantics as multi-address plans.
		if len(plan.TargetFailures) == 0 && len(plan.Units) <= 1 && (len(plan.Units) == 0 || plan.Units[0].Engine != config.EngineNaabuNmap) {
			return false, model.Snapshot{}, nil
		}
		// A scanner may return only the resolved work units from Plan. Persist the
		// exact managed job alongside them so a resumed attempt has a complete
		// immutable configuration even for alternate scanner implementations.
		plan.Job = job
		now := time.Now().UTC()
		cycle, err = system.CreateScanCycle(stateCtx, store.ScanCycleRecord{
			JobID:         jobID,
			Job:           job.Name,
			JobRevision:   scan.JobRevision,
			ConfigHash:    job.SecurityHash(),
			ExecutionHash: job.ExecutionHash(),
			BaselineEpoch: baselineEpoch,
			Plan:          plan,
			StartedAt:     now,
			UpdatedAt:     now,
			ExpiresAt:     now.Add(job.ResumeWindowValue()),
		})
		if err != nil {
			scan.Status = "failed"
			scan.Error = err.Error()
			return true, model.Snapshot{}, err
		}
	}
	if cycleResumeWindowElapsed(cycle, now) {
		// ExpireScanCycles above skips a cycle whose job holds a live lease, and
		// this scan holds that lease. Record the expiry here, before the stalled
		// guard, so a stalled cycle stops blocking scheduled triggers when its
		// resume window ends rather than at the next daily housekeeping pass.
		expired, expireErr := system.ExpireScanCycle(stateCtx, cycle.ID, now)
		if expireErr != nil {
			scan.Status = "failed"
			scan.Error = expireErr.Error()
			return true, model.Snapshot{}, expireErr
		}
		if expired.Status == "expired" {
			return expiredCycleAttempt(scan, expired)
		}
	}
	if cycle.Status == "stalled" && !manual {
		// Scheduled triggers must not spin a known-stalled cycle forever. The
		// scheduler performs the same guard before acquiring a lease; this second
		// check protects against a race with a manual retry or another process.
		return true, model.Snapshot{}, ErrScanCycleStalled
	}
	if cycle.BaselineEpoch != baselineEpoch {
		if discardErr := ts.DiscardScanCycle(stateCtx, cycle.ID); discardErr != nil {
			scan.Resumable = true
			scan.CycleID = cycle.ID
			scan.CycleStatus = cycle.Status
			scan.Status = "failed"
			scan.Error = fmt.Sprintf("discard stale scan cycle: %v", discardErr)
			return true, model.Snapshot{}, fmt.Errorf("discard stale scan cycle: %w", discardErr)
		}
		scan.Resumable = true
		scan.CycleID = cycle.ID
		scan.CycleStatus = "discarded"
		scan.Status = "failed"
		scan.Error = "scan cycle belongs to an older baseline epoch; progress was discarded"
		return true, model.Snapshot{}, errors.New(scan.Error)
	}

	if cycle.ConfigHash != job.SecurityHash() && cycle.ConfigHash != job.LegacySecurityHash() {
		message := "scan cycle settings changed; discard the paused cycle before retrying"
		_, _ = system.MarkScanCycleStalled(stateCtx, cycle.ID, message)
		scan.Resumable = true
		scan.CycleID = cycle.ID
		scan.CycleStatus = "stalled"
		scan.Status = "failed"
		scan.Error = message
		return true, model.Snapshot{}, errors.New(message)
	}
	// A process can stop after committing the last discovery checkpoint but
	// before the dynamic enrichment transaction. Reconcile before every retry
	// (including the first attempt after restart) so that gap is repaired
	// atomically and completed discovery work is never replayed.
	if err := system.ReconcileScanCycleEnrichment(stateCtx, cycle.ID); err != nil && !errors.Is(err, store.ErrNoScanCycle) {
		scan.Status = "failed"
		scan.Error = err.Error()
		return true, model.Snapshot{}, err
	}
	cycle, err = ts.GetScanCycle(stateCtx, cycle.ID)
	if err != nil {
		scan.Status = "failed"
		scan.Error = err.Error()
		return true, model.Snapshot{}, err
	}
	if budgetErr := a.CheckScanCycleProbeBudget(stateCtx, ts, cycle, job); budgetErr != nil {
		scan.Status = "failed"
		scan.Error = budgetErr.Error()
		if stalled, stallErr := system.MarkScanCycleStalled(stateCtx, cycle.ID, budgetErr.Error()); stallErr == nil {
			setScanCycleMetadata(scan, stalled)
		}
		return true, model.Snapshot{}, budgetErr
	}

	startedCycle, err := system.StartScanCycleAttempt(stateCtx, cycle.ID)
	if err != nil {
		if errors.Is(err, store.ErrCycleNotResumable) {
			scan.Resumable = true
			scan.CycleID = cycle.ID
			scan.CycleStatus = "expired"
			scan.Status = "timed_out"
			scan.Error = "scan cycle expired; a future trigger will start a fresh scan"
			return true, model.Snapshot{}, err
		}
		scan.Status = "failed"
		scan.Error = err.Error()
		return true, model.Snapshot{}, err
	}
	cycle = startedCycle
	setScanCycleMetadata(scan, cycle)
	setScanCyclePlanProvenance(scan, run, cycle)
	setActiveCycle(run, cycle, "starting", 0)

	completedThisAttempt := 0
	for {
		unit, nextErr := system.NextScanCycleUnit(stateCtx, cycle.ID)
		if errors.Is(nextErr, store.ErrNoPendingUnit) {
			return a.finishResumableCycle(stateCtx, ts, scan, run, cycle)
		}
		if nextErr != nil {
			if errors.Is(nextErr, store.ErrCycleNotResumable) {
				applyCycleFailureState(stateCtx, ts, scan, cycle.ID, nextErr.Error())
				return true, model.Snapshot{}, nextErr
			}
			scan.Status = "failed"
			scan.Error = nextErr.Error()
			if stalled, stallErr := system.MarkScanCycleStalled(stateCtx, cycle.ID, nextErr.Error()); stallErr == nil {
				setScanCycleMetadata(scan, stalled)
			} else {
				scan.CycleStatus = "stalled"
			}
			return true, model.Snapshot{}, nextErr
		}
		claimed, claimErr := system.ClaimScanCycleUnit(stateCtx, cycle.ID, unit.Sequence)
		if claimErr != nil {
			if errors.Is(claimErr, store.ErrNoPendingUnit) {
				continue
			}
			scan.Status = "failed"
			scan.Error = claimErr.Error()
			if errors.Is(claimErr, store.ErrCycleNotResumable) {
				applyCycleFailureState(stateCtx, ts, scan, cycle.ID, claimErr.Error())
			} else if stalled, stallErr := system.MarkScanCycleStalled(stateCtx, cycle.ID, claimErr.Error()); stallErr == nil {
				setScanCycleMetadata(scan, stalled)
			} else {
				scan.CycleStatus = "stalled"
			}
			return true, model.Snapshot{}, claimErr
		}
		setActiveCycle(run, cycle, "scanning", claimed.Sequence+1)
		attemptJob := cycle.Plan.Job
		// The scope, pinned DNS expansion and scanner-profile arguments remain
		// those of the plan, so every unit of a cycle runs with one profile
		// revision and the scan records it (setScanCyclePlanProvenance). Only
		// timing follows the current job between paused attempts.
		attemptJob.Timing = job.Timing
		fragment, scanErr := rs.ScanWorkUnit(scanCtx, attemptJob, claimed.Unit, func(progress scanner.Progress) {
			progress.TotalUnits = cycle.TotalUnits
			progress.CurrentUnit = claimed.Sequence + 1
			a.updateActiveProgress(scan.ID, progress)
			setActiveCycleProgress(run, cycle, progress, claimed.Unit)
		})
		a.logQuarantinedIdentity(job.Name, jobID, scan.ID, scanErr)
		// A scanner implementation must honor the context, but treat a late
		// successful return after cancellation as interrupted work as well. This
		// prevents a result produced outside the attempt deadline from being
		// checkpointed into the cycle.
		if scanErr == nil && scanCtx.Err() != nil {
			scanErr = scanCtx.Err()
		}
		if scanErr == nil {
			if completeErr := system.CompleteScanCycleUnit(stateCtx, cycle.ID, claimed.Sequence, fragment); completeErr != nil {
				if errors.Is(completeErr, store.ErrCycleNotResumable) {
					applyCycleFailureState(stateCtx, ts, scan, cycle.ID, completeErr.Error())
				} else {
					scan.Status = "failed"
					scan.Error = completeErr.Error()
					if stalled, stallErr := system.MarkScanCycleStalled(stateCtx, cycle.ID, completeErr.Error()); stallErr == nil {
						setScanCycleMetadata(scan, stalled)
					} else {
						scan.CycleStatus = "stalled"
					}
				}
				return true, model.Snapshot{}, completeErr
			}
			if claimed.Unit.Phase == "discovery" {
				if expandErr := system.ReconcileScanCycleEnrichment(stateCtx, cycle.ID); expandErr != nil {
					scan.Status = "failed"
					scan.Error = expandErr.Error()
					if stalled, stallErr := system.MarkScanCycleStalled(stateCtx, cycle.ID, expandErr.Error()); stallErr == nil {
						setScanCycleMetadata(scan, stalled)
					}
					return true, model.Snapshot{}, expandErr
				}
			}
			completedThisAttempt++
			cycle, err = ts.GetScanCycle(stateCtx, cycle.ID)
			if err != nil {
				scan.Status = "failed"
				scan.Error = err.Error()
				return true, model.Snapshot{}, err
			}
			if budgetErr := a.CheckScanCycleProbeBudget(stateCtx, ts, cycle, job); budgetErr != nil {
				scan.Status = "failed"
				scan.Error = budgetErr.Error()
				if stalled, stallErr := system.MarkScanCycleStalled(stateCtx, cycle.ID, budgetErr.Error()); stallErr == nil {
					setScanCycleMetadata(scan, stalled)
				}
				return true, model.Snapshot{}, budgetErr
			}
			setScanCycleMetadata(scan, cycle)
			setActiveCycle(run, cycle, "checkpointed", claimed.Sequence)
			continue
		}

		timedOut := errors.Is(scanCtx.Err(), context.DeadlineExceeded) || errors.Is(scanErr, context.DeadlineExceeded)
		canceled := errors.Is(scanCtx.Err(), context.Canceled) || errors.Is(scanErr, context.Canceled)
		if timedOut || canceled {
			lastError := "scan canceled"
			if scanErr != nil {
				lastError = scanErr.Error()
			} else if timedOut {
				lastError = "scan timed out"
			}
			if first, second, split := scanner.SplitWorkUnit(claimed.Unit); timedOut && split {
				if splitErr := system.SplitScanCycleUnit(stateCtx, cycle.ID, claimed.Sequence, first, second, lastError); splitErr != nil {
					if errors.Is(splitErr, store.ErrCycleNotResumable) {
						applyCycleFailureState(stateCtx, ts, scan, cycle.ID, splitErr.Error())
					} else {
						scan.Status = "failed"
						scan.Error = splitErr.Error()
						if stalled, stallErr := system.MarkScanCycleStalled(stateCtx, cycle.ID, splitErr.Error()); stallErr == nil {
							setScanCycleMetadata(scan, stalled)
						} else {
							scan.CycleStatus = "stalled"
						}
					}
					return true, fragment, splitErr
				}
			} else if retryErr := system.RetryScanCycleUnit(stateCtx, cycle.ID, claimed.Sequence, lastError); retryErr != nil {
				if errors.Is(retryErr, store.ErrCycleNotResumable) {
					applyCycleFailureState(stateCtx, ts, scan, cycle.ID, retryErr.Error())
				} else {
					scan.Status = "failed"
					scan.Error = retryErr.Error()
					if stalled, stallErr := system.MarkScanCycleStalled(stateCtx, cycle.ID, retryErr.Error()); stallErr == nil {
						setScanCycleMetadata(scan, stalled)
					} else {
						scan.CycleStatus = "stalled"
					}
				}
				return true, fragment, retryErr
			}
			paused, pauseErr := system.PauseScanCycle(stateCtx, cycle.ID, timedOut && completedThisAttempt == 0, lastError)
			if pauseErr != nil {
				// A persistence failure must not be reported as resumable progress.
				scan.Status = "failed"
				scan.Error = pauseErr.Error()
				return true, fragment, pauseErr
			}
			cycle = paused
			if cycle.Status == "paused" && cycle.NoProgressAttempts >= 3 {
				stalled, stallErr := system.MarkScanCycleStalled(stateCtx, cycle.ID, "scan made no progress in three consecutive attempts")
				if stallErr != nil {
					scan.Status = "failed"
					scan.Error = stallErr.Error()
					return true, fragment, stallErr
				}
				cycle = stalled
				scan.Status = "failed"
				scan.Error = "scan stalled after three attempts without progress"
			} else if canceled {
				scan.Status = "canceled"
				scan.Error = "scan canceled; progress was saved"
				if run.interruptedByShutdown(ctx, scanCtx) {
					scan.Error = ScanInterruptedMessage + "; progress was saved"
					scan.Interrupted = true
				}
			} else {
				scan.Status = "timed_out"
				scan.Error = "scan timed out; progress was saved for the next trigger"
			}
			scan.Resumable = true
			setScanCycleMetadata(scan, cycle)
			return true, fragment, scanErr
		}

		// Non-timeout execution failures used to stall the cycle immediately.
		// That made a transient process/network failure suppress all future
		// scheduled triggers until an operator manually intervened. Keep
		// configuration and deployment failures actionable immediately, but leave
		// transient failures pending for a bounded number of future attempts.
		retryable := retryableResumableError(scanErr)
		if !retryable {
			stalled, stallErr := system.MarkScanCycleStalled(stateCtx, cycle.ID, scanErr.Error())
			if stallErr == nil {
				cycle = stalled
			} else {
				scan.Status = "failed"
				scan.Error = stallErr.Error()
				return true, fragment, stallErr
			}
			scan.Resumable = true
			scan.Status = "failed"
			scan.Error = scanErr.Error()
			setScanCycleMetadata(scan, cycle)
			return true, fragment, scanErr
		}

		nextFailure := claimed.Failures + 1
		if retryErr := system.RetryScanCycleUnitAfterFailure(stateCtx, cycle.ID, claimed.Sequence, scanErr.Error()); retryErr != nil {
			if errors.Is(retryErr, store.ErrCycleNotResumable) {
				applyCycleFailureState(stateCtx, ts, scan, cycle.ID, retryErr.Error())
			} else {
				scan.Status = "failed"
				scan.Error = retryErr.Error()
				if stalled, stallErr := system.MarkScanCycleStalled(stateCtx, cycle.ID, retryErr.Error()); stallErr == nil {
					setScanCycleMetadata(scan, stalled)
				} else {
					scan.CycleStatus = "stalled"
				}
			}
			return true, fragment, retryErr
		}
		if nextFailure >= scanCycleMaxUnitAttempts {
			stalled, stallErr := system.MarkScanCycleStalled(stateCtx, cycle.ID, scanErr.Error())
			if stallErr != nil {
				scan.Status = "failed"
				scan.Error = stallErr.Error()
				return true, fragment, stallErr
			}
			scan.Resumable = true
			scan.Status = "failed"
			scan.Error = fmt.Sprintf("scan failed after %d failures: %s", nextFailure, scanErr)
			setScanCycleMetadata(scan, stalled)
			return true, fragment, scanErr
		}
		retryMessage := fmt.Sprintf("retryable scanner failure (failure %d of %d): %s", nextFailure, scanCycleMaxUnitAttempts, scanErr)
		paused, pauseErr := system.PauseScanCycle(stateCtx, cycle.ID, false, retryMessage)
		if pauseErr != nil {
			// A persistence failure must not be reported as resumable progress.
			scan.Status = "failed"
			scan.Error = pauseErr.Error()
			return true, fragment, pauseErr
		}
		scan.Resumable = true
		scan.Status = "failed"
		scan.Error = fmt.Sprintf("scan failed (failure %d of %d); progress was saved for the next trigger: %s", nextFailure, scanCycleMaxUnitAttempts, scanErr)
		setScanCycleMetadata(scan, paused)
		return true, fragment, scanErr
	}
}

// recoverCompletedCycle promotes checkpoints left behind by a process crash
// after CompleteScanCycle committed but before FinalizeManagedScan persisted
// the immutable scan and baseline transition.
func (a *App) recoverCompletedCycle(ctx context.Context, scan *model.Scan, run *activeRun, cycle store.ScanCycleRecord) (bool, model.Snapshot, error) {
	plan, fragments, err := a.Store.System().LoadScanCycleFragments(ctx, cycle.ID)
	if err != nil {
		scan.Status = "failed"
		scan.Error = err.Error()
		return true, model.Snapshot{}, err
	}
	if err := missingScanCycleCheckpointError(cycle, len(fragments)); err != nil {
		scan.Status = "failed"
		scan.Error = err.Error()
		return true, model.Snapshot{}, err
	}
	snapshot := scanner.MergeWorkSnapshots(plan, fragments)
	// Preserve the scope and revision that produced the cycle. If the current
	// job has since changed security settings, FinalizeManagedScan will retain
	// this recovered result as superseded without mutating the new baseline.
	scan.ConfigHash = cycle.ConfigHash
	scan.JobRevision = cycle.JobRevision
	// A newly recorded attempt start and the cycle completion timestamp bound
	// scanner work independently of the recovery invocation. Older resumed
	// cycles may not have an exact final-attempt start, so use the original
	// cycle start when it fits before the preserved finish. If legacy timestamps
	// are inconsistent, collapse the recovered interval at its finish rather
	// than persisting a start after that finish.
	attemptStarted := cycle.AttemptStartedAt
	if attemptStarted.IsZero() || (!cycle.FinishedAt.IsZero() && attemptStarted.After(cycle.FinishedAt)) {
		attemptStarted = cycle.StartedAt
	}
	if !cycle.FinishedAt.IsZero() && (attemptStarted.IsZero() || attemptStarted.After(cycle.FinishedAt)) {
		attemptStarted = cycle.FinishedAt
	}
	if !attemptStarted.IsZero() {
		scan.StartedAt = attemptStarted
	}
	scan.FinishedAt = cycle.FinishedAt
	scan.Status = "success"
	scan.Resumable = true
	scan.Snapshot = snapshot
	setScanCycleMetadata(scan, cycle)
	setScanCyclePlanProvenance(scan, run, cycle)
	setActiveCycle(run, cycle, "complete", cycle.TotalUnits)
	return true, snapshot, nil
}

// cycleResumeWindowElapsed reports whether a cycle may no longer resume. A
// zero expiry comes only from legacy or synthetic records and never expires,
// matching StartScanCycleAttempt.
func cycleResumeWindowElapsed(cycle store.ScanCycleRecord, now time.Time) bool {
	return !cycle.ExpiresAt.IsZero() && !now.Before(cycle.ExpiresAt)
}

// setScanCyclePlanProvenance records the job revision and TCP scanner profile
// pinned in the cycle plan. Resumed units run with the plan's job, so after an
// execution-only edit (for example a new profile revision) the scan must name
// the revision whose arguments actually ran, not the job's current one. The
// new revision applies from the next cycle.
func setScanCyclePlanProvenance(scan *model.Scan, run *activeRun, cycle store.ScanCycleRecord) {
	planJob := cycle.Plan.Job
	if cycle.JobRevision <= 0 || (planJob.TCP == nil && planJob.UDP == nil) {
		return
	}
	profileID, profileRevision := "", int64(0)
	if planJob.TCP != nil {
		profileID, profileRevision = planJob.TCP.ProfileID, planJob.TCP.ProfileRevision
	}
	scan.JobRevision = cycle.JobRevision
	scan.ScannerProfileID, scan.ScannerProfileRevision = profileID, profileRevision
	if run == nil {
		return
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	run.scan.JobRevision = cycle.JobRevision
	run.scan.ScannerProfileID, run.scan.ScannerProfileRevision = profileID, profileRevision
}

func expiredCycleAttempt(scan *model.Scan, cycle store.ScanCycleRecord) (bool, model.Snapshot, error) {
	scan.Resumable = true
	scan.CycleID = cycle.ID
	scan.CycleAttempt = cycle.AttemptCount
	scan.CycleStatus = cycle.Status
	scan.CompletedProbes = cycle.CompletedProbes
	scan.TotalProbes = cycle.TotalProbes
	scan.CompletedUnits = cycle.CompletedUnits
	scan.TotalUnits = cycle.TotalUnits
	scan.NoProgressTries = cycle.NoProgressAttempts
	scan.Status = "timed_out"
	scan.Error = "scan cycle expired; a future trigger will start a fresh scan"
	return true, model.Snapshot{}, errors.New(scan.Error)
}

// finishResumableCycle merges the checkpoints of a cycle whose units are all
// done and completes the cycle. ts is the store of the job's tenant.
func (a *App) finishResumableCycle(ctx context.Context, ts *store.TenantStore, scan *model.Scan, run *activeRun, cycle store.ScanCycleRecord) (bool, model.Snapshot, error) {
	system := a.Store.System()
	plan, fragments, err := system.LoadScanCycleFragments(ctx, cycle.ID)
	if err != nil {
		scan.Status = "failed"
		scan.Error = err.Error()
		if stalled, stallErr := system.MarkScanCycleStalled(ctx, cycle.ID, err.Error()); stallErr == nil {
			setScanCycleMetadata(scan, stalled)
		} else {
			scan.CycleStatus = "stalled"
		}
		return true, model.Snapshot{}, err
	}
	if err := missingScanCycleCheckpointError(cycle, len(fragments)); err != nil {
		scan.Status = "failed"
		scan.Error = err.Error()
		if stalled, stallErr := system.MarkScanCycleStalled(ctx, cycle.ID, err.Error()); stallErr == nil {
			setScanCycleMetadata(scan, stalled)
		} else {
			scan.CycleStatus = "stalled"
		}
		return true, model.Snapshot{}, err
	}
	snapshot := scanner.MergeWorkSnapshots(plan, fragments)
	cycleID := cycle.ID
	cycle, err = system.CompleteScanCycle(ctx, cycleID)
	if err != nil {
		if errors.Is(err, store.ErrCycleNotResumable) {
			applyCycleFailureState(ctx, ts, scan, cycleID, err.Error())
		} else {
			scan.Status = "failed"
			scan.Error = err.Error()
		}
		return true, model.Snapshot{}, err
	}
	scan.Status = "success"
	scan.Resumable = true
	scan.Snapshot = snapshot
	setScanCycleMetadata(scan, cycle)
	setActiveCycle(run, cycle, "complete", cycle.TotalUnits)
	return true, snapshot, nil
}

func missingScanCycleCheckpointError(cycle store.ScanCycleRecord, fragmentCount int) error {
	if cycle.CompletedUnits == cycle.TotalUnits && fragmentCount == cycle.TotalUnits {
		return nil
	}
	return fmt.Errorf("completed scan cycle is missing one or more checkpoints: %d of %d units available", fragmentCount, cycle.TotalUnits)
}

func setScanCycleMetadata(scan *model.Scan, cycle store.ScanCycleRecord) {
	scan.Resumable = true
	scan.CycleID = cycle.ID
	scan.CycleAttempt = cycle.AttemptCount
	scan.CycleStatus = cycle.Status
	scan.CompletedProbes = cycle.CompletedProbes
	scan.TotalProbes = cycle.TotalProbes
	scan.CompletedUnits = cycle.CompletedUnits
	scan.TotalUnits = cycle.TotalUnits
	scan.NoProgressTries = cycle.NoProgressAttempts
}

// applyCycleFailureState refreshes scan metadata after a cycle operation was
// rejected because the durable cycle became terminal concurrently (most
// commonly expiry housekeeping racing a returning Nmap process). In that case
// preserve the terminal state instead of relabelling an expired cycle as
// stalled; the engine will emit the normal failure event and never compare its
// partial snapshot. cycles is the store of the tenant that owns the cycle.
func applyCycleFailureState(ctx context.Context, cycles *store.TenantStore, scan *model.Scan, cycleID, fallback string) {
	if cycle, err := cycles.GetScanCycle(ctx, cycleID); err == nil {
		setScanCycleMetadata(scan, cycle)
		if cycle.Status == "expired" {
			scan.Status = "timed_out"
			scan.Error = "scan cycle expired; a future trigger will start a fresh scan"
			return
		}
	}
	scan.Status = "failed"
	scan.Error = fallback
}

func setActiveCycle(run *activeRun, cycle store.ScanCycleRecord, phase string, unit int) {
	if run == nil {
		return
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	run.scan.CycleID = cycle.ID
	run.scan.CycleAttempt = cycle.AttemptCount
	run.scan.CycleStatus = cycle.Status
	if cycle.CompletedProbes > run.scan.CycleCompletedProbes {
		run.scan.CycleCompletedProbes = cycle.CompletedProbes
	}
	if cycle.TotalProbes > run.scan.CycleTotalProbes {
		run.scan.CycleTotalProbes = cycle.TotalProbes
	}
	if cycle.CompletedUnits > run.scan.CycleCompletedUnits {
		run.scan.CycleCompletedUnits = cycle.CompletedUnits
	}
	if cycle.TotalUnits > run.scan.CycleTotalUnits {
		run.scan.CycleTotalUnits = cycle.TotalUnits
	}
	run.scan.CycleNoProgressAttempts = cycle.NoProgressAttempts
	if cycle.CompletedProbes > run.scan.CompletedProbes {
		run.scan.CompletedProbes = cycle.CompletedProbes
	}
	if cycle.TotalProbes > run.scan.TotalProbes {
		run.scan.TotalProbes = cycle.TotalProbes
	}
	if percent := progressPercent(scanner.Progress{CompletedProbes: run.scan.CompletedProbes, TotalProbes: run.scan.TotalProbes}); percent > run.scan.ProgressPercent {
		run.scan.ProgressPercent = percent
	}
	if phase != "" {
		run.scan.Phase = phase
	}
	if unit > 0 {
		run.scan.CurrentUnit = int64(unit)
	}
}

func setActiveCycleProgress(run *activeRun, cycle store.ScanCycleRecord, progress scanner.Progress, unit scanner.WorkUnit) {
	if run == nil {
		return
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	run.scan.CycleID = cycle.ID
	run.scan.CycleAttempt = cycle.AttemptCount
	run.scan.CycleStatus = "running"
	cycleCompletedProbes := cycle.CompletedProbes + progress.CompletedProbes
	if cycleCompletedProbes < run.scan.CycleCompletedProbes {
		cycleCompletedProbes = run.scan.CycleCompletedProbes
	}
	cycleTotalProbes := cycle.TotalProbes
	if cycleTotalProbes < run.scan.CycleTotalProbes {
		cycleTotalProbes = run.scan.CycleTotalProbes
	}
	cycleCompletedUnits := cycle.CompletedUnits
	if cycleCompletedUnits < run.scan.CycleCompletedUnits {
		cycleCompletedUnits = run.scan.CycleCompletedUnits
	}
	cycleTotalUnits := cycle.TotalUnits
	if cycleTotalUnits < run.scan.CycleTotalUnits {
		cycleTotalUnits = run.scan.CycleTotalUnits
	}
	run.scan.CycleCompletedProbes = cycleCompletedProbes
	run.scan.CycleTotalProbes = cycleTotalProbes
	run.scan.CycleCompletedUnits = cycleCompletedUnits
	run.scan.CycleTotalUnits = cycleTotalUnits
	run.scan.CurrentUnitPorts = unit.Ports
	run.scan.CurrentUnitAddresses = len(unit.Addresses)
	run.scan.CompletedProbes = run.scan.CycleCompletedProbes
	run.scan.TotalProbes = run.scan.CycleTotalProbes
	if percent := progressPercent(scanner.Progress{CompletedProbes: run.scan.CompletedProbes, TotalProbes: run.scan.TotalProbes}); percent > run.scan.ProgressPercent {
		run.scan.ProgressPercent = percent
	}
}

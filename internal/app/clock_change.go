package app

import (
	"time"

	"github.com/robfig/cron/v3"
)

const (
	// scheduleCheckInterval is how often the daemon reads its schedules again
	// and compares the system clock with the running time.
	scheduleCheckInterval = 30 * time.Second
	// clockChangeLimit is how far the system clock may move apart from the
	// running time before the daemon sets the scheduler's timer again.
	clockChangeLimit = 5 * time.Second
)

// processStart is a reading of the running-time clock, which no change of the
// system clock moves.
var processStart = time.Now()

// clockReading is the system clock and the running time at one moment. A
// timer of the Go runtime counts running time. The system clock moves away
// from it when someone sets the clock, when the network time corrects it, and
// when the machine was suspended.
type clockReading struct {
	system  time.Time
	running time.Duration
}

func (a *App) readClocks() clockReading {
	reading := clockReading{system: a.nowUTC().Round(0)}
	if a.runningTime != nil {
		reading.running = a.runningTime()
	} else {
		reading.running = time.Since(processStart)
	}
	return reading
}

// changeSince returns how far the system clock jumped since the earlier
// reading: forward when it is positive, back when it is negative.
func (r clockReading) changeSince(earlier clockReading) time.Duration {
	return r.system.Sub(earlier.system) - (r.running - earlier.running)
}

// followClock makes the scheduler c follow a jump of the system clock since
// the reading last, and returns the reading for the next call. c waits for its
// next run with one timer that counts running time, so without this a run
// that became due with the jump starts late. When the clock did not jump,
// followClock leaves c alone and keeps last, so that small jumps add up.
func (a *App) followClock(c *cron.Cron, last clockReading) clockReading {
	now := a.readClocks()
	change := now.changeSince(last)
	if change.Abs() < clockChangeLimit {
		return last
	}
	a.Logger.Info("the system clock changed; the job schedules follow it", "change", change.Round(time.Second).String())
	if change < 0 {
		a.replanDistantRuns(c, now.system)
	}
	// c reads the clock and sets its timer again when an entry is removed. No
	// entry has ID 0, so this changes no entry. A run that is due starts at
	// once, and c plans its next run from the new time, so it starts once.
	c.Remove(0)
	return now
}

// replanDistantRuns plans the next run of a job from now when the clock moved
// back so far that the job would otherwise not run for some time. The job can
// then run again at a time that already came.
func (a *App) replanDistantRuns(c *cron.Cron, now time.Time) {
	a.scheduleMu.Lock()
	defer a.scheduleMu.Unlock()
	planned := make(map[cron.EntryID]cron.Entry)
	for _, entry := range c.Entries() {
		planned[entry.ID] = entry
	}
	for id, entryID := range a.entries {
		if entry, ok := planned[entryID]; ok && plannedTooFar(entry.Schedule, entry.Next, now) {
			a.entries[id] = c.Schedule(entry.Schedule, entry.Job)
			c.Remove(entryID)
		}
	}
}

// plannedTooFar reports whether a run planned for next is later than the
// second time at which schedule fires after now. Only a clock that moved back
// by more than one interval of the schedule causes that. A smaller step back
// keeps the planned time, because the time that the schedule would fire first
// can be one at which the run already started.
func plannedTooFar(schedule cron.Schedule, next, now time.Time) bool {
	first := schedule.Next(now)
	if first.IsZero() {
		return false
	}
	second := schedule.Next(first)
	return !second.IsZero() && next.After(second)
}

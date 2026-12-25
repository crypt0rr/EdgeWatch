package notify

import (
	"maps"

	"github.com/crypt0rr/edgewatch/internal/store"
)

// maxRememberedTurns bounds what deliveryTurns remembers of owners and of
// destinations. The oldest half is forgotten when there are more.
const maxRememberedTurns = 4096

// deliveryTurns chooses the next delivery, so that alerts of every owner, and
// of every destination of an owner, take turns. An owner is a business unit,
// or the platform. It remembers who had a turn last across delivery passes,
// and starts anew with the daemon. The delivery pass that runs uses it alone.
type deliveryTurns struct {
	turn         int64
	owners       turnQueue
	destinations turnQueue
}

// turnQueue holds the sends in progress and the last turn of each owner or
// destination.
type turnQueue struct {
	sending map[string]int
	last    map[string]int64
}

// next returns the index of the delivery in due whose turn it is, or -1 when
// skip skips all of them. An owner with fewer sends in progress goes first,
// then the one whose last turn is longest ago. The same rule chooses between
// the destinations of an owner. Deliveries to one destination keep their
// order, which is that of due.
func (t *deliveryTurns) next(due []store.DueDelivery, skip func(store.DueDelivery) bool) int {
	best := -1
	for index, delivery := range due {
		if !skip(delivery) && (best < 0 || t.before(delivery, due[best])) {
			best = index
		}
	}
	return best
}

func (t *deliveryTurns) before(a, b store.DueDelivery) bool {
	if order := t.owners.compare(a.TenantID, b.TenantID); order != 0 {
		return order < 0
	}
	return t.destinations.compare(a.Destination, b.Destination) < 0
}

func (q *turnQueue) compare(a, b string) int {
	if a == b {
		return 0
	}
	if sending := q.sending[a] - q.sending[b]; sending != 0 {
		return sending
	}
	// Two that never had a turn are equal, and the older delivery goes first.
	switch last := q.last[a] - q.last[b]; {
	case last < 0:
		return -1
	case last > 0:
		return 1
	}
	return 0
}

// start gives delivery its turn, and finish ends it.
func (t *deliveryTurns) start(delivery store.DueDelivery) {
	t.turn++
	t.owners.start(delivery.TenantID, t.turn)
	t.destinations.start(delivery.Destination, t.turn)
}

func (t *deliveryTurns) finish(delivery store.DueDelivery) {
	t.owners.finish(delivery.TenantID)
	t.destinations.finish(delivery.Destination)
}

func (q *turnQueue) start(key string, turn int64) {
	if q.last == nil {
		q.sending, q.last = map[string]int{}, map[string]int64{}
	}
	q.sending[key]++
	q.last[key] = turn
	if len(q.last) > maxRememberedTurns {
		maps.DeleteFunc(q.last, func(_ string, last int64) bool { return last <= turn-maxRememberedTurns/2 })
	}
}

func (q *turnQueue) finish(key string) {
	if q.sending[key]--; q.sending[key] <= 0 {
		delete(q.sending, key)
	}
}

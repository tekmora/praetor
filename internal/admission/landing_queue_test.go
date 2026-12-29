// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Positive and Boundary: landing tickets rank first whatever their session holds, and fairly among each other; tickets of
// earlier releases, which have no such segment, rank as builds.
func TestRankWaitTickets_LandingFirst(t *testing.T) {
	const head = "0000000000000000000"
	key := hashSessionKey("busy")
	build, busyBuild := head+"1-7-0a1b2c3d-b3-u.wait", head+"2-7-0a1b2c3d-b3-s"+key+".wait"
	old, older := head+"3-7-0a1b2c3d-s"+key+".wait", head+"4-7-0a1b2c3d.wait"
	push, busyPush, parked := head+"6-7-0a1b2c3d-land-b3-u.wait", head+"5-7-0a1b2c3d-land-b3-s"+key+".wait", head+"8-7-0a1b2c3d-land-b3-u.hold"
	got := rankWaitTickets([]string{build, busyBuild, old, older, busyPush, push, parked}, map[string]bool{key: true}, time.Unix(0, 9).Add(2*landingLead))
	if want := []string{push, parked, busyPush, build, older, busyBuild, old}; !slices.Equal(got, want) {
		t.Fatalf("order\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for name, limit := range map[string]int{push: 3, busyPush: 3, build: 3, older: 0} {
		if ticketLimit(name) != limit {
			t.Errorf("%s: limit %d, want %d", name, ticketLimit(name), limit)
		}
	}
	if ticketSession(busyPush) != key || ticketSession(push) != "" {
		t.Error("a landing ticket lost its session")
	}
}

// Positive: a push that asks last gets the next free slot before the builds that wait, through the whole wait, and its
// ticket says what it is.
func TestWaitLocal_PushPassesWaitingBuilds(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	queueClock(t, time.Unix(0, 10))
	builds := queueWaiters(t, ctx, 1, 2)
	pushing, _ := waiter(nil, nil, 5*time.Second, nil)
	pushing.Log = t.Output()
	pushing.Policy.Landing = true
	pushing.Read = pollingWaiter(time.Millisecond).Read
	if granted := pushTicket(t, ctx, builds); !granted {
		t.Fatal("the push did not get the free slot")
	}
	_, release, err := pushing.WaitLocal(ctx, "push", 2)
	if err != nil || release == nil {
		t.Fatalf("a push behind two builds was held: %v", err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if granted, _ := pollInTurn(t, ctx, 1, builds[1]); granted {
		t.Fatal("the second build passed the first")
	}
}

// pushTicket joins one landing ticket behind the builds and reports whether it, and not the first build, takes a slot. It
// gives the slot back.
func pushTicket(t *testing.T, ctx context.Context, builds []*localTicket) bool {
	t.Helper()
	push, err := joinLocalQueue(ctx, time.Unix(0, 9), queueTestLimit, true)
	if err != nil {
		t.Fatal(err)
	}
	if !ticketLands(push.name()) || ticketLands(builds[0].name()) {
		t.Fatalf("tickets %s and %s", push.name(), builds[0].name())
	}
	if granted, ahead := pollInTurn(t, ctx, 1, builds[0]); granted || ahead != 1 {
		t.Fatalf("the first build: granted %v with %d ahead", granted, ahead)
	}
	_, ahead, release, err := admitLocalInTurn(ctx, 1, push)
	if err != nil || ahead != 0 {
		t.Fatalf("the push: %d ahead, %v", ahead, err)
	}
	if err := push.leave(); err != nil {
		t.Fatal(err)
	}
	if release == nil {
		return false
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	return true
}

// queueClock sets the clock that ages tickets.
func queueClock(t *testing.T, at time.Time) {
	t.Helper()
	before := localQueueNow
	localQueueNow = func() time.Time { return at }
	t.Cleanup(func() { localQueueNow = before })
}

// Boundary: a build ranks behind every push until it has waited landingLead, and from then on by request time among them. A
// ticket of a release without aging, one without a readable time and one from the future do not age.
func TestRankWaitTickets_AgedBuildRanksWithPushes(t *testing.T) {
	const now = int64(10 * time.Hour)
	ticket := func(age time.Duration, rest string) string {
		return fmt.Sprintf("%020d-7-0a1b2c3d-%s.wait", now-int64(age), rest)
	}
	key := hashSessionKey("busy")
	oldPush, newPush := ticket(landingLead+time.Minute, "land-b3-u"), ticket(time.Minute, "land-b3-u")
	aged, young := ticket(landingLead, "age-b3-u"), ticket(landingLead-1, "age-b3-u")
	busy, former := ticket(3*landingLead, "age-b3-s"+key), ticket(4*landingLead, "b3-u")
	future, unread := ticket(-time.Hour, "age-b3-u"), "soon-7-0a1b2c3d-age-b3-u.wait"
	got := rankWaitTickets([]string{busy, former, oldPush, aged, young, newPush, future, unread}, map[string]bool{key: true}, time.Unix(0, now))
	if want := []string{oldPush, aged, newPush, busy, former, young, future, unread}; !slices.Equal(got, want) {
		t.Fatalf("order\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Positive and Negative: the next free slot goes to a build that waited landingLead before a push that asked later, and to the
// push while the build is younger.
func TestLocalQueue_AgedBuildPassesNewerPush(t *testing.T) {
	for _, tc := range []struct {
		name string
		age  time.Duration
		aged bool
	}{{"aged", landingLead, true}, {"young", landingLead - time.Second, false}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _, _ := localRootsFixture(t, true)
			queueClock(t, time.Unix(0, 1).Add(tc.age))
			build := queueWaiters(t, ctx, 1)[0]
			push, err := joinLocalQueue(ctx, time.Unix(0, 9), queueTestLimit, true)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := push.leave(); err != nil {
					t.Error(err)
				}
			})
			first, second := build, push
			if !tc.aged {
				first, second = push, build
			}
			requireTurn(t, ctx, second, false)
			requireTurn(t, ctx, first, true)
		})
	}
}

// requireTurn polls for one ticket of two that wait for one slot: the first is granted, the second has one ahead.
func requireTurn(t *testing.T, ctx context.Context, ticket *localTicket, first bool) {
	t.Helper()
	want := 1
	if first {
		want = 0
	}
	if granted, ahead := pollInTurn(t, ctx, 1, ticket); granted != first || ahead != want {
		t.Fatalf("granted %v with %d ahead, want %v with %d", granted, ahead, first, want)
	}
}

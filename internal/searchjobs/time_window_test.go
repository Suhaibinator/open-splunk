package searchjobs

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/Suhaibinator/open-splunk/internal/clickhouse"
	"github.com/Suhaibinator/open-splunk/internal/searchtime"
)

func TestInlineTimeWindowAdmissionRetainsPickerAndDispatchAnchor(t *testing.T) {
	const clickHouseTime = "2006-01-02 15:04:05.000000000"
	dispatch := time.Date(2026, time.July, 20, 12, 0, 0, 0, time.UTC)
	admission := dispatch.Add(5 * time.Minute)
	picker, err := searchtime.Resolve("-24h", "now", nil, dispatch)
	if err != nil {
		t.Fatal(err)
	}
	wantEarliest, wantLatest := dispatch.Add(-2*time.Hour), dispatch.Add(-time.Hour)

	for _, name := range []string{"legacy", "knowledge"} {
		t.Run(name, func(t *testing.T) {
			executed := make(chan clickhouse.CompiledQuery, 1)
			config := Config{
				Executor: executorFunc(func(_ context.Context, query clickhouse.CompiledQuery, sink ResultSink) error {
					executed <- query
					return sink.SetSchema(messageSchema())
				}),
				CleanupInterval: -1,
				Now:             func() time.Time { return admission },
			}
			request := validRequest()
			request.SPL = `index=main earliest=-2h latest=-1h | addinfo | table message`
			request.TimeRange = picker
			if name == "knowledge" {
				config.KnowledgeResolver, request.AppID = newEmptyKnowledgeResolver(t)
			}
			manager := newTestManager(t, config)

			created, err := manager.Create(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			if !created.Earliest.Equal(wantEarliest) || !created.Latest.Equal(wantLatest) ||
				created.TimeRange != picker.Intent() {
				t.Fatalf("queued source intent or effective interval changed: %+v", created)
			}
			waitForState(t, manager, created.ID, StateCompleted)
			query := <-executed
			for _, expected := range []time.Time{wantEarliest, wantLatest} {
				if !slices.Contains(query.Args, any(expected.Format(clickHouseTime))) {
					t.Fatalf("scan argument for %v is missing from %v", expected, query.Args)
				}
			}

			for _, expected := range []time.Time{wantEarliest, wantLatest, admission} {
				if !slices.Contains(query.Args, any(float64(expected.Unix()))) {
					t.Fatalf("addinfo argument for %v is missing from %v", expected, query.Args)
				}
			}

			snapshot, err := manager.CompletedExecutionSnapshotFor(
				context.Background(), AccessScope{TenantID: request.TenantID, OwnerID: request.OwnerID}, created.ID,
			)
			if err != nil {
				t.Fatal(err)
			}
			if !snapshot.Earliest.Equal(wantEarliest) || !snapshot.Latest.Equal(wantLatest) ||
				!snapshot.PickerEarliest.Equal(picker.Earliest()) || !snapshot.PickerLatest.Equal(picker.Latest()) ||
				!snapshot.TimeWindowAnchor.Equal(dispatch) || !snapshot.SearchStart.Equal(admission) ||
				!snapshot.IndexTimeCutoff.Equal(admission) {
				t.Fatalf("retained source scope changed: %+v", snapshot)
			}
		})
	}
}

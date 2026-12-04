package plan

import (
	"testing"
	"time"
)

func TestInlineSearchTimeWindowsPreservePickerForJoin(t *testing.T) {
	t.Parallel()
	scope := testScope([]string{"main"}, nil)
	scope.TimeWindowAnchor = scope.Latest
	scope.AllowUnboundSearchJobID = true
	query := mustParse(t, `earliest=-2h latest=-30m | addinfo | join host [search index=main | fields host source]`)
	logical, err := Build(query, scope)
	if err != nil {
		t.Fatal(err)
	}
	scan := logical.Operators[0].(*Scan)
	wantStart, wantEnd := scope.Latest.Add(-2*time.Hour), scope.Latest.Add(-30*time.Minute)
	if !scan.Earliest.Equal(wantStart) || !scan.Latest.Equal(wantEnd) {
		t.Fatalf("scan range = [%s, %s), want [%s, %s)", scan.Earliest, scan.Latest, wantStart, wantEnd)
	}
	info := logical.Operators[1].(*Extend)
	for i, want := range []time.Time{wantStart, wantEnd, scope.SearchStart} {
		got := info.Assignments[i].Expression.(*ScalarLiteralExpression).Value
		if got != unixSecondsValue(want) {
			t.Fatalf("addinfo %s = %+v, want %s", info.Assignments[i].Output.Name, got, want)
		}
	}
	join := logical.Operators[len(logical.Operators)-1].(*Join)
	if !join.Earliest.Equal(scope.Earliest) || !join.Latest.Equal(scope.Latest) {
		t.Fatalf("join range = [%s, %s), want picker [%s, %s)", join.Earliest, join.Latest, scope.Earliest, scope.Latest)
	}
	if _, err := Analyze(logical); err != nil {
		t.Fatal(err)
	}
}

func TestInlineSearchTimeWindowsStatsWildcardReplay(t *testing.T) {
	t.Parallel()
	scope := testScope([]string{"main"}, nil)
	scope.TimeWindowAnchor = scope.Latest
	query := mustParse(t, `(earliest=-4h latest=-3h) OR index=main | stats sum(value*)`)
	preparation, err := PrepareStatsWildcard(query, scope)
	if err != nil {
		t.Fatal(err)
	}
	prefix := preparation.Prefix()
	if prefix == nil || preparation.Request().IsZero() {
		t.Fatal("wildcard replay lost the picker or dispatch anchor")
	}
	scan := prefix.Operators[0].(*Scan)
	if !scan.Earliest.Equal(scope.Latest.Add(-4*time.Hour)) || !scan.Latest.Equal(scope.Latest) {
		t.Fatalf("wildcard prefix range = [%s, %s)", scan.Earliest, scan.Latest)
	}
}

func TestInlineSearchTimeWindowDoesNotExpandIndexScope(t *testing.T) {
	t.Parallel()
	scope := testScope([]string{"main", "other"}, []string{"main"})
	for _, source := range []string{
		`(earliest=-4h latest=-3h index=other) OR index=main`,
		`index=main | join host [search earliest=-4h latest=-3h index=other | fields host source]`,
	} {
		_, err := Build(mustParse(t, source), scope)
		assertDiagnosticCode(t, err, "SPL_INDEX_FORBIDDEN")
	}
}

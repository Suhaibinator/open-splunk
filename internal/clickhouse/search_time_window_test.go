package clickhouse

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCompileInlineTimeWindowsBindAndIsolateJoin(t *testing.T) {
	t.Parallel()
	scope := testChartScope()
	scope.TimeWindowAnchor = scope.Latest
	compiled := compileSPLWithScope(t, `earliest=-36h latest=-30h | join host [search earliest=-48h latest=-42h | fields host source]`, scope)
	eventTime := `"event_time" >= parseDateTime64BestEffort(?, 9, 'UTC') AND "event_time" < parseDateTime64BestEffort(?, 9, 'UTC')`
	branchTime := `"__os_sort_time" >= parseDateTime64BestEffort(?, 9, 'UTC') AND "__os_sort_time" < parseDateTime64BestEffort(?, 9, 'UTC')`
	if strings.Count(compiled.SQL, branchTime) != 2 ||
		!strings.Contains(compiled.SQL, "(("+eventTime+") OR ("+eventTime+"))") {
		t.Fatalf("expected shared physical bounds and two isolated join branches in %s", compiled.SQL)
	}
	got := timeWindowBindings(compiled.Args)
	mainStart, mainEnd := "2026-07-20 12:00:00.000000000", "2026-07-20 18:00:00.000000000"
	joinStart, joinEnd := "2026-07-20 00:00:00.000000000", "2026-07-20 06:00:00.000000000"
	want := []string{mainStart, mainEnd, joinStart, joinEnd, mainStart, mainEnd, joinStart, joinEnd}
	if !slices.Equal(got, want) {
		t.Fatalf("time parameters = %v, want %v", got, want)
	}
	if !compiled.HasValidExecutionSeal() {
		t.Fatal("compiled time parameters were not sealed")
	}
}

func TestCompileInlineAlternativeWindowsUseEffectiveTimechartRange(t *testing.T) {
	t.Parallel()
	scope := testChartScope()
	scope.TimeWindowAnchor = scope.Latest
	compiled := compileSPLWithScope(t, `(earliest=-36h latest=-30h host=a) OR host=b | timechart span=1h count`, scope)
	start := scope.Latest.Add(-36 * time.Hour)
	if compiled.Timechart == nil || !compiled.Timechart.SearchEarliest.Equal(start) || !compiled.Timechart.SearchLatest.Equal(scope.Latest) {
		t.Fatalf("timechart metadata = %+v, want [%s, %s)", compiled.Timechart, start, scope.Latest)
	}
	got := timeWindowBindings(compiled.Args)
	want := []string{
		"2026-07-20 12:00:00.000000000", "2026-07-22 00:00:00.000000000",
		"2026-07-20 12:00:00.000000000", "2026-07-20 18:00:00.000000000",
		"2026-07-21 00:00:00.000000000", "2026-07-22 00:00:00.000000000",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("time parameters = %v, want %v", got, want)
	}
}

func timeWindowBindings(args []any) []string {
	var bounds []string
	for _, arg := range args {
		if value, ok := arg.(string); ok && len(value) == len("2026-07-21 00:00:00.000000000") &&
			strings.HasSuffix(value, ".000000000") {
			bounds = append(bounds, value)
		}
	}
	return bounds
}

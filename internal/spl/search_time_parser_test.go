package spl

import (
	"errors"
	"testing"
)

func TestParseInlineSearchTimeModifiers(t *testing.T) {
	t.Parallel()
	for _, source := range []string{
		`index=main AND Earliest="-2h@h" latest<now host=app | stats earliest(host)`,
		`search index=main AND (Earliest="-2h@h" latest<now) host=app | stats earliest(host)`,
		`| search index=main AND Earliest="-2h@h" latest<now host=app | stats earliest(host)`,
	} {
		t.Run(source, func(t *testing.T) {
			query, err := Parse(source)
			if err != nil {
				t.Fatal(err)
			}
			time := query.TimeModifiers
			if time.Earliest != "-2h@h" || time.Latest != "now" ||
				source[time.EarliestRange.Start.Offset:time.EarliestRange.End.Offset] != `Earliest="-2h@h"` ||
				source[time.LatestRange.Start.Offset:time.LatestRange.End.Offset] != `latest<now` {
				t.Fatalf("time modifiers = %#v", time)
			}
			filter, ok := query.Search.(*BinaryExpr)
			if !ok || filter.Op != BoolOpAnd ||
				filter.Left.(*ComparisonExpr).Field != "index" || filter.Right.(*ComparisonExpr).Field != "host" {
				t.Fatalf("filter = %#v", query.Search)
			}
			if len(query.Commands) != 1 || query.Commands[0].Name() != "stats" {
				t.Fatalf("commands = %#v", query.Commands)
			}
		})
	}
}

func TestParseInlineSearchTimeModifiersBySource(t *testing.T) {
	t.Parallel()
	query, err := Parse(`earliest=-3d | join host [ search earliest>=-7d+5h latest=+1h | fields host role ]`)
	if err != nil {
		t.Fatal(err)
	}
	join := query.Commands[0].(*JoinCommand)
	if query.Search != nil || join.Search != nil ||
		query.TimeModifiers.Earliest != "-3d" || query.TimeModifiers.Latest != "" ||
		join.TimeModifiers.Earliest != "-7d+5h" || join.TimeModifiers.Latest != "+1h" {
		t.Fatalf("query and join = %#v, %#v", query, join)
	}
	query, err = Parse(`earliest=0 | join host [ earliest=09/23/2022:17:00:00 latest=now() | fields host ]`)
	if err != nil {
		t.Fatal(err)
	}
	join = query.Commands[0].(*JoinCommand)
	if join.TimeModifiers.Earliest != "09/23/2022:17:00:00" || join.TimeModifiers.Latest != "now()" {
		t.Fatalf("join modifiers = %#v", join.TimeModifiers)
	}
}

func TestParseLeadingSearchTermWithoutTimeModifiers(t *testing.T) {
	t.Parallel()
	query, err := Parse("search timeout")
	if err != nil {
		t.Fatal(err)
	}
	expression, ok := query.Search.(*BinaryExpr)
	if !ok || expression.Op != BoolOpAnd {
		t.Fatalf("filter = %#v", query.Search)
	}
	left, leftOK := expression.Left.(*TermExpr)
	right, rightOK := expression.Right.(*TermExpr)
	if !leftOK || !rightOK || left.Value != "search" || right.Value != "timeout" {
		t.Fatalf("filter operands = %#v and %#v", expression.Left, expression.Right)
	}

	query, err = Parse("search earliest=-1h")
	if err != nil {
		t.Fatal(err)
	}
	if query.Search != nil || query.TimeModifiers.Earliest != "-1h" {
		t.Fatalf("explicit search = %#v", query)
	}
}

func TestParseInlineSearchTimeModifiersInDisjunction(t *testing.T) {
	t.Parallel()
	query, err := Parse(`index=main earliest=-1d ((earliest=-5h latest=-4h host=first) OR (latest=now() earliest=-2h))`)
	if err != nil {
		t.Fatal(err)
	}
	if query.TimeModifiers.Earliest != "-1d" || query.TimeModifiers.Latest != "" {
		t.Fatalf("outer bounds = %#v", query.TimeModifiers)
	}
	or := query.Search.(*BinaryExpr).Right.(*BinaryExpr)
	if or.Op != BoolOpOr {
		t.Fatalf("operator = %v", or.Op)
	}
	first := or.Left.(*BinaryExpr)
	if first.Op != BoolOpAnd || first.Right.(*ComparisonExpr).Value.Text != "first" {
		t.Fatalf("first branch = %#v", first)
	}
	for _, window := range []struct {
		expression Expr
		earliest   string
		latest     string
	}{
		{first.Left, "-5h", "-4h"},
		{or.Right, "-2h", "now()"},
	} {
		got, ok := window.expression.(*TimeWindowExpr)
		if !ok || got.TimeModifiers.Earliest != window.earliest || got.TimeModifiers.Latest != window.latest {
			t.Fatalf("branch window = %#v", window.expression)
		}
	}
}

func TestParseInlineSearchTimeModifierDiagnostics(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ source, span string }{
		{`index=main earliest=`, ``},
		{`index=main earliest=""`, `""`},
		{`index=main earliest=banana`, `banana`},
		{`index=main earliest=now(foo)`, `(`},
		{`index=main earliest="now"latest=now`, `latest`},
		{`index=main earliest!=now`, `!=`},
		{`index=main earliest==now`, `==`},
		{`index=main earliest=-2h latest<=now`, `<=`},
		{`index=main latest=now`, `latest=now`},
		{`index=main earliest=-2h earliest=-1h`, `earliest=-1h`},
		{`index=main NOT (earliest=-1h)`, `earliest=-1h`},
		{`index=main | search earliest=-1h`, `earliest=-1h`},
		{`index=main (earliest=-2h OR latest=-1h)`, `latest=-1h`},
	} {
		t.Run(test.source, func(t *testing.T) {
			_, err := Parse(test.source)
			var diagnostic *Diagnostic
			if !errors.As(err, &diagnostic) || diagnostic.Code != "SPL_INVALID_SEARCH_TIME_MODIFIER" {
				t.Fatalf("error = %#v", err)
			}
			if got := test.source[diagnostic.Range.Start.Offset:diagnostic.Range.End.Offset]; got != test.span {
				t.Fatalf("diagnostic source = %q, want %q", got, test.span)
			}
		})
	}
}

func TestParseQuotedSearchTimeModifierNamesAsText(t *testing.T) {
	t.Parallel()
	query, err := Parse(`"earliest=-2h" "latest"=field | stats latest(host)`)
	if err != nil {
		t.Fatal(err)
	}
	if query.TimeModifiers != (TimeModifiers{}) {
		t.Fatalf("time modifiers = %#v", query.TimeModifiers)
	}
	filter := query.Search.(*BinaryExpr)
	if filter.Left.(*TermExpr).Value != "earliest=-2h" || filter.Right.(*ComparisonExpr).Field != "latest" {
		t.Fatalf("filter = %#v", filter)
	}
}

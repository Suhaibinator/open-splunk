package plan

import (
	"time"

	"github.com/Suhaibinator/open-splunk/internal/ianatimezone"
	"github.com/Suhaibinator/open-splunk/internal/searchtimebounds"
	"github.com/Suhaibinator/open-splunk/internal/spl"
	"github.com/Suhaibinator/open-splunk/internal/spltimewindow"
)

// ResolveSearchTimeRange returns the effective main interval before admission
// creates a job. Scope still carries the picker interval for sibling searches.
func ResolveSearchTimeRange(query *spl.Query, scope Scope) (time.Time, time.Time, error) {
	if query == nil {
		return time.Time{}, time.Time{}, &Diagnostic{Code: "SPL_INVALID_QUERY", Message: "query is nil"}
	}
	location, err := loadSearchLocation(scope, query.Range)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	window, _, err := resolveSearchSource(query.Search, query.TimeModifiers, scope, location, query.Range, false)
	return window.start, window.end, err
}

type searchWindow struct {
	start, end time.Time
}

func loadSearchLocation(scope Scope, sourceRange spl.Range) (*time.Location, error) {
	location, err := ianatimezone.Load(scope.SearchTimezone)
	if err != nil {
		return nil, &Diagnostic{Code: "SPL_INVALID_SEARCH_TIMEZONE", Message: "effective search timezone is invalid", Range: sourceRange}
	}
	return location, nil
}

func resolveSearchSource(
	expression spl.Expr,
	modifiers spl.TimeModifiers,
	scope Scope,
	location *time.Location,
	sourceRange spl.Range,
	compilePredicate bool,
) (searchWindow, Expression, error) {
	base := searchWindow{start: scope.Earliest.UTC(), end: scope.Latest.UTC()}
	anchor := scope.TimeWindowAnchor
	if anchor.IsZero() {
		anchor = scope.SearchStart
	}
	explicit := modifiers.Earliest != "" || modifiers.Latest != ""
	if explicit {
		var err error
		base, err = resolveInlineWindow(modifiers, anchor, location)
		if err != nil {
			return searchWindow{}, nil, err
		}
	}
	nodes := 0
	predicate, window, err := resolveSearchPredicate(expression, base, anchor, location, compilePredicate, &nodes, 1)
	if err != nil {
		return searchWindow{}, nil, err
	}
	hasInlineWindow := explicit || window != nil
	if window == nil {
		window = &base
	} else if explicit {
		window = &searchWindow{start: laterTime(window.start, base.start), end: earlierTime(window.end, base.end)}
	}
	if window.start.IsZero() || window.end.IsZero() || !window.start.Before(window.end) {
		return searchWindow{}, nil, &Diagnostic{Code: "SPL_INVALID_TIME_RANGE", Message: "time range must be a non-empty half-open interval", Range: sourceRange}
	}
	if hasInlineWindow && !searchtimebounds.Supports(window.start, window.end) {
		return searchWindow{}, nil, &Diagnostic{Code: "SPL_INVALID_TIME_RANGE", Message: "time range is outside the supported timestamp range", Range: sourceRange}
	}
	return *window, predicate, nil
}

func resolveInlineWindow(modifiers spl.TimeModifiers, anchor time.Time, location *time.Location) (searchWindow, error) {
	start, end, err := spltimewindow.Resolve(modifiers.Earliest, modifiers.Latest, anchor, location)
	if err != nil {
		return searchWindow{}, &Diagnostic{Code: "SPL_INVALID_TIME_RANGE", Message: err.Error(), Range: modifiers.Range}
	}
	return searchWindow{start: start.UTC(), end: end.UTC()}, nil
}

func resolveSearchPredicate(
	expression spl.Expr,
	defaultWindow searchWindow,
	anchor time.Time,
	location *time.Location,
	compilePredicate bool,
	nodes *int,
	depth int,
) (Expression, *searchWindow, error) {
	if expression == nil {
		return nil, nil, nil
	}
	*nodes++
	if *nodes > maxConvertedExpressionNodes || depth > maxConvertedExpressionDepth {
		return nil, nil, &Diagnostic{Code: "SPL_QUERY_TOO_COMPLEX", Message: "search expression exceeds the planning limit", Range: safeSPLNodeRange(expression)}
	}
	switch expression := expression.(type) {
	case *spl.TimeWindowExpr:
		window, err := resolveInlineWindow(expression.TimeModifiers, anchor, location)
		if err != nil {
			return nil, nil, err
		}
		if !compilePredicate {
			return nil, &window, nil
		}
		return window.predicate(expression.TimeModifiers.Range), &window, nil
	case *spl.BinaryExpr:
		left, leftWindow, err := resolveSearchPredicate(expression.Left, defaultWindow, anchor, location, compilePredicate, nodes, depth+1)
		if err != nil {
			return nil, nil, err
		}
		right, rightWindow, err := resolveSearchPredicate(expression.Right, defaultWindow, anchor, location, compilePredicate, nodes, depth+1)
		if err != nil {
			return nil, nil, err
		}
		operator := BooleanOpAnd
		window := leftWindow
		if window == nil {
			window = rightWindow
		}
		if expression.Op == spl.BoolOpOr {
			operator = BooleanOpOr
			if window != nil {
				if leftWindow == nil {
					leftWindow = &defaultWindow
					if compilePredicate {
						left = &BooleanExpression{Op: BooleanOpAnd, Left: left, Right: defaultWindow.predicate(expression.Range), Range: expression.Range}
					}
				}
				if rightWindow == nil {
					rightWindow = &defaultWindow
					if compilePredicate {
						right = &BooleanExpression{Op: BooleanOpAnd, Left: right, Right: defaultWindow.predicate(expression.Range), Range: expression.Range}
					}
				}
				window = &searchWindow{start: earlierTime(leftWindow.start, rightWindow.start), end: laterTime(leftWindow.end, rightWindow.end)}
			}
		} else if leftWindow != nil && rightWindow != nil {
			window = &searchWindow{start: laterTime(leftWindow.start, rightWindow.start), end: earlierTime(leftWindow.end, rightWindow.end)}
		}
		if !compilePredicate {
			return nil, window, nil
		}
		return &BooleanExpression{Op: operator, Left: left, Right: right, Range: expression.Range}, window, nil
	case *spl.NotExpr:
		operand, window, err := resolveSearchPredicate(expression.Operand, defaultWindow, anchor, location, compilePredicate, nodes, depth+1)
		if err != nil {
			return nil, nil, err
		}
		if window != nil {
			return nil, nil, &Diagnostic{Code: "SPL_INVALID_TIME_RANGE", Message: "search time modifiers cannot be negated", Range: expression.Range}
		}
		if !compilePredicate {
			return nil, nil, nil
		}
		return &NotExpression{Operand: operand, Range: expression.Range}, nil, nil
	default:
		if !compilePredicate {
			return nil, nil, nil
		}
		predicate, err := convertExpression(expression)
		return predicate, nil, err
	}
}

func (window searchWindow) predicate(sourceRange spl.Range) *TimeWindowExpression {
	return &TimeWindowExpression{Earliest: window.start, Latest: window.end, Range: sourceRange}
}

func validSearchWindow(window searchWindow) bool {
	return window.start.Before(window.end) && searchtimebounds.Supports(window.start, window.end)
}

func earlierTime(left, right time.Time) time.Time {
	if right.Before(left) {
		return right
	}
	return left
}

func laterTime(left, right time.Time) time.Time {
	if right.After(left) {
		return right
	}
	return left
}

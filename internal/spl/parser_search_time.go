package spl

import (
	"fmt"
	"strings"

	"github.com/Suhaibinator/open-splunk/internal/spltimewindow"
)

// timeModifierExpr is temporary. Source searches separate time modifiers from
// their row predicates before returning a public AST.
type timeModifierExpr struct {
	earliest bool
	value    string
	rng      Range
}

func (*timeModifierExpr) expression()          {}
func (e *timeModifierExpr) SourceRange() Range { return e.rng }

func (p *parser) parseTimeModifier(name token) (Expr, error) {
	p.advance()
	earliest := strings.EqualFold(name.text, "earliest")
	alternateOperator := tokenLess
	if earliest {
		alternateOperator = tokenGreaterEqual
	}
	operator := p.current()
	if operator.kind != tokenEqual && operator.kind != alternateOperator {
		return nil, invalidTimeModifier(operator.sourceRange, "expected '=' or an inclusive earliest ('>=') or exclusive latest ('<') comparison")
	}
	p.advance()
	value := p.current()
	if value.kind != tokenWord && value.kind != tokenString {
		return nil, invalidTimeModifier(value.sourceRange, "expected a time value after "+name.text+"=")
	}
	p.advance()
	if p.current().kind == tokenLeftParen && p.current().sourceRange.Start == value.sourceRange.End {
		if value.kind != tokenWord || value.text != "now" || !p.nextIs(tokenRightParen) {
			return nil, invalidTimeModifier(p.current().sourceRange, "expected a timestamp, relative time, or now()")
		}
		p.advance()
		if p.current().sourceRange.Start != p.previous().sourceRange.End {
			return nil, invalidTimeModifier(p.current().sourceRange, "expected now() with no arguments")
		}
		value.text = "now()"
		value.sourceRange.End = p.current().sourceRange.End
		p.advance()
	}
	next := p.current()
	if next.sourceRange.Start == value.sourceRange.End && (next.kind == tokenWord || next.kind == tokenString) {
		return nil, invalidTimeModifier(next.sourceRange, "expected a separator after the time value")
	}
	if err := spltimewindow.ValidateEndpoint(value.text, earliest); err != nil {
		return nil, invalidTimeModifier(value.sourceRange, fmt.Sprintf("invalid %s time value: %v", name.text, err))
	}
	return &timeModifierExpr{
		earliest: earliest,
		value:    value.text,
		rng:      Range{Start: name.sourceRange.Start, End: value.sourceRange.End},
	}, nil
}

func (p *parser) parseSourceSearch() (Expr, TimeModifiers, error) {
	expression, err := p.parseSearchExpression()
	if err != nil {
		return nil, TimeModifiers{}, err
	}
	return extractSourceTimeModifiers(expression)
}

func extractSourceTimeModifiers(expression Expr) (Expr, TimeModifiers, error) {
	var modifiers TimeModifiers
	expression, err := extractTimeModifiers(expression, &modifiers)
	if err != nil {
		return nil, TimeModifiers{}, err
	}
	if modifiers.Latest != "" && modifiers.Earliest == "" {
		return nil, TimeModifiers{}, invalidTimeModifier(modifiers.LatestRange, "latest requires earliest in the same search")
	}
	return expression, modifiers, nil
}

// Pass a nil destination where a modifier cannot be lifted to the source.
func extractTimeModifiers(expression Expr, modifiers *TimeModifiers) (Expr, error) {
	switch e := expression.(type) {
	case *timeModifierExpr:
		if modifiers == nil {
			return nil, invalidTimeModifier(e.rng, "earliest and latest require a source search and cannot appear under NOT")
		}
		if err := modifiers.add(e); err != nil {
			return nil, err
		}
		return nil, nil
	case *NotExpr:
		_, err := extractTimeModifiers(e.Operand, nil)
		return expression, err
	case *BinaryExpr:
		extractChild := func(child Expr) (Expr, error) {
			if e.Op == BoolOpOr && modifiers != nil {
				return extractTimeWindow(child)
			}
			return extractTimeModifiers(child, modifiers)
		}
		left, err := extractChild(e.Left)
		if err != nil {
			return nil, err
		}
		right, err := extractChild(e.Right)
		if err != nil {
			return nil, err
		}
		if left == nil {
			return right, nil
		}
		if right == nil {
			return left, nil
		}
		e.Left = left
		e.Right = right
	}
	return expression, nil
}

func extractTimeWindow(expression Expr) (Expr, error) {
	sourceRange := expression.SourceRange()
	filter, modifiers, err := extractSourceTimeModifiers(expression)
	if err != nil || modifiers.Earliest == "" {
		return filter, err
	}
	window := &TimeWindowExpr{TimeModifiers: modifiers, Range: modifiers.Range}
	if filter == nil {
		return window, nil
	}
	return &BinaryExpr{Op: BoolOpAnd, Left: window, Right: filter, Range: sourceRange}, nil
}

func containsTimeWindow(expression Expr) bool {
	switch e := expression.(type) {
	case *TimeWindowExpr:
		return true
	case *BinaryExpr:
		return containsTimeWindow(e.Left) || containsTimeWindow(e.Right)
	default:
		return false
	}
}

// discardLeadingSearchTerm recognizes the explicit command spelling in a
// source with time modifiers while preserving the legacy literal search term
// in other queries. The implicit conjunction parser places it at the far left.
func discardLeadingSearchTerm(expression Expr, start Position) Expr {
	switch e := expression.(type) {
	case *TermExpr:
		if e.Range.Start == start && !e.Quoted && strings.EqualFold(e.Value, "search") {
			return nil
		}
	case *BinaryExpr:
		if e.Op == BoolOpAnd && e.Range.Start == start {
			left := discardLeadingSearchTerm(e.Left, start)
			if left == nil {
				return e.Right
			}
			e.Left = left
			e.Range.Start = left.SourceRange().Start
		}
	}
	return expression
}

func (modifiers *TimeModifiers) add(e *timeModifierExpr) error {
	name, value, sourceRange := "latest", &modifiers.Latest, &modifiers.LatestRange
	if e.earliest {
		name, value, sourceRange = "earliest", &modifiers.Earliest, &modifiers.EarliestRange
	}
	if *value != "" {
		return invalidTimeModifier(e.rng, "duplicate "+name+" time modifier")
	}
	*value, *sourceRange = e.value, e.rng
	if modifiers.Range == (Range{}) {
		modifiers.Range.Start = e.rng.Start
	}
	modifiers.Range.End = e.rng.End
	return nil
}

func invalidTimeModifier(sourceRange Range, message string) *Diagnostic {
	return &Diagnostic{
		Code:    "SPL_INVALID_SEARCH_TIME_MODIFIER",
		Message: message,
		Range:   sourceRange,
	}
}

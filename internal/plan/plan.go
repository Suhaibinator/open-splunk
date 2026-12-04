// Package plan defines the backend-neutral logical query plan produced from
// supported SPL. Security scope is carried by Scan and cannot be expressed or
// weakened by user-authored pipeline operators.
package plan

import (
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/Suhaibinator/open-splunk/internal/spl"
	"github.com/Suhaibinator/open-splunk/internal/splpath"
)

// MaximumNumericBinSpan is the largest unitless bin width whose integer value
// remains exact under Splunk's documented double-precision numeric model.
// Both planning and backend compilation revalidate this boundary.
const MaximumNumericBinSpan = uint64(1<<53 - 1)

// Query is an ordered logical operator pipeline.
type Query struct {
	timechartContinuations map[int]TimechartContinuation
	Operators              []Operator
	EffectiveIndexes       []string
	OutputFields           []string
	DynamicOutput          *DynamicSeriesOutput
	// SearchStart is the immutable server-resolved admission timestamp used by
	// search-scoped scalar functions such as now(). It is deliberately
	// independent from Scan.IndexTimeCutoff, which controls storage visibility.
	SearchStart time.Time
	// SearchTimezone is the canonical effective IANA timezone captured with
	// the search time-range intent. Time formatting must never inherit the
	// ClickHouse or API server's local timezone.
	SearchTimezone string

	// parsedEvalPredicates is retained only for plans produced from a parser-
	// owned SPL query. The compiler re-derives the exact count from this plan
	// before opening the provenance, so mutation cannot preserve the evidence.
	parsedEvalPredicates       uint32
	parsedSPL                  bool
	parsedSourceDigest         [sha256.Size]byte
	statsWildcardRequestDigest [sha256.Size]byte
	knowledgePrelude           queryKnowledgePrelude
	automaticLookups           queryAutomaticLookupAuthority
}

// AuthoredScalarPredicateCount opens parser-owned whole-query provenance only
// when the current logical plan still contains the exact admitted number of
// eval/where predicate leaves. Directly assembled plans intentionally return
// false while remaining valid ordinary compiler fixtures.
func (query *Query) AuthoredScalarPredicateCount() (uint32, bool) {
	if query == nil || !query.parsedSPL || query.parsedEvalPredicates > spl.MaximumEvalPredicates {
		return 0, false
	}
	analysis, err := analyze(query)
	if err != nil || analysis.scalarPredicates != query.parsedEvalPredicates {
		return 0, false
	}
	return query.parsedEvalPredicates, true
}

// DynamicSeriesOutput describes a bounded runtime-wide result schema. Fixed
// fields are known during planning; series column names are derived from
// runtime values and must not exceed MaxSeries.
type DynamicSeriesOutput struct {
	FixedFields []string
	// MaxSeries is the greatest possible public runtime width. Zero is reserved
	// for an explicitly unlimited timechart split whose actual width is bounded
	// by the admitted execution resource policy.
	MaxSeries uint64
}

// Operator is one logical pipeline stage.
type Operator interface {
	LogicalName() string
	SourceRange() spl.Range
	operator()
}

// Scan is the mandatory, authorization-constrained event source.
type Scan struct {
	TenantID        string
	Indexes         []string
	Earliest        time.Time
	Latest          time.Time
	IndexTimeCutoff time.Time
	// VisibilityCutoff is the highest storage commit sequence visible to the
	// search job. Zero is a valid cutoff for a snapshot of an empty table.
	VisibilityCutoff uint64
	Range            spl.Range
}

func (*Scan) operator()                 {}
func (*Scan) LogicalName() string       { return "Scan" }
func (op *Scan) SourceRange() spl.Range { return op.Range }

// Filter retains rows matching Expression.
type Filter struct {
	Expression Expression
	Range      spl.Range
}

func (*Filter) operator()                 {}
func (*Filter) LogicalName() string       { return "Filter" }
func (op *Filter) SourceRange() spl.Range { return op.Range }

// ProjectMode identifies inclusion, exclusion, and table projections.
type ProjectMode uint8

const (
	ProjectModeInvalid ProjectMode = iota
	ProjectModeInclude
	ProjectModeExclude
	ProjectModeTable
)

// Project changes the visible result fields. Table also establishes exact
// field order and discards fields not selected by the command.
type Project struct {
	Mode     ProjectMode
	Fields   []FieldRef
	Patterns []ProjectFieldPattern
	Range    spl.Range
}

// ProjectFieldPattern is one source-located fields-command wildcard. Pattern
// uses SPL's wc-field spelling, where '*' is the only metacharacter.
type ProjectFieldPattern struct {
	Pattern string
	Range   spl.Range
}

func (*Project) operator()                 {}
func (*Project) LogicalName() string       { return "Project" }
func (op *Project) SourceRange() spl.Range { return op.Range }

// ExtendAssignment adds or replaces one field with a typed scalar expression.
type ExtendAssignment struct {
	Output     FieldRef
	Expression ScalarExpression
	Range      spl.Range
}

// Extend evaluates assignments from left to right without changing row
// cardinality. A later assignment may reference an earlier output.
type Extend struct {
	Assignments []ExtendAssignment
	Range       spl.Range
}

func (*Extend) operator()                 {}
func (*Extend) LogicalName() string       { return "Extend" }
func (op *Extend) SourceRange() spl.Range { return op.Range }

// CalendarUnit identifies civil-time bucket alignment. CalendarNone denotes a
// fixed duration; day, week, and month boundaries use the effective search timezone.
type CalendarUnit uint8

const (
	CalendarNone CalendarUnit = iota
	CalendarDay
	CalendarWeek
	CalendarMonth
)

// TimeBucket replaces or copies the canonical event time with the start of its
// fixed-duration or calendar interval. The bucketed output is synthetic; the
// source retains canonical-time provenance when copied to a different field.
type TimeBucket struct {
	Field    FieldRef
	Output   FieldRef
	Span     time.Duration
	Calendar CalendarUnit
	Range    spl.Range
}

func (*TimeBucket) operator()                 {}
func (*TimeBucket) LogicalName() string       { return "TimeBucket" }
func (op *TimeBucket) SourceRange() spl.Range { return op.Range }

// NumericBucket replaces or copies one numeric scalar with the
// zero-aligned start of its fixed-width interval. It preserves row
// cardinality, event identity, and established order.
type NumericBucket struct {
	Input  FieldRef
	Output FieldRef
	Span   uint64
	Range  spl.Range
}

func (*NumericBucket) operator()                 {}
func (*NumericBucket) LogicalName() string       { return "NumericBucket" }
func (op *NumericBucket) SourceRange() spl.Range { return op.Range }

// ExtractCapture maps one named regular-expression output to its one-based
// group index. Unnamed capture groups remain part of the numeric sequence.
type ExtractCapture struct {
	Output FieldRef
	Group  uint16
}

// Extract evaluates one bounded regular expression against the current value
// of Input and conditionally updates every named output simultaneously. It is
// row- and event-identity-preserving.
type Extract struct {
	Input    FieldRef
	Pattern  string
	Captures []ExtractCapture
	Range    spl.Range
}

func (*Extract) operator()                 {}
func (*Extract) LogicalName() string       { return "Extract" }
func (op *Extract) SourceRange() spl.Range { return op.Range }

// ExtractJSON reads one explicit, constant JSON path from Input and
// conditionally replaces Output with its typed scalar leaf or ordered native
// multivalue when the path contains a wildcard selector. It preserves row
// cardinality, event identity, and established ordering.
type ExtractJSON struct {
	Input  FieldRef
	Output FieldRef
	Path   string
	Steps  []splpath.Step
	Range  spl.Range
}

func (*ExtractJSON) operator()                 {}
func (*ExtractJSON) LogicalName() string       { return "ExtractJSON" }
func (op *ExtractJSON) SourceRange() spl.Range { return op.Range }

// RenameAssignment moves one exact logical field to another. Assignments are
// ordered because SPL evaluates multiple pairs from left to right.
type RenameAssignment struct {
	Source      FieldRef
	Destination FieldRef
	Range       spl.Range
}

// Rename changes field names without changing row cardinality. A destination
// replaces any field already using that name; a missing source nulls an
// existing destination and otherwise has no effect.
type Rename struct {
	Assignments []RenameAssignment
	Range       spl.Range
}

func (*Rename) operator()                 {}
func (*Rename) LogicalName() string       { return "Rename" }
func (op *Rename) SourceRange() spl.Range { return op.Range }

// AggregateFunction identifies a backend-neutral aggregation.
type AggregateFunction uint8

const (
	AggregateFunctionInvalid AggregateFunction = iota
	AggregateFunctionCountRows
	AggregateFunctionCountValues
	AggregateFunctionCountPredicate
	AggregateFunctionPercentile
	AggregateFunctionExactPercentile
	AggregateFunctionUpperPercentile
	AggregateFunctionMedian
	AggregateFunctionSum
	AggregateFunctionAverage
	AggregateFunctionRange
	AggregateFunctionSumSquares
	AggregateFunctionStandardDeviationSample
	AggregateFunctionStandardDeviationPopulation
	AggregateFunctionVarianceSample
	AggregateFunctionVariancePopulation
	AggregateFunctionDistinctCount
	AggregateFunctionEstimatedDistinctCount
	AggregateFunctionEstimatedDistinctCountError
	AggregateFunctionValues
	AggregateFunctionList
	AggregateFunctionMinimum
	AggregateFunctionMaximum
	AggregateFunctionMode
	AggregateFunctionFirst
	AggregateFunctionLast
	AggregateFunctionEarliest
	AggregateFunctionLatest
	AggregateFunctionEarliestTime
	AggregateFunctionLatestTime
	AggregateFunctionRate
)

// SparklineSpanKind distinguishes search-range-derived automatic binning from
// an explicit unit-preserving span. Invalid is reserved for forged plans.
type SparklineSpanKind uint8

const (
	SparklineSpanKindInvalid SparklineSpanKind = iota
	SparklineSpanKindAutomatic
	SparklineSpanKindExplicit
)

// SparklineSpanUnit is the backend-neutral documented span scale. Calendar
// months remain distinct so a compiler cannot silently approximate them as a
// fixed duration.
type SparklineSpanUnit uint8

const (
	SparklineSpanUnitInvalid SparklineSpanUnit = iota
	SparklineSpanUnitMicrosecond
	SparklineSpanUnitMillisecond
	SparklineSpanUnitCentisecond
	SparklineSpanUnitDecisecond
	SparklineSpanUnitSecond
	SparklineSpanUnitMinute
	SparklineSpanUnitHour
	SparklineSpanUnitDay
	SparklineSpanUnitMonth
)

// SparklineSpan is either an automatic marker or a positive explicit span.
type SparklineSpan struct {
	Kind      SparklineSpanKind
	Magnitude uint64
	Unit      SparklineSpanUnit
}

// SparklineMeasure is a time-binned aggregate published as one multivalue
// output cell per stats group. Function is restricted to the documented
// sparkline inventory, Input is empty only for row count, and Time must be the
// resolved canonical _time field. MaximumPoints is an explicit resource seam
// for automatic-span selection and result publication.
type SparklineMeasure struct {
	Function      AggregateFunction
	Input         FieldRef
	Time          FieldRef
	Span          SparklineSpan
	MaximumPoints uint16
}

// AggregateMeasure is one aggregate output column.
type AggregateMeasure struct {
	// Sparkline selects the distinct time-series arm. It is mutually exclusive
	// with Function, Input, InputExpression, Predicate, and Percentile below.
	Sparkline *SparklineMeasure
	Function  AggregateFunction
	Input     FieldRef
	// InputExpression is populated only for a supported field-taking aggregate
	// over a calculated scalar value. It is mutually exclusive with Input and
	// with the Boolean Predicate used by a conditional count.
	InputExpression ScalarExpression
	// Predicate is populated only for a conditional count. It is deliberately
	// distinct from Input so compilers cannot turn the condition into an
	// aggregate-wide filter or reinterpret it as count(field).
	Predicate Expression
	// Percentile is the pN/percN, exactpercN, or upperpercN integer suffix in
	// the closed interval [1, 99]. It is zero for every other measure.
	Percentile uint8
	Output     string
	// OutputLiteral distinguishes a stats output whose decoded name must be
	// treated as one literal column rather than parsed as a dotted field path.
	// It is set for double-quoted AS names and source-derived eval defaults.
	OutputLiteral bool
}

// StatsOptions contains the effective command options needed by aggregate
// compilers. Build resolves absent or authored partitions=0 to one partition
// and an absent delimiter to one space before constructing this value.
// Delimiter-display and parallel-order semantics remain explicitly
// oracle-governed; this type only preserves the selected settings.
type StatsOptions struct {
	Partitions             uint8
	AllNumeric             bool
	Delimiter              string
	DeduplicateSplitValues bool
}

// Aggregate transforms its input into one row per distinct GroupBy tuple, or
// one global row when GroupBy is empty. Only grouping fields and measures
// remain visible after this stage.
type Aggregate struct {
	GroupBy      []FieldRef
	Measures     []AggregateMeasure
	StatsOptions *StatsOptions
	Range        spl.Range
}

func (*Aggregate) operator()                 {}
func (*Aggregate) LogicalName() string       { return "Aggregate" }
func (op *Aggregate) SourceRange() spl.Range { return op.Range }

// EventAggregate adds one aggregate value to every input row. GroupBy
// partitions the input when non-empty, while Measure names the single
// row-count, exact-field occurrence-count, true-only predicate-count, or
// exact-field percentile/extrema/numeric-sum/average/distinct-count output
// supported by the bounded eventstats compatibility slice. Unlike Aggregate,
// it preserves row cardinality, event identity, established ordering, and
// every other visible field.
type EventAggregate struct {
	GroupBy []FieldRef
	Measure AggregateMeasure
	Range   spl.Range
}

func (*EventAggregate) operator()                 {}
func (*EventAggregate) LogicalName() string       { return "EventAggregate" }
func (op *EventAggregate) SourceRange() spl.Range { return op.Range }

// StreamAggregate appends one running aggregate while preserving the input
// relation and its established row order. The bounded compatibility slice
// accepts CountRows, CountValues, a nullable numeric Sum/Average, or a mixed
// extrema Minimum/Maximum or chronological Earliest/Latest over one exact input
// field. IncludeCurrent chooses whether the frame ends at the current row or the
// immediately preceding row; WindowRows is zero for the complete admitted
// prefix. A positive grouped window is valid only with Global=false, which gives
// every exact BY tuple an independent row window.
type StreamAggregate struct {
	GroupBy []FieldRef
	Measure AggregateMeasure
	// OutputRange identifies the authored destination when a command-specific
	// lowering (currently accum) needs an exact diagnostic. Generic
	// streamstats plans may leave it zero and use the operator range.
	OutputRange    spl.Range
	IncludeCurrent bool
	WindowRows     uint64
	Global         bool
	Range          spl.Range
}

func (*StreamAggregate) operator()                 {}
func (*StreamAggregate) LogicalName() string       { return "StreamAggregate" }
func (op *StreamAggregate) SourceRange() spl.Range { return op.Range }

// TimechartSplit is the bounded runtime-wide contract for a row count, field
// count, percentile, sum, or average timechart BY field. A nil split selects a
// fixed two-column form.
type TimechartSplit struct {
	Field FieldRef
	// SeriesLimit is the authored ordinary-series limit. Zero means all.
	SeriesLimit  uint64
	IncludeNull  bool
	IncludeOther bool
	NullLabel    string
	OtherLabel   string
}

// Timechart transforms rows into one aggregate series over fixed-duration or
// calendar buckets. Measure is row count, exact-field count, percentile, sum,
// or average, each optionally paired with Split. FirstBucket and BucketCount
// describe the complete fixed range, including partial boundary buckets and
// continuous gaps.
type Timechart struct {
	AuthoredSpan                 spl.TimeSpan
	Axis                         spl.TimechartAxisOptions
	CalendarMagnitude            uint64
	Alignment                    time.Time
	GridBoundaries               []time.Time
	SearchEarliest, SearchLatest time.Time
	Time                         FieldRef
	Split                        *TimechartSplit
	Measure                      AggregateMeasure
	Span                         time.Duration
	Calendar                     CalendarUnit
	FirstBucket                  time.Time
	BucketCount                  uint64

	FixedRange     bool
	Continuous     bool
	IncludePartial bool
	Range          spl.Range
}

func (*Timechart) operator()                 {}
func (*Timechart) LogicalName() string       { return "Timechart" }
func (op *Timechart) SourceRange() spl.Range { return op.Range }

// Chart transforms rows into a bounded runtime-wide pivot. Unlike Timechart,
// both axes are runtime data: Over supplies one row per distinct present,
// non-null value using the stats BY group-key semantics, and SplitBy supplies
// the runtime series names. Neither axis is discretized here; bin/bucket is
// the only discretizer, so a numeric or timestamp row axis must already have
// been bucketed upstream.
//
// Measure is row count, exact-field occurrence count, percentile, sum, or
// average. The operator carries the complete bounding contract as data so the
// backend can revalidate it: RowLimit rows at most (exceeded is a deterministic,
// non-truncating failure), SeriesLimit ordinary series, plus the documented
// usenull/useother series named by NullLabel and OtherLabel.
type Chart struct {
	Over    FieldRef
	SplitBy FieldRef
	Measure AggregateMeasure

	RowLimit     uint32
	SeriesLimit  uint16
	IncludeNull  bool
	IncludeOther bool
	NullLabel    string
	OtherLabel   string
	Range        spl.Range
}

func (*Chart) operator()                 {}
func (*Chart) LogicalName() string       { return "Chart" }
func (op *Chart) SourceRange() spl.Range { return op.Range }

// WindowFunction identifies a row-preserving calculation over the complete
// input relation.
type WindowFunction uint8

const (
	WindowFunctionInvalid WindowFunction = iota
	WindowFunctionPercentOfTotal
)

// Window appends one derived output field without changing row cardinality.
// PercentOfTotal is evaluated before any downstream top-N limit; PartitionBy
// restricts the total to rows sharing the same partition tuple.
type Window struct {
	Function    WindowFunction
	Input       FieldRef
	Output      string
	PartitionBy []FieldRef
	Range       spl.Range
}

func (*Window) operator()                 {}
func (*Window) LogicalName() string       { return "Window" }
func (op *Window) SourceRange() spl.Range { return op.Range }

// SortValueMode controls how one field is interpreted for ordering.
type SortValueMode uint8

const (
	SortValueModeAuto SortValueMode = iota
	SortValueModeLexical
	SortValueModeNumeric
	SortValueModeIP
)

// SortKey is one logical sort key.
type SortKey struct {
	Field      FieldRef
	Descending bool
	Mode       SortValueMode
}

// Sort establishes row ordering. Limit is zero when the sort command did not
// request Splunk's optional top-N optimization.
type Sort struct {
	Keys  []SortKey
	Limit uint64
	Range spl.Range
}

func (*Sort) operator()                 {}
func (*Sort) LogicalName() string       { return "Sort" }
func (op *Sort) SourceRange() spl.Range { return op.Range }

// Deduplicate retains the first Count rows for each complete key tuple. It is
// schema preserving; missing/null handling and scalar validation are backend
// responsibilities because open event fields are typed at runtime. When
// Consecutive is set, Count applies to each run of adjacent equal key tuples
// in the established order instead of to the whole relation.
type Deduplicate struct {
	Count       uint64
	Keys        []FieldRef
	Consecutive bool
	Range       spl.Range
}

func (*Deduplicate) operator()                 {}
func (*Deduplicate) LogicalName() string       { return "Deduplicate" }
func (op *Deduplicate) SourceRange() spl.Range { return op.Range }

// Limit implements head or tail. FromEnd is true for tail.
type Limit struct {
	Count   uint64
	FromEnd bool
	Range   spl.Range
}

func (*Limit) operator()                 {}
func (*Limit) LogicalName() string       { return "Limit" }
func (op *Limit) SourceRange() spl.Range { return op.Range }

// Expression is a typed logical predicate.
type Expression interface {
	SourceRange() spl.Range
	expression()
}

// BooleanOp combines predicates.
type BooleanOp uint8

const (
	BooleanOpInvalid BooleanOp = iota
	BooleanOpAnd
	BooleanOpOr
)

// BooleanExpression combines two predicates.
type BooleanExpression struct {
	Op    BooleanOp
	Left  Expression
	Right Expression
	Range spl.Range
}

func (*BooleanExpression) expression()              {}
func (e *BooleanExpression) SourceRange() spl.Range { return e.Range }

// NotExpression negates a predicate. Compilers must preserve missing-field
// semantics rather than relying on SQL's three-valued NOT NULL behavior.
type NotExpression struct {
	Operand Expression
	Range   spl.Range
}

func (*NotExpression) expression()              {}
func (e *NotExpression) SourceRange() spl.Range { return e.Range }

// TimeWindowExpression filters immutable event timestamps in a source search.
type TimeWindowExpression struct {
	Earliest, Latest time.Time
	Range            spl.Range
}

func (*TimeWindowExpression) expression()              {}
func (e *TimeWindowExpression) SourceRange() spl.Range { return e.Range }

// TextExpression searches the canonical raw representation.
type TextExpression struct {
	Value    string
	Quoted   bool
	Wildcard bool
	Range    spl.Range
}

func (*TextExpression) expression()              {}
func (e *TextExpression) SourceRange() spl.Range { return e.Range }

// ComparisonOp compares one field and typed literal.
type ComparisonOp uint8

const (
	ComparisonOpInvalid ComparisonOp = iota
	ComparisonOpEqual
	ComparisonOpNotEqual
	ComparisonOpLess
	ComparisonOpLessEqual
	ComparisonOpGreater
	ComparisonOpGreaterEqual
)

// ValueKind is a backend-neutral scalar literal type.
type ValueKind uint8

const (
	ValueKindInvalid ValueKind = iota
	ValueKindNull
	ValueKindString
	ValueKindInt64
	ValueKindUint64
	ValueKindFloat64
	ValueKindBool
)

// Value contains exactly one scalar selected by Kind.
type Value struct {
	Kind       ValueKind
	String     string
	Int64      int64
	Uint64     uint64
	Float64    float64
	Bool       bool
	Quoted     bool
	SourceText string
}

// FieldRef is a canonical field or a deterministic dotted dynamic path.
type FieldRef struct {
	Name      string
	Canonical bool
	Path      []string
	Range     spl.Range
}

// ComparisonExpression compares a field with one scalar.
type ComparisonExpression struct {
	Field FieldRef
	Op    ComparisonOp
	Value Value
	Range spl.Range
}

func (*ComparisonExpression) expression()              {}
func (e *ComparisonExpression) SourceRange() spl.Range { return e.Range }

// ScalarExpression is one typed eval-language value. It remains distinct from
// search predicates so where can compare fields, preserve case-sensitive
// string semantics, and share the same IR with eval assignments.
type ScalarExpression interface {
	SourceRange() spl.Range
	scalarExpression()
}

// ScalarUnaryOp identifies one closed unary arithmetic operation.
type ScalarUnaryOp uint8

const (
	ScalarUnaryOpInvalid ScalarUnaryOp = iota
	ScalarUnaryOpPositive
	ScalarUnaryOpNegative
	ScalarUnaryOpCount
)

func validScalarUnaryOp(op ScalarUnaryOp) bool {
	return op == ScalarUnaryOpPositive || op == ScalarUnaryOpNegative
}

// ScalarUnaryExpression applies one unary arithmetic operation. Accepted
// plans normalize the operand and result to the nullable-Double domain.
type ScalarUnaryExpression struct {
	Op      ScalarUnaryOp
	Operand ScalarExpression
	Range   spl.Range
}

func (*ScalarUnaryExpression) scalarExpression()        {}
func (e *ScalarUnaryExpression) SourceRange() spl.Range { return e.Range }

// ScalarBinaryOp identifies one closed binary arithmetic operation.
type ScalarBinaryOp uint8

const (
	ScalarBinaryOpInvalid ScalarBinaryOp = iota
	ScalarBinaryOpMultiply
	ScalarBinaryOpDivide
	ScalarBinaryOpRemainder
	ScalarBinaryOpAdd
	ScalarBinaryOpSubtract
	ScalarBinaryOpCount
)

func validScalarBinaryOp(op ScalarBinaryOp) bool {
	switch op {
	case ScalarBinaryOpMultiply,
		ScalarBinaryOpDivide,
		ScalarBinaryOpRemainder,
		ScalarBinaryOpAdd,
		ScalarBinaryOpSubtract:
		return true
	default:
		return false
	}
}

// ScalarBinaryExpression applies one binary arithmetic operation. Left and
// Right preserve authored evaluation and dependency order.
type ScalarBinaryExpression struct {
	Op    ScalarBinaryOp
	Left  ScalarExpression
	Right ScalarExpression
	Range spl.Range
}

func (*ScalarBinaryExpression) scalarExpression()        {}
func (e *ScalarBinaryExpression) SourceRange() spl.Range { return e.Range }

// ScalarFieldExpression reads one field from the current pipeline row.
type ScalarFieldExpression struct {
	Field FieldRef
	Range spl.Range
}

func (*ScalarFieldExpression) scalarExpression()        {}
func (e *ScalarFieldExpression) SourceRange() spl.Range { return e.Range }

// ScalarLiteralExpression is one typed scalar literal.
type ScalarLiteralExpression struct {
	Value Value
	Range spl.Range
}

func (*ScalarLiteralExpression) scalarExpression()        {}
func (e *ScalarLiteralExpression) SourceRange() spl.Range { return e.Range }

// ScalarFunction identifies a supported typed eval operation.
type ScalarFunction uint8

const (
	ScalarFunctionInvalid ScalarFunction = iota
	ScalarFunctionToNumber
	ScalarFunctionReplace
	ScalarFunctionIsNull
	ScalarFunctionIsNotNull
	ScalarFunctionCoalesce
	ScalarFunctionLower
	ScalarFunctionUpper
	ScalarFunctionLength
	ScalarFunctionSubstring
	ScalarFunctionToString
	ScalarFunctionRound
	ScalarFunctionCeil
	ScalarFunctionFloor
	ScalarFunctionMVCount
	ScalarFunctionMVSort
	ScalarFunctionMatch
	ScalarFunctionLike
	ScalarFunctionNow
	ScalarFunctionStrftime
	ScalarFunctionStrptime
	ScalarFunctionRelativeTime
	ScalarFunctionConcat
	ScalarFunctionSplit
	ScalarFunctionMVAppend
	ScalarFunctionMVDedup
	ScalarFunctionMVIndex
	ScalarFunctionMVJoin
	ScalarFunctionMVZip
	ScalarFunctionMVFind
	ScalarFunctionAbs
	ScalarFunctionSqrt
	ScalarFunctionExp
	ScalarFunctionLn
	ScalarFunctionLog
	ScalarFunctionPow
	ScalarFunctionPi
	ScalarFunctionTrim
	ScalarFunctionLTrim
	ScalarFunctionRTrim
	ScalarFunctionURLDecode
	ScalarFunctionMD5
	ScalarFunctionSHA1
	ScalarFunctionSHA256
	ScalarFunctionSHA512
	ScalarFunctionTypeOf
	ScalarFunctionCIDRMatch
	ScalarFunctionTrue
	ScalarFunctionFalse
	ScalarFunctionCount
)

// ReturnsBoolean reports the atomic result trait shared by planning and
// backend consumer checks. Composite expressions remain branch-aware.
func (function ScalarFunction) ReturnsBoolean() bool {
	switch function {
	case ScalarFunctionIsNull, ScalarFunctionIsNotNull, ScalarFunctionMatch,
		ScalarFunctionLike, ScalarFunctionCIDRMatch, ScalarFunctionTrue, ScalarFunctionFalse:
		return true
	default:
		return false
	}
}

// ScalarCallExpression invokes one supported eval operation.
type ScalarCallExpression struct {
	Function  ScalarFunction
	Arguments []ScalarExpression
	Range     spl.Range
}

func (*ScalarCallExpression) scalarExpression()        {}
func (e *ScalarCallExpression) SourceRange() spl.Range { return e.Range }

// ScalarIfExpression selects one scalar branch using a typed Boolean
// expression. The condition reuses predicate IR so backends never infer
// truthiness from arbitrary values.
type ScalarIfExpression struct {
	Condition Expression
	True      ScalarExpression
	False     ScalarExpression
	Range     spl.Range
}

func (*ScalarIfExpression) scalarExpression()        {}
func (e *ScalarIfExpression) SourceRange() spl.Range { return e.Range }

// ScalarCaseBranch is one ordered condition/value pair in a case expression.
type ScalarCaseBranch struct {
	Condition Expression
	Value     ScalarExpression
	Range     spl.Range
}

// ScalarCaseExpression selects the value associated with the first true
// condition. Backends produce null when every condition is false or null.
type ScalarCaseExpression struct {
	Branches []ScalarCaseBranch
	Range    spl.Range
}

func (*ScalarCaseExpression) scalarExpression()        {}
func (e *ScalarCaseExpression) SourceRange() spl.Range { return e.Range }

// EvalComparisonExpression compares two scalar expressions using where/eval
// semantics rather than base-search matching semantics.
type EvalComparisonExpression struct {
	Left  ScalarExpression
	Op    ComparisonOp
	Right ScalarExpression
	Range spl.Range
}

func (*EvalComparisonExpression) expression()              {}
func (e *EvalComparisonExpression) SourceRange() spl.Range { return e.Range }

// MembershipExpression compares Value with each candidate in source order
// using eval-comparison three-valued semantics. Candidates is detached from
// the source AST during planning.
type MembershipExpression struct {
	Value      ScalarExpression
	Candidates []ScalarExpression
	Negated    bool
	Range      spl.Range
}

func (*MembershipExpression) expression()              {}
func (e *MembershipExpression) SourceRange() spl.Range { return e.Range }

// ScalarPredicateExpression consumes one statically Boolean scalar in a where
// predicate. Backends must reject non-Boolean forged inputs rather than
// inventing general scalar truthiness.
type ScalarPredicateExpression struct {
	Value ScalarExpression
	Range spl.Range
}

func (*ScalarPredicateExpression) expression()              {}
func (e *ScalarPredicateExpression) SourceRange() spl.Range { return e.Range }

// validExpressionRangeOrZero accepts the zero range used by directly
// assembled backend fixtures, while rejecting internally inconsistent source
// provenance on authored nodes.
func validExpressionRangeOrZero(sourceRange spl.Range) bool {
	if sourceRange == (spl.Range{}) {
		return true
	}
	if sourceRange.Start.Offset < 0 ||
		sourceRange.Start.Line < 1 || sourceRange.Start.Column < 1 ||
		sourceRange.End.Line < 1 || sourceRange.End.Column < 1 ||
		sourceRange.End.Offset <= sourceRange.Start.Offset {
		return false
	}
	if sourceRange.End.Line < sourceRange.Start.Line {
		return false
	}
	return sourceRange.End.Line != sourceRange.Start.Line ||
		sourceRange.End.Column > sourceRange.Start.Column
}

// Diagnostic is a source-located semantic/planning error.
type Diagnostic struct {
	Code        string
	Message     string
	Range       spl.Range
	Suggestions []string
}

// Error implements error.
func (d *Diagnostic) Error() string {
	return fmt.Sprintf("%s at line %d, column %d: %s", d.Code, d.Range.Start.Line, d.Range.Start.Column, d.Message)
}

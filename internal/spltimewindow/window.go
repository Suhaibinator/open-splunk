// Package spltimewindow validates and resolves time modifiers in an SPL search.
package spltimewindow

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Suhaibinator/open-splunk/internal/searchtimebounds"
	"github.com/Suhaibinator/open-splunk/internal/splrelativetime"
)

const localLayout = "1/2/2006:15:04:05"

var (
	unixSecondsPattern = regexp.MustCompile(`^[+-]?[0-9]+(\.[0-9]{1,9})?$`)
	localTimePattern   = regexp.MustCompile(`^[0-9]{1,2}/[0-9]{1,2}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2}$`)
	errOutOfRange      = errors.New("time is outside the supported timestamp range")
	errInvalidCivil    = errors.New("local time does not exist in the search timezone")
)

type endpoint struct {
	absolute time.Time
	local    bool
	relative splrelativetime.Specifier
}

// ValidateEndpoint checks a modifier's syntax and bounds when they can be
// determined without the search anchor or timezone.
func ValidateEndpoint(value string, earliest bool) error {
	_, err := parseEndpoint(value, earliest)
	return err
}

// Resolve uses a single anchor and effective search timezone for both bounds.
// If latest is omitted, the search ends at the anchor.
func Resolve(earliest, latest string, anchor time.Time, location *time.Location) (time.Time, time.Time, error) {
	if earliest == "" {
		return time.Time{}, time.Time{}, errors.New("inline time modifiers require earliest")
	}
	if latest == "" {
		latest = "now"
	}
	if location == nil {
		location = time.UTC
	}
	start, err := resolveEndpoint(earliest, true, anchor, location)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("earliest: %w", err)
	}
	end, err := resolveEndpoint(latest, false, anchor, location)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("latest: %w", err)
	}
	if !start.Before(end) {
		return time.Time{}, time.Time{}, errors.New("earliest must be before latest")
	}
	return start.UTC(), end.UTC(), nil
}

func parseEndpoint(value string, earliest bool) (endpoint, error) {
	if value == "" {
		return endpoint{}, errors.New("time expression is required")
	}
	if len(value) > splrelativetime.MaximumSpecifierBytes {
		return endpoint{}, errors.New("time expression exceeds its resource limit")
	}
	switch value {
	case "now", "now()":
		return endpoint{}, nil
	case "0":
		if !earliest {
			return endpoint{}, errors.New("latest cannot use the earliest-data sentinel 0")
		}
		return endpoint{absolute: searchtimebounds.MinimumTime()}, nil
	}

	if unixSecondsPattern.MatchString(value) {
		instant, err := parseUnixSeconds(value)
		return endpoint{absolute: instant}, err
	}
	if searchtimebounds.ValidRFC3339Nano(value) {
		instant, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			return endpoint{}, errors.New("invalid RFC 3339 timestamp")
		}
		return endpoint{absolute: instant}, checkBounds(instant)
	}
	if strings.Contains(value, "/") {
		if !localTimePattern.MatchString(value) {
			return endpoint{}, errors.New("local timestamp must use month/day/year:HH:MM:SS")
		}
		target, err := time.Parse(localLayout, value)
		if err != nil {
			return endpoint{}, errors.New("invalid local timestamp")
		}
		// A timezone offset can move the UTC value across the domain boundary.
		if target.Year() < searchtimebounds.MinimumYear-1 || target.Year() > searchtimebounds.MaximumYear {
			return endpoint{}, errOutOfRange
		}
		return endpoint{absolute: target, local: true}, nil
	}
	if strings.HasPrefix(strings.TrimLeft(value, "+-"), "rt") {
		return endpoint{}, errors.New("real-time syntax is unsupported in inline time modifiers")
	}
	spec, err := splrelativetime.CompileSearchModifier(value)
	return endpoint{relative: spec}, err
}

func parseUnixSeconds(value string) (time.Time, error) {
	whole, fraction, _ := strings.Cut(value, ".")
	seconds, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || seconds < searchtimebounds.MinimumUnixSeconds || seconds > searchtimebounds.MaximumUnixSeconds {
		return time.Time{}, errOutOfRange
	}
	var nanoseconds int64
	if fraction != "" {
		nanoseconds, err = strconv.ParseInt(fraction+strings.Repeat("0", 9-len(fraction)), 10, 64)
		if err != nil {
			return time.Time{}, errors.New("invalid fractional Unix seconds")
		}
		if value[0] == '-' {
			nanoseconds = -nanoseconds
		}
	}
	instant := time.Unix(seconds, nanoseconds)
	return instant, checkBounds(instant)
}

func checkBounds(value time.Time) error {
	if !searchtimebounds.Supports(value, value) {
		return errOutOfRange
	}
	return nil
}

func resolveEndpoint(value string, earliest bool, anchor time.Time, location *time.Location) (time.Time, error) {
	expression, err := parseEndpoint(value, earliest)
	if err != nil {
		return time.Time{}, err
	}
	switch {
	case expression.local:
		instant, err := resolveCivil(expression.absolute, location)
		if err != nil {
			return time.Time{}, err
		}
		return instant, checkBounds(instant)
	case !expression.absolute.IsZero():
		return expression.absolute, nil
	case expression.relative.OperationCount() > 0:
		return resolveRelative(expression.relative, anchor, location)
	default:
		return anchor, checkBounds(anchor)
	}
}

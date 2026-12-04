package spltimewindow

import (
	"time"

	"fortio.org/safecast"

	"github.com/Suhaibinator/open-splunk/internal/splrelativetime"
)

func resolveRelative(spec splrelativetime.Specifier, anchor time.Time, location *time.Location) (time.Time, error) {
	if err := checkBounds(anchor); err != nil {
		return time.Time{}, err
	}
	instant := anchor
	explicitSnap := false
	for index := range spec.OperationCount() {
		operation, _ := spec.Operation(index)
		var err error
		if operation.Kind == splrelativetime.OperationSnap {
			explicitSnap = true
			instant, err = snap(instant.In(location), operation)
		} else {
			instant, err = offset(instant.In(location), operation)
		}
		if err != nil {
			return time.Time{}, err
		}
		if err := checkBounds(instant); err != nil {
			return time.Time{}, err
		}
	}
	if !explicitSnap {
		instant = instant.Truncate(time.Second)
	}
	return instant, nil
}

func offset(local time.Time, operation splrelativetime.Operation) (time.Time, error) {
	if operation.Magnitude == 0 {
		return local, nil
	}
	// The specifier bounds every amount by the backend timestamp domain.
	amount := safecast.MustConv[int64](operation.Magnitude)
	if operation.Negative {
		amount = -amount
	}
	seconds := amount
	switch operation.Unit {
	case splrelativetime.UnitMinute:
		seconds *= 60
	case splrelativetime.UnitHour:
		seconds *= 60 * 60
	}
	if operation.Unit <= splrelativetime.UnitHour {
		// Using Unix seconds avoids time.Duration's shorter range.
		return time.Unix(local.Unix()+seconds, int64(local.Nanosecond())), nil
	}
	return offsetCivil(local, safecast.MustConv[int](amount), operation.Unit)
}

func offsetCivil(local time.Time, amount int, unit splrelativetime.Unit) (time.Time, error) {
	year, month, day := local.Date()
	hour, minute, second := local.Clock()
	nanosecond := local.Nanosecond()
	switch unit {
	case splrelativetime.UnitDay, splrelativetime.UnitWeek:
		if unit == splrelativetime.UnitWeek {
			amount *= 7
		}
		day += amount
	default:
		months := amount
		switch unit {
		case splrelativetime.UnitQuarter:
			months *= 3
		case splrelativetime.UnitYear:
			months *= 12
		}
		lastDay := time.Date(year, month+time.Month(months)+1, 0, 0, 0, 0, 0, time.UTC)
		year, month = lastDay.Year(), lastDay.Month()
		day = min(day, lastDay.Day())
	}
	target := time.Date(year, month, day, hour, minute, second, nanosecond, time.UTC)
	return resolveCivil(target, local.Location())
}

func snap(local time.Time, operation splrelativetime.Operation) (time.Time, error) {
	switch operation.Unit {
	case splrelativetime.UnitSecond:
		return local.Truncate(time.Second), nil
	case splrelativetime.UnitMinute, splrelativetime.UnitHour:
		// Use the active zone offset so a folded minute or hour belongs to
		// the same occurrence that contains the anchor.
		elapsed := time.Duration(local.Second())*time.Second + time.Duration(local.Nanosecond())
		if operation.Unit == splrelativetime.UnitHour {
			elapsed += time.Duration(local.Minute()) * time.Minute
		}
		return local.Add(-elapsed), nil
	}
	year, month, day := local.Date()
	switch operation.Unit {
	case splrelativetime.UnitWeek:
		day -= (int(local.Weekday()) - int(operation.Weekday) + 7) % 7
	case splrelativetime.UnitMonth:
		day = 1
	case splrelativetime.UnitQuarter:
		month -= (month - 1) % 3
		day = 1
	case splrelativetime.UnitYear:
		month, day = time.January, 1
	}
	target := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	instant, err := resolveCivil(target, local.Location())
	if err != nil || instant.After(local) {
		return time.Time{}, errInvalidCivil
	}
	return instant, nil
}

// resolveCivil uses a UTC time as a wall clock representation and selects the
// earliest occurrence of a folded time. A nonexistent wall time is rejected.
func resolveCivil(target time.Time, location *time.Location) (time.Time, error) {
	year, month, day := target.Date()
	hour, minute, second := target.Clock()
	guess := time.Date(year, month, day, hour, minute, second, target.Nanosecond(), location)
	_, guessOffset := guess.Zone()
	start, end := guess.ZoneBounds()
	offsets := [3]int{guessOffset, guessOffset, guessOffset}
	if !start.IsZero() {
		_, offsets[1] = start.Add(-time.Nanosecond).In(location).Zone()
	}
	if !end.IsZero() {
		_, offsets[2] = end.In(location).Zone()
	}
	var earliest time.Time
	for _, offset := range offsets {
		candidate := target.Add(-time.Duration(offset) * time.Second).In(location)
		_, actualOffset := candidate.Zone()
		if actualOffset == offset && (earliest.IsZero() || candidate.Before(earliest)) {
			earliest = candidate
		}
	}
	if earliest.IsZero() {
		return time.Time{}, errInvalidCivil
	}
	return earliest, nil
}

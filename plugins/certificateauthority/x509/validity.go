package x509

import (
	"time"

	stdx509 "github.com/otpki/iogo/crypto/x509"

	certificateprofilev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	endentityv1 "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
)

const defaultValidityBackdate = 10 * time.Minute

func computeValidity(profile *certificateprofilev1.CertificateProfile, entity *endentityv1.EndEntity, parent *stdx509.Certificate, requestedStart *time.Time) (time.Time, time.Time, error) {
	startDate := time.Now().UTC().Truncate(time.Second)
	if requestedStart != nil {
		startDate = requestedStart.UTC().Truncate(time.Second)
	}
	endDate := startDate
	usedFixedEndDate := false

	if profile.GetValidityOffset() != nil {
		if err := profile.GetValidityOffset().CheckValid(); err != nil {
			return time.Time{}, time.Time{}, x509Err.Base().Wrapf(err, "invalid validity offset")
		}
		if requestedStart == nil {
			startDate = startDate.Add(profile.GetValidityOffset().AsDuration())
		}
	}

	if profile.GetValidityDuration() != nil {
		if err := profile.GetValidityDuration().CheckValid(); err != nil {
			return time.Time{}, time.Time{}, x509Err.Base().Wrapf(err, "invalid validity duration")
		}
		endDate = startDate.Add(profile.GetValidityDuration().AsDuration())
	}

	if end := profile.GetValidityEndDate(); end != nil {
		if err := end.CheckValid(); err != nil {
			return time.Time{}, time.Time{}, x509Err.Base().Wrapf(err, "invalid validity end date")
		}
		if end.AsTime().After(startDate) {
			if endDate.Equal(startDate) || end.AsTime().Before(endDate) {
				endDate = end.AsTime()
				usedFixedEndDate = true
			}
		}
	}

	if profile.GetAllowValidityOverride() && entity != nil {
		if start := entity.GetValidityStartDate(); start != nil {
			if err := start.CheckValid(); err != nil {
				return time.Time{}, time.Time{}, x509Err.Base().Wrapf(err, "invalid end entity validity start date")
			}
			startDate = start.AsTime()
		}
		if offset := entity.GetValidityStartTimeOffset(); offset != nil {
			if err := offset.CheckValid(); err != nil {
				return time.Time{}, time.Time{}, x509Err.Base().Wrapf(err, "invalid end entity validity start offset")
			}
			startDate = startDate.Add(offset.AsDuration())
		}
		if end := entity.GetValidityEndDate(); end != nil {
			if err := end.CheckValid(); err != nil {
				return time.Time{}, time.Time{}, x509Err.Base().Wrapf(err, "invalid end entity validity end date")
			}
			endDate = end.AsTime()
			usedFixedEndDate = true
		}
		if offset := entity.GetValidityEndTimeOffset(); offset != nil {
			if err := offset.CheckValid(); err != nil {
				return time.Time{}, time.Time{}, x509Err.Base().Wrapf(err, "invalid end entity validity end offset")
			}
			endDate = endDate.Add(offset.AsDuration())
		}
	}

	// backdate by default to tolerate client clock skew. the profile's validity
	// offset already positioned the start relative to issuance time, and an
	// explicitly requested start is used as-is.
	if requestedStart == nil && profile.GetValidityOffset().AsDuration() == 0 {
		startDate = startDate.Add(-defaultValidityBackdate)
		if !usedFixedEndDate {
			endDate = endDate.Add(-defaultValidityBackdate)
		}
	}

	if len(profile.GetForbiddenExpirationDays()) > 0 {
		endDate = adjustExpirationForForbiddenDays(endDate, profile.GetForbiddenExpirationDays(), profile.GetExpirationAdjustmentDirection())
	}

	if parent != nil {
		if startDate.Before(parent.NotBefore) {
			startDate = parent.NotBefore
		}
		if endDate.After(parent.NotAfter) {
			endDate = parent.NotAfter
		}
	}

	if !endDate.After(startDate) {
		return time.Time{}, time.Time{}, x509Err.Base().Errorf("certificate validity end must be after validity start")
	}
	return startDate, endDate, nil
}

func adjustExpirationForForbiddenDays(endDate time.Time, forbiddenDays []certificateprofilev1.DayOfWeek, direction certificateprofilev1.ExpirationAdjustmentDirection) time.Time {
	if len(forbiddenDays) == 0 || len(forbiddenDays) >= 7 {
		return endDate
	}
	forbiddenSet := make(map[time.Weekday]bool)
	for _, d := range forbiddenDays {
		if d != certificateprofilev1.DayOfWeek_DAY_OF_WEEK_UNSPECIFIED {
			forbiddenSet[time.Weekday(d-1)] = true
		}
	}
	adjustment := -24 * time.Hour
	if direction == certificateprofilev1.ExpirationAdjustmentDirection_EXPIRATION_ADJUSTMENT_DIRECTION_LATER {
		adjustment = 24 * time.Hour
	}
	for range 7 {
		if !forbiddenSet[endDate.Weekday()] {
			return endDate
		}
		endDate = endDate.Add(adjustment)
	}
	return endDate
}

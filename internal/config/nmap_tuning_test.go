package config

import (
	"errors"
	"strings"
	"testing"
)

func nmapArgsWith(tuning ...string) []string {
	return append([]string{PlaceholderAddress, PlaceholderPorts, PlaceholderStructuredOutput}, tuning...)
}

// The refused and accepted values are those that Nmap 7.992 refused and
// accepted when it was started with them.
func TestNewScannerProfilesRefuseTuningThatNmapRefuses(t *testing.T) {
	t.Parallel()
	refused := map[string]struct {
		tuning []string
		want   string
	}{
		"host timeout without a unit":          {[]string{"--host-timeout", "10000"}, `"--host-timeout" operand "10000" needs a unit; use 10000s for seconds or 10000ms for milliseconds`},
		"joined host timeout without a unit":   {[]string{"--host-timeout=10800"}, `"--host-timeout" operand "10800" needs a unit`},
		"initial RTT timeout without a unit":   {[]string{"--initial-rtt-timeout", "50"}, `"--initial-rtt-timeout" operand "50" needs a unit; use 50s for seconds or 50ms for milliseconds`},
		"minimum RTT timeout without a unit":   {[]string{"--min-rtt-timeout", "50.5"}, `"--min-rtt-timeout" operand "50.5" needs a unit`},
		"maximum RTT timeout without a unit":   {[]string{"--max-rtt-timeout", "60"}, `"--max-rtt-timeout" operand "60" needs a unit`},
		"maximum RTT timeout below 5 ms":       {[]string{"--max-rtt-timeout", "2ms"}, `"--max-rtt-timeout" operand must be at least 5ms`},
		"maximum RTT timeout just below 5 ms":  {[]string{"--max-rtt-timeout=4.9ms"}, `"--max-rtt-timeout" operand must be at least 5ms`},
		"unitless maximum RTT below 5 ms":      {[]string{"--max-rtt-timeout", "0.004"}, `"--max-rtt-timeout" operand must be at least 5ms`},
		"scan delay in microseconds":           {[]string{"--scan-delay", "500us"}, `"--scan-delay" operand "500us" has a unit that Nmap does not accept; use ms, s, m, or h`},
		"scan delay with the micro sign":       {[]string{"--scan-delay=500µs"}, `"--scan-delay" operand "500µs" has a unit that Nmap does not accept`},
		"maximum scan delay in nanoseconds":    {[]string{"--max-scan-delay", "500ns"}, `"--max-scan-delay" operand "500ns" has a unit that Nmap does not accept`},
		"host timeout in microseconds":         {[]string{"--host-timeout", "5000000us"}, `"--host-timeout" operand "5000000us" has a unit that Nmap does not accept`},
		"minimum rate above its maximum":       {[]string{"--min-rate", "200", "--max-rate", "100"}, `"--min-rate" (200) must not be greater than "--max-rate" (100)`},
		"maximum rate below its minimum":       {[]string{"--max-rate=100", "--min-rate=200"}, `"--min-rate" (200) must not be greater than "--max-rate" (100)`},
		"minimum host group above its maximum": {[]string{"--min-hostgroup", "20", "--max-hostgroup", "10"}, `"--min-hostgroup" (20) must not be greater than "--max-hostgroup" (10)`},
		// Nmap stops at the second flag and never reads the third.
		"host group corrected too late":         {[]string{"--min-hostgroup", "20", "--max-hostgroup", "10", "--max-hostgroup", "30"}, `"--min-hostgroup" (20) must not be greater than "--max-hostgroup" (10)`},
		"minimum parallelism above its maximum": {[]string{"--min-parallelism", "20", "--max-parallelism=10"}, `"--min-parallelism" (20) must not be greater than "--max-parallelism" (10)`},
	}
	for name, test := range refused {
		for field, profile := range map[string]ScannerProfile{
			"nmap_args":       {Engine: EngineNmap, NmapArgs: nmapArgsWith(test.tuning...)},
			"enrichment_args": {Engine: EngineNaabuNmap, EnrichmentArgs: nmapArgsWith(test.tuning...)},
		} {
			// The revision of a job keeps passing the contract, so the job loads
			// and scans as before.
			if err := ValidateScannerProfile(profile); err != nil {
				t.Errorf("%s: a stored revision with %s %q no longer validates: %v", name, field, test.tuning, err)
			}
			if _, err := RenderScannerProfilePreview(profile); err != nil {
				t.Errorf("%s: a stored revision with %s %q no longer renders: %v", name, field, test.tuning, err)
			}
			err := ValidateNewScannerProfile(profile)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("%s: a new profile with %s %q = %v, want %q", name, field, test.tuning, err, test.want)
				continue
			}
			var invalid *FieldValidationError
			if !errors.As(err, &invalid) || invalid.Field != field {
				t.Errorf("%s: error %v is not about %s", name, err, field)
			}
		}
	}

	for _, tuning := range [][]string{
		{"--host-timeout", "9999"}, {"--host-timeout", "9999.9"}, {"--host-timeout=10800s"}, {"--host-timeout", "10000s"}, {"--host-timeout", "10000ms"}, {"--host-timeout", "3h"},
		{"--initial-rtt-timeout", "49"}, {"--initial-rtt-timeout", "50s"}, {"--initial-rtt-timeout", "1ms"},
		{"--min-rtt-timeout", "49"}, {"--min-rtt-timeout", "50ms"}, {"--min-rtt-timeout", "2ms"},
		{"--max-rtt-timeout", "49.9"}, {"--max-rtt-timeout", "50s"}, {"--max-rtt-timeout", "5ms"}, {"--max-rtt-timeout", "0.005"},
		{"--scan-delay", "60"}, {"--scan-delay", "0"}, {"--scan-delay", "0.5ms"}, {"--max-scan-delay", "60"}, {"--max-scan-delay", "1m"},
		{"--min-rate", "100", "--max-rate", "100"}, {"--min-hostgroup", "10", "--max-hostgroup", "10"}, {"--min-parallelism", "10", "--max-parallelism", "10"},
		{"--min-rate", "100000"}, {"--max-rate", "1"}, {"--min-hostgroup", "1024"}, {"--max-parallelism", "1"}, {"--max-retries", "10"},
		// Nmap accepts these two although the first value is above the second.
		{"--min-rtt-timeout", "2s", "--max-rtt-timeout", "1s"}, {"--scan-delay", "10ms", "--max-scan-delay", "5ms"},
		// The values of different options are not compared.
		{"--min-rate", "200", "--max-hostgroup", "10", "--max-parallelism", "20"},
	} {
		for name, profile := range map[string]ScannerProfile{
			"nmap_args":       {Engine: EngineNmap, NmapArgs: nmapArgsWith(tuning...)},
			"enrichment_args": {Engine: EngineNaabuNmap, EnrichmentArgs: nmapArgsWith(tuning...)},
		} {
			if err := ValidateNewScannerProfile(profile); err != nil {
				t.Errorf("a new profile with %s %q = %v", name, tuning, err)
			}
		}
	}
}

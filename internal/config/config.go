package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crypt0rr/edgewatch/internal/addrspace"
	"github.com/robfig/cron/v3"
	"gopkg.in/yaml.v3"
)

type Duration time.Duration

func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	raw := node.Value
	if strings.HasSuffix(raw, "d") {
		days, err := strconv.ParseFloat(strings.TrimSuffix(raw, "d"), 64)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", node.Value, err)
		}
		*d = Duration(days * float64(24*time.Hour))
		return nil
	}
	v, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", node.Value, err)
	}
	*d = Duration(v)
	return nil
}
func (d Duration) Value() time.Duration { return time.Duration(d) }

type Config struct {
	Version       int           `yaml:"version"`
	Database      string        `yaml:"database"`
	Retention     Duration      `yaml:"retention"`
	Timezone      string        `yaml:"timezone"`
	Scheduler     Scheduler     `yaml:"scheduler"`
	Scanner       ScannerConfig `yaml:"scanner"`
	Log           LogConfig     `yaml:"log"`
	Web           Web           `yaml:"web"`
	Enrichment    Enrichment    `yaml:"enrichment"`
	Updates       Updates       `yaml:"updates"`
	Notifications Notifications `yaml:"notifications"`
	Backup        Backup        `yaml:"backup"`
	// Experimental is accepted only so that a configuration written for the
	// business units preview still starts; see ObsoleteSettings.
	Experimental obsoleteExperimental `yaml:"experimental"`
	Jobs         []Job                `yaml:"jobs"`
	// retentionSet distinguishes an omitted deployment setting (which keeps
	// the safe 90-day default) from an explicit zero value. It is populated
	// while decoding YAML and intentionally never serialized.
	retentionSet bool
}

// ScannerConfig contains deployment-wide safeguards for scanner execution.
// TargetExclusions is intentionally a list of CIDRs (or single IPs) rather
// than an allow-list: the default protects the host-network namespace from
// loopback and link-local destinations, while an explicit empty list is a
// deliberate administrator override for installations that need those
// targets.
type ScannerConfig struct {
	TargetExclusions []string `yaml:"target_exclusions"`
	// Sandbox is how scanner processes start: auto (the default) runs them as
	// an unprivileged identity when the runtime allows it, required refuses
	// scanner work otherwise, and off never confines them, including with
	// Landlock.
	Sandbox string `yaml:"sandbox"`
	// Landlock restricts the files scanner processes can open: auto (the
	// default) applies the restriction when the kernel provides Landlock,
	// required refuses scanner work otherwise, and off never applies it.
	Landlock string `yaml:"landlock"`
	// MaxJobHosts is the most addresses the targets of one job may expand
	// to when it scans, whatever the job's max_expanded_hosts allows. A
	// scan keeps a scope and a result for every address in the memory of
	// the daemon, which every business unit shares, so the deployment sets
	// it, never a unit. nil, when the key is omitted, is DefaultMaxJobHosts.
	MaxJobHosts *int `yaml:"max_job_hosts"`
}

// The scanner.max_job_hosts default and range. A scan of a /16 peaked at
// about 344 MB of the bundled compose.yaml's 512 MiB memory limit.
const (
	DefaultMaxJobHosts = 65_536
	MaxJobHostsLimit   = 1_000_000
)

// MaxJobHostsValue returns scanner.max_job_hosts, or DefaultMaxJobHosts when
// the key is omitted.
func (s ScannerConfig) MaxJobHostsValue() int {
	if s.MaxJobHosts == nil {
		return DefaultMaxJobHosts
	}
	return *s.MaxJobHosts
}

// The scanner.sandbox, scanner.landlock, and notifications.sandbox values.
const (
	ScannerSandboxAuto     = "auto"
	ScannerSandboxRequired = "required"
	ScannerSandboxOff      = "off"
)

// LogConfig controls the minimum level emitted by the daemon's structured
// JSON logger. The default is info; debug is useful while diagnosing a
// request or scan, while warn/error keep routine appliance output quiet.
type LogConfig struct {
	Level string `yaml:"level"`
}

var defaultTargetExclusions = []string{
	"127.0.0.0/8",
	"169.254.0.0/16",
	"::1/128",
	"fe80::/10",
}

// DefaultTargetExclusions returns a copy of the safe host-network defaults.
func DefaultTargetExclusions() []string {
	return append([]string(nil), defaultTargetExclusions...)
}

// Updates controls the optional outbound GitHub release check. The pointer
// preserves an omission-defaulted setting in the same way as RDAP.Enabled.
type Updates struct {
	Enabled *bool `yaml:"enabled"`
}

// obsoleteExperimental is the experimental section of the business units
// preview. Business units are always on, so its only key, business_units, is
// accepted and ignored whatever its value; the decoder still rejects every
// other key in the section.
type obsoleteExperimental struct {
	BusinessUnits *bool `yaml:"business_units"`
}

// Enrichment controls optional, on-demand metadata lookups. RDAP is enabled
// by default for backwards-compatible appliance installs; a pointer lets an
// operator explicitly disable outbound registry requests with enabled:false.
type Enrichment struct {
	RDAP RDAP `yaml:"rdap"`
}

type RDAP struct {
	Enabled *bool `yaml:"enabled"`
}

const defaultForwardedHeader = "x-forwarded-for"

const (
	// DefaultIPv6RateLimitPrefix is the prefix length by which the rate
	// limits group IPv6 client addresses when web.ipv6_rate_limit_prefix is
	// omitted. MinIPv6RateLimitPrefix is the shortest prefix it accepts: a
	// shorter one would group whole providers' networks.
	DefaultIPv6RateLimitPrefix = 64
	MinIPv6RateLimitPrefix     = 32
)

// Web contains the administrative HTTP listener settings. The listener is a
// loopback address unless AllowedPeers names the reverse proxies that may
// connect to another one; users who need remote access should put a TLS
// reverse proxy or an SSH tunnel in front of it.
type Web struct {
	Listen string `yaml:"listen"`
	// AllowedPeers contains the exact IP addresses, besides loopback, that
	// may connect to a Listen address that is not loopback. It is required
	// for such an address and has no effect on a loopback one.
	AllowedPeers    []string `yaml:"allowed_peers"`
	AuthKeyFile     string   `yaml:"auth_key_file"`
	SourceURL       string   `yaml:"source_url"`
	TrustedProxies  []string `yaml:"trusted_proxies"`
	ForwardedHeader string   `yaml:"forwarded_header"`
	// AllowedHosts contains the host names (without a scheme) that may be used
	// to reach the authenticated web API through a tunnel or reverse proxy.
	// Loopback IP literals and localhost are always accepted.
	AllowedHosts []string `yaml:"allowed_hosts"`
	// IPv6RateLimitPrefix is the prefix length by which the sign-in and
	// anonymous rate limits group IPv6 client addresses, so that every
	// address of one network shares a budget; 128 counts each address on
	// its own. nil, when the key is omitted, is DefaultIPv6RateLimitPrefix.
	// Audit records keep the full address.
	IPv6RateLimitPrefix *int `yaml:"ipv6_rate_limit_prefix"`
	// MaxLiveStreams is the number of live-update streams the deployment
	// keeps open at once, and MaxLiveStreamsPerUnit the most that one
	// business unit may hold once more than one unit is active. nil, when a
	// key is omitted, is DefaultMaxLiveStreams and
	// DefaultMaxLiveStreamsPerUnit, or MaxLiveStreams when that is lower.
	MaxLiveStreams        *int `yaml:"max_live_streams"`
	MaxLiveStreamsPerUnit *int `yaml:"max_live_streams_per_unit"`
	// Metrics is the opt-in Prometheus endpoint; see WebMetrics.
	Metrics WebMetrics `yaml:"metrics"`
}

// RateLimitIPv6Prefix returns web.ipv6_rate_limit_prefix, or
// DefaultIPv6RateLimitPrefix when the key is omitted.
func (w Web) RateLimitIPv6Prefix() int {
	if w.IPv6RateLimitPrefix == nil {
		return DefaultIPv6RateLimitPrefix
	}
	return *w.IPv6RateLimitPrefix
}

// The live-update stream limits of web.max_live_streams and
// web.max_live_streams_per_unit.
const (
	DefaultMaxLiveStreams        = 256
	DefaultMaxLiveStreamsPerUnit = 64
	MaxLiveStreamsLimit          = 4096
)

// LiveStreamLimits returns the deployment-wide live-update stream limit and
// the most streams one business unit may hold, with the defaults for the
// settings that are omitted.
func (w Web) LiveStreamLimits() (total, perUnit int) {
	total = DefaultMaxLiveStreams
	if w.MaxLiveStreams != nil {
		total = *w.MaxLiveStreams
	}
	perUnit = min(DefaultMaxLiveStreamsPerUnit, total)
	if w.MaxLiveStreamsPerUnit != nil {
		perUnit = *w.MaxLiveStreamsPerUnit
	}
	return total, perUnit
}

type Scheduler struct {
	MaxConcurrent      int   `yaml:"max_concurrent_scans"`
	MaxProbeCount      int64 `yaml:"max_probe_count"`
	MaxNaabuProbeCount int64 `yaml:"max_naabu_probe_count"`

	// Presence markers distinguish an omitted deployment limit (which keeps
	// the omission-compatible default) from an explicit zero. Explicit zero is
	// rejected by ValidateDeployment instead of being silently rewritten.
	maxConcurrentSet      bool
	maxProbeCountSet      bool
	maxNaabuProbeCountSet bool
}

// UnmarshalYAML records which scheduler limits were actually present. YAML's
// zero value is otherwise indistinguishable from omission when applyDefaults
// runs, allowing an explicit unsafe zero to turn into a different setting.
func (s *Scheduler) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("scheduler must be a mapping")
	}
	allowed := map[string]bool{
		"max_concurrent_scans":  true,
		"max_probe_count":       true,
		"max_naabu_probe_count": true,
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index].Value
		if !allowed[key] {
			return fmt.Errorf("scheduler: field %q not found", key)
		}
	}
	type plain Scheduler
	var value plain
	if err := node.Decode(&value); err != nil {
		return err
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		// YAML decodes an explicit null into the zero value. Treat null exactly
		// like omission for omission-defaulted scheduler limits.
		if node.Content[index+1].Tag == "!!null" {
			continue
		}
		switch node.Content[index].Value {
		case "max_concurrent_scans":
			value.maxConcurrentSet = true
		case "max_probe_count":
			value.maxProbeCountSet = true
		case "max_naabu_probe_count":
			value.maxNaabuProbeCountSet = true
		}
	}
	*s = Scheduler(value)
	return nil
}

type Notifications struct {
	URLs              []string `yaml:"urls"`
	URLsFile          string   `yaml:"urls_file"`
	EncryptionKeyFile string   `yaml:"encryption_key_file"`
	// Sandbox is how the notification process starts: auto (the default)
	// runs it as an unprivileged identity without capabilities, restricted
	// with Landlock when the kernel provides it, required refuses to deliver
	// notifications without the identity, and off never confines it.
	Sandbox string `yaml:"sandbox"`
}
type Job struct {
	Name              string    `yaml:"name"`
	Schedule          string    `yaml:"schedule"`
	Timezone          string    `yaml:"timezone"`
	RunOnStart        *bool     `yaml:"run_on_start"`
	AssumeAlive       *bool     `yaml:"assume_alive"`
	Targets           []string  `yaml:"targets"`
	DNSComparisonMode string    `yaml:"dns_comparison_mode,omitempty" json:"dns_comparison_mode,omitempty"`
	MaxExpandedHosts  int       `yaml:"max_expanded_hosts"`
	TCP               *Protocol `yaml:"tcp"`
	UDP               *Protocol `yaml:"udp"`
	Timing            string    `yaml:"timing"`
	Timeout           Duration  `yaml:"timeout"`
	ResumeWindow      Duration  `yaml:"resume_window"`
	Baseline          Baseline  `yaml:"baseline"`
	Change            Change    `yaml:"change"`
	AllowHighCost     bool      `yaml:"allow_high_cost,omitempty"`
	// NotificationDestinations contains stable destination identifiers selected
	// for this job. A nil value preserves the legacy behavior of delivering to
	// every globally enabled destination; an explicit empty list disables
	// notifications for the job. Destination secrets never live in the job.
	// Keep the JSON field when the slice is explicitly empty. The nil versus
	// empty distinction is the difference between legacy global routing and a
	// deliberately silent job, so persistence must not let encoding/json's
	// omitempty collapse the two states.
	NotificationDestinations []string `yaml:"notification_destinations,omitempty" json:"notification_destinations"`
	legacySecurityHash       string
}
type Protocol struct {
	Ports            string `yaml:"ports"`
	Mode             string `yaml:"mode,omitempty"`
	ServiceDetection bool   `yaml:"service_detection"`
	// Engine selects the TCP scanner. An empty value is intentionally treated
	// as nmap so legacy jobs and direct callers retain their exact behaviour;
	// the web editor explicitly selects the Naabu profile for new jobs. UDP is
	// always handled by Nmap.
	Engine          string        `yaml:"engine,omitempty" json:"engine,omitempty"`
	ProfileID       string        `yaml:"profile_id,omitempty" json:"profile_id,omitempty"`
	ProfileRevision int64         `yaml:"profile_revision,omitempty" json:"profile_revision,omitempty"`
	Naabu           *NaabuOptions `yaml:"naabu,omitempty" json:"naabu,omitempty"`
	NaabuArgs       []string      `yaml:"naabu_args,omitempty" json:"naabu_args,omitempty"`
	// NmapArgs and EnrichmentArgs are validated argv fragments from an
	// administrator-managed scanner profile. They are never interpreted by a
	// shell and are intentionally kept separate so a discovery profile cannot
	// alter target selection or output handling.
	NmapArgs       []string          `yaml:"nmap_args,omitempty" json:"nmap_args,omitempty"`
	EnrichmentArgs []string          `yaml:"enrichment_args,omitempty" json:"enrichment_args,omitempty"`
	NSEProfile     string            `yaml:"nse_profile,omitempty" json:"nse_profile,omitempty"`
	NSEArgs        map[string]string `yaml:"nse_args,omitempty" json:"nse_args,omitempty"`
}

// NaabuOptions are the bounded execution controls that can be captured in a
// job revision. The scanner profile API validates these values before they
// reach a job; keeping the type in config also makes persisted job JSON
// forwards-compatible with older binaries (unknown fields are ignored when
// reading historical JSON).
type NaabuOptions struct {
	// JSON intentionally keeps zero/false values present. A profile is an
	// explicit revisioned contract, so `retries: 0`, `warm_up_seconds: 0`, and
	// `verify: false` must survive a SQLite round trip instead of being
	// mistaken for an omitted value and defaulted back on load. YAML retains
	// omission-friendly tags for deployment compatibility.
	ScanType         string `yaml:"scan_type,omitempty" json:"scan_type"`
	Rate             int    `yaml:"rate,omitempty" json:"rate"`
	Workers          int    `yaml:"workers,omitempty" json:"workers"`
	Retries          int    `yaml:"retries,omitempty" json:"retries"`
	TimeoutMS        int    `yaml:"timeout_ms,omitempty" json:"timeout_ms"`
	WarmUpSeconds    int    `yaml:"warm_up_seconds,omitempty" json:"warm_up_seconds"`
	Verify           bool   `yaml:"verify,omitempty" json:"verify"`
	AddressBatchSize int    `yaml:"address_batch_size,omitempty" json:"address_batch_size"`
	// Presence markers let YAML/JSON distinguish an intentional zero from an
	// omitted value for fields whose safe default is non-zero. They are kept
	// out of the public representation and only influence default resolution.
	RateSet             bool `yaml:"-" json:"-"`
	WorkersSet          bool `yaml:"-" json:"-"`
	RetriesSet          bool `yaml:"-" json:"-"`
	TimeoutMSSet        bool `yaml:"-" json:"-"`
	WarmUpSecondsSet    bool `yaml:"-" json:"-"`
	VerifySet           bool `yaml:"-" json:"-"`
	AddressBatchSizeSet bool `yaml:"-" json:"-"`
}

// UnmarshalYAML keeps deployment configuration strict even though the
// presence markers above are implementation details. yaml.Decoder's
// KnownFields setting does not recurse through a custom unmarshaler, so check
// the supported keys explicitly before decoding the alias.
func (o *NaabuOptions) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("naabu options must be a mapping")
	}
	allowed := map[string]bool{"scan_type": true, "rate": true, "workers": true, "retries": true, "timeout_ms": true, "warm_up_seconds": true, "verify": true, "address_batch_size": true}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index].Value
		if !allowed[key] {
			return fmt.Errorf("naabu options: field %q not found", key)
		}
	}
	type plain NaabuOptions
	var value plain
	if err := node.Decode(&value); err != nil {
		return err
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		// YAML decodes an explicit null into the zero value. Treat null exactly
		// like omission for omission-defaulted Naabu options; otherwise a
		// configuration such as `rate: null` would mark the field as present and
		// suppress the safe runtime default.
		if node.Content[index+1].Tag == "!!null" {
			continue
		}
		switch node.Content[index].Value {
		case "rate":
			value.RateSet = true
		case "workers":
			value.WorkersSet = true
		case "retries":
			value.RetriesSet = true
		case "timeout_ms":
			value.TimeoutMSSet = true
		case "warm_up_seconds":
			value.WarmUpSecondsSet = true
		case "verify":
			value.VerifySet = true
		case "address_batch_size":
			value.AddressBatchSizeSet = true
		}
	}
	*o = NaabuOptions(value)
	return nil
}

// UnmarshalJSON mirrors UnmarshalYAML for profile API payloads. The markers
// are deliberately not marshaled back to clients.
func (o *NaabuOptions) UnmarshalJSON(data []byte) error {
	type plain NaabuOptions
	var value plain
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	isPresent := func(name string) bool {
		raw, ok := fields[name]
		return ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
	}
	value.RetriesSet = isPresent("retries")
	value.RateSet = isPresent("rate")
	value.WorkersSet = isPresent("workers")
	value.TimeoutMSSet = isPresent("timeout_ms")
	value.WarmUpSecondsSet = isPresent("warm_up_seconds")
	value.VerifySet = isPresent("verify")
	value.AddressBatchSizeSet = isPresent("address_batch_size")
	*o = NaabuOptions(value)
	return nil
}

// ScannerProfile describes the safe command surface exposed to the web
// console. Profiles are persisted by the store package; the config shape is
// shared with jobs so a job revision contains the exact effective settings.
type ScannerProfile struct {
	Engine             string                  `json:"engine"`
	Naabu              NaabuOptions            `json:"naabu"`
	NaabuArgs          []string                `json:"naabu_args,omitempty"`
	NmapArgs           []string                `json:"nmap_args,omitempty"`
	EnrichmentArgs     []string                `json:"enrichment_args,omitempty"`
	NSEProfile         string                  `json:"nse_profile,omitempty"`
	NSEArgs            map[string]string       `json:"nse_args,omitempty"`
	OperatorAdjustable []string                `json:"operator_adjustable,omitempty"`
	OperatorBounds     map[string]NumericBound `json:"operator_bounds,omitempty"`
	Description        string                  `json:"description,omitempty"`
}

// NumericBound is an administrator-selected inclusive range for a Naabu
// execution field that operators may tune on an individual job. Bounds are
// validated against the product-wide safety limits before a profile is saved.
type NumericBound struct {
	Min int `json:"min"`
	Max int `json:"max"`
}
type Baseline struct {
	Samples int `yaml:"samples"`
}
type Change struct {
	Confirmations int `yaml:"confirmations"`
}

var (
	envOnly       = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$`)
	envExpression = regexp.MustCompile(`\$\{[^}]*\}`)
)

// notificationURLsFileMaxBytes bounds the deployment-managed secret file.
// A notification URL is short, so allowing an unbounded read here would only
// make a typo or a mounted log/archive file an avoidable startup hazard.
const notificationURLsFileMaxBytes = 1 << 20

func Load(path string) (*Config, error) {
	cfg, err := decode(path)
	if err != nil {
		return nil, err
	}
	if err := resolveNotifications(cfg); err != nil {
		return nil, err
	}
	// YAML jobs are retained only as inactive migration hints. Their shape is
	// still decoded strictly, but semantic validation belongs to web-managed
	// jobs and must not prevent an installation from starting.
	if err := cfg.ValidateDeployment(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// LoadForAdmin reads only the deployment values required to open the database
// for host-authorized recovery commands. It deliberately skips notification
// secret loading, web-listener validation, and inactive legacy-job validation so
// recovery remains available when monitor configuration is broken.
func LoadForAdmin(path string) (*Config, error) {
	cfg, err := decode(path)
	if err != nil {
		return nil, err
	}
	if cfg.Version != 1 {
		return nil, fmt.Errorf("unsupported config version %d", cfg.Version)
	}
	if cfg.Database == "" {
		return nil, fmt.Errorf("database path is required")
	}
	return cfg, nil
}

func decode(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	// yaml's zero value cannot distinguish `retention: 0` from omission. Read
	// the already-loaded document tree solely to retain that presence bit; the
	// strict decoder above remains authoritative for field validation.
	var document yaml.Node
	if err := yaml.Unmarshal(b, &document); err != nil {
		return nil, err
	}
	if len(document.Content) > 0 {
		root := document.Content[0]
		if root.Kind == yaml.MappingNode {
			for index := 0; index+1 < len(root.Content); index += 2 {
				if root.Content[index].Value == "retention" && root.Content[index+1].Tag != "!!null" {
					cfg.retentionSet = true
					break
				}
			}
		}
	}
	var trailing yaml.Node
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("configuration must contain exactly one YAML document")
		}
		return nil, fmt.Errorf("read trailing YAML document: %w", err)
	}
	applyDefaults(&cfg)
	return &cfg, nil
}

func resolveNotifications(cfg *Config) error {
	for i, raw := range cfg.Notifications.URLs {
		value, err := resolveNotificationURL(raw)
		if err != nil {
			return fmt.Errorf("notification URL %d: %w", i+1, err)
		}
		cfg.Notifications.URLs[i] = value
	}
	if cfg.Notifications.URLsFile != "" {
		secret, err := readNotificationURLsFile(cfg.Notifications.URLsFile)
		if err != nil {
			return fmt.Errorf("read notification URLs file: %w", err)
		}
		for _, line := range strings.Split(string(secret), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				value, resolveErr := resolveNotificationURL(line)
				if resolveErr != nil {
					return fmt.Errorf("notification URL file entry: %w", resolveErr)
				}
				cfg.Notifications.URLs = append(cfg.Notifications.URLs, value)
			}
		}
	}
	return nil
}

func resolveNotificationURL(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if match := envOnly.FindStringSubmatch(value); match != nil {
		envValue, ok := os.LookupEnv(match[1])
		if !ok || strings.TrimSpace(envValue) == "" {
			return "", fmt.Errorf("environment variable %s is unset or empty", match[1])
		}
		envValue = strings.TrimSpace(envValue)
		if envExpression.MatchString(envValue) || strings.Contains(envValue, "${") {
			return "", fmt.Errorf("environment variable %s contains an unresolved expression", match[1])
		}
		return envValue, nil
	}
	// Only a complete URL may be supplied through an environment variable.
	// Reject a partially expanded expression rather than passing a value that
	// looks like a valid destination but still contains secret placeholders.
	if strings.Contains(value, "${") || envExpression.MatchString(value) {
		return "", errors.New("contains an unsupported or partially expanded environment expression")
	}
	return value, nil
}

func readNotificationURLsFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("notification URLs file must be a regular file")
	}
	perm := info.Mode().Perm()
	if perm != 0o400 && perm != 0o600 {
		return nil, fmt.Errorf("notification URLs file permissions are unsafe (want 0400 or 0600, got %04o)", perm)
	}
	if info.Size() > notificationURLsFileMaxBytes {
		return nil, fmt.Errorf("notification URLs file exceeds %d-byte limit", notificationURLsFileMaxBytes)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, notificationURLsFileMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(content) > notificationURLsFileMaxBytes {
		return nil, fmt.Errorf("notification URLs file exceeds %d-byte limit", notificationURLsFileMaxBytes)
	}
	return content, nil
}

func applyDefaults(c *Config) {
	if c.Version == 0 {
		c.Version = 1
	}
	if c.Database == "" {
		c.Database = "/var/lib/edgewatch/edgewatch.db"
	}
	if c.Retention == 0 && !c.retentionSet {
		c.Retention = Duration(90 * 24 * time.Hour)
	}
	c.Timezone = strings.TrimSpace(c.Timezone)
	if c.Scheduler.MaxConcurrent == 0 && !c.Scheduler.maxConcurrentSet {
		c.Scheduler.MaxConcurrent = 1
	}
	if c.Scheduler.MaxProbeCount == 0 && !c.Scheduler.maxProbeCountSet {
		c.Scheduler.MaxProbeCount = DefaultMaxProbeCount
	}
	if c.Scheduler.MaxNaabuProbeCount == 0 && !c.Scheduler.maxNaabuProbeCountSet {
		c.Scheduler.MaxNaabuProbeCount = DefaultNaabuMaxProbeCount
	}
	if c.Scanner.TargetExclusions == nil {
		c.Scanner.TargetExclusions = DefaultTargetExclusions()
	}
	c.Scanner.Sandbox = strings.ToLower(strings.TrimSpace(c.Scanner.Sandbox))
	if c.Scanner.Sandbox == "" {
		c.Scanner.Sandbox = ScannerSandboxAuto
	}
	c.Scanner.Landlock = strings.ToLower(strings.TrimSpace(c.Scanner.Landlock))
	if c.Scanner.Landlock == "" {
		c.Scanner.Landlock = ScannerSandboxAuto
	}
	c.Notifications.Sandbox = strings.ToLower(strings.TrimSpace(c.Notifications.Sandbox))
	if c.Notifications.Sandbox == "" {
		c.Notifications.Sandbox = ScannerSandboxAuto
	}
	if strings.TrimSpace(c.Log.Level) == "" {
		c.Log.Level = "info"
	}
	if c.Web.Listen == "" {
		c.Web.Listen = "127.0.0.1:8080"
	}
	if strings.TrimSpace(c.Web.ForwardedHeader) == "" {
		c.Web.ForwardedHeader = defaultForwardedHeader
	} else {
		c.Web.ForwardedHeader = strings.ToLower(strings.TrimSpace(c.Web.ForwardedHeader))
	}
	if c.Enrichment.RDAP.Enabled == nil {
		enabled := true
		c.Enrichment.RDAP.Enabled = &enabled
	}
	if c.Updates.Enabled == nil {
		enabled := true
		c.Updates.Enabled = &enabled
	}
	applyBackupDefaults(&c.Backup)
	for i := range c.Jobs {
		j := &c.Jobs[i]
		if j.DNSComparisonMode == "" {
			j.DNSComparisonMode = DNSComparisonAddressSensitive
		}
		if j.RunOnStart == nil {
			runOnStart := false
			j.RunOnStart = &runOnStart
		}
		if j.Timezone == "" {
			j.Timezone = "UTC"
		}
		if j.MaxExpandedHosts == 0 {
			j.MaxExpandedHosts = 256
		}
		if j.Timing == "" {
			j.Timing = "balanced"
		}
		if j.Timeout == 0 {
			j.Timeout = Duration(time.Hour)
		}
		if j.ResumeWindow == 0 {
			j.ResumeWindow = Duration(8 * 24 * time.Hour)
		}
		if j.AssumeAlive == nil {
			assumeAlive := true
			j.AssumeAlive = &assumeAlive
		}
		if j.Baseline.Samples == 0 {
			j.Baseline.Samples = 1
		}
		if j.Change.Confirmations == 0 {
			j.Change.Confirmations = 1
		}
		if j.TCP != nil {
			if j.TCP.Engine == "" {
				j.TCP.Engine = "nmap"
			}
			if j.TCP.Mode == "" {
				// Naabu discovery and its Nmap confirmation share the
				// least-privilege connect default. Nmap-only jobs retain the
				// historical SYN default. Explicit modes are never changed.
				if j.TCP.Engine == EngineNaabuNmap {
					j.TCP.Mode = "connect"
				} else {
					j.TCP.Mode = "syn"
				}
			}
			if j.TCP.Engine == "naabu_nmap" {
				// Naabu's discovery scope is deliberately not user-tunable. Keep
				// the job model truthful even when an older API/client persisted a
				// custom Nmap-looking port expression.
				j.TCP.Ports = NaabuFullPortExpression
				if j.TCP.Naabu == nil {
					j.TCP.Naabu = &NaabuOptions{}
				}
				applyNaabuDefaults(j.TCP.Naabu)
			}
		}
	}
}

const (
	EngineNmap      = "nmap"
	EngineNaabuNmap = "naabu_nmap"
	// DNSComparisonAddressSensitive retains the historical behavior: resolved
	// answer membership and effective-host state are part of the comparison.
	DNSComparisonAddressSensitive = "address_sensitive"
	// DNSComparisonAggregate compares the logical target's aggregate port and
	// service surface without treating individual DNS answers as monitored
	// identities.
	DNSComparisonAggregate = "aggregate"
	// Naabu always owns a complete TCP discovery pass. The Nmap port
	// expression on a Naabu job is normalized to this value so persisted jobs,
	// API responses, estimates, and security hashes cannot imply a partial
	// discovery scope.
	NaabuFullPortExpression = "1-65535"
)

func applyNaabuDefaults(options *NaabuOptions) {
	if options == nil {
		return
	}
	if options.ScanType == "" {
		options.ScanType = "connect"
	}
	if options.Rate == 0 && !options.RateSet {
		options.Rate = 1000
	}
	if options.Workers == 0 && !options.WorkersSet {
		options.Workers = 25
	}
	if options.Retries == 0 && !options.RetriesSet {
		options.Retries = 3
	}
	if options.TimeoutMS == 0 && !options.TimeoutMSSet {
		options.TimeoutMS = 1000
	}
	if options.WarmUpSeconds == 0 && !options.WarmUpSecondsSet {
		options.WarmUpSeconds = 2
	}
	if !options.VerifySet && !options.Verify {
		options.Verify = true
	}
	if options.AddressBatchSize == 0 && !options.AddressBatchSizeSet {
		options.AddressBatchSize = 16
	}
}

// ApplyNaabuDefaultsForScanner is kept as a small exported adapter for the
// scanner package. Job normalization normally applies these defaults, but
// callers may execute a standalone profile/options value in tests or tooling.
func ApplyNaabuDefaultsForScanner(options *NaabuOptions) { applyNaabuDefaults(options) }

// RDAPEnabled resolves the omission-defaulted deployment setting.
func (c Config) RDAPEnabled() bool {
	return c.Enrichment.RDAP.Enabled == nil || *c.Enrichment.RDAP.Enabled
}

// UpdatesEnabled resolves the omission-defaulted deployment setting.
func (c Config) UpdatesEnabled() bool {
	return c.Updates.Enabled == nil || *c.Updates.Enabled
}

// ObsoleteSettings lists the settings in config.yaml that no longer have an
// effect, by their YAML paths, so that the daemon can ask the operator to
// remove them. experimental.business_units is one: business units are
// always on.
func (c Config) ObsoleteSettings() []string {
	if c.Experimental.BusinessUnits != nil {
		return []string{"experimental.business_units"}
	}
	return nil
}

// LogLevel resolves the omission-defaulted structured logging level.
func (c Config) LogLevel() string {
	level := strings.ToLower(strings.TrimSpace(c.Log.Level))
	if level == "" {
		return "info"
	}
	return level
}

// Location resolves the optional IANA deployment timezone. When it is set,
// daemon log timestamps, CLI status times, notification text, the web console,
// and the default timezone of new jobs follow it. It returns a nil location and
// no error when timezone is omitted, so callers keep their previous behavior:
// the process timezone (UTC in the container image) on the host and each
// browser's own timezone in the web console. "Local" is rejected because it
// names the host's zone rather than a portable IANA zone the console can render.
func (c Config) Location() (*time.Location, error) {
	name := strings.TrimSpace(c.Timezone)
	if name == "" {
		return nil, nil
	}
	if strings.EqualFold(name, "Local") {
		return nil, fmt.Errorf("timezone must be an IANA time zone name such as Europe/Amsterdam, not %q", name)
	}
	location, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("timezone must be an IANA time zone name such as Europe/Amsterdam: %w", err)
	}
	return location, nil
}

// MaxJobNameRunes bounds job names. Every event, scan row, and notification
// carries the job name, so an unbounded name could push the event payload
// past model.EventPayloadLimit and make every event write for the job fail,
// including scan finalization. The console editor enforces the same limit.
const MaxJobNameRunes = 200

// validateJobName rejects over-long names and control characters. It never
// quotes the name, so a rejected megabyte-sized value is not echoed back.
func validateJobName(name string) error {
	if utf8.RuneCountInString(name) > MaxJobNameRunes {
		return fmt.Errorf("job name must be at most %d characters", MaxJobNameRunes)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return errors.New("job name must not contain control characters")
		}
	}
	return nil
}

func (c Config) Validate() error {
	if err := c.ValidateDeployment(); err != nil {
		return err
	}
	seen := map[string]bool{}
	parser := cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)
	for _, rawJob := range c.Jobs {
		// Apply the same omission defaults here as Load/ValidateJob. Direct
		// callers frequently construct a Config value in tests or recovery
		// tooling, and legacy TCP records omit the engine field by design.
		j := NormalizeJob(rawJob)
		// Check the bound before any message below quotes the name.
		if err := validateJobName(j.Name); err != nil {
			return NewFieldValidationError("name", err)
		}
		if j.Name == "" || seen[j.Name] {
			return NewFieldValidationError("name", fmt.Errorf("job names must be non-empty and unique: %q", j.Name))
		}
		seen[j.Name] = true
		location, err := time.LoadLocation(j.Timezone)
		if err != nil {
			return NewFieldValidationError("timezone", fmt.Errorf("job %s: invalid timezone: %w", j.Name, err))
		}
		schedule := strings.TrimSpace(j.Schedule)
		if strings.HasPrefix(schedule, "TZ=") || strings.HasPrefix(schedule, "CRON_TZ=") {
			return NewFieldValidationError("schedule", fmt.Errorf("job %s: schedule must contain five cron fields; set timezone in the timezone field", j.Name))
		}
		parsed, err := parser.Parse(schedule)
		if err != nil {
			return NewFieldValidationError("schedule", fmt.Errorf("job %s: invalid schedule: %w", j.Name, err))
		}
		if parsed.Next(time.Now().UTC().In(location)).IsZero() {
			return NewFieldValidationError("schedule", fmt.Errorf("job %s: schedule never fires", j.Name))
		}
		if len(j.Targets) == 0 {
			return NewFieldValidationError("targets", fmt.Errorf("job %s: at least one target is required", j.Name))
		}
		if j.DNSComparisonMode != DNSComparisonAddressSensitive && j.DNSComparisonMode != DNSComparisonAggregate {
			return NewFieldValidationError("dns_comparison_mode", fmt.Errorf("job %s: dns_comparison_mode must be %q or %q", j.Name, DNSComparisonAddressSensitive, DNSComparisonAggregate))
		}
		if j.TCP == nil && j.UDP == nil {
			return NewFieldValidationError("protocols", fmt.Errorf("job %s: tcp or udp must be configured", j.Name))
		}
		if j.MaxExpandedHosts < 1 || j.MaxExpandedHosts > 1_000_000 {
			return NewFieldValidationError("max_expanded_hosts", fmt.Errorf("job %s: max_expanded_hosts out of range", j.Name))
		}
		if j.Baseline.Samples < 1 || j.Baseline.Samples > 100 {
			return NewFieldValidationError("baseline", fmt.Errorf("job %s: baseline samples must be 1..100", j.Name))
		}
		if j.Change.Confirmations < 1 || j.Change.Confirmations > 100 {
			return NewFieldValidationError("confirmations", fmt.Errorf("job %s: change confirmations must be 1..100", j.Name))
		}
		if j.Timeout.Value() < time.Second || j.Timeout.Value() > 30*24*time.Hour {
			return NewFieldValidationError("timeout", fmt.Errorf("job %s: timeout must be between 1s and 30d", j.Name))
		}
		if j.ResumeWindow.Value() < time.Hour || j.ResumeWindow.Value() > 30*24*time.Hour {
			return NewFieldValidationError("resume_window", fmt.Errorf("job %s: resume_window must be between 1h and 30d", j.Name))
		}
		if j.Timing != "conservative" && j.Timing != "balanced" && j.Timing != "fast" {
			return NewFieldValidationError("timing", fmt.Errorf("job %s: timing must be conservative, balanced, or fast", j.Name))
		}
		targets := map[string]bool{}
		for _, target := range j.Targets {
			var targetErr error
			if c.Scanner.TargetExclusions != nil {
				targetErr = validateTargetWithExclusions(target, c.Scanner.TargetExclusions)
			} else {
				targetErr = validateTarget(target)
			}
			if targetErr != nil {
				return NewFieldValidationError("targets", fmt.Errorf("job %s: %w", j.Name, targetErr))
			}
			canonical := CanonicalTarget(target)
			if targets[canonical] {
				return NewFieldValidationError("targets", fmt.Errorf("job %s: duplicate target %q", j.Name, target))
			}
			targets[canonical] = true
		}
		if j.TCP != nil {
			if _, err := ParsePorts(j.TCP.Ports); err != nil {
				return NewFieldValidationError("ports", fmt.Errorf("job %s tcp: %w", j.Name, err))
			}
			if j.TCP.Mode != "syn" && j.TCP.Mode != "connect" {
				return NewFieldValidationError("tcp", fmt.Errorf("job %s: tcp mode must be syn or connect", j.Name))
			}
			if j.TCP.Engine != "" && j.TCP.Engine != EngineNmap && j.TCP.Engine != EngineNaabuNmap {
				return NewFieldValidationError("tcp", fmt.Errorf("job %s: tcp engine must be nmap or naabu_nmap", j.Name))
			}
			if j.TCP.Engine == EngineNaabuNmap {
				if j.TCP.Naabu == nil {
					return NewFieldValidationError("tcp", fmt.Errorf("job %s: naabu options are required for naabu_nmap", j.Name))
				}
				if err := ValidateNaabuOptions(*j.TCP.Naabu); err != nil {
					return fmt.Errorf("job %s tcp naabu: %w", j.Name, err)
				}
				// The scanner refuses this combination on every run, so
				// reject it when the job is saved instead.
				if j.TCP.Naabu.ScanType == "connect" && !j.AssumesAlive() {
					return NewFieldValidationError("assume_alive", fmt.Errorf("job %s: Naabu connect discovery requires assume_alive; keep it enabled, or use Nmap only for host discovery", j.Name))
				}
				if j.TCP.Mode != "syn" && j.TCP.Mode != "connect" {
					return NewFieldValidationError("tcp", fmt.Errorf("job %s: tcp mode must be syn or connect", j.Name))
				}
			}
			profile := ScannerProfile{Engine: j.TCP.Engine, NaabuArgs: j.TCP.NaabuArgs, NmapArgs: j.TCP.NmapArgs, EnrichmentArgs: j.TCP.EnrichmentArgs, NSEProfile: j.TCP.NSEProfile, NSEArgs: j.TCP.NSEArgs}
			if j.TCP.Naabu != nil {
				profile.Naabu = *j.TCP.Naabu
			}
			if err := ValidateScannerProfile(profile); err != nil {
				return fmt.Errorf("job %s scanner profile: %w", j.Name, err)
			}
		}
		if j.UDP != nil {
			if _, err := ParsePorts(j.UDP.Ports); err != nil {
				return NewFieldValidationError("ports", fmt.Errorf("job %s udp: %w", j.Name, err))
			}
			if j.UDP.Mode != "" {
				return NewFieldValidationError("udp", fmt.Errorf("job %s: udp mode is not configurable", j.Name))
			}
			if j.UDP.Engine != "" && j.UDP.Engine != EngineNmap {
				return NewFieldValidationError("udp", fmt.Errorf("job %s: udp engine must be nmap", j.Name))
			}
			if err := ValidateScannerProfile(ScannerProfile{Engine: EngineNmap, NmapArgs: j.UDP.NmapArgs, EnrichmentArgs: j.UDP.EnrichmentArgs, NSEProfile: j.UDP.NSEProfile, NSEArgs: j.UDP.NSEArgs}); err != nil {
				return fmt.Errorf("job %s udp scanner profile: %w", j.Name, err)
			}
		}
	}
	return nil
}

// ValidateNaabuOptions constrains the command surface exposed through job
// profiles. EdgeWatch deliberately supports only the controls it can report,
// cancel, and resume safely; arbitrary Naabu flags remain unavailable.
func ValidateNaabuOptions(options NaabuOptions) error {
	if options.ScanType != "connect" && options.ScanType != "syn" {
		return NewFieldValidationError("scan_type", fmt.Errorf("scan_type must be connect or syn"))
	}
	if options.Rate < 1 || options.Rate > 100_000 {
		return NewFieldValidationError("rate", fmt.Errorf("rate must be between 1 and 100000"))
	}
	if options.Workers < 1 || options.Workers > 1024 {
		return NewFieldValidationError("workers", fmt.Errorf("workers must be between 1 and 1024"))
	}
	if options.Retries < 0 || options.Retries > 10 {
		return NewFieldValidationError("retries", fmt.Errorf("retries must be between 0 and 10"))
	}
	if options.TimeoutMS < 100 || options.TimeoutMS > 60_000 {
		return NewFieldValidationError("timeout_ms", fmt.Errorf("timeout_ms must be between 100 and 60000"))
	}
	if options.WarmUpSeconds < 0 || options.WarmUpSeconds > 60 {
		return NewFieldValidationError("warm_up_seconds", fmt.Errorf("warm_up_seconds must be between 0 and 60"))
	}
	if options.AddressBatchSize < 1 || options.AddressBatchSize > 256 {
		return NewFieldValidationError("address_batch_size", fmt.Errorf("address_batch_size must be between 1 and 256"))
	}
	return nil
}

// ValidateDeployment checks only settings used to run the appliance itself.
// YAML jobs are intentionally excluded because those entries are inactive in
// web-managed mode.
func (c Config) ValidateDeployment() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d", c.Version)
	}
	if c.Database == "" {
		return fmt.Errorf("database path is required")
	}
	if c.Retention.Value() < 24*time.Hour {
		return fmt.Errorf("retention must be at least 24h")
	}
	location, err := c.Location()
	if err != nil {
		return err
	}
	if c.Scheduler.MaxConcurrent < 1 || c.Scheduler.MaxConcurrent > 64 {
		return fmt.Errorf("max_concurrent_scans must be between 1 and 64")
	}
	probeBudget := c.Scheduler.MaxProbeCount
	if probeBudget == 0 && !c.Scheduler.maxProbeCountSet {
		probeBudget = DefaultMaxProbeCount
	}
	if probeBudget < 1 || probeBudget > MaxProbeCountLimit {
		return fmt.Errorf("max_probe_count must be between 1 and %d", MaxProbeCountLimit)
	}
	naabuProbeBudget := c.Scheduler.MaxNaabuProbeCount
	if naabuProbeBudget == 0 && !c.Scheduler.maxNaabuProbeCountSet {
		naabuProbeBudget = DefaultNaabuMaxProbeCount
	}
	if naabuProbeBudget < 1 || naabuProbeBudget > MaxProbeCountLimit {
		return fmt.Errorf("max_naabu_probe_count must be between 1 and %d", MaxProbeCountLimit)
	}
	if err := c.Web.validateListen(); err != nil {
		return err
	}
	if total, perUnit := c.Web.LiveStreamLimits(); total < 1 || total > MaxLiveStreamsLimit {
		return fmt.Errorf("web.max_live_streams must be between 1 and %d", MaxLiveStreamsLimit)
	} else if perUnit < 1 || perUnit > total {
		return fmt.Errorf("web.max_live_streams_per_unit must be between 1 and web.max_live_streams (%d)", total)
	}
	if err := c.Web.Metrics.validate(); err != nil {
		return err
	}
	if c.Web.SourceURL != "" {
		source, err := url.Parse(c.Web.SourceURL)
		if err != nil || len(c.Web.SourceURL) > 2048 || source.Scheme != "https" || source.Hostname() == "" || source.User != nil || source.RawQuery != "" || source.Fragment != "" || source.Opaque != "" || strings.TrimSpace(c.Web.SourceURL) != c.Web.SourceURL {
			return fmt.Errorf("web.source_url must be an absolute HTTPS URL without credentials, a query, or a fragment (maximum 2048 bytes)")
		}
	}
	if _, err := ParseTargetExclusions(c.Scanner.TargetExclusions); err != nil {
		return fmt.Errorf("scanner.target_exclusions: %w", err)
	}
	switch c.Scanner.Sandbox {
	case "", ScannerSandboxAuto, ScannerSandboxRequired, ScannerSandboxOff:
	default:
		return fmt.Errorf("scanner.sandbox must be auto, required, or off")
	}
	switch c.Scanner.Landlock {
	case "", ScannerSandboxAuto, ScannerSandboxRequired, ScannerSandboxOff:
	default:
		return fmt.Errorf("scanner.landlock must be auto, required, or off")
	}
	if c.Scanner.MaxJobHosts != nil && (*c.Scanner.MaxJobHosts < 1 || *c.Scanner.MaxJobHosts > MaxJobHostsLimit) {
		return fmt.Errorf("scanner.max_job_hosts must be between 1 and %d", MaxJobHostsLimit)
	}
	if c.Scanner.Landlock == ScannerSandboxRequired && c.Scanner.Sandbox == ScannerSandboxOff {
		return fmt.Errorf("scanner.landlock cannot be required while scanner.sandbox is off, which turns off Landlock too")
	}
	switch c.Notifications.Sandbox {
	case "", ScannerSandboxAuto, ScannerSandboxRequired, ScannerSandboxOff:
	default:
		return fmt.Errorf("notifications.sandbox must be auto, required, or off")
	}
	if err := c.Backup.validate(location); err != nil {
		return err
	}
	if level := strings.ToLower(strings.TrimSpace(c.Log.Level)); level != "" && level != "debug" && level != "info" && level != "warn" && level != "error" {
		return fmt.Errorf("log.level must be one of debug, info, warn, or error")
	}
	forwardedHeader := strings.ToLower(strings.TrimSpace(c.Web.ForwardedHeader))
	if forwardedHeader == "" {
		forwardedHeader = defaultForwardedHeader
	}
	if forwardedHeader != "x-forwarded-for" && forwardedHeader != "forwarded" && forwardedHeader != "none" {
		return fmt.Errorf("web.forwarded_header must be one of x-forwarded-for, forwarded, or none")
	}
	if prefix := c.Web.RateLimitIPv6Prefix(); prefix < MinIPv6RateLimitPrefix || prefix > 128 {
		return fmt.Errorf("web.ipv6_rate_limit_prefix must be between %d and 128", MinIPv6RateLimitPrefix)
	}
	for index, raw := range c.Web.TrustedProxies {
		value := strings.TrimSpace(raw)
		if value == "" {
			return fmt.Errorf("web.trusted_proxies[%d] must not be empty", index)
		}
		if net.ParseIP(value) == nil {
			if _, _, err := net.ParseCIDR(value); err != nil {
				return fmt.Errorf("web.trusted_proxies[%d] must be an IP address or CIDR: %q", index, raw)
			}
		}
	}
	for index, raw := range c.Web.AllowedHosts {
		value := strings.TrimSpace(raw)
		if value == "" {
			return fmt.Errorf("web.allowed_hosts[%d] must not be empty", index)
		}
		if strings.ContainsAny(value, "/?#\t\r\n ") {
			return fmt.Errorf("web.allowed_hosts[%d] must be a host name or IP address: %q", index, raw)
		}
		if strings.HasPrefix(value, "[") {
			host, _, err := net.SplitHostPort(value)
			if err != nil || net.ParseIP(host) == nil {
				return fmt.Errorf("web.allowed_hosts[%d] must be a host name or IP address: %q", index, raw)
			}
			continue
		}
		if ip := net.ParseIP(value); ip != nil {
			continue
		}
		// A single colon is allowed for an optional port. Unbracketed IPv6
		// literals are intentionally rejected so comparisons cannot be
		// ambiguous; use the usual [addr]:port form instead.
		if strings.Count(value, ":") == 1 {
			host, port, err := net.SplitHostPort(value)
			if err != nil || host == "" {
				return fmt.Errorf("web.allowed_hosts[%d] must be a host name or IP address: %q", index, raw)
			}
			if number, portErr := strconv.Atoi(port); portErr != nil || number < 1 || number > 65535 {
				return fmt.Errorf("web.allowed_hosts[%d] has an invalid port: %q", index, raw)
			}
			value = host
		}
		if err := validateHostName(value); err != nil {
			return fmt.Errorf("web.allowed_hosts[%d]: %w", index, err)
		}
	}
	return c.Web.validateRemoteListener()
}

// ValidateJob validates a job using the same rules as a complete configuration.
// It is used by the web API before a job is persisted.
func ValidateJob(j Job) error {
	return validateJobWithPolicy(j, nil, false)
}

func validateJobWithPolicy(j Job, exclusions []string, policyConfigured bool) error {
	c := Config{
		Version:   1,
		Database:  "web-managed",
		Retention: Duration(24 * time.Hour),
		Scheduler: Scheduler{MaxConcurrent: 1},
		Web:       Web{Listen: "127.0.0.1:8080"},
		Scanner:   ScannerConfig{TargetExclusions: exclusions},
		Jobs:      []Job{j},
	}
	applyDefaults(&c)
	if !policyConfigured {
		// Standalone callers and existing fixtures do not have deployment
		// policy. Keep ValidateJob focused on job syntax and semantics; the
		// daemon installs the loaded deployment policy in the store and scanner.
		c.Scanner.TargetExclusions = nil
	}
	return c.Validate()
}

// ValidateJobWithTargetExclusions applies the deployment scanner policy in
// addition to the normal job validation. A nil policy means the caller did
// not provide deployment settings (as is common for embedded library users);
// a non-nil empty policy is an explicit administrator override that permits
// every syntactically valid target.
func ValidateJobWithTargetExclusions(j Job, exclusions []string) error {
	if exclusions == nil {
		return ValidateJob(j)
	}
	if exclusions != nil {
		if _, err := ParseTargetExclusions(exclusions); err != nil {
			return fmt.Errorf("scanner.target_exclusions: %w", err)
		}
		j = NormalizeJob(j)
		for _, target := range j.Targets {
			if err := validateTargetWithExclusions(target, exclusions); err != nil {
				return err
			}
		}
	}
	return validateJobWithPolicy(j, exclusions, true)
}

// NormalizeJob applies the same defaults used when loading YAML.
func NormalizeJob(j Job) Job {
	// applyDefaults and port canonicalization modify protocol defaults and
	// expressions. Copy pointer-backed values so normalizing a candidate does
	// not mutate the caller's job (or obscure the original persisted spelling).
	j.Targets = append([]string(nil), j.Targets...)
	if j.TCP != nil {
		protocol := *j.TCP
		if protocol.Naabu != nil {
			naabu := *protocol.Naabu
			protocol.Naabu = &naabu
		}
		j.TCP = &protocol
	}
	if j.UDP != nil {
		protocol := *j.UDP
		if protocol.Naabu != nil {
			naabu := *protocol.Naabu
			protocol.Naabu = &naabu
		}
		j.UDP = &protocol
	}
	c := Config{Jobs: []Job{j}}
	applyDefaults(&c)
	j = c.Jobs[0]
	j.Name = strings.TrimSpace(j.Name)
	j.Schedule = strings.TrimSpace(j.Schedule)
	j.Timezone = strings.TrimSpace(j.Timezone)
	if j.TCP != nil {
		j.TCP.Ports = CanonicalPortExpression(j.TCP.Ports)
	}
	if j.UDP != nil {
		j.UDP.Ports = CanonicalPortExpression(j.UDP.Ports)
	}
	for i := range j.Targets {
		j.Targets[i] = CanonicalTarget(j.Targets[i])
	}
	if j.NotificationDestinations != nil {
		seen := make(map[string]struct{}, len(j.NotificationDestinations))
		selected := make([]string, 0, len(j.NotificationDestinations))
		for _, destination := range j.NotificationDestinations {
			destination = strings.TrimSpace(destination)
			if destination == "" {
				continue
			}
			if _, exists := seen[destination]; exists {
				continue
			}
			seen[destination] = struct{}{}
			selected = append(selected, destination)
		}
		sort.Strings(selected)
		// Keep an explicitly supplied empty list non-nil so callers can
		// distinguish "deliver nowhere" from the legacy nil default.
		if selected == nil {
			selected = []string{}
		}
		j.NotificationDestinations = selected
	}
	return j
}

// NormalizeStoredJob normalizes a job definition loaded from persistent
// storage while retaining its pre-normalization scope hash for one-time
// compatibility with baselines and resumable cycles written by older
// versions. The alias is process-local and is never serialized.
func NormalizeStoredJob(j Job) Job {
	j.legacySecurityHash = ""
	var tcpPorts, udpPorts string
	if j.TCP != nil {
		tcpPorts = j.TCP.Ports
	}
	if j.UDP != nil {
		udpPorts = j.UDP.Ports
	}
	j = NormalizeJob(j)

	// Stored jobs are written with canonical port expressions. The common read
	// path can return after normalization without building either YAML hash.
	// Only a pre-canonicalization spelling needs a legacy hash for baselines and
	// resumable cycles created by older versions.
	legacyPortsChanged := (j.TCP != nil && j.TCP.Engine != EngineNaabuNmap && tcpPorts != j.TCP.Ports) ||
		(j.UDP != nil && udpPorts != j.UDP.Ports)
	if !legacyPortsChanged {
		return j
	}

	canonicalHash := j.securityHashNormalized()
	// Naabu's TCP discovery has always covered the full range; its historical
	// hash did not include a stored custom spelling. Keep that rule while
	// restoring raw spellings for Nmap TCP and UDP compatibility hashes.
	legacyJob := j
	if j.TCP != nil && j.TCP.Engine != EngineNaabuNmap {
		tcp := *j.TCP
		tcp.Ports = tcpPorts
		legacyJob.TCP = &tcp
	}
	if j.UDP != nil {
		udp := *j.UDP
		udp.Ports = udpPorts
		legacyJob.UDP = &udp
	}
	legacyHash := legacyJob.securityHashNormalized()
	if legacyHash != canonicalHash {
		j.legacySecurityHash = legacyHash
	}
	return j
}

// LegacySecurityHash returns the old raw-port-expression hash when this job
// was loaded from storage and canonicalization changed its representation.
// It is used only to migrate matching baseline/cycle metadata safely.
func (j Job) LegacySecurityHash() string { return j.legacySecurityHash }

// CanonicalPortExpression returns a deterministic compact spelling of a valid
// port set. It sorts and merges duplicate, overlapping, and adjacent ranges
// without expanding broad ranges into individual ports. Invalid expressions
// are left trimmed so normal validation remains responsible for reporting the
// error without normalization accidentally making them valid.
func CanonicalPortExpression(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return raw
	}
	type portRange struct{ first, last int }
	ranges := make([]portRange, 0, strings.Count(raw, ",")+1)
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		parts := strings.Split(item, "-")
		if len(parts) > 2 || len(parts) == 0 {
			return raw
		}
		first, err := strconv.Atoi(parts[0])
		if err != nil {
			return raw
		}
		last := first
		if len(parts) == 2 {
			last, err = strconv.Atoi(parts[1])
			if err != nil {
				return raw
			}
		}
		if first < 1 || last > 65535 || last < first {
			return raw
		}
		ranges = append(ranges, portRange{first: first, last: last})
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].first == ranges[j].first {
			return ranges[i].last < ranges[j].last
		}
		return ranges[i].first < ranges[j].first
	})
	merged := ranges[:0]
	for _, current := range ranges {
		if len(merged) == 0 || current.first > merged[len(merged)-1].last+1 {
			merged = append(merged, current)
			continue
		}
		if current.last > merged[len(merged)-1].last {
			merged[len(merged)-1].last = current.last
		}
	}
	parts := make([]string, 0, len(merged))
	for _, item := range merged {
		if item.first == item.last {
			parts = append(parts, strconv.Itoa(item.first))
		} else {
			parts = append(parts, strconv.Itoa(item.first)+"-"+strconv.Itoa(item.last))
		}
	}
	return strings.Join(parts, ",")
}

// CanonicalTarget gives semantically equivalent IP and network inputs one
// stable identity. Host-bit CIDRs are masked, single-host CIDRs collapse to
// their IP form, IPs use net.IP.String's compressed representation, and DNS
// names are case-insensitive. The canonical form is persisted in web-managed
// jobs so scanner output and baseline keys remain deterministic.
func CanonicalTarget(target string) string {
	target = strings.TrimSpace(target)
	if ip := net.ParseIP(target); ip != nil {
		return ip.String()
	}
	if _, network, err := net.ParseCIDR(target); err == nil {
		if ones, bits := network.Mask.Size(); ones == bits {
			return network.IP.String()
		}
		return network.String()
	}
	return strings.ToLower(target)
}

const (
	// DefaultMaxProbeCount is a conservative product-level guard for one
	// execution. Jobs may explicitly opt into a larger workload with
	// allow_high_cost; the estimate is still shown before every run.
	DefaultMaxProbeCount int64 = 5_000_000
	// DefaultNaabuMaxProbeCount accounts for Naabu's fixed 1-65535 discovery
	// pass and the editor's default 256-host expansion limit. It is kept
	// separate from the Nmap budget because a Naabu probe is substantially
	// lighter than an Nmap probe.
	DefaultNaabuMaxProbeCount int64 = 20_000_000
	// MaxProbeCountLimit is an absolute per-run safety ceiling. The
	// allow_high_cost job override can bypass a configured budget, but never
	// this limit.
	MaxProbeCountLimit int64 = 100_000_000
	workBatchSize      int64 = 128
)

// WorkEstimate describes the approximate cost of a job before DNS resolution
// and scanning. DNS names are counted as one address (and marked unknown) so
// the estimate is deterministic and useful in the editor without performing
// network I/O. Service detection uses a two-probe multiplier.
type WorkEstimate struct {
	Hosts    int64 `json:"hosts"`
	TCPPorts int   `json:"tcp_ports"`
	UDPPorts int   `json:"udp_ports"`
	Probes   int64 `json:"probes"`
	// NaabuProbes is the known full-range TCP discovery work. NmapProbes is
	// the configured Nmap work (including UDP); Naabu TCP enrichment is
	// data-dependent and therefore intentionally not included until discovery
	// produces a concrete port set.
	NaabuProbes      int64 `json:"naabu_probes"`
	NmapProbes       int64 `json:"nmap_probes"`
	NmapInvocations  int64 `json:"nmap_invocations"`
	NaabuInvocations int64 `json:"naabu_invocations"`
	EstimatedSeconds int64 `json:"estimated_seconds,omitempty"`
	UnknownDNS       int   `json:"unknown_dns"`
}

// EstimateJobWork computes a bounded preflight estimate from validated job
// intent. It never resolves DNS or expands every address, so it is safe to
// call from API requests and before a scan lease is acquired.
func EstimateJobWork(j Job) (WorkEstimate, error) {
	j = NormalizeJob(j)
	var estimate WorkEstimate
	var ipv4, ipv6, unknown int64
	for _, target := range j.Targets {
		if ip := net.ParseIP(target); ip != nil {
			estimate.Hosts = saturatingAdd(estimate.Hosts, 1)
			if ip.To4() != nil {
				ipv4 = saturatingAdd(ipv4, 1)
			} else {
				ipv6 = saturatingAdd(ipv6, 1)
			}
			continue
		}
		if _, network, err := net.ParseCIDR(target); err == nil {
			bits := networkAddressCount(network)
			estimate.Hosts = saturatingAdd(estimate.Hosts, bits)
			if network.IP.To4() != nil {
				ipv4 = saturatingAdd(ipv4, bits)
			} else {
				ipv6 = saturatingAdd(ipv6, bits)
			}
			continue
		}
		// DNS expansion depends on the resolver at run time. Count one logical
		// address and account for both address families in process estimates.
		estimate.Hosts = saturatingAdd(estimate.Hosts, 1)
		unknown++
	}
	estimate.UnknownDNS = int(minInt64(unknown, int64(^uint(0)>>1)))
	if j.TCP != nil {
		if j.TCP.Engine == EngineNaabuNmap {
			// Naabu owns a fixed full-range discovery pass regardless of the
			// configured Nmap enrichment expression. Keep the estimate honest so
			// operators see the known discovery cost before a lease is acquired.
			// Nmap confirmation is data-dependent (it only runs for discovered
			// ports), so it is reported separately as an unknown/zero preflight
			// cost rather than pretending every 65,535 ports receives service
			// detection.
			estimate.TCPPorts = 65535
		} else {
			ports, err := ParsePorts(j.TCP.Ports)
			if err != nil {
				return estimate, fmt.Errorf("tcp: %w", err)
			}
			estimate.TCPPorts = len(ports)
		}
	}
	if j.UDP != nil {
		ports, err := ParsePorts(j.UDP.Ports)
		if err != nil {
			return estimate, fmt.Errorf("udp: %w", err)
		}
		estimate.UDPPorts = len(ports)
	}
	var probes int64
	if j.TCP != nil && j.TCP.Engine == EngineNaabuNmap {
		// Naabu probes the complete range once. Service detection belongs to
		// the later Nmap enrichment phase and cannot be known before discovery.
		estimate.NaabuProbes = saturatingMul(estimate.Hosts, int64(estimate.TCPPorts))
		probes = saturatingAdd(probes, estimate.NaabuProbes)
	} else if j.TCP != nil {
		factor := int64(1)
		if j.TCP.ServiceDetection {
			factor = 2
		}
		estimate.NmapProbes = saturatingAdd(estimate.NmapProbes, saturatingMul(saturatingMul(estimate.Hosts, int64(estimate.TCPPorts)), factor))
		probes = saturatingAdd(probes, estimate.NmapProbes)
	}
	if j.UDP != nil {
		factor := int64(1)
		if j.UDP.ServiceDetection {
			factor = 2
		}
		estimate.NmapProbes = saturatingAdd(estimate.NmapProbes, saturatingMul(saturatingMul(estimate.Hosts, int64(estimate.UDPPorts)), factor))
		probes = saturatingAdd(probes, saturatingMul(saturatingMul(estimate.Hosts, int64(estimate.UDPPorts)), factor))
	}
	estimate.Probes = probes
	if j.TCP != nil && j.TCP.Engine == EngineNaabuNmap {
		batchSize := int64(16)
		if j.TCP.Naabu != nil && j.TCP.Naabu.AddressBatchSize > 0 {
			batchSize = int64(j.TCP.Naabu.AddressBatchSize)
		}
		estimate.NaabuInvocations = saturatingAdd(estimate.NaabuInvocations, ceilDiv(ipv4, batchSize))
		estimate.NaabuInvocations = saturatingAdd(estimate.NaabuInvocations, ceilDiv(ipv6, batchSize))
		if unknown > 0 {
			estimate.NaabuInvocations = saturatingAdd(estimate.NaabuInvocations, ceilDiv(unknown, batchSize))
		}
	}
	if j.TCP == nil || j.TCP.Engine != EngineNaabuNmap || j.UDP != nil {
		for _, addresses := range []int64{ipv4, ipv6} {
			estimate.NmapInvocations = saturatingAdd(estimate.NmapInvocations, ceilDiv(addresses, workBatchSize))
		}
	}
	if unknown > 0 {
		factor := int64(2)
		if j.TCP != nil && j.TCP.Engine == EngineNaabuNmap {
			// A Naabu-only DNS job has no Nmap process. With UDP enabled the
			// unknown address still contributes one Nmap invocation; the Naabu
			// discovery invocation is accounted for separately above.
			if j.UDP == nil {
				factor = 0
			} else {
				factor = 1
			}
		}
		estimate.NmapInvocations = saturatingAdd(estimate.NmapInvocations, saturatingMul(ceilDiv(unknown, workBatchSize), factor))
	}
	// Keep probe and process counts as deterministic scope estimates, but do
	// not turn them into a duration. Actual scan time depends on scanner tuning,
	// target responses, retries, and (for Naabu) the ports found for Nmap
	// enrichment. There is not enough information before a run to predict it.
	return estimate, nil
}

func networkAddressCount(network *net.IPNet) int64 {
	ones, bits := network.Mask.Size()
	if ones < 0 || bits-ones >= 62 {
		return int64(^uint64(0) >> 1)
	}
	return int64(1) << uint(bits-ones)
}

func saturatingAdd(a, b int64) int64 {
	if b > 0 && a > int64(^uint64(0)>>1)-b {
		return int64(^uint64(0) >> 1)
	}
	return a + b
}

func saturatingMul(a, b int64) int64 {
	if a <= 0 || b <= 0 {
		return 0
	}
	if a > int64(^uint64(0)>>1)/b {
		return int64(^uint64(0) >> 1)
	}
	return a * b
}

func ceilDiv(a, b int64) int64 {
	if a <= 0 {
		return 0
	}
	result := a / b
	if a%b != 0 {
		result++
	}
	return result
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// RemoteListener reports whether Listen is an IP address that is not
// loopback, which AllowedPeers permits. Every rule that exists only for such a
// listener depends on this: a loopback listener keeps its behavior, also for a
// peer that connects to it from another address of the host.
func (w Web) RemoteListener() bool {
	host, _, err := net.SplitHostPort(w.Listen)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && !ip.IsLoopback()
}

// PeerAddresses returns AllowedPeers as addresses. It refuses a network,
// because every address in it could connect, and through a trusted proxy's
// address choose the client address that the limits and the audit use. It also
// refuses an IPv6 link-local address, which says nothing without its interface.
func (w Web) PeerAddresses() ([]netip.Addr, error) {
	peers := make([]netip.Addr, 0, len(w.AllowedPeers))
	for index, raw := range w.AllowedPeers {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		zone := addr.Zone() // Unmap drops it.
		addr = addr.Unmap()
		if err != nil || zone != "" || addr.IsUnspecified() || addr.IsMulticast() || addr.Is6() && addr.IsLinkLocalUnicast() {
			return nil, fmt.Errorf("web.allowed_peers[%d] must be the exact IP address of one peer, not a network, a name, or an IPv6 link-local address: %q", index, raw)
		}
		peers = append(peers, addr)
	}
	return peers, nil
}

// validateListen checks Listen and AllowedPeers. A Listen address that is not
// loopback needs at least one peer; validateRemoteListener checks the other
// settings that it needs.
func (w Web) validateListen() error {
	peers, err := w.PeerAddresses()
	if err != nil {
		return err
	}
	if !w.RemoteListener() {
		return validateWebListen(w.Listen)
	}
	if len(peers) == 0 {
		return fmt.Errorf("web.listen must be a loopback address unless web.allowed_peers lists the address of the reverse proxy that connects to it")
	}
	_, port, _ := net.SplitHostPort(w.Listen)
	return validateWebPort(port)
}

// validateRemoteListener checks the settings that a listener on an address
// other than loopback needs besides AllowedPeers, once each of them is known
// to be well formed: the host name that the proxy serves, or the console
// answers no request of the proxy, and the client address that it forwards,
// or every client shares the proxy's limits and audit address.
func (w Web) validateRemoteListener() error {
	if !w.RemoteListener() {
		return nil
	}
	const reason = "web.listen is not a loopback address"
	if len(w.AllowedHosts) == 0 {
		return fmt.Errorf("%s: web.allowed_hosts must list the host name that the reverse proxy serves", reason)
	}
	if strings.EqualFold(strings.TrimSpace(w.ForwardedHeader), "none") {
		return fmt.Errorf("%s: web.forwarded_header must name the header in which the reverse proxy sends the client address, not none", reason)
	}
	peers, err := w.PeerAddresses()
	if err != nil {
		return err
	}
	trusted := false
	for _, raw := range w.TrustedProxies {
		value := strings.TrimSpace(raw)
		if addr, err := netip.ParseAddr(value); err == nil {
			trusted = trusted || slices.Contains(peers, addr.Unmap())
			continue
		}
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			continue
		}
		// Every address in the forwarding chain would count as a proxy, so a
		// client could choose its own address with a header that it sends.
		if network.Contains(net.IPv4zero) && network.Contains(net.IPv4bcast) || network.Contains(net.IPv6zero) && network.Contains(net.ParseIP("ffff::")) {
			return fmt.Errorf("%s: web.trusted_proxies must not contain every address: %q", reason, raw)
		}
		trusted = trusted || slices.ContainsFunc(peers, func(peer netip.Addr) bool { return network.Contains(peer.AsSlice()) })
	}
	if !trusted {
		return fmt.Errorf("%s: web.trusted_proxies must contain the address of a reverse proxy in web.allowed_peers", reason)
	}
	return nil
}

func validateWebListen(listen string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("web.listen must be a host:port address")
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("web.listen must be a loopback address")
	}
	return validateWebPort(port)
}

func validateWebPort(port string) error {
	value, err := strconv.Atoi(port)
	if err != nil || value < 1 || value > 65535 {
		return fmt.Errorf("web.listen port must be between 1 and 65535")
	}
	return nil
}

func validateHostName(value string) error {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if value == "" || len(value) > 253 {
		return fmt.Errorf("host name must not be empty or longer than 253 characters")
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("invalid host name %q", value)
		}
		for _, r := range label {
			if r != '-' && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
				return fmt.Errorf("invalid host name %q", value)
			}
		}
	}
	return nil
}

func validateTarget(target string) error {
	if ip := net.ParseIP(target); ip != nil {
		if ip.IsUnspecified() {
			return fmt.Errorf("unspecified target %q is not allowed", target)
		}
		return nil
	}
	if _, network, err := net.ParseCIDR(target); err == nil {
		// A wildcard or unspecified network can expand to the entire address
		// space (or an otherwise unsafe range) before the scanner has a chance
		// to enforce its host limit. Reject it at the configuration boundary.
		if network.IP.IsUnspecified() {
			return fmt.Errorf("unspecified target %q is not allowed", target)
		}
		return nil
	}
	if len(target) > 253 || strings.ContainsAny(target, " /\\\t\n\r") {
		return fmt.Errorf("invalid target %q", target)
	}
	if isDottedNumericTarget(target) {
		return fmt.Errorf("malformed IP target %q", target)
	}
	for _, label := range strings.Split(target, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("invalid target %q", target)
		}
		for _, r := range label {
			if !(r == '-' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
				return fmt.Errorf("invalid target %q", target)
			}
		}
	}
	return nil
}

func isDottedNumericTarget(target string) bool {
	labels := strings.Split(target, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return false
		}
		for _, char := range label {
			if char < '0' || char > '9' {
				return false
			}
		}
	}
	return true
}

// ParseTargetExclusions validates and parses deployment target exclusions.
// Single IPs are converted to host networks so matching is consistent across
// IPv4, IPv6, and CIDR inputs. Duplicate entries are rejected to keep the
// policy unambiguous and deterministic.
func ParseTargetExclusions(raw []string) ([]*net.IPNet, error) {
	if raw == nil {
		return nil, nil
	}
	parsed := make([]*net.IPNet, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for index, value := range raw {
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, fmt.Errorf("entry %d must not be empty", index)
		}
		var network *net.IPNet
		if ip := net.ParseIP(value); ip != nil {
			bits := 128
			if ip4 := ip.To4(); ip4 != nil {
				ip = ip4
				bits = 32
			}
			mask := net.CIDRMask(bits, bits)
			network = &net.IPNet{IP: ip.Mask(mask), Mask: mask}
		} else {
			_, parsedNetwork, err := net.ParseCIDR(value)
			if err != nil {
				return nil, fmt.Errorf("entry %d %q must be an IP address or CIDR", index, value)
			}
			network = parsedNetwork
		}
		canonical := network.String()
		if _, exists := seen[canonical]; exists {
			return nil, fmt.Errorf("entry %d duplicates %q", index, value)
		}
		seen[canonical] = struct{}{}
		parsed = append(parsed, network)
	}
	return parsed, nil
}

func validateTargetWithExclusions(target string, exclusions []string) error {
	if err := validateTarget(target); err != nil {
		return err
	}
	parsed, err := ParseTargetExclusions(exclusions)
	if err != nil {
		return fmt.Errorf("scanner.target_exclusions: %w", err)
	}
	if len(parsed) == 0 {
		return nil
	}
	if ip := net.ParseIP(target); ip != nil {
		if exclusion := MatchTargetExclusion(ip, parsed); exclusion != "" {
			return fmt.Errorf("target %q is excluded by scanner.target_exclusions (%s)", target, exclusion)
		}
		return nil
	}
	if _, network, parseErr := net.ParseCIDR(target); parseErr == nil {
		if exclusion := overlappingTargetExclusion(network, parsed); exclusion != "" {
			return fmt.Errorf("target %q overlaps excluded network %s", target, exclusion)
		}
	}
	// DNS names cannot be resolved safely during configuration validation. The
	// scanner applies the same policy to every address returned at run time.
	return nil
}

// MatchTargetExclusion returns the first exclusion that covers ip, or "" when
// none does. An IPv6 address that embeds an IPv4 address for translation, see
// addrspace.EmbeddedIPv4, is covered by the exclusions of that IPv4 address
// as well, and the result then names it.
func MatchTargetExclusion(ip net.IP, exclusions []*net.IPNet) string {
	for _, network := range exclusions {
		if network != nil && network.Contains(ip) {
			return network.String()
		}
	}
	if len(exclusions) == 0 || ip.To4() != nil {
		return ""
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return ""
	}
	for _, embedded := range addrspace.EmbeddedIPv4(netip.PrefixFrom(addr, addr.BitLen())) {
		if exclusion := embeddedTargetExclusion(embedded, exclusions); exclusion != "" {
			return fmt.Sprintf("%s through the embedded IPv4 address %s", exclusion, embedded.Addr())
		}
	}
	return ""
}

// overlappingTargetExclusion is MatchTargetExclusion for the addresses of a
// network: one of them in an exclusion is enough.
func overlappingTargetExclusion(network *net.IPNet, exclusions []*net.IPNet) string {
	for _, exclusion := range exclusions {
		if networksOverlap(network, exclusion) {
			return exclusion.String()
		}
	}
	addr, ok := netip.AddrFromSlice(network.IP)
	if !ok {
		return ""
	}
	ones, _ := network.Mask.Size()
	for _, embedded := range addrspace.EmbeddedIPv4(netip.PrefixFrom(addr, ones)) {
		if exclusion := embeddedTargetExclusion(embedded, exclusions); exclusion != "" {
			return fmt.Sprintf("%s through the embedded IPv4 network %s", exclusion, embedded)
		}
	}
	return ""
}

func embeddedTargetExclusion(embedded netip.Prefix, exclusions []*net.IPNet) string {
	network := &net.IPNet{IP: embedded.Addr().AsSlice(), Mask: net.CIDRMask(embedded.Bits(), embedded.Addr().BitLen())}
	for _, exclusion := range exclusions {
		if networksOverlap(network, exclusion) {
			return exclusion.String()
		}
	}
	return ""
}

func networksOverlap(left, right *net.IPNet) bool {
	if left == nil || right == nil {
		return false
	}
	return left.Contains(right.IP) || right.Contains(left.IP)
}

func ParsePorts(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("ports are required")
	}
	set := map[int]bool{}
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		parts := strings.Split(item, "-")
		if len(parts) > 2 {
			return nil, fmt.Errorf("invalid port expression %q", item)
		}
		start, err := strconv.Atoi(parts[0])
		if err != nil {
			return nil, fmt.Errorf("invalid port %q", parts[0])
		}
		end := start
		if len(parts) == 2 {
			end, err = strconv.Atoi(parts[1])
			if err != nil {
				return nil, fmt.Errorf("invalid port %q", parts[1])
			}
		}
		if start < 1 || end > 65535 || end < start {
			return nil, fmt.Errorf("port range %q must be within 1..65535", item)
		}
		for p := start; p <= end; p++ {
			set[p] = true
		}
	}
	ports := make([]int, 0, len(set))
	for p := range set {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

func PortContains(raw string, port int) bool {
	// Membership checks are used in scope-aware comparisons and may run once
	// per positive port. Validate each range in place instead of expanding a
	// broad expression such as 1-65535 into a 65k-element slice.
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	if port < 1 || port > 65535 {
		return false
	}
	// Scan the expression in place. Unlike ParsePorts this hot-path helper does
	// not split or expand a range, so checking a broad expression remains
	// allocation-free even when called once per positive port. Delimiters are
	// validated strictly so malformed expressions (for example a trailing
	// comma) cannot accidentally match a port.
	const whitespace = " \t\r\n"
	index := 0
	matched := false
	for {
		for index < len(raw) && strings.ContainsRune(whitespace, rune(raw[index])) {
			index++
		}
		if index >= len(raw) || raw[index] == ',' {
			return false
		}
		parse := func() (int, bool) {
			for index < len(raw) && strings.ContainsRune(whitespace, rune(raw[index])) {
				index++
			}
			value := 0
			digits := 0
			for index < len(raw) && raw[index] >= '0' && raw[index] <= '9' {
				value = value*10 + int(raw[index]-'0')
				if value > 65535 {
					return 0, false
				}
				index++
				digits++
			}
			return value, digits > 0
		}
		from, ok := parse()
		if !ok {
			return false
		}
		for index < len(raw) && strings.ContainsRune(whitespace, rune(raw[index])) {
			index++
		}
		to := from
		if index < len(raw) && raw[index] == '-' {
			index++
			to, ok = parse()
			if !ok {
				return false
			}
		}
		for index < len(raw) && strings.ContainsRune(whitespace, rune(raw[index])) {
			index++
		}
		if from < 1 || to < from {
			return false
		}
		if port >= from && port <= to {
			matched = true
		}
		if index >= len(raw) {
			return matched
		}
		if raw[index] != ',' {
			return false
		}
		index++
	}
}

func (j Job) RunsOnStart() bool { return j.RunOnStart != nil && *j.RunOnStart }

func (j Job) AssumesAlive() bool { return j.AssumeAlive == nil || *j.AssumeAlive }

// ResumeWindowValue is the maximum age of a resumable scan cycle. It is
// separate from Timeout: Timeout bounds one attempt, while ResumeWindow
// bounds the complete coverage window assembled from multiple attempts.
func (j Job) ResumeWindowValue() time.Duration {
	if j.ResumeWindow == 0 {
		return 8 * 24 * time.Hour
	}
	return j.ResumeWindow.Value()
}

func (j Job) SecurityHash() string {
	// Hash the effective job rather than the raw struct. Jobs loaded from the
	// web store are normally normalized already, but callers such as recovery
	// tooling and scheduler fixtures may construct a value directly. Treat an
	// omitted engine/default as the same scope as its explicit default.
	j = NormalizeJob(j)
	return j.securityHashNormalized()
}

func (j Job) securityHashNormalized() string {
	type securityJob struct {
		Targets           []string
		Max               int
		AssumeAlive       bool
		DNSComparisonMode *string `yaml:"dns_comparison_mode,omitempty"`
		TCP, UDP          *securityProtocol
	}
	toSecurity := func(protocol *Protocol) *securityProtocol {
		if protocol == nil {
			return nil
		}
		// A profile revision is execution provenance, not monitored scope. A
		// profile may change rate/workers/retries without requiring a fresh
		// baseline; only the effective security fields below participate in the
		// scope hash. Applying a profile to a job still records its ID/revision
		// in the execution hash and scan metadata.
		value := &securityProtocol{Ports: protocol.Ports, Mode: protocol.Mode, ServiceDetection: protocol.ServiceDetection, Engine: protocol.Engine, NSEProfile: protocol.NSEProfile, NSEArgs: protocol.NSEArgs}
		// Naabu controls only the Naabu→Nmap engine. A stale pointer on an
		// Nmap-only job is legacy/persistence noise and must not change the
		// monitored scope hash or force a rebaseline.
		if protocol.Engine == EngineNaabuNmap && protocol.Naabu != nil {
			value.Naabu = &securityNaabu{ScanType: protocol.Naabu.ScanType, Verify: protocol.Naabu.Verify}
		}
		return value
	}
	var dnsComparisonMode *string
	if j.DNSComparisonMode == DNSComparisonAggregate {
		mode := j.DNSComparisonMode
		dnsComparisonMode = &mode
	}
	v := securityJob{Targets: append([]string(nil), j.Targets...), Max: j.MaxExpandedHosts, AssumeAlive: j.AssumesAlive(), DNSComparisonMode: dnsComparisonMode, TCP: toSecurity(j.TCP), UDP: toSecurity(j.UDP)}
	sort.Strings(v.Targets)
	b, _ := yaml.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type securityProtocol struct {
	Ports            string
	Mode             string
	ServiceDetection bool
	Engine           string
	NSEProfile       string
	NSEArgs          map[string]string
	Naabu            *securityNaabu
}

type securityNaabu struct {
	ScanType string
	Verify   bool
}

// ExecutionHash identifies the settings that affect how a pinned scan plan is
// executed without changing the monitored security scope. It is kept separate
// from SecurityHash so schedule, timeout, and resume-window edits can safely
// leave an in-progress cycle intact while still recording the execution
// settings that created a persisted plan.
func (j Job) ExecutionHash() string {
	// Callers often construct a Job value directly (for example, a scheduler
	// fixture or a recovery command) instead of passing it through NormalizeJob.
	// Hash the effective execution settings so omitted defaults and explicit
	// defaults cannot create a false cycle mismatch.
	j = NormalizeJob(j)
	type executionJob struct {
		SecurityHash  string
		Timing        string
		Timeout       Duration
		ResumeWindow  Duration
		TCPProfileID  string
		TCPProfileRev int64
		UDPProfileID  string
		UDPProfileRev int64
		TCPNaabu      *NaabuOptions
		TCPArgs       []string
		TCPEnrichment []string
		UDPArgs       []string
		UDPEnrichment []string
	}
	cloneNaabu := func(value *NaabuOptions) *NaabuOptions {
		if value == nil {
			return nil
		}
		copy := *value
		return &copy
	}
	v := executionJob{SecurityHash: j.SecurityHash(), Timing: j.Timing, Timeout: j.Timeout, ResumeWindow: j.ResumeWindow}
	if j.TCP != nil {
		v.TCPProfileID = j.TCP.ProfileID
		v.TCPProfileRev = j.TCP.ProfileRevision
		if j.TCP.Engine == EngineNaabuNmap {
			v.TCPNaabu = cloneNaabu(j.TCP.Naabu)
			v.TCPArgs = append([]string(nil), j.TCP.NaabuArgs...)
			v.TCPEnrichment = append([]string(nil), j.TCP.EnrichmentArgs...)
		} else {
			v.TCPArgs = append([]string(nil), j.TCP.NmapArgs...)
		}
	}
	if j.UDP != nil {
		v.UDPProfileID = j.UDP.ProfileID
		v.UDPProfileRev = j.UDP.ProfileRevision
		v.UDPArgs = append([]string(nil), j.UDP.NmapArgs...)
	}
	b, _ := yaml.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

package v2cli

import (
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/pgsty/sow/internal/v2/signing"
	"github.com/pgsty/sow/internal/yumrepo"
)

// GlobalOptions are syntactically global but are accepted only when the
// selected command's closed option matrix permits them.
type GlobalOptions struct {
	PassFile string
	Workdir  string
	Repo     string
	Dists    []string
	Timeout  time.Duration
	NoWait   bool
	JSON     bool

	passfileSet bool
	workdirSet  bool
	repoSet     bool
	timeoutSet  bool
	noWaitSet   bool
	jsonSet     bool
	distSet     bool
}

type Invocation struct {
	Command       string
	Subcommand    string
	Positionals   []string
	Global        GlobalOptions
	Help          bool
	Version       bool
	Jobs          int
	Pigsty        bool
	Trim          bool
	SignWith      string
	Overwrite     bool
	All           bool
	Force         bool
	Format        string
	Architectures []string
	Recursive     bool
	Skip          bool
	Check         bool
	Hardlink      bool
	Abort         bool
	Rebind        bool
	Delete        bool
	DryRun        bool
	Strict        bool
	Protect       []string

	MetadataTimestamp int64
}

type optionUse uint16

const (
	useWorkdir optionUse = 1 << iota
	useRepo
	useDist
	useTimeout
	useNoWait
	useJSON
	usePassFile
)

type commandSpec struct {
	globals   optionUse
	minArgs   int
	maxArgs   int
	jobs      bool
	pigsty    bool
	signWith  bool
	overwrite bool
	all       bool
	force     bool
	format    bool
	recursive bool
	skip      bool
	check     bool
	hardlink  bool
	abort     bool
	rebind    bool
	deleteOpt bool
	prune     bool
	strict    bool

	metadataTimestamp bool
}

var commandSpecs = map[string]commandSpec{
	"create":          {globals: usePassFile | useTimeout | useNoWait | useJSON, minArgs: 0, maxArgs: 1, jobs: true, pigsty: true, signWith: true, overwrite: true, strict: true, metadataTimestamp: true},
	"prune":           {globals: useTimeout | useNoWait | useJSON, minArgs: 1, maxArgs: 1, jobs: true, prune: true, strict: true, metadataTimestamp: true},
	"init":            {globals: usePassFile | useJSON, minArgs: 0, maxArgs: 1},
	"config check":    {globals: usePassFile | useWorkdir | useJSON},
	"config show":     {globals: useWorkdir | useRepo | useDist | useJSON, all: true},
	"repo ls":         {globals: useWorkdir | useJSON},
	"repo new":        {globals: usePassFile | useWorkdir | useTimeout | useNoWait | useJSON, minArgs: 1, maxArgs: 1},
	"repo show":       {globals: useWorkdir | useRepo | useJSON, minArgs: 0, maxArgs: 1},
	"repo migrate":    {globals: usePassFile | useWorkdir | useRepo | useTimeout | useNoWait | useJSON, minArgs: 0, maxArgs: 1, jobs: true, abort: true},
	"repo rm":         {globals: usePassFile | useWorkdir | useTimeout | useNoWait | useJSON, minArgs: 1, maxArgs: 1, force: true},
	"dist ls":         {globals: useWorkdir | useRepo | useJSON},
	"dist new":        {globals: usePassFile | useWorkdir | useRepo | useTimeout | useNoWait | useJSON, minArgs: 1, maxArgs: 1, format: true},
	"dist show":       {globals: useWorkdir | useRepo | useJSON, minArgs: 1, maxArgs: 1},
	"dist rm":         {globals: usePassFile | useWorkdir | useRepo | useTimeout | useNoWait | useJSON, minArgs: 1, maxArgs: 1, force: true},
	"add":             {globals: usePassFile | useWorkdir | useRepo | useDist | useTimeout | useNoWait | useJSON, minArgs: 1, maxArgs: 1 << 30, jobs: true, recursive: true, skip: true},
	"rm":              {globals: usePassFile | useWorkdir | useRepo | useDist | useTimeout | useNoWait | useJSON, minArgs: 1, maxArgs: 1 << 30, jobs: true, skip: true, check: true},
	"ls":              {globals: useWorkdir | useRepo | useDist | useJSON},
	"show":            {globals: useWorkdir | useRepo | useDist | useJSON, minArgs: 1, maxArgs: 1},
	"where":           {globals: useWorkdir | useRepo | useDist | useJSON, minArgs: 1, maxArgs: 1},
	"status":          {globals: useWorkdir | useRepo | useDist | useJSON},
	"build":           {globals: usePassFile | useWorkdir | useRepo | useDist | useTimeout | useNoWait | useJSON, jobs: true},
	"check":           {globals: useWorkdir | useRepo | useDist | useJSON, jobs: true},
	"changes":         {globals: useWorkdir | useRepo | useJSON, minArgs: 0, maxArgs: 1},
	"publish":         {globals: usePassFile | useWorkdir | useTimeout | useNoWait | useJSON, minArgs: 1, maxArgs: 1, abort: true, rebind: true},
	"retain add":      {globals: useWorkdir | useRepo | useTimeout | useNoWait | useJSON, minArgs: 1, maxArgs: 1},
	"retain ls":       {globals: useWorkdir | useRepo | useJSON},
	"retain rm":       {globals: useWorkdir | useRepo | useTimeout | useNoWait | useJSON, minArgs: 1, maxArgs: 1},
	"gc":              {globals: usePassFile | useWorkdir | useRepo | useTimeout | useNoWait | useJSON, minArgs: 0, maxArgs: 1, deleteOpt: true},
	"export rpm-leaf": {globals: usePassFile | useWorkdir | useRepo | useJSON, minArgs: 3, maxArgs: 3, hardlink: true},
	"log":             {globals: useWorkdir | useRepo | useDist | useJSON, minArgs: 0, maxArgs: 1},
	"log export":      {globals: useWorkdir | useRepo | useDist, minArgs: 0, maxArgs: 1},
	"log prune":       {globals: usePassFile | useWorkdir | useRepo | useTimeout | useNoWait | useJSON, minArgs: 1, maxArgs: 1},
}

var errUsage = errors.New("usage error")

var gpgKeyIDPattern = regexp.MustCompile(`(?i)^(?:[0-9a-f]{16}|[0-9a-f]{40}|[0-9a-f]{64})$`)
var legacyOperationIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var exportDistPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

func usageError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errUsage, fmt.Sprintf(format, args...))
}

// Parse accepts common options before or after the command while enforcing the
// API contract's per-command closed option set.
func Parse(args []string) (Invocation, error) {
	if len(args) == 0 {
		return Invocation{Help: true, Jobs: runtime.NumCPU()}, nil
	}
	remaining, global, help, version, err := extractGlobal(args)
	if err != nil {
		return Invocation{}, err
	}
	inv := Invocation{Global: global, Help: help, Version: version, Jobs: runtime.NumCPU()}
	if version && len(remaining) == 0 {
		if err := validateGlobalUse("version", global, 0); err != nil {
			return Invocation{}, err
		}
		return inv, nil
	}
	if version {
		return Invocation{}, usageError("--version cannot be combined with a command or arguments")
	}
	if len(remaining) == 0 {
		if help {
			if err := validateGlobalUse("help", global, 0); err != nil {
				return Invocation{}, err
			}
			return inv, nil
		}
		return Invocation{}, usageError("command is required")
	}
	if remaining[0] == "help" {
		if err := validateGlobalUse("help", global, 0); err != nil {
			return Invocation{}, err
		}
		inv.Command = "help"
		inv.Positionals = remaining[1:]
		if len(inv.Positionals) > 2 {
			return Invocation{}, usageError("help accepts at most a command and subcommand")
		}
		return inv, nil
	}
	if remaining[0] == "version" {
		if err := validateGlobalUse("version", global, 0); err != nil {
			return Invocation{}, err
		}
		if len(remaining) != 1 {
			return Invocation{}, usageError("version accepts no arguments")
		}
		inv.Command = "version"
		inv.Version = true
		return inv, nil
	}

	inv.Command = remaining[0]
	remaining = remaining[1:]
	if inv.Command == "config" || inv.Command == "repo" || inv.Command == "dist" || inv.Command == "retain" {
		if len(remaining) == 0 {
			if help {
				if err := validateGlobalUse(inv.Command+" help", global, 0); err != nil {
					return Invocation{}, err
				}
				return inv, nil
			}
			return Invocation{}, usageError("%s subcommand is required", inv.Command)
		}
		inv.Subcommand = remaining[0]
		remaining = remaining[1:]
	} else if inv.Command == "log" && len(remaining) != 0 && (remaining[0] == "export" || remaining[0] == "prune") {
		inv.Subcommand = remaining[0]
		remaining = remaining[1:]
	} else if inv.Command == "export" {
		if len(remaining) == 0 {
			if help {
				return inv, validateGlobalUse("export help", global, 0)
			}
			return Invocation{}, usageError("export subcommand is required")
		}
		inv.Subcommand = remaining[0]
		remaining = remaining[1:]
	}
	key := inv.Command
	if inv.Subcommand != "" {
		key += " " + inv.Subcommand
	}
	spec, ok := commandSpecs[key]
	if !ok {
		return Invocation{}, usageError("unknown command %q", key)
	}
	if err := validateGlobalUse(key, global, spec.globals); err != nil {
		return Invocation{}, err
	}
	if global.NoWait && global.Timeout != 0 {
		return Invocation{}, usageError("--no-wait and non-zero --timeout are mutually exclusive")
	}
	positionals, err := parseLocal(remaining, spec, &inv)
	if err != nil {
		return Invocation{}, err
	}
	inv.Positionals = positionals
	if inv.Help {
		return inv, nil
	}
	if key == "create" && global.passfileSet && inv.SignWith == "" {
		return Invocation{}, usageError("--passfile requires --sign-with for create")
	}
	if inv.Trim && !inv.Pigsty {
		return Invocation{}, usageError("--trim requires --pigsty")
	}
	if key == "create" && len(inv.Protect) > 0 && !inv.Trim {
		return Invocation{}, usageError("--protect requires --trim for create")
	}
	if inv.Overwrite && inv.SignWith == "" {
		return Invocation{}, usageError("--overwrite requires --sign-with")
	}
	if inv.Check && inv.Skip {
		return Invocation{}, usageError("--check and --skip are mutually exclusive")
	}
	if inv.Abort && inv.Rebind {
		return Invocation{}, usageError("--abort and --rebind are mutually exclusive")
	}
	if inv.Command == "rm" && inv.Check && (global.timeoutSet || global.noWaitSet) {
		return Invocation{}, usageError("rm --check does not accept --timeout or --no-wait")
	}
	if len(positionals) < spec.minArgs || len(positionals) > spec.maxArgs {
		return Invocation{}, usageError("%s expects %s", key, argumentRange(spec.minArgs, spec.maxArgs))
	}
	if key == "export rpm-leaf" && (!exportDistPattern.MatchString(positionals[0]) || positionals[1] != "x86_64" && positionals[1] != "aarch64") {
		return Invocation{}, usageError("export rpm-leaf requires a canonical DIST and ARCH x86_64|aarch64")
	}
	if key == "gc" && len(positionals) == 1 && global.repoSet {
		return Invocation{}, usageError("gc TARGET selects its repository from the target and does not accept --repo")
	}
	if key == "gc" && inv.Delete && len(positionals) == 0 {
		return Invocation{}, usageError("gc --delete requires TARGET")
	}
	if key == "log" && len(positionals) == 1 {
		if !legacyOperationIDPattern.MatchString(positionals[0]) {
			if _, err := parseNonnegativeInt64(positionals[0], "operation"); err != nil {
				return Invocation{}, err
			}
		}
	}
	if (key == "retain add" || key == "retain rm") && len(positionals) == 1 {
		generation, err := parseGenerationIDArgument(positionals[0])
		if err != nil || generation == 0 {
			return Invocation{}, usageError("retained generation must be a decimal integer greater than zero")
		}
	}
	if spec.format && inv.Format == "" {
		return Invocation{}, usageError("%s requires --format rpm|deb", key)
	}
	return inv, nil
}

func extractGlobal(args []string) ([]string, GlobalOptions, bool, bool, error) {
	remaining := make([]string, 0, len(args))
	var out GlobalOptions
	var help, version bool
	stopped := false
	for i := 0; i < len(args); i++ {
		token := args[i]
		if stopped {
			remaining = append(remaining, token)
			continue
		}
		if token == "--" {
			stopped = true
			remaining = append(remaining, token)
			continue
		}
		name, inline, hasInline := splitOption(token)
		switch name {
		case "-h", "--help":
			if hasInline {
				return nil, out, false, false, usageError("%s takes no value", name)
			}
			help = true
		case "--version":
			if hasInline {
				return nil, out, false, false, usageError("--version takes no value")
			}
			version = true
		case "-N", "--no-wait":
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, out, false, false, err
			}
			out.NoWait, out.noWaitSet = val, true
		case "--json":
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, out, false, false, err
			}
			out.JSON, out.jsonSet = val, true
		case "--passfile", "-C", "--workdir", "-r", "--repo", "-d", "--dist", "-T", "--timeout":
			value := inline
			if !hasInline {
				if i+1 >= len(args) {
					return nil, out, false, false, usageError("%s requires a value", name)
				}
				i++
				value = args[i]
			}
			if value == "" {
				return nil, out, false, false, usageError("%s requires a non-empty value", name)
			}
			switch name {
			case "--passfile":
				if err := signing.ValidatePath(value); err != nil {
					return nil, out, false, false, usageError("--%v", err)
				}
				out.PassFile, out.passfileSet = value, true
			case "-C", "--workdir":
				out.Workdir, out.workdirSet = value, true
			case "-r", "--repo":
				out.Repo, out.repoSet = value, true
			case "-d", "--dist":
				out.Dists, out.distSet = append(out.Dists, value), true
			case "-T", "--timeout":
				duration, parseErr := parseDuration(value)
				if parseErr != nil {
					return nil, out, false, false, parseErr
				}
				out.Timeout, out.timeoutSet = duration, true
			}
		case "--protect", "-j", "--jobs", "--metadata-timestamp", "-S", "--sign-with", "--format", "--arch":
			remaining = append(remaining, token)
			if !hasInline && i+1 < len(args) {
				i++
				remaining = append(remaining, args[i])
			}
		default:
			remaining = append(remaining, token)
		}
	}
	return remaining, out, help, version, nil
}

func parseLocal(args []string, spec commandSpec, inv *Invocation) ([]string, error) {
	positionals := make([]string, 0, len(args))
	stopped := false
	for i := 0; i < len(args); i++ {
		token := args[i]
		if token == "--" && !stopped {
			stopped = true
			continue
		}
		if stopped || token == "-" || !strings.HasPrefix(token, "-") {
			positionals = append(positionals, token)
			continue
		}
		name, inline, hasInline := splitOption(token)
		switch name {
		case "--dry-run":
			if !spec.prune {
				return nil, usageError("option --dry-run is not allowed")
			}
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			inv.DryRun = val
		case "--strict":
			if !spec.strict {
				return nil, usageError("option --strict is not allowed")
			}
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			inv.Strict = val
		case "--protect":
			if !spec.prune && !spec.pigsty {
				return nil, usageError("option --protect is not allowed")
			}
			value, next, err := optionValue(args, i, name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			if value == "" || (!hasInline && strings.HasPrefix(value, "-")) {
				return nil, usageError("--protect requires a package name")
			}
			if spec.prune && strings.ContainsAny(value, "/*?[]\\\x00\r\n\t ") {
				return nil, usageError("--protect requires an exact RPM package name")
			}
			i = next
			inv.Protect = append(inv.Protect, value)
		case "-j", "--jobs":
			if !spec.jobs {
				return nil, usageError("option %s is not allowed", name)
			}
			value, next, err := optionValue(args, i, name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			i = next
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 {
				return nil, usageError("--jobs must be an integer greater than or equal to 1")
			}
			inv.Jobs = n
		case "--metadata-timestamp":
			if !spec.metadataTimestamp {
				return nil, usageError("option --metadata-timestamp is not allowed")
			}
			value, next, err := optionValue(args, i, name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			i = next
			n, err := strconv.ParseUint(value, 10, 63)
			if err != nil || n > uint64(yumrepo.MaxMetadataTimestamp) {
				return nil, usageError("--metadata-timestamp must be Unix seconds in 0..%d", yumrepo.MaxMetadataTimestamp)
			}
			inv.MetadataTimestamp = int64(n)
		case "--pigsty", "--trim":
			if !spec.pigsty {
				return nil, usageError("option %s is not allowed", name)
			}
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			if name == "--trim" {
				inv.Trim = val
			} else {
				inv.Pigsty = val
			}
		case "-S", "--sign-with":
			if !spec.signWith {
				return nil, usageError("option %s is not allowed", name)
			}
			value, next, err := optionValue(args, i, name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			i = next
			value = trimHexPrefix(value)
			if !gpgKeyIDPattern.MatchString(value) {
				return nil, usageError("--sign-with must be a 16, 40, or 64 hexadecimal GPG key ID/fingerprint")
			}
			inv.SignWith = strings.ToUpper(value)
		case "--overwrite":
			if !spec.overwrite {
				return nil, usageError("option --overwrite is not allowed")
			}
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			inv.Overwrite = val
		case "--all":
			if !spec.all {
				return nil, usageError("option --all is not allowed")
			}
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			inv.All = val
		case "-f", "--force":
			if !spec.force {
				return nil, usageError("option %s is not allowed", name)
			}
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			inv.Force = val
		case "--arch":
			if !spec.format {
				return nil, usageError("option --arch is not allowed")
			}
			value, next, err := optionValue(args, i, name, inline, hasInline)
			if err != nil || value == "" || strings.HasPrefix(value, "-") {
				return nil, usageError("--arch requires a CPU architecture")
			}
			i = next
			inv.Architectures = append(inv.Architectures, value)
		case "--format":
			if !spec.format {
				return nil, usageError("option --format is not allowed")
			}
			value, next, err := optionValue(args, i, name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			i = next
			if value != "rpm" && value != "deb" {
				return nil, usageError("--format must be rpm or deb")
			}
			inv.Format = value
		case "-R", "--recursive":
			if !spec.recursive {
				return nil, usageError("option %s is not allowed", name)
			}
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			inv.Recursive = val
		case "--skip":
			if !spec.skip {
				return nil, usageError("option --skip is not allowed")
			}
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			inv.Skip = val
		case "-c", "--check":
			if !spec.check {
				return nil, usageError("option %s is not allowed", name)
			}
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			inv.Check = val
		case "--hardlink":
			if !spec.hardlink {
				return nil, usageError("option --hardlink is not allowed")
			}
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			inv.Hardlink = val
		case "--abort":
			if !spec.abort {
				return nil, usageError("option --abort is not allowed")
			}
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			inv.Abort = val
		case "--rebind":
			if !spec.rebind {
				return nil, usageError("option --rebind is not allowed")
			}
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			inv.Rebind = val
		case "--delete":
			if !spec.deleteOpt {
				return nil, usageError("option --delete is not allowed")
			}
			val, err := parseBoolFlag(name, inline, hasInline)
			if err != nil {
				return nil, err
			}
			inv.Delete = val
		default:
			return nil, usageError("unknown option %q", token)
		}
	}
	return positionals, nil
}

func parseBoolFlag(name, inline string, hasInline bool) (bool, error) {
	if !hasInline {
		return true, nil
	}
	val, err := strconv.ParseBool(inline)
	if err != nil {
		return false, usageError("%s expects a boolean value (true or false), got %q", name, inline)
	}
	return val, nil
}

func validateGlobalUse(command string, global GlobalOptions, allowed optionUse) error {
	checks := []struct {
		set  bool
		use  optionUse
		name string
	}{
		{global.passfileSet, usePassFile, "--passfile"},
		{global.workdirSet, useWorkdir, "--workdir"},
		{global.repoSet, useRepo, "--repo"},
		{global.distSet, useDist, "--dist"},
		{global.timeoutSet, useTimeout, "--timeout"},
		{global.noWaitSet, useNoWait, "--no-wait"},
		{global.jsonSet, useJSON, "--json"},
	}
	for _, check := range checks {
		if check.set && allowed&check.use == 0 {
			return usageError("%s is not allowed for %s", check.name, command)
		}
	}
	return nil
}

func parseDuration(value string) (time.Duration, error) {
	if value == "0" {
		return 0, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration < 0 {
		return 0, usageError("--timeout must be 0 or a non-negative Go duration (e.g. 0s, 500ms, 30s, 5m)")
	}
	return duration, nil
}

func splitOption(token string) (string, string, bool) {
	if index := strings.IndexByte(token, '='); index >= 0 {
		return token[:index], token[index+1:], true
	}
	return token, "", false
}

func optionValue(args []string, index int, name, inline string, hasInline bool) (string, int, error) {
	if hasInline {
		if inline == "" {
			return "", index, usageError("%s requires a non-empty value", name)
		}
		return inline, index, nil
	}
	if index+1 >= len(args) {
		return "", index, usageError("%s requires a value", name)
	}
	return args[index+1], index + 1, nil
}

func argumentRange(minimum, maximum int) string {
	if minimum == maximum {
		return fmt.Sprintf("exactly %d positional argument(s)", minimum)
	}
	return fmt.Sprintf("between %d and %d positional argument(s)", minimum, maximum)
}

// trimHexPrefix removes one optional 0x or 0X prefix.
func trimHexPrefix(value string) string {
	if len(value) > 2 && value[0] == '0' && (value[1] == 'x' || value[1] == 'X') {
		return value[2:]
	}
	return value
}

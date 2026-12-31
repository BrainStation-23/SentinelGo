package aitools

import (
	"regexp"
	"slices"
	"strings"
)

// Package ecosystems of a launcher.
const (
	ecosystemNPM    = "npm"
	ecosystemPyPI   = "pypi"
	ecosystemDocker = "docker"
)

// pkgRef is the package a server's command runs; zero when it isn't known.
type pkgRef struct{ ecosystem, name, version string }

// flagSet is what is known about a launcher's own flags, to tell its first
// argument from a flag's value. A flag that takes a value in one version or
// tool and none in another (npx -n, docker and podman --pull) is left out.
type flagSet struct {
	bools   map[string]bool // take no value
	values  map[string]bool // the next argument is the value
	capture map[string]bool // as values, and the value names the package
}

func set(names string) map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(names) {
		m[n] = true
	}
	return m
}

var (
	npxFlags = flagSet{
		bools:   set("-y --yes -q --quiet -s --silent --no --no-install --prefer-online --prefer-offline --offline --ignore-existing --verbose"),
		values:  set("--registry --cache --userconfig --loglevel -w --workspace --prefix --node-options --node-arg --shell"),
		capture: set("-p --package"),
	}
	// pnpm dlx, yarn dlx and bunx: -c isn't npx's -c, so only what they share.
	dlxFlags = flagSet{
		bools:   set("-y --yes -q --quiet --silent --bun --verbose"),
		capture: set("-p --package"),
	}
	uvxFlags = flagSet{
		bools:   set("-q --quiet -v --verbose --offline --no-cache -n --isolated --refresh -U --upgrade --native-tls --no-progress --no-config --managed-python --no-managed-python --no-python-downloads --no-index --no-build --no-binary --reinstall"),
		values:  set("-p --python --with --with-editable --with-requirements -i --index-url --extra-index-url --index --default-index -f --find-links --directory --project --cache-dir --refresh-package -P --upgrade-package --prerelease -c --constraints --overrides --env-file --config-file --color --index-strategy --keyring-provider --link-mode --resolution --exclude-newer --allow-insecure-host --python-platform"),
		capture: set("--from"),
	}
	pipxFlags = flagSet{
		bools:   set("-q --quiet -v --verbose --no-cache --pypackages --system-site-packages --fetch-missing-python"),
		values:  set("--python --pip-args -i --index-url --with"),
		capture: set("--spec"),
	}
	dockerFlags = flagSet{
		bools: set("-i --interactive -t --tty -it -ti --rm --init -d --detach --privileged --read-only -P --publish-all --no-healthcheck --sig-proxy -q --quiet"),
		values: set("-e --env --env-file -v --volume --mount --volumes-from --name --network --net --network-alias -p --publish --expose " +
			"-w --workdir -u --user --entrypoint --platform -l --label --label-file --add-host -m --memory --memory-swap --cpus --cpu-shares " +
			"--cap-add --cap-drop --security-opt --gpus --device --tmpfs --restart -h --hostname --dns --log-driver --log-opt --shm-size --ulimit " +
			"--pids-limit --stop-signal --stop-timeout --runtime --ipc --pid --userns --group-add --cidfile --link --sysctl"),
	}
)

// target returns the argument that names what the launcher runs: the value of
// a capture flag, or the first argument that is neither a flag nor a flag's
// value. A flag that isn't known could take the next argument as its value,
// which may be a secret, so it ends the search.
func (f flagSet) target(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			i++
			if i < len(args) {
				return args[i]
			}
			return ""
		}
		if !strings.HasPrefix(a, "-") {
			return a
		}
		name, value, joined := strings.Cut(a, "=")
		switch {
		case joined && f.capture[name]:
			return value
		case joined || f.bools[a]:
		case f.capture[a]:
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		case f.values[a]:
			i++
		default:
			return ""
		}
	}
	return ""
}

// launcher is how one way to start a package names it. words come before the
// flags, as in "npm exec".
type launcher struct {
	command string
	words   []string
	flags   flagSet
	ref     func(spec string) pkgRef
}

var launchers = []launcher{
	{"npx", nil, npxFlags, npmRef},
	{"npm", []string{"exec"}, npxFlags, npmRef},
	{"npm", []string{"x"}, npxFlags, npmRef},
	{"bunx", nil, dlxFlags, npmRef},
	{"bun", []string{"x"}, dlxFlags, npmRef},
	{"pnpx", nil, dlxFlags, npmRef},
	{"pnpm", []string{"dlx"}, dlxFlags, npmRef},
	{"yarn", []string{"dlx"}, dlxFlags, npmRef},
	{"uvx", nil, uvxFlags, pypiRef},
	{"uv", []string{"tool", "run"}, uvxFlags, pypiRef},
	{"pipx", []string{"run"}, pipxFlags, pypiRef},
	{"docker", []string{"run"}, dockerFlags, dockerRef},
	{"docker", []string{"container", "run"}, dockerFlags, dockerRef},
	{"podman", []string{"run"}, dockerFlags, dockerRef},
	{"podman", []string{"container", "run"}, dockerFlags, dockerRef},
}

// launchedPackage recognises the package a command runs through npx, uvx,
// pipx or Docker (and what stands in for them). Any other command gives
// nothing.
func launchedPackage(command string, args []string) pkgRef {
	command, args = splitCommand(command, args)
	if launcherName(command) == "cmd" && len(args) > 1 && strings.EqualFold(args[0], "/c") {
		command, args = splitCommand(args[1], args[2:]) // Windows: cmd /c npx …
	}
	name := launcherName(command)
	for _, l := range launchers {
		n := len(l.words)
		if l.command == name && len(args) >= n && slices.EqualFunc(args[:n], l.words, strings.EqualFold) {
			return l.ref(l.flags.target(args[n:]))
		}
	}
	return pkgRef{}
}

// splitCommand splits a whole command line given as the command, which some
// tools accept. One with quotes is left alone.
func splitCommand(command string, args []string) (string, []string) {
	f := strings.Fields(command)
	if len(args) > 0 || len(f) < 2 || strings.ContainsAny(command, `"'\`) {
		return command, args
	}
	return f[0], f[1:]
}

// launcherName is a command's file name in lower case, without the folder and
// a Windows program extension.
func launcherName(command string) string {
	command = strings.TrimSpace(command)
	if i := strings.LastIndexAny(command, `/\`); i >= 0 {
		command = command[i+1:]
	}
	command = strings.ToLower(command)
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		command = strings.TrimSuffix(command, ext)
	}
	return command
}

// A spec must match as a whole: a URL, a path, a Git address or a
// ${placeholder} matches none of these.
var (
	npmSpec     = regexp.MustCompile(`^((?:@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*)(?:@([A-Za-z0-9.^~*+_<>=-]{1,64}))?$`)
	pypiSpec    = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\[[A-Za-z0-9,._-]*\])?(?:(==|@|>=|<=|~=)([A-Za-z0-9.!+_*-]{1,64}))?$`)
	dockerName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?::[0-9]{1,5})?(?:/[a-z0-9][a-z0-9._-]*)*$`)
	dockerTag   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	imageDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// maxPackageLen is the server's limit on a package name.
const maxPackageLen = 256

func npmRef(spec string) pkgRef {
	m := npmSpec.FindStringSubmatch(spec)
	if m == nil || len(m[1]) > maxPackageLen {
		return pkgRef{}
	}
	return pkgRef{ecosystemNPM, m[1], m[2]}
}

func pypiRef(spec string) pkgRef {
	m := pypiSpec.FindStringSubmatch(strings.ReplaceAll(spec, " ", ""))
	if m == nil || len(m[1]) > maxPackageLen {
		return pkgRef{}
	}
	version := m[3]
	if m[2] != "" && m[2] != "==" && m[2] != "@" {
		version = m[2] + version // a range, as written
	}
	return pkgRef{ecosystemPyPI, m[1], version}
}

func dockerRef(image string) pkgRef {
	name, digest, pinned := strings.Cut(image, "@")
	tag := ""
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		name, tag = name[:i], name[i+1:]
		if !dockerTag.MatchString(tag) {
			return pkgRef{}
		}
	}
	if !dockerName.MatchString(name) || len(name) > maxPackageLen {
		return pkgRef{}
	}
	if pinned {
		if !imageDigest.MatchString(digest) {
			return pkgRef{}
		}
		tag = digest
	}
	return pkgRef{ecosystemDocker, name, tag}
}

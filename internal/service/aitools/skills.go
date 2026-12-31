package aitools

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Source types of a skill that the lock file doesn't name.
const (
	sourceLocal   = "local"
	sourceUnknown = "unknown"
)

var (
	// skillSource is owner/repo (or deeper), or a host name. A URL or a path
	// on disk doesn't match and isn't reported.
	skillSource     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}(?:/[A-Za-z0-9._-]{1,100})?$`)
	skillSourceType = regexp.MustCompile(`^[a-z0-9_-]{1,40}$`)
	skillRef        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/+-]{0,127}$`)
)

// ParseSkillLock reads a lock file of the skills CLI (.skill-lock.json or
// skills-lock.json), whatever its version. ok is false when it isn't one.
func ParseSkillLock(data []byte) (items []Item, ok bool) {
	var file struct {
		Skills map[string]json.RawMessage `json:"skills"`
	}
	if !decodeJSON(data, &file) || file.Skills == nil {
		return nil, false
	}
	for _, name := range slices.Sorted(maps.Keys(file.Skills)) {
		raw := file.Skills[name]
		var e struct {
			Source     string `json:"source"`
			SourceType string `json:"sourceType"`
			Ref        string `json:"ref"`
		}
		if json.Unmarshal(raw, &e) != nil {
			continue
		}
		it := Item{Kind: KindAgentSkill, Name: safeName(name)}
		if t := strings.ToLower(e.SourceType); skillSourceType.MatchString(t) {
			it.SourceType = t
		}
		// A local source is a path on the device, so it isn't reported.
		if it.SourceType != sourceLocal && skillSource.MatchString(e.Source) {
			it.Source = e.Source
		}
		if skillRef.MatchString(e.Ref) {
			it.Ref = e.Ref
		}
		items = append(items, it)
	}
	return items, true
}

var notFolderChar = regexp.MustCompile(`[^a-z0-9._]+`)

// SkillFolder is the folder name the skills CLI installs a skill under.
func SkillFolder(name string) string {
	return strings.Trim(notFolderChar.ReplaceAllString(strings.ToLower(name), "-"), ".-")
}

// LooseSkill is a skill folder that no lock file lists.
func LooseSkill(client, folder string) Item {
	return Item{Kind: KindAgentSkill, Client: client, Name: folder, SourceType: sourceUnknown}
}

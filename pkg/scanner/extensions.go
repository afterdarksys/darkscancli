package scanner

import (
	"path/filepath"
	"strings"
)

// SetExtensionFilters selects files discovered during directory traversal.
// Explicit targets and contents of selected archives are always inspected.
func (s *Scanner) SetExtensionFilters(include, exclude []string) {
	normalize := func(values []string) map[string]bool {
		set := make(map[string]bool)
		for _, v := range values {
			ext := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), ".")
			if ext != "" {
				set["."+ext] = true
			}
		}
		return set
	}
	allowed, denied := normalize(include), normalize(exclude)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.include, s.exclude = allowed, denied
}

func (s *Scanner) accepts(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return !s.exclude[ext] && (len(s.include) == 0 || s.include[ext])
}

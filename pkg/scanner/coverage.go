package scanner

// DirectoryStats counts entries reported by the walker. Expanded members and
// extended attributes produce separate results, never extra directory entries.
type DirectoryStats struct {
	RegularFiles      int64 `json:"regular_files"`
	Filtered          int64 `json:"filtered"`
	NonRegular        int64 `json:"non_regular"`
	PrunedDirectories int64 `json:"pruned_directories"`
	Submitted         int64 `json:"submitted"`
	SubmittedBytes    int64 `json:"submitted_bytes"`
	WalkComplete      bool  `json:"walk_complete"`
}

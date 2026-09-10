package scanner

import (
	"encoding/json"
	"errors"
)

// Preserve error messages across the daemon JSON boundary instead of encoding {}.
func (r ScanResult) MarshalJSON() ([]byte, error) {
	type alias ScanResult
	message := ""
	if r.Error != nil {
		message = r.Error.Error()
	}
	return json.Marshal(struct {
		*alias
		Error string `json:"Error,omitempty"`
	}{(*alias)(&r), message})
}
func (r *ScanResult) UnmarshalJSON(data []byte) error {
	type alias ScanResult
	var wire struct {
		*alias
		Error string `json:"Error,omitempty"`
	}
	wire.alias = (*alias)(r)
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	r.Error = nil
	if wire.Error != "" {
		r.Error = errors.New(wire.Error)
	}
	return nil
}

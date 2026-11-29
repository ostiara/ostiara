package client

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Config is what `ostiara connect` saves, so nobody has to set OSTIARA_BROKER and OSTIARA_CA.
type Config struct {
	Broker     string `json:"broker"`
	CA         string `json:"ca,omitempty"`         // PEM; empty means the system's CAs
	ServerName string `json:"serverName,omitempty"` // name the broker's certificate is checked against
}

// ConfigPath is $OSTIARA_CONFIG, or ostiara/config.json in the user's config directory.
func ConfigPath() (string, error) {
	if p := os.Getenv("OSTIARA_CONFIG"); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "ostiara", "config.json"), nil
}

// LoadConfig reads the saved config; none saved is not an error.
func LoadConfig() (Config, error) {
	var c Config
	p, err := ConfigPath()
	if err != nil {
		return c, err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(data, &c)
}

// SaveConfig writes the config, readable only by the user.
func SaveConfig(c Config) (string, error) {
	p, err := ConfigPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return "", err
	}
	return p, os.WriteFile(p, append(data, '\n'), 0o600)
}

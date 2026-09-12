// Package config handles server (/etc/muxy/config.yaml) and client
// (~/.config/muxy/config.yaml) configuration plus TOFU known-hosts.
package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

const (
	DefaultServerPath = "/etc/muxy/config.yaml"
	DefaultPort       = 7222
	DefaultWSPort     = 7223
	DefaultWSPath     = "/muxy"
)

// Harness is one named AI CLI entry: binary path + default args + env.
type Harness struct {
	Binary string            `yaml:"binary"`
	Args   []string          `yaml:"args,omitempty"`
	Env    map[string]string `yaml:"env,omitempty"`
}

// ServerConfig lives system-wide at /etc/muxy/config.yaml (0600).
type ServerConfig struct {
	Listen       string             `yaml:"listen"`
	WSListen     string             `yaml:"ws_listen"`
	WSPath       string             `yaml:"ws_path"`
	PasswordHash string             `yaml:"password_hash"`
	CertFile     string             `yaml:"cert_file"`
	KeyFile      string             `yaml:"key_file"`
	TmuxBin      string             `yaml:"tmux_bin"`
	Harnesses    map[string]Harness `yaml:"harnesses"`
	Auth         AuthConfig         `yaml:"auth"`
}

type AuthConfig struct {
	MaxAttempts    int `yaml:"max_attempts"`
	LockoutSeconds int `yaml:"lockout_seconds"`
}

// ClientConfig lives at ~/.config/muxy/config.yaml.
type ClientConfig struct {
	Hosts    map[string]HostEntry `yaml:"hosts"`
	Defaults DefaultsEntry        `yaml:"defaults"`
}

type HostEntry struct {
	Addr string `yaml:"addr,omitempty"`
	URL  string `yaml:"url,omitempty"` // ws:// or wss:// for proxied hosts
}

type DefaultsEntry struct {
	Port int `yaml:"port"`
}

// KnownHosts maps addr -> pinned cert fingerprint (TOFU).
type KnownHosts struct {
	Hosts map[string]KnownHostEntry `yaml:"hosts"`
}

type KnownHostEntry struct {
	FingerprintSHA256 string `yaml:"fingerprint_sha256"`
}

func DefaultServerConfig(dir string) ServerConfig {
	return ServerConfig{
		Listen:    fmt.Sprintf(":%d", DefaultPort),
		WSListen:  fmt.Sprintf(":%d", DefaultWSPort),
		WSPath:    DefaultWSPath,
		CertFile:  filepath.Join(dir, "cert.pem"),
		KeyFile:   filepath.Join(dir, "key.pem"),
		TmuxBin:   "tmux",
		Harnesses: map[string]Harness{},
		Auth:      AuthConfig{MaxAttempts: 5, LockoutSeconds: 30},
	}
}

func LoadServerConfig(path string) (*ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read server config %s: %w", path, err)
	}
	var c ServerConfig
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse server config: %w", err)
	}
	if c.Auth.MaxAttempts <= 0 {
		c.Auth.MaxAttempts = 5
	}
	if c.Auth.LockoutSeconds <= 0 {
		c.Auth.LockoutSeconds = 30
	}
	if c.TmuxBin == "" {
		c.TmuxBin = "tmux"
	}
	if c.WSPath == "" {
		c.WSPath = DefaultWSPath
	}
	return &c, nil
}

func SaveServerConfig(path string, c *ServerConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func ClientDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "muxy"), nil
}

func DefaultClientPath() (string, error) {
	dir, err := ClientDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.yaml"), nil
}

func KnownHostsPath() (string, error) {
	dir, err := ClientDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "known_hosts.yaml"), nil
}

func LoadClientConfig(path string) (*ClientConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read client config %s: %w (hint: muxy add-host <alias> <addr>)", path, err)
	}
	var c ClientConfig
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse client config: %w", err)
	}
	if c.Hosts == nil {
		c.Hosts = map[string]HostEntry{}
	}
	if c.Defaults.Port == 0 {
		c.Defaults.Port = DefaultPort
	}
	return &c, nil
}

func SaveClientConfig(path string, c *ClientConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func LoadKnownHosts(path string) (*KnownHosts, error) {
	kh := &KnownHosts{Hosts: map[string]KnownHostEntry{}}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return kh, nil
		}
		return nil, err
	}
	if err := yaml.Unmarshal(data, kh); err != nil {
		return nil, err
	}
	if kh.Hosts == nil {
		kh.Hosts = map[string]KnownHostEntry{}
	}
	return kh, nil
}

func SaveKnownHosts(path string, kh *KnownHosts) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := yaml.Marshal(kh)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

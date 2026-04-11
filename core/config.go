package core

import (
	"encoding/json"
	"os"
)

type Config struct {
	Listen struct {
		PortRange struct {
			Start int `json:"start"`
			End   int `json:"end"`
		} `json:"port_range"`
	} `json:"listen"`

	Handler struct {
		Port int `json:"port"`
	} `json:"handler"`

	Auth struct {
		Enabled bool   `json:"enabled"`
		Token   string `json:"token"`
	} `json:"auth"`

	Protocol struct {
		Magic string `json:"magic"`
		Obfs  bool   `json:"obfs"`
	} `json:"protocol"`

	Network struct {
		BufferSize int `json:"buffer_size"`
		Timeout    int `json:"timeout"`
	} `json:"network"`
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	err = json.Unmarshal(data, &cfg)
	return &cfg, err
}

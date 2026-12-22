package main

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

func validateDBTLSMode(connString string) error {
	if err := rejectAmbiguousSSLMode(connString); err != nil {
		return err
	}
	cfg, err := pgxpool.ParseConfig(connString)
	if err != nil {
		return fmt.Errorf("database URL is not a valid connection string")
	}
	switch sslModeFromPool(cfg) {
	case "disable", "verify-ca", "verify-full":
		return nil
	default:
		return fmt.Errorf("database URL must set sslmode=verify-full or sslmode=verify-ca; sslmode=disable is allowed only on a private network")
	}
}

func rejectAmbiguousSSLMode(connString string) error {
	keys, err := sslModeKeys(connString)
	if err != nil {
		return fmt.Errorf("database URL is not a valid connection string")
	}
	n := 0
	for _, k := range keys {
		if k != "sslmode" {
			return fmt.Errorf("database URL sslmode key must be lowercase")
		}
		n++
	}
	if n > 1 {
		return fmt.Errorf("database URL must not set sslmode more than once")
	}
	return nil
}

func sslModeKeys(connString string) ([]string, error) {
	if strings.HasPrefix(connString, "postgres://") || strings.HasPrefix(connString, "postgresql://") {
		u, err := url.Parse(connString)
		if err != nil {
			return nil, err
		}
		var keys []string
		for k, vals := range u.Query() {
			if strings.EqualFold(k, "sslmode") {
				for range vals {
					keys = append(keys, k)
				}
			}
		}
		return keys, nil
	}
	return keywordSSLModeKeys(connString)
}

var asciiSpace = [256]uint8{'\t': 1, '\n': 1, '\v': 1, '\f': 1, '\r': 1, ' ': 1}

func keywordSSLModeKeys(s string) ([]string, error) {
	var keys []string
	for len(s) > 0 {
		eqIdx := strings.IndexRune(s, '=')
		if eqIdx < 0 {
			return nil, errors.New("invalid keyword/value")
		}
		key := strings.Trim(s[:eqIdx], " \t\n\r\v\f")
		s = strings.TrimLeft(s[eqIdx+1:], " \t\n\r\v\f")
		if len(s) == 0 {
		} else if s[0] != '\'' {
			end := 0
			for ; end < len(s); end++ {
				if asciiSpace[s[end]] == 1 {
					break
				}
				if s[end] == '\\' {
					end++
					if end == len(s) {
						return nil, errors.New("invalid backslash")
					}
				}
			}
			if end == len(s) {
				s = ""
			} else {
				s = s[end+1:]
			}
		} else {
			s = s[1:]
			end := 0
			for ; end < len(s); end++ {
				if s[end] == '\'' {
					break
				}
				if s[end] == '\\' {
					end++
				}
			}
			if end == len(s) {
				return nil, errors.New("unterminated quoted string in connection info string")
			}
			if end+1 >= len(s) {
				s = ""
			} else {
				s = s[end+1:]
			}
		}
		if key == "" {
			return nil, errors.New("invalid keyword/value")
		}
		if strings.EqualFold(key, "sslmode") {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

func sslModeFromPool(cfg *pgxpool.Config) string {
	tlsCfg := cfg.ConnConfig.TLSConfig
	if tlsCfg == nil {
		for _, fb := range cfg.ConnConfig.Fallbacks {
			if fb != nil && fb.TLSConfig != nil {
				return "allow"
			}
		}
		return "disable"
	}
	if tlsCfg.VerifyPeerCertificate != nil {
		return "verify-ca"
	}
	if tlsCfg.InsecureSkipVerify {
		for _, fb := range cfg.ConnConfig.Fallbacks {
			if fb != nil && fb.TLSConfig == nil {
				return "prefer"
			}
		}
		return "require"
	}
	return "verify-full"
}

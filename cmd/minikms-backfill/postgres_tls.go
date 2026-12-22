package main

import (
	"crypto/tls"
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
			if end >= len(s) {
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
	type endpoint struct {
		host string
		tls  *tls.Config
	}
	eps := []endpoint{{host: cfg.ConnConfig.Host, tls: cfg.ConnConfig.TLSConfig}}
	for _, fb := range cfg.ConnConfig.Fallbacks {
		if fb == nil {
			continue
		}
		eps = append(eps, endpoint{host: fb.Host, tls: fb.TLSConfig})
	}

	var tcpModes []string
	for _, ep := range eps {
		if isUnixSocketHost(ep.host) {
			continue
		}
		tcpModes = append(tcpModes, tlsConfigMode(ep.tls))
	}
	return combineTCPModes(tcpModes)
}

func isUnixSocketHost(host string) bool {
	if strings.HasPrefix(host, "/") {
		return true
	}
	if len(host) >= 3 && host[0] >= 'A' && host[0] <= 'Z' && host[1] == ':' && host[2] == '\\' {
		return true
	}
	return false
}

func tlsConfigMode(tlsCfg *tls.Config) string {
	if tlsCfg == nil {
		return "disable"
	}
	if tlsCfg.VerifyPeerCertificate != nil {
		return "verify-ca"
	}
	if tlsCfg.InsecureSkipVerify {
		return "require"
	}
	return "verify-full"
}

func combineTCPModes(modes []string) string {
	if len(modes) == 0 {
		return "disable"
	}
	hasDisable := false
	hasInsecure := false
	hasVerifyCA := false
	hasVerifyFull := false
	for _, m := range modes {
		switch m {
		case "disable":
			hasDisable = true
		case "require":
			hasInsecure = true
		case "verify-ca":
			hasVerifyCA = true
		default:
			hasVerifyFull = true
		}
	}
	hasTLS := hasInsecure || hasVerifyCA || hasVerifyFull
	if hasDisable && hasTLS {
		if hasInsecure {
			return "prefer"
		}
		return "allow"
	}
	if hasInsecure {
		return "require"
	}
	if hasVerifyCA && !hasVerifyFull {
		return "verify-ca"
	}
	if hasVerifyFull && !hasVerifyCA {
		return "verify-full"
	}
	if hasVerifyCA {
		return "verify-ca"
	}
	return "disable"
}

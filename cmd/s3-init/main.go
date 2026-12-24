// Command s3-init provisions a bucket-scoped Media user and, when configured,
// a least-privilege MinIO monitoring user using an isolated operator-only
// MinIO client. Only this job receives the root credentials.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	mediaPolicyName   = "vault-media"
	metricsPolicyName = "vault-prometheus"
)

var (
	bucketPattern           = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	metricsAccessKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	metricsSecretKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)
)

type config struct {
	endpoint       string
	bucket         string
	rootAccessKey  string
	rootSecretKey  string
	mediaAccessKey string
	mediaSecretKey string
	metricsAccess  string
	metricsSecret  string
}

type policyStatement struct {
	Effect   string   `json:"Effect"`
	Action   []string `json:"Action"`
	Resource []string `json:"Resource"`
}

type policyDocument struct {
	Version   string            `json:"Version"`
	Statement []policyStatement `json:"Statement"`
}

func loadConfig(getenv func(string) string) (config, error) {
	for _, key := range []string{"S3_ROOT_ACCESS_KEY", "S3_ROOT_SECRET_KEY", "S3_ACCESS_KEY", "S3_SECRET_KEY", "S3_ENDPOINT", "S3_BUCKET"} {
		if getenv(key) == "" {
			return config{}, fmt.Errorf("%s is required", key)
		}
	}
	cfg := config{
		endpoint:       getenv("S3_ENDPOINT"),
		bucket:         getenv("S3_BUCKET"),
		rootAccessKey:  getenv("S3_ROOT_ACCESS_KEY"),
		rootSecretKey:  getenv("S3_ROOT_SECRET_KEY"),
		mediaAccessKey: getenv("S3_ACCESS_KEY"),
		mediaSecretKey: getenv("S3_SECRET_KEY"),
	}
	if cfg.rootAccessKey == cfg.mediaAccessKey {
		return config{}, fmt.Errorf("media must not use the root account")
	}
	if !bucketPattern.MatchString(cfg.bucket) {
		return config{}, fmt.Errorf("invalid bucket name")
	}
	metricsAccess := getenv("S3_METRICS_ACCESS_KEY")
	metricsSecret := getenv("S3_METRICS_SECRET_KEY")
	if metricsAccess == "" && metricsSecret == "" {
		return cfg, nil
	}
	if metricsAccess == "" || metricsSecret == "" {
		return config{}, fmt.Errorf("S3_METRICS_ACCESS_KEY and S3_METRICS_SECRET_KEY must be set together")
	}
	if !metricsAccessKeyPattern.MatchString(metricsAccess) {
		return config{}, fmt.Errorf("S3_METRICS_ACCESS_KEY is invalid")
	}
	if !metricsSecretKeyPattern.MatchString(metricsSecret) {
		return config{}, fmt.Errorf("S3_METRICS_SECRET_KEY is invalid")
	}
	for _, existing := range []string{cfg.rootAccessKey, cfg.rootSecretKey, cfg.mediaAccessKey, cfg.mediaSecretKey} {
		if metricsAccess == existing || metricsSecret == existing {
			return config{}, fmt.Errorf("MinIO monitor credentials must be distinct from root and Media credentials")
		}
	}
	if metricsAccess == metricsSecret {
		return config{}, fmt.Errorf("MinIO monitor credentials must be distinct from each other")
	}
	cfg.metricsAccess = metricsAccess
	cfg.metricsSecret = metricsSecret
	return cfg, nil
}

func mediaPolicy(bucket string) map[string]any {
	return map[string]any{"Version": "2012-10-17", "Statement": []any{
		map[string]any{"Effect": "Allow", "Action": []string{"s3:GetBucketLocation", "s3:ListBucket", "s3:GetBucketPolicy"}, "Resource": []string{"arn:aws:s3:::" + bucket}},
		map[string]any{"Effect": "Allow", "Action": []string{"s3:GetObject", "s3:PutObject", "s3:DeleteObject"}, "Resource": []string{"arn:aws:s3:::" + bucket + "/*"}},
	}}
}

func metricsPolicy() policyDocument {
	return policyDocument{Version: "2012-10-17", Statement: []policyStatement{{
		Effect:   "Allow",
		Action:   []string{"admin:Prometheus"},
		Resource: []string{"*"},
	}}}
}

func mediaCommands(cfg config, policyPath string) [][]string {
	return [][]string{
		{"alias", "set", "vault", cfg.endpoint, cfg.rootAccessKey, cfg.rootSecretKey},
		{"mb", "--ignore-existing", "vault/" + cfg.bucket},
		{"anonymous", "set", "none", "vault/" + cfg.bucket},
		{"admin", "user", "add", "vault", cfg.mediaAccessKey, cfg.mediaSecretKey},
		{"admin", "policy", "create", "vault", mediaPolicyName, policyPath},
		{"admin", "policy", "attach", "vault", mediaPolicyName, "--user", cfg.mediaAccessKey},
	}
}

func monitorUserInfoCommand(cfg config) []string {
	return []string{"admin", "user", "info", "--json", "vault", cfg.metricsAccess}
}

func metricsCommands(cfg config, policyPath string, attach bool) [][]string {
	commands := [][]string{
		{"admin", "policy", "create", "vault", metricsPolicyName, policyPath},
		{"admin", "user", "add", "vault", cfg.metricsAccess, cfg.metricsSecret},
	}
	if attach {
		commands = append(commands, []string{"admin", "policy", "attach", "vault", metricsPolicyName, "--user", cfg.metricsAccess})
	}
	return commands
}

func run() error {
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "vault-s3-init-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	mediaData, err := json.Marshal(mediaPolicy(cfg.bucket))
	if err != nil {
		return err
	}
	mediaPolicyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(mediaPolicyPath, mediaData, 0600); err != nil {
		return err
	}
	for _, args := range mediaCommands(cfg, mediaPolicyPath) {
		if err := runMC(dir, args); err != nil {
			return err
		}
	}
	if cfg.metricsAccess == "" {
		return nil
	}
	attach := true
	info, infoErr := captureMC(dir, monitorUserInfoCommand(cfg))
	if infoErr != nil {
		if !isNoSuchUser(info) {
			return fmt.Errorf("could not inspect existing MinIO monitor user")
		}
	} else {
		attached, err := validateMonitorUserInfo(info, cfg.metricsAccess)
		if err != nil {
			return err
		}
		attach = !attached
	}
	metricsData, err := json.Marshal(metricsPolicy())
	if err != nil {
		return err
	}
	metricsPolicyPath := filepath.Join(dir, "prometheus-policy.json")
	if err := os.WriteFile(metricsPolicyPath, metricsData, 0600); err != nil {
		return err
	}
	for _, args := range metricsCommands(cfg, metricsPolicyPath, attach) {
		if err := runMC(dir, args); err != nil {
			return err
		}
	}
	return nil
}

func runMC(dir string, args []string) error {
	cmd := exec.Command("/usr/local/bin/mc", append([]string{"--config-dir", dir}, args...)...)
	// mc output can include endpoint credentials; never forward it.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("storage provisioning step %s failed: %w", args[0], err)
	}
	return nil
}

func captureMC(dir string, args []string) ([]byte, error) {
	cmd := exec.Command("/usr/local/bin/mc", append([]string{"--config-dir", dir}, args...)...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	// Stderr is discarded; callers must not include raw output in errors.
	err := cmd.Run()
	return stdout.Bytes(), err
}

func validateMonitorUserInfo(data []byte, username string) (bool, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(data), &fields); err != nil || fields == nil {
		return false, fmt.Errorf("invalid MinIO monitor user information")
	}
	// Exact pinned mc JSON response: status, accessKey, userStatus and
	// policyName; memberOf is omitted when empty. Fail closed on malformed data.
	for key, expected := range map[string]string{"status": "success", "accessKey": username, "userStatus": "enabled"} {
		var actual string
		if raw, ok := fields[key]; !ok || json.Unmarshal(raw, &actual) != nil || actual != expected {
			return false, fmt.Errorf("unexpected or disabled MinIO monitor user")
		}
	}
	for _, key := range []string{"memberOf", "groups"} {
		raw, ok := fields[key]
		if !ok {
			continue
		}
		var groups []string
		if err := json.Unmarshal(raw, &groups); err != nil {
			return false, fmt.Errorf("invalid MinIO monitor user information")
		}
		if len(groups) != 0 {
			return false, fmt.Errorf("MinIO monitor user belongs to unexpected groups")
		}
	}
	attached := false
	for _, key := range []string{"policyName", "policies"} {
		raw, ok := fields[key]
		if !ok {
			continue
		}
		names, err := policyNames(raw)
		if err != nil {
			return false, fmt.Errorf("invalid MinIO monitor user information")
		}
		for _, name := range names {
			if name == "" {
				continue
			}
			if name != metricsPolicyName {
				return false, fmt.Errorf("MinIO monitor user has an unexpected policy")
			}
			attached = true
		}
	}
	if raw, ok := fields["policy"]; ok {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return false, fmt.Errorf("invalid MinIO monitor user information")
		}
		if strings.TrimSpace(text) != "" {
			if !expectedMetricsPolicy(text) {
				return false, fmt.Errorf("MinIO monitor user has an unexpected policy")
			}
			attached = true
		}
	}
	return attached, nil
}

func policyNames(raw json.RawMessage) ([]string, error) {
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{strings.TrimSpace(single)}, nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(many))
	for _, name := range many {
		names = append(names, strings.TrimSpace(name))
	}
	return names, nil
}

func expectedMetricsPolicy(text string) bool {
	var doc struct {
		Version   string `json:"Version"`
		Statement []struct {
			Effect   string `json:"Effect"`
			Action   any    `json:"Action"`
			Resource any    `json:"Resource"`
		} `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return false
	}
	if doc.Version != "2012-10-17" || len(doc.Statement) != 1 {
		return false
	}
	statement := doc.Statement[0]
	actions, ok := policyValues(statement.Action)
	if !ok || len(actions) != 1 || actions[0] != "admin:Prometheus" {
		return false
	}
	resources, ok := policyValues(statement.Resource)
	if !ok || len(resources) != 1 || resources[0] != "*" {
		return false
	}
	return statement.Effect == "Allow"
}

func policyValues(value any) ([]string, bool) {
	switch typed := value.(type) {
	case string:
		return []string{typed}, true
	case []any:
		values := make([]string, 0, len(typed))
		for _, item := range typed {
			text, ok := item.(string)
			if !ok {
				return nil, false
			}
			values = append(values, text)
		}
		return values, true
	default:
		return nil, false
	}
}

func isNoSuchUser(data []byte) bool {
	var payload struct {
		Status string `json:"status"`
		Error  struct {
			Cause struct {
				Error struct {
					Code string `json:"Code"`
				} `json:"error"`
			} `json:"cause"`
		} `json:"error"`
	}
	return json.Unmarshal(bytes.TrimSpace(data), &payload) == nil &&
		payload.Status == "error" && payload.Error.Cause.Error.Code == "XMinioAdminNoSuchUser"
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

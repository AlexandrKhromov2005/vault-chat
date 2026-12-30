package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func baseValues() map[string]string {
	return map[string]string{
		"S3_ENDPOINT":           "http://minio:9000",
		"S3_BUCKET":             "vault-chat-media",
		"S3_ROOT_ACCESS_KEY":    "root-access-key",
		"S3_ROOT_SECRET_KEY":    "root-secret-key",
		"S3_ACCESS_KEY":         "media-access-key",
		"S3_SECRET_KEY":         "media-secret-key",
		"S3_METRICS_ACCESS_KEY": "metrics-access-key-0123456789",
		"S3_METRICS_SECRET_KEY": "metrics-secret-key-0123456789abcdef",
	}
}

func mapGetter(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestLoadConfigMetricsOptional(t *testing.T) {
	values := baseValues()
	delete(values, "S3_METRICS_ACCESS_KEY")
	delete(values, "S3_METRICS_SECRET_KEY")
	cfg, err := loadConfig(mapGetter(values))
	require.NoError(t, err)
	require.Equal(t, "media-access-key", cfg.mediaAccessKey)
	require.Empty(t, cfg.metricsAccess)
	require.Empty(t, cfg.metricsSecret)

	for _, missing := range []string{"S3_METRICS_ACCESS_KEY", "S3_METRICS_SECRET_KEY"} {
		partial := baseValues()
		delete(partial, missing)
		_, err := loadConfig(mapGetter(partial))
		require.Error(t, err)
		require.Contains(t, err.Error(), "S3_METRICS_ACCESS_KEY")
		require.Contains(t, err.Error(), "S3_METRICS_SECRET_KEY")
		require.NotContains(t, err.Error(), "metrics-access-key")
		require.NotContains(t, err.Error(), "metrics-secret-key")
	}
}

func TestLoadConfigValidatesMetricsCredentials(t *testing.T) {
	valid := baseValues()
	cfg, err := loadConfig(mapGetter(valid))
	require.NoError(t, err)
	require.Equal(t, valid["S3_METRICS_ACCESS_KEY"], cfg.metricsAccess)
	require.Equal(t, valid["S3_METRICS_SECRET_KEY"], cfg.metricsSecret)

	invalid := []struct {
		name  string
		key   string
		value string
	}{
		{"short access key", "S3_METRICS_ACCESS_KEY", strings.Repeat("a", 15)},
		{"access key charset", "S3_METRICS_ACCESS_KEY", "metrics access key with spaces"},
		{"long access key", "S3_METRICS_ACCESS_KEY", strings.Repeat("a", 129)},
		{"short secret key", "S3_METRICS_SECRET_KEY", strings.Repeat("b", 31)},
		{"secret key charset", "S3_METRICS_SECRET_KEY", strings.Repeat("b", 31) + "!"},
		{"long secret key", "S3_METRICS_SECRET_KEY", strings.Repeat("b", 129)},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			values := baseValues()
			values[tt.key] = tt.value
			_, err := loadConfig(mapGetter(values))
			require.Error(t, err)
			require.Contains(t, err.Error(), tt.key)
			require.NotContains(t, err.Error(), tt.value)
		})
	}

	equal := []struct {
		name  string
		key   string
		other string
	}{
		{"equals root access", "S3_METRICS_ACCESS_KEY", "S3_ROOT_ACCESS_KEY"},
		{"equals root secret", "S3_METRICS_ACCESS_KEY", "S3_ROOT_SECRET_KEY"},
		{"equals media access", "S3_METRICS_ACCESS_KEY", "S3_ACCESS_KEY"},
		{"equals media secret", "S3_METRICS_ACCESS_KEY", "S3_SECRET_KEY"},
		{"secret equals root access", "S3_METRICS_SECRET_KEY", "S3_ROOT_ACCESS_KEY"},
		{"secret equals root secret", "S3_METRICS_SECRET_KEY", "S3_ROOT_SECRET_KEY"},
		{"secret equals media access", "S3_METRICS_SECRET_KEY", "S3_ACCESS_KEY"},
		{"secret equals media secret", "S3_METRICS_SECRET_KEY", "S3_SECRET_KEY"},
	}
	for _, tt := range equal {
		t.Run(tt.name, func(t *testing.T) {
			values := baseValues()
			values[tt.key] = values[tt.other]
			_, err := loadConfig(mapGetter(values))
			require.Error(t, err)
		})
	}

	values := baseValues()
	// Keep the value long enough to exercise the distinctness check, not
	// the length check.
	values["S3_METRICS_ACCESS_KEY"] = strings.Repeat("same", 8)
	values["S3_METRICS_SECRET_KEY"] = values["S3_METRICS_ACCESS_KEY"]
	_, err = loadConfig(mapGetter(values))
	require.Error(t, err)
	require.Contains(t, err.Error(), "distinct from each other")
}

func TestLoadConfigPreservesMediaValidation(t *testing.T) {
	values := baseValues()
	delete(values, "S3_METRICS_ACCESS_KEY")
	delete(values, "S3_METRICS_SECRET_KEY")
	values["S3_ACCESS_KEY"] = values["S3_ROOT_ACCESS_KEY"]
	_, err := loadConfig(mapGetter(values))
	require.Error(t, err)
	require.Contains(t, err.Error(), "root account")

	values = baseValues()
	values["S3_BUCKET"] = "Invalid_Bucket"
	_, err = loadConfig(mapGetter(values))
	require.Error(t, err)
	require.Contains(t, err.Error(), "bucket")
}

func TestMetricsPolicyIsCanonicalLeastPrivilege(t *testing.T) {
	data, err := json.Marshal(metricsPolicy())
	require.NoError(t, err)
	require.JSONEq(t, `{
		"Version": "2012-10-17",
		"Statement": [{
			"Effect": "Allow",
			"Action": ["admin:Prometheus"],
			"Resource": ["*"]
		}]
	}`, string(data))

	media, err := json.Marshal(mediaPolicy("vault-chat-media"))
	require.NoError(t, err)
	require.NotContains(t, string(media), "admin:Prometheus")
	require.Contains(t, string(media), "arn:aws:s3:::vault-chat-media/*")
}

func TestMetricsCommandsTargetOnlyMonitorUserAndPolicy(t *testing.T) {
	cfg := config{
		rootAccessKey:  "root-access-sentinel",
		rootSecretKey:  "root-secret-sentinel",
		mediaAccessKey: "media-access-sentinel",
		mediaSecretKey: "media-secret-sentinel",
		metricsAccess:  "metrics-access-key-0123456789",
		metricsSecret:  "metrics-secret-key-0123456789abcdef",
	}
	media := mediaCommands(cfg, "/tmp/media.json")
	require.Len(t, media, 6)
	require.Equal(t, []string{"alias", "set", "vault", "", "root-access-sentinel", "root-secret-sentinel"}, media[0])

	for _, attach := range []bool{true, false} {
		commands := metricsCommands(cfg, "/tmp/metrics.json", attach)
		if attach {
			require.Len(t, commands, 3)
		} else {
			require.Len(t, commands, 2)
		}
		rendered := ""
		for _, command := range commands {
			rendered += strings.Join(command, " ") + "\n"
			require.NotContains(t, strings.Join(command, " "), cfg.rootAccessKey)
			require.NotContains(t, strings.Join(command, " "), cfg.rootSecretKey)
			require.NotContains(t, strings.Join(command, " "), cfg.mediaAccessKey)
			require.NotContains(t, strings.Join(command, " "), cfg.mediaSecretKey)
		}
		require.Contains(t, rendered, "admin policy create vault vault-prometheus /tmp/metrics.json")
		require.Contains(t, rendered, "admin user add vault "+cfg.metricsAccess+" "+cfg.metricsSecret)
		require.NotContains(t, rendered, "vault-media")
		require.NotContains(t, rendered, "detach")
		require.NotContains(t, rendered, "remove")
		require.NotContains(t, rendered, "delete")
		if attach {
			require.Contains(t, rendered, "admin policy attach vault vault-prometheus --user "+cfg.metricsAccess)
		} else {
			require.NotContains(t, rendered, "policy attach")
		}
	}
	require.Equal(t, []string{"admin", "user", "info", "--json", "vault", cfg.metricsAccess},
		monitorUserInfoCommand(cfg))
}

func TestValidateMonitorUserInfoFailsClosed(t *testing.T) {
	username := "metrics-access-key-0123456789"
	expectedPolicy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:Prometheus"],"Resource":["*"]}]}`

	tests := []struct {
		name     string
		payload  any
		attached bool
		wantErr  bool
	}{
		{
			name: "existing expected policy",
			payload: map[string]any{
				"status": "success", "accessKey": username, "userStatus": "enabled",
				"policyName": metricsPolicyName, "memberOf": []string{},
			},
			attached: true,
		},
		{
			name: "existing no policy",
			payload: map[string]any{
				"status": "success", "accessKey": username, "userStatus": "enabled", "memberOf": []string{},
			},
		},
		{
			name: "expected policy list",
			payload: map[string]any{
				"status": "success", "accessKey": username, "userStatus": "enabled",
				"policies": []string{metricsPolicyName},
			},
			attached: true,
		},
		{
			name: "expected inline policy",
			payload: map[string]any{
				"status": "success", "accessKey": username, "userStatus": "enabled",
				"policy": expectedPolicy,
			},
			attached: true,
		},
		{
			name:    "unexpected policy",
			payload: map[string]any{"status": "success", "accessKey": username, "userStatus": "enabled", "policyName": "other-policy-sentinel"},
			wantErr: true,
		},
		{
			name:    "unexpected policy list entry",
			payload: map[string]any{"status": "success", "accessKey": username, "userStatus": "enabled", "policies": []string{metricsPolicyName, "other-policy-sentinel"}},
			wantErr: true,
		},
		{
			name:    "unexpected inline policy",
			payload: map[string]any{"status": "success", "accessKey": username, "userStatus": "enabled", "policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":["*"]}]}`},
			wantErr: true,
		},
		{
			name:    "member of group",
			payload: map[string]any{"status": "success", "accessKey": username, "userStatus": "enabled", "memberOf": []string{"admins"}},
			wantErr: true,
		},
		{
			name:    "groups field",
			payload: map[string]any{"status": "success", "accessKey": username, "userStatus": "enabled", "groups": []string{"admins"}},
			wantErr: true,
		},
		{
			name:    "wrong user",
			payload: map[string]any{"status": "success", "accessKey": "other-user-sentinel", "userStatus": "enabled"},
			wantErr: true,
		},
		{
			name:    "error status",
			payload: map[string]any{"status": "error", "accessKey": username, "userStatus": "enabled"},
			wantErr: true,
		},
		{
			name:    "malformed",
			payload: `{"status":`,
			wantErr: true,
		},
		{
			name:    "null",
			payload: `null`,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var data []byte
			if text, ok := tt.payload.(string); ok {
				data = []byte(text)
			} else {
				var err error
				data, err = json.Marshal(tt.payload)
				require.NoError(t, err)
			}
			attached, err := validateMonitorUserInfo(data, username)
			if tt.wantErr {
				require.Error(t, err)
				require.NotContains(t, err.Error(), "sentinel")
				require.NotContains(t, err.Error(), username)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.attached, attached)
		})
	}
}

func TestNoSuchUserClassification(t *testing.T) {
	yes := []string{
		`{"status":"error","error":{"cause":{"error":{"Code":"XMinioAdminNoSuchUser"}}}}`,
	}
	for _, data := range yes {
		require.True(t, isNoSuchUser([]byte(data)), data)
	}
	no := []string{
		`{"status":"error","error":{"code":"AccessDenied","message":"Access Denied"}}`,
		`{"status":"error","error":{"message":"The request timed out"}}`,
		`{"status":"error","error":{"message":"The user does not exist"}}`,
		`{"status":"error","error":{"cause":{"error":{"Code":"AccessDenied"}}}}`,
		`not json`,
		``,
	}
	for _, data := range no {
		require.False(t, isNoSuchUser([]byte(data)), data)
	}
}

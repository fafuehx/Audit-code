package clean

import "os"

// Documentation comment mentioning -----BEGIN RSA PRIVATE KEY----- must NOT trigger a finding.
// Another comment mentioning -----BEGIN OPENSSH PRIVATE KEY----- without key body.

func SafeConfig() map[string]string {
	return map[string]string{
		"api_key":        os.Getenv("APP_API_KEY"),
		"auth_token":     "${AUTH_TOKEN}",
		"password":       "your_password_here",
		"db_password":    "changeme",
		"aws_example":    "AKIAIOSFODNN7EXAMPLE",
		"uuid":           "550e8400-e29b-41d4-a716-446655440000",
		"sri":            "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC",
		"database_url":   "postgres://readonly:${DB_PASSWORD}@localhost:5432/analytics",
		"secret_path":    "/var/run/secrets/kubernetes.io/db_password",
		"inline_ignored": "ghp_Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2", // auditcode:ignore
		// auditcode:ignore-next-line
		"nextline_ignored": "sk_live_99Nx9Q2mK8vR4tY7wZ1aB3cD6eF9gH2jK",
	}
}

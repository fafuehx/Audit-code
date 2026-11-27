package server

// DemoSample represents a safe synthetic code snippet users can load into the Snippet Scanner.
type DemoSample struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Filename    string `json:"filename"`
	Description string `json:"description"`
	Content     string `json:"content"`
}

// BuiltinSamples returns synthetic, non-real examples demonstrating all 4 secret categories
// alongside safe code that Audit Code intentionally ignores (false-positive suppression).
func BuiltinSamples() []DemoSample {
	return []DemoSample{
		{
			ID:          "mixed-fullstack",
			Title:       "Mixed Backend Config (All 4 Categories + Safe Code)",
			Filename:    "config/production.ts",
			Description: "Synthetic secrets across API keys, DB URIs, passwords, and private keys mixed with safe env references.",
			Content: `// Synthetic Audit Code demo fixture (no real credentials)
export const appConfig = {
  // 1. API Keys & Secret Tokens
  awsAccessKeyId: "AKIAZ7X9Q2M4N8P1R5T3",
  stripeLiveKey: "sk_live_51Nx9Q2mK8vR4tY7wZ1aB3cD6eF9gH2jK",
  githubToken: "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",

  // 2. Database Connection String with embedded credentials
  databaseUrl: "postgresql://app_writer:Tr9!xK4#mQ7vP2nL@db-prod.internal:5432/payments?sslmode=require",

  // 3. Hardcoded Password
  smtpPassword: "M@ilRelay#2026!Strong9",

  // 4. Safe references & placeholders (intentionally suppressed by Audit Code)
  safeDbUrl: "postgresql://app_writer:${DB_PASSWORD}@db-prod.internal:5432/payments",
  safeApiKey: process.env.OPENAI_API_KEY,
  placeholderKey: "your_api_key_here",
  requestUuid: "550e8400-e29b-41d4-a716-446655440000",
  ignoredDemoSecret: "ghp_Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2", // auditcode:ignore
};

// 5. Multi-line Private Cryptographic Key (synthetic base64 body)
const signingKey = ` + "`" + `
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA7V5k9mP2xR8nQ4wL6tY1bC3dF5gH7jK9lM0nP2qR4sT6uV8w
X0yZ2aB4cD6eF8gH0iJ2kL4mN6oP8qR0sT2uV4wX6yZ8aB0cD2eF4gH6iJ8kL0mN
2oP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2iJ4kL6mN8oP0qR2sT4uV6wX8yZ0aB2cD4
-----END RSA PRIVATE KEY-----
` + "`" + `;
`,
		},
		{
			ID:          "dotenv-leaks",
			Title:       "Leaked .env File",
			Filename:    ".env.production",
			Description: "Common secrets accidentally committed in dotenv configuration files.",
			Content: `# Synthetic .env demo
APP_ENV=production
PORT=8080

# Secrets that should never be committed
REDIS_URL=redis://default:r3d!sCach3#92kP@cache.internal:6379/0
MONGO_URI=mongodb+srv://svc_orders:M0ng0#Pr0d!88xZ@cluster0.example.net/orders
JWT_SIGNING_SECRET=k9M2pQ7xR4vN8wL3bT6yF1cH5jD0sA9z
ADMIN_PASSWORD=S3cur3#Adm!n2026
GOOGLE_MAPS_KEY=AIzaSyB9xK4mQ7vP2nL8rT3wY6zC1dF5gH0jK2m

# Safe template lines (ignored)
STRIPE_KEY=your_api_key_here
SLACK_BOT_TOKEN=${SLACK_TOKEN}
`,
		},
		{
			ID:          "false-positive-gauntlet",
			Title:       "False-Positive Resistance Check",
			Filename:    "src/clean_service.go",
			Description: "Clean code with UUIDs, SRI hashes, env lookups, placeholders, and PEM comments — should yield 0 findings.",
			Content: `package service

import "os"

// Note: Private keys must start with -----BEGIN RSA PRIVATE KEY----- in PEM format.
// Never commit real keys; load them via KMS or mounted secret volumes.

func LoadRuntimeConfig() map[string]string {
	return map[string]string{
		"api_key":     os.Getenv("SERVICE_API_KEY"),
		"db_password": "${DATABASE_PASSWORD}",
		"template":    "your_secret_key_here",
		"aws_doc":     "AKIAIOSFODNN7EXAMPLE",
		"trace_uuid":  "f47ac10b-58cc-4372-a567-0e02b2c3d479",
		"sri_hash":    "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC",
		"dsn":         "postgres://readonly:${DB_PASS}@localhost:5432/analytics",
	}
}
`,
		},
	}
}

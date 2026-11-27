package rules

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/fafuehx/audit-code/internal/entropy"
	"github.com/fafuehx/audit-code/internal/model"
)

// MatchMode describes how a rule detects secrets.
const (
	ModeSpecific     = "specific_regex"
	ModeHybrid       = "hybrid_regex_entropy"
	ModeMultilinePEM = "multiline_pem_state_machine"
)

// Rule defines a compiled RE2 detection rule.
type Rule struct {
	ID             string
	Name           string
	Category       model.Category
	Severity       model.Severity
	Description    string
	MatchMode      string
	Keywords       []string // lowercase fast substring prefilters
	Regex          *regexp.Regexp
	SecretGroup    int // capture group index for the secret value (0 = full match)
	UseEntropy     bool
	EntropyKind    entropy.ThresholdKind
	IsGeneric      bool // generic rules yield to overlapping specific rules on the same span
	RequireBound   bool // verify non-alnum boundary around full match (RE2-safe alternative to lookaround)
	CheckQuotePair bool // verify matching quote character around capture group (RE2-safe alternative to \1)
	Remediation    string
	ExtractCheck   func(rawSecret string) (checkVal string, ok bool)
}

// Info converts a compiled Rule into its public metadata view.
func (r Rule) Info() model.RuleInfo {
	return model.RuleInfo{
		ID:          r.ID,
		Name:        r.Name,
		Category:    r.Category,
		Severity:    r.Severity,
		Description: r.Description,
		MatchMode:   r.MatchMode,
		Keywords:    append([]string(nil), r.Keywords...),
		UseEntropy:  r.UseEntropy,
		Remediation: r.Remediation,
	}
}

// MatchesPrefilter returns true if lowerLine contains at least one rule keyword
// (or if the rule has no keywords).
func (r Rule) MatchesPrefilter(lowerLine string) bool {
	if len(r.Keywords) == 0 {
		return true
	}
	for _, kw := range r.Keywords {
		if strings.Contains(lowerLine, kw) {
			return true
		}
	}
	return false
}

// Registry holds compiled rules for scanning and metadata inspection.
type Registry struct {
	LineRules []Rule
	AllRules  []Rule
}

// DefaultRegistry builds the built-in curated rule catalog covering all 4 core categories.
// All regular expressions strictly adhere to Go's RE2 syntax (no lookahead, lookbehind, or backreferences).
func DefaultRegistry() *Registry {
	lineRules := []Rule{
		// ==================== API KEYS & SECRET TOKENS ====================
		{
			ID:           "AC-API-001",
			Name:         "AWS Access Key ID",
			Category:     model.CategoryAPIKey,
			Severity:     model.SeverityCritical,
			Description:  "Detects Amazon Web Services IAM access key identifiers (AKIA, ASIA, ABIA, ACCA).",
			MatchMode:    ModeSpecific,
			Keywords:     []string{"akia", "asia", "abia", "acca"},
			Regex:        regexp.MustCompile(`(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}`),
			SecretGroup:  0,
			UseEntropy:   false,
			RequireBound: true,
			Remediation:  "Revoke the exposed AWS Access Key in IAM immediately, rotate credentials, and use IAM roles or environment variables instead of hardcoding keys.",
		},
		{
			ID:           "AC-API-002",
			Name:         "AWS Secret Access Key",
			Category:     model.CategoryAPIKey,
			Severity:     model.SeverityCritical,
			Description:  "Detects AWS secret access key assignments with high-entropy 40-character values.",
			MatchMode:    ModeHybrid,
			Keywords:     []string{"aws_secret", "awssecret", "secret_access_key", "secretaccesskey"},
			Regex:        regexp.MustCompile(`(?i)(?:aws_?secret(?:_?access)?_?key|secret_?access_?key)[\s"'` + "`" + `]*[:=][\s"'` + "`" + `]*([A-Za-z0-9/+=]{40})`),
			SecretGroup:  1,
			UseEntropy:   true,
			EntropyKind:  entropy.KindGeneric,
			RequireBound: false,
			Remediation:  "Rotate the compromised AWS Secret Access Key in IAM immediately and load credentials from AWS Secrets Manager, SSO, or runtime IAM roles.",
		},
		{
			ID:           "AC-API-003",
			Name:         "GitHub Personal Access Token",
			Category:     model.CategoryAPIKey,
			Severity:     model.SeverityCritical,
			Description:  "Detects classic and fine-grained GitHub personal access, OAuth, and app tokens.",
			MatchMode:    ModeSpecific,
			Keywords:     []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
			Regex:        regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})`),
			SecretGroup:  0,
			UseEntropy:   false,
			RequireBound: true,
			Remediation:  "Revoke the GitHub token under Settings > Developer settings > Personal access tokens and inject tokens via CI secrets or local environment variables.",
		},
		{
			ID:           "AC-API-004",
			Name:         "Stripe Live API Key",
			Category:     model.CategoryAPIKey,
			Severity:     model.SeverityCritical,
			Description:  "Detects Stripe live secret and restricted API keys (sk_live_ / rk_live_).",
			MatchMode:    ModeSpecific,
			Keywords:     []string{"sk_live_", "rk_live_"},
			Regex:        regexp.MustCompile(`(?:sk|rk)_live_[0-9A-Za-z]{24,}`),
			SecretGroup:  0,
			UseEntropy:   false,
			RequireBound: true,
			Remediation:  "Roll the exposed Stripe API key immediately in the Stripe Dashboard and store live billing keys in a dedicated secret manager.",
		},
		{
			ID:           "AC-API-005",
			Name:         "Google Cloud / Firebase API Key",
			Category:     model.CategoryAPIKey,
			Severity:     model.SeverityHigh,
			Description:  "Detects Google API keys starting with the AIza prefix.",
			MatchMode:    ModeSpecific,
			Keywords:     []string{"aiza"},
			Regex:        regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`),
			SecretGroup:  0,
			UseEntropy:   false,
			RequireBound: true,
			Remediation:  "Restrict or regenerate the API key in Google Cloud Console and inject configuration keys at build/runtime via environment variables.",
		},
		{
			ID:           "AC-API-006",
			Name:         "Slack API Token",
			Category:     model.CategoryAPIKey,
			Severity:     model.SeverityHigh,
			Description:  "Detects Slack bot, user, workspace, and app-level tokens (xox*).",
			MatchMode:    ModeSpecific,
			Keywords:     []string{"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"},
			Regex:        regexp.MustCompile(`xox[baprs]-[0-9A-Za-z\-]{10,64}`),
			SecretGroup:  0,
			UseEntropy:   false,
			RequireBound: true,
			Remediation:  "Revoke the Slack token from your Slack App OAuth settings and supply bot/app tokens through secret environment variables.",
		},
		{
			ID:           "AC-API-007",
			Name:         "OpenAI / AI Provider Secret Key",
			Category:     model.CategoryAPIKey,
			Severity:     model.SeverityCritical,
			Description:  "Detects OpenAI (sk- / sk-proj-) and Anthropic (sk-ant-) secret API keys.",
			MatchMode:    ModeHybrid,
			Keywords:     []string{"sk-proj-", "sk-ant-", "sk-"},
			Regex:        regexp.MustCompile(`sk-(?:proj-|ant-api\d+-|ant-)?[A-Za-z0-9_\-]{20,}`),
			SecretGroup:  0,
			UseEntropy:   true,
			EntropyKind:  entropy.KindGeneric,
			RequireBound: true,
			Remediation:  "Revoke the exposed AI provider API key immediately from the provider console and read it from environment variables (e.g., OPENAI_API_KEY).",
		},
		{
			ID:           "AC-API-008",
			Name:         "SendGrid API Key",
			Category:     model.CategoryAPIKey,
			Severity:     model.SeverityHigh,
			Description:  "Detects SendGrid API keys matching the SG.<id>.<secret> structure.",
			MatchMode:    ModeSpecific,
			Keywords:     []string{"sg."},
			Regex:        regexp.MustCompile(`SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}`),
			SecretGroup:  0,
			UseEntropy:   false,
			RequireBound: true,
			Remediation:  "Delete the SendGrid API key in SendGrid Settings > API Keys and issue a new key stored outside source control.",
		},
		{
			ID:           "AC-API-009",
			Name:         "Twilio API Key / Auth Secret",
			Category:     model.CategoryAPIKey,
			Severity:     model.SeverityHigh,
			Description:  "Detects Twilio API Key SIDs (SK + 32 hex chars) in Twilio-related assignments.",
			MatchMode:    ModeHybrid,
			Keywords:     []string{"twilio"},
			Regex:        regexp.MustCompile(`(?i)twilio[a-z0-9_]*[\s"'` + "`" + `]*[:=][\s"'` + "`" + `]*((?:SK|AC)?[0-9a-fA-F]{32})`),
			SecretGroup:  1,
			UseEntropy:   true,
			EntropyKind:  entropy.KindHex,
			RequireBound: false,
			Remediation:  "Revoke the Twilio API key or rotate your Twilio Auth Token in the Twilio Console and store it in environment configuration.",
		},
		{
			ID:           "AC-API-010",
			Name:         "Hardcoded JSON Web Token (JWT)",
			Category:     model.CategoryAPIKey,
			Severity:     model.SeverityHigh,
			Description:  "Detects hardcoded signed JWTs containing header, payload, and signature segments.",
			MatchMode:    ModeHybrid,
			Keywords:     []string{"eyj"},
			Regex:        regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`),
			SecretGroup:  0,
			UseEntropy:   true,
			EntropyKind:  entropy.KindGeneric,
			RequireBound: true,
			Remediation:  "Remove hardcoded JWTs from source files, invalidate active sessions/tokens if still valid, and obtain tokens dynamically at runtime.",
		},
		{
			ID:           "AC-API-011",
			Name:         "Hardcoded Bearer Authorization Token",
			Category:     model.CategoryAPIKey,
			Severity:     model.SeverityHigh,
			Description:  "Detects hardcoded HTTP Authorization Bearer tokens with high entropy.",
			MatchMode:    ModeHybrid,
			Keywords:     []string{"bearer "},
			Regex:        regexp.MustCompile(`(?i)bearer\s+([A-Za-z0-9._\-+/=]{20,})`),
			SecretGroup:  1,
			UseEntropy:   true,
			EntropyKind:  entropy.KindGeneric,
			RequireBound: false,
			Remediation:  "Avoid hardcoding Bearer tokens in source code; retrieve short-lived access tokens dynamically or load them from secure runtime secrets.",
		},
		{
			ID:             "AC-API-012",
			Name:           "Generic High-Entropy API Key or Secret Token",
			Category:       model.CategoryAPIKey,
			Severity:       model.SeverityHigh,
			Description:    "Detects high-entropy secrets assigned to sensitive API key, token, or client secret identifiers.",
			MatchMode:      ModeHybrid,
			Keywords:       []string{"api_key", "apikey", "api-key", "api_secret", "apisecret", "access_token", "accesstoken", "auth_token", "authtoken", "client_secret", "clientsecret", "secret_key", "secretkey", "private_token", "signing_secret", "jwt_secret", "webhook_secret", "encryption_key"},
			Regex:          regexp.MustCompile(`(?i)\b[a-z0-9_.\-]*(?:api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?token|signing[_-]?secret|jwt[_-]?secret|webhook[_-]?secret|encryption[_-]?key)\b["'` + "`" + `]?\s*[:=]\s*["'` + "`" + `]?([A-Za-z0-9_\-+/=.]{16,128})["'` + "`" + `]?`),
			SecretGroup:    1,
			UseEntropy:     true,
			EntropyKind:    entropy.KindGeneric,
			IsGeneric:      true,
			CheckQuotePair: false,
			Remediation:    "Rotate this secret and move it out of source code into environment variables or a secret manager (e.g., Vault, AWS Secrets Manager, Azure Key Vault).",
		},

		// ==================== INLINE PRIVATE KEYS ====================
		{
			ID:           "AC-KEY-003",
			Name:         "Inline Escaped Private Key Material",
			Category:     model.CategoryPrivateKey,
			Severity:     model.SeverityCritical,
			Description:  "Detects single-line escaped PEM private keys commonly embedded inside JSON or .env files.",
			MatchMode:    ModeSpecific,
			Keywords:     []string{"begin ", "private key"},
			Regex:        regexp.MustCompile(`-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\\n[A-Za-z0-9+/=\\n\r]{32,}`),
			SecretGroup:  0,
			UseEntropy:   false,
			RequireBound: false,
			Remediation:  "Immediately revoke and regenerate the compromised key pair. Store private keys in an HSM, KMS, or runtime-mounted secret file never committed to Git.",
		},

		// ==================== DATABASE CONNECTION STRINGS ====================
		{
			ID:           "AC-DB-001",
			Name:         "Database Connection URI with Embedded Credentials",
			Category:     model.CategoryDatabase,
			Severity:     model.SeverityCritical,
			Description:  "Detects database connection URIs (PostgreSQL, MySQL, MongoDB, Redis, AMQP, MSSQL) containing an embedded password.",
			MatchMode:    ModeSpecific,
			Keywords:     []string{"postgres://", "postgresql://", "mysql://", "mariadb://", "mongodb://", "mongodb+srv://", "redis://", "rediss://", "amqp://", "amqps://", "mssql://", "sqlserver://"},
			Regex:        regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?|mssql|sqlserver)://[^\s'"` + "`" + `<>@]*:[^\s'"` + "`" + `<>@]+@[^\s'"` + "`" + `<>]+`),
			SecretGroup:  0,
			UseEntropy:   false,
			RequireBound: false,
			ExtractCheck: extractDBURIPassword,
			Remediation:  "Rotate the database password immediately and inject the connection string via an environment variable (e.g., DATABASE_URL) or managed identity.",
		},
		{
			ID:           "AC-DB-002",
			Name:         "JDBC Connection String with Embedded Password",
			Category:     model.CategoryDatabase,
			Severity:     model.SeverityCritical,
			Description:  "Detects Java JDBC database URLs containing an inline password parameter.",
			MatchMode:    ModeSpecific,
			Keywords:     []string{"jdbc:"},
			Regex:        regexp.MustCompile(`(?i)jdbc:[a-z0-9]+:[^\s'"` + "`" + `]+(?:[?&;])password=([^\s;&'"` + "`" + `]+)`),
			SecretGroup:  0,
			UseEntropy:   false,
			RequireBound: false,
			ExtractCheck: extractJDBCPassword,
			Remediation:  "Remove inline credentials from JDBC URLs, rotate the database user password, and configure DataSource credentials via secure environment properties.",
		},
		{
			ID:           "AC-DB-003",
			Name:         "ADO.NET / Key-Value Database DSN with Password",
			Category:     model.CategoryDatabase,
			Severity:     model.SeverityHigh,
			Description:  "Detects semicolon-delimited database connection strings containing Server/Host and Password/Pwd pairs.",
			MatchMode:    ModeSpecific,
			Keywords:     []string{"server=", "data source=", "host="},
			Regex:        regexp.MustCompile(`(?i)(?:server|data source|host)\s*=[^;\r\n"']+;\s*[^\r\n"']*\b(?:password|pwd)\s*=\s*([^;\r\n'"` + "`" + `]+)`),
			SecretGroup:  0,
			UseEntropy:   false,
			RequireBound: false,
			ExtractCheck: extractDSNPassword,
			Remediation:  "Rotate the database password and use Integrated Security, Managed Identity, or externalized connection strings instead of hardcoding credentials.",
		},

		// ==================== HARDCODED PASSWORDS ====================
		{
			ID:             "AC-PWD-001",
			Name:           "Hardcoded Password Assignment",
			Category:       model.CategoryPassword,
			Severity:       model.SeverityHigh,
			Description:    "Detects quoted passwords directly assigned to password-like variables or configuration keys.",
			MatchMode:      ModeHybrid,
			Keywords:       []string{"password", "passwd", "passphrase", "db_pass", "dbpass", "admin_pass", "root_pass", "auth_pass", "smtp_pass", "mail_pass", "pwd"},
			Regex:          regexp.MustCompile(`(?i)\b[a-z0-9_.\-]*(?:password|passwd|passphrase|db_?pass|admin_?pass|root_?pass|auth_?pass|smtp_?pass|mail_?pass|user_?pwd|db_?pwd)\b["']?\s*[:=]\s*["']([^"'\r\n]{6,128})["']`),
			SecretGroup:    1,
			UseEntropy:     true,
			EntropyKind:    entropy.KindPassword,
			IsGeneric:      true,
			CheckQuotePair: true,
			Remediation:    "Rotate the exposed password immediately and replace the literal value with an environment variable or secret store lookup.",
		},
		{
			ID:           "AC-PWD-002",
			Name:         "Unquoted Config / ENV Password",
			Category:     model.CategoryPassword,
			Severity:     model.SeverityHigh,
			Description:  "Detects unquoted passwords defined in .env, YAML, INI, or properties files.",
			MatchMode:    ModeHybrid,
			Keywords:     []string{"password", "passwd", "passphrase", "db_pass", "smtp_pass", "auth_pass", "admin_pass", "root_pass"},
			Regex:        regexp.MustCompile(`(?i)^\s*(?:export\s+)?[a-z0-9_.\-]*(?:password|passwd|passphrase|db_?pass|smtp_?pass|auth_?pass|admin_?pass|root_?pass)\s*[:=]\s*([^\s'"` + "`" + `]{6,128})`),
			SecretGroup:  1,
			UseEntropy:   true,
			EntropyKind:  entropy.KindPassword,
			IsGeneric:    true,
			Remediation:  "Never commit plaintext .env or config credentials to version control. Add secret files to .gitignore, rotate the password, and provide a .env.example template.",
		},
	}

	// Multiline rules are executed by the dedicated PEM/PGP state machine in internal/scanner
	// and included in AllRules so they appear in `/api/rules` and CLI rule listings.
	multilineRules := []Rule{
		{
			ID:          "AC-KEY-001",
			Name:        "PEM / OpenSSH Private Key Block",
			Category:    model.CategoryPrivateKey,
			Severity:    model.SeverityCritical,
			Description: "Detects multi-line PEM, RSA, DSA, EC, PKCS#8, and OpenSSH private keys verified by body/footer state machine.",
			MatchMode:   ModeMultilinePEM,
			Keywords:    []string{"-----begin ", "private key-----"},
			UseEntropy:  false,
			Remediation: "Revoke and regenerate the exposed cryptographic key pair immediately. Remove the key from source control and load private keys from secure runtime mounts or KMS.",
		},
		{
			ID:          "AC-KEY-002",
			Name:        "PGP Private Key Block",
			Category:    model.CategoryPrivateKey,
			Severity:    model.SeverityCritical,
			Description: "Detects multi-line ASCII-armored PGP private key blocks verified by body/footer state machine.",
			MatchMode:   ModeMultilinePEM,
			Keywords:    []string{"-----begin pgp private key block-----"},
			UseEntropy:  false,
			Remediation: "Revoke the compromised PGP key using your revocation certificate, publish the revocation, and never store private keyrings in code repositories.",
		},
	}

	all := make([]Rule, 0, len(lineRules)+len(multilineRules))
	all = append(all, lineRules...)
	all = append(all, multilineRules...)

	return &Registry{
		LineRules: lineRules,
		AllRules:  all,
	}
}

// RuleInfos returns the sorted public catalog of all rules.
func (reg *Registry) RuleInfos() []model.RuleInfo {
	out := make([]model.RuleInfo, 0, len(reg.AllRules))
	for _, r := range reg.AllRules {
		out = append(out, r.Info())
	}
	return out
}

// HasValidBoundaries checks that the match [start:end] in line is not embedded
// inside a larger alphanumeric/underscore identifier (RE2-safe lookaround replacement).
func HasValidBoundaries(line string, start, end int) bool {
	if start > 0 && isIdentChar(line[start-1]) {
		return false
	}
	if end < len(line) && isIdentChar(line[end]) {
		return false
	}
	return true
}

// HasMatchingQuotes verifies that the characters immediately before and after [valStart:valEnd]
// are matching quote delimiters (' or "), replacing regex backreferences (\1) cleanly under RE2.
func HasMatchingQuotes(line string, valStart, valEnd int) bool {
	if valStart <= 0 || valEnd >= len(line) {
		return false
	}
	openQ := line[valStart-1]
	closeQ := line[valEnd]
	return (openQ == '"' || openQ == '\'') && openQ == closeQ
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func extractDBURIPassword(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err == nil && u.User != nil {
		if pw, has := u.User.Password(); has && len(pw) > 0 {
			return pw, true
		}
	}
	// Fallback parser for URIs with unescaped special chars like '!' or '#' in password.
	schemeIdx := strings.Index(raw, "://")
	if schemeIdx == -1 {
		return "", false
	}
	rest := raw[schemeIdx+3:]
	atIdx := strings.LastIndex(rest, "@")
	if atIdx == -1 {
		return "", false
	}
	userInfo := rest[:atIdx]
	colonIdx := strings.Index(userInfo, ":")
	if colonIdx == -1 {
		return "", false
	}
	pw := userInfo[colonIdx+1:]
	if len(pw) == 0 {
		return "", false
	}
	return pw, true
}

func extractJDBCPassword(raw string) (string, bool) {
	lower := strings.ToLower(raw)
	idx := strings.Index(lower, "password=")
	if idx == -1 {
		return "", false
	}
	rest := raw[idx+len("password="):]
	for i := 0; i < len(rest); i++ {
		if rest[i] == '&' || rest[i] == ';' || rest[i] == ' ' || rest[i] == '"' || rest[i] == '\'' {
			rest = rest[:i]
			break
		}
	}
	if len(rest) == 0 {
		return "", false
	}
	return rest, true
}

var dsnPwdRe = regexp.MustCompile(`(?i)\b(?:password|pwd)\s*=\s*([^;\r\n'"` + "`" + `]+)`)

func extractDSNPassword(raw string) (string, bool) {
	m := dsnPwdRe.FindStringSubmatch(raw)
	if len(m) < 2 {
		return "", false
	}
	pw := strings.TrimSpace(m[1])
	if len(pw) == 0 {
		return "", false
	}
	return pw, true
}

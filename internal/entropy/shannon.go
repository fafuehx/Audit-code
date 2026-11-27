package entropy

import (
	"math"

	"github.com/fafuehx/audit-code/internal/model"
)

// Charset classifies the dominant character alphabet of a candidate secret.
type Charset string

const (
	CharsetHex     Charset = "hex"
	CharsetBase64  Charset = "base64"
	CharsetAlnum   Charset = "alnum"
	CharsetGeneral Charset = "general"
)

// ThresholdKind selects the entropy profile for a rule.
type ThresholdKind string

const (
	KindGeneric  ThresholdKind = "generic"
	KindHex      ThresholdKind = "hex"
	KindPassword ThresholdKind = "password"
)

// Evaluation holds the entropy analysis outcome for a candidate string.
type Evaluation struct {
	Entropy         float64
	Threshold       float64
	MaxPossible     float64
	NormalizedRatio float64
	Charset         Charset
	Passes          bool
}

// Calculate computes the Shannon entropy (bits per byte) of s.
func Calculate(s string) float64 {
	n := len(s)
	if n <= 1 {
		return 0
	}
	var counts [256]int
	for i := 0; i < n; i++ {
		counts[s[i]]++
	}
	total := float64(n)
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		h -= p * math.Log2(p)
	}
	return h
}

// ClassifyCharset determines the narrowest alphabet containing all characters of s
// and returns both the classification and its theoretical alphabet size.
func ClassifyCharset(s string) (Charset, int) {
	if len(s) == 0 {
		return CharsetGeneral, 95
	}
	isHex := true
	isAlnum := true
	isBase64 := true
	hasUpper := false
	hasLower := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		digit := c >= '0' && c <= '9'
		lowerHex := c >= 'a' && c <= 'f'
		upperHex := c >= 'A' && c <= 'F'
		lower := c >= 'a' && c <= 'z'
		upper := c >= 'A' && c <= 'Z'
		if lower {
			hasLower = true
		}
		if upper {
			hasUpper = true
		}
		if !(digit || lowerHex || upperHex) {
			isHex = false
		}
		if !(digit || lower || upper) {
			isAlnum = false
		}
		if !(digit || lower || upper || c == '+' || c == '/' || c == '=' || c == '-' || c == '_') {
			isBase64 = false
		}
	}

	if isHex {
		if hasUpper && hasLower {
			return CharsetHex, 22
		}
		return CharsetHex, 16
	}
	if isAlnum {
		return CharsetAlnum, 62
	}
	if isBase64 {
		return CharsetBase64, 64
	}
	return CharsetGeneral, 95
}

// MaxEntropy returns the mathematical upper bound min(log2(n), log2(|Sigma|)).
func MaxEntropy(length int, alphabetSize int) float64 {
	if length <= 1 || alphabetSize <= 1 {
		return 0
	}
	byLen := math.Log2(float64(length))
	byAlpha := math.Log2(float64(alphabetSize))
	if byLen < byAlpha {
		return byLen
	}
	return byAlpha
}

// AdaptiveThreshold computes a length- and charset-aware entropy threshold.
// Because a string of length n cannot exceed log2(n) bits/char (e.g., 4.0 at n=16),
// thresholds scale by length tier and are capped below the mathematical ceiling.
func AdaptiveThreshold(s string, kind ThresholdKind, sensitivity model.Sensitivity) float64 {
	n := len(s)
	if n <= 1 {
		return 0
	}
	charset, alphaSize := ClassifyCharset(s)
	maxH := MaxEntropy(n, alphaSize)

	// Automatically switch generic token checks to hex profile if string is pure hex.
	effectiveKind := kind
	if kind == KindGeneric && charset == CharsetHex {
		effectiveKind = KindHex
	}

	var base float64
	switch effectiveKind {
	case KindHex:
		switch {
		case n < 16:
			base = math.Min(maxH*0.80, 2.75)
		case n <= 23:
			base = 2.90
		case n <= 31:
			base = 3.10
		default:
			base = 3.30
		}
	case KindPassword:
		switch {
		case n < 8:
			base = math.Min(maxH*0.78, 2.30)
		case n <= 15:
			base = 2.60
		case n <= 23:
			base = 3.20
		default:
			base = 3.60
		}
	default: // KindGeneric (Base64 / Alnum / General)
		switch {
		case n < 16:
			base = math.Min(maxH*0.84, 3.35)
		case n <= 23:
			base = 3.45
		case n <= 31:
			base = 3.85
		default:
			base = 4.25
		}
	}

	// Adjust by sensitivity preset:
	// strict -> lower threshold (more sensitive / catches more candidates)
	// relaxed -> higher threshold (fewer false positives)
	switch sensitivity {
	case model.SensitivityStrict:
		base -= 0.25
	case model.SensitivityRelaxed:
		base += 0.25
	}

	// Never allow the threshold to exceed 95% of what is mathematically possible
	// for this string length and alphabet, nor drop below a sane floor.
	ceiling := maxH * 0.95
	if base > ceiling {
		base = ceiling
	}
	if base < 1.5 {
		base = 1.5
	}
	return math.Round(base*100) / 100
}

// Evaluate computes Shannon entropy and evaluates s against its length-adaptive threshold.
func Evaluate(s string, kind ThresholdKind, sensitivity model.Sensitivity) Evaluation {
	charset, alphaSize := ClassifyCharset(s)
	h := Calculate(s)
	maxH := MaxEntropy(len(s), alphaSize)
	threshold := AdaptiveThreshold(s, kind, sensitivity)

	var ratio float64
	if maxH > 0 {
		ratio = h / maxH
	}

	return Evaluation{
		Entropy:         math.Round(h*100) / 100,
		Threshold:       threshold,
		MaxPossible:     math.Round(maxH*100) / 100,
		NormalizedRatio: math.Round(ratio*100) / 100,
		Charset:         charset,
		Passes:          h >= threshold,
	}
}

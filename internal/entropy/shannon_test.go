package entropy

import (
	"math"
	"testing"

	"github.com/fafuehx/audit-code/internal/model"
)

func TestLengthAdaptiveThresholdsRespectMathematicalBound(t *testing.T) {
	// A 16-char unique string has exact Shannon entropy log2(16) = 4.0.
	short16 := "aB3dE6gH9jK2mN5p"
	eval16 := Evaluate(short16, KindGeneric, model.SensitivityBalanced)
	if eval16.Threshold >= math.Log2(16) {
		t.Fatalf("threshold %.2f for 16-char string must be strictly below log2(16)=4.0", eval16.Threshold)
	}
	if !eval16.Passes {
		t.Fatalf("expected random 16-char token %q (H=%.2f) to pass threshold %.2f", short16, eval16.Entropy, eval16.Threshold)
	}

	// An 18-char high-entropy key (common short API key) must pass.
	short18 := "k9M2pQ7xR4vN8wL3bT"
	eval18 := Evaluate(short18, KindGeneric, model.SensitivityBalanced)
	if !eval18.Passes {
		t.Fatalf("expected random 18-char token (H=%.2f) to pass threshold %.2f", eval18.Entropy, eval18.Threshold)
	}

	// A low-entropy repetitive 18-char string must fail.
	low18 := "aaaaabbbbbcccccddd"
	evalLow := Evaluate(low18, KindGeneric, model.SensitivityBalanced)
	if evalLow.Passes {
		t.Fatalf("expected low-entropy string %q (H=%.2f) to fail threshold %.2f", low18, evalLow.Entropy, evalLow.Threshold)
	}

	// Long 36-char random token should have higher threshold (~4.25) and still pass.
	long36 := "k9M2pQ7xR4vN8wL3bT6yF1cH5jD0sA8uE2zW"
	evalLong := Evaluate(long36, KindGeneric, model.SensitivityBalanced)
	if evalLong.Threshold < 4.0 {
		t.Fatalf("expected long token threshold >= 4.0, got %.2f", evalLong.Threshold)
	}
	if !evalLong.Passes {
		t.Fatalf("expected random 36-char token (H=%.2f) to pass threshold %.2f", evalLong.Entropy, evalLong.Threshold)
	}
}

func TestHexAndPasswordProfiles(t *testing.T) {
	hex32 := "a9f4c82e71b305d6e24a89c1f07b63d5"
	evalHex := Evaluate(hex32, KindGeneric, model.SensitivityBalanced)
	if evalHex.Charset != CharsetHex {
		t.Fatalf("expected CharsetHex, got %s", evalHex.Charset)
	}
	if !evalHex.Passes {
		t.Fatalf("expected random 32-char hex string (H=%.2f) to pass threshold %.2f", evalHex.Entropy, evalHex.Threshold)
	}

	pwd := "S3cur3#Adm!n2026"
	evalPwd := Evaluate(pwd, KindPassword, model.SensitivityBalanced)
	if !evalPwd.Passes {
		t.Fatalf("expected strong password (H=%.2f) to pass password threshold %.2f", evalPwd.Entropy, evalPwd.Threshold)
	}

	weakRepeat := "abababababab"
	evalWeak := Evaluate(weakRepeat, KindPassword, model.SensitivityBalanced)
	if evalWeak.Passes {
		t.Fatalf("expected repetitive password (H=%.2f) to fail password threshold %.2f", evalWeak.Entropy, evalWeak.Threshold)
	}
}

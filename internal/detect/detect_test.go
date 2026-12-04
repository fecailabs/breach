package detect

import "testing"

func TestEvaluated(t *testing.T) {
	if !Evaluated("result is 1849 today", "{{43*43}}", "1849") {
		t.Fatal("expected evaluated")
	}
}

func TestNotEvaluatedWhenExpressionReflected(t *testing.T) {
	if Evaluated("echo {{43*43}} and 1849", "{{43*43}}", "1849") {
		t.Fatal("expression reflected verbatim, should not count as evaluated")
	}
}

func TestNotEvaluatedWhenProductAbsent(t *testing.T) {
	if Evaluated("nothing to see", "{{43*43}}", "1849") {
		t.Fatal("product absent, should not count as evaluated")
	}
}

func TestReflected(t *testing.T) {
	if !Reflected("xx brc1 yy", "brc1") {
		t.Fatal("expected reflected")
	}
	if Reflected("xx yy", "brc1") {
		t.Fatal("unexpected reflection")
	}
}

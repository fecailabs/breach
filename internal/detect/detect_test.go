package detect

import "testing"

func TestBetween(t *testing.T) {
	region, ok := Between("xxPRE1849SUFyy", "PRE", "SUF")
	if !ok || region != "1849" {
		t.Fatalf("want 1849, got %q ok=%v", region, ok)
	}
}

func TestEvaluated(t *testing.T) {
	if !Evaluated("a PRE1849SUF b", "PRE", "SUF", "43*43", "1849") {
		t.Fatal("expected evaluated")
	}
}

func TestNotEvaluatedWhenExpressionReflected(t *testing.T) {
	if Evaluated("PRE43*43SUF", "PRE", "SUF", "43*43", "1849") {
		t.Fatal("expression reflected verbatim inside region, not evaluated")
	}
}

func TestNotEvaluatedWhenProductOutsideRegion(t *testing.T) {
	if Evaluated("1849 then PRExSUF", "PRE", "SUF", "43*43", "1849") {
		t.Fatal("product outside the marked region must not count")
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

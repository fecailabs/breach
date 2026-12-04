package engine

import "testing"

func TestIdentifyJinja(t *testing.T) {
	name := Identify(func(value string) (string, error) {
		if value == "{{7*'7'}}" {
			return "output 7777777 end", nil
		}
		return "unchanged", nil
	})
	if name != "Jinja2" {
		t.Fatalf("want Jinja2, got %s", name)
	}
}

func TestIdentifyTwig(t *testing.T) {
	name := Identify(func(value string) (string, error) {
		switch value {
		case "{{7*'7'}}":
			return "49", nil
		case "{{7*7}}":
			return "49", nil
		default:
			return "unchanged", nil
		}
	})
	if name != "Twig" {
		t.Fatalf("want Twig, got %s", name)
	}
}

func TestIdentifyNone(t *testing.T) {
	name := Identify(func(string) (string, error) {
		return "no evaluation here", nil
	})
	if name != "" {
		t.Fatalf("want empty, got %s", name)
	}
}

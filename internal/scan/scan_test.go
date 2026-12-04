package scan

import "testing"

func TestJSONTargetsWalksStringLeaves(t *testing.T) {
	targets := jsonTargets(`{"a":"x","b":{"c":"y","n":5},"d":["z"]}`)
	paths := map[string]string{}
	for _, item := range targets {
		if item.where != "json" {
			t.Fatalf("want where json, got %s", item.where)
		}
		paths[item.name] = item.value
	}
	if paths["/a"] != "x" || paths["/b/c"] != "y" || paths["/d/0"] != "z" {
		t.Fatalf("unexpected json targets: %#v", paths)
	}
	if _, ok := paths["/b/n"]; ok {
		t.Fatal("numeric leaf should not be a string target")
	}
}

func TestSetJSONReplacesLeaf(t *testing.T) {
	out, ok := setJSON(`{"a":"x","b":{"c":"y"}}`, "/b/c", "INJ")
	if !ok {
		t.Fatal("expected set to succeed")
	}
	if out != `{"a":"x","b":{"c":"INJ"}}` {
		t.Fatalf("unexpected json: %s", out)
	}
}

func TestSetJSONArray(t *testing.T) {
	out, ok := setJSON(`{"d":["z","w"]}`, "/d/1", "INJ")
	if !ok || out != `{"d":["z","INJ"]}` {
		t.Fatalf("unexpected array set: %q ok=%v", out, ok)
	}
}

func TestCookieParamsAndInject(t *testing.T) {
	targets := cookieParams("sid=abc; theme=dark")
	if len(targets) != 2 || targets[0].name != "sid" || targets[0].value != "abc" {
		t.Fatalf("unexpected cookie targets: %#v", targets)
	}
	injected := injectCookie("sid=abc; theme=dark", "theme", "PAYLOAD")
	if injected != "sid=abc; theme=PAYLOAD" {
		t.Fatalf("unexpected cookie injection: %s", injected)
	}
}

func TestBodyTargetsDispatchesByShape(t *testing.T) {
	jsonOnes := bodyTargets(`{"x":"1"}`)
	if len(jsonOnes) != 1 || jsonOnes[0].where != "json" {
		t.Fatalf("expected a json target, got %#v", jsonOnes)
	}
	formOnes := bodyTargets("x=1&y=2")
	if len(formOnes) != 2 || formOnes[0].where != "body" {
		t.Fatalf("expected body targets, got %#v", formOnes)
	}
}

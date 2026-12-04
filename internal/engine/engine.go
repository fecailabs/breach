package engine

import "strings"

type Probe struct {
	Name    string
	Payload string
	Expect  string
}

func probes() []Probe {
	return []Probe{
		{"Jinja2", "{{7*'7'}}", "7777777"},
		{"Twig", "{{7*7}}", "49"},
		{"Ruby ERB", "<%= 7*7 %>", "49"},
		{"Velocity", "#set($ess=7*7)$ess", "49"},
		{"FreeMarker", "${7*7}", "49"},
		{"Smarty", "{7*7}", "49"},
		{"Razor", "@(7*7)", "49"},
	}
}

func Identify(send func(string) (string, error)) string {
	for _, probe := range probes() {
		body, err := send(probe.Payload)
		if err != nil {
			continue
		}
		if strings.Contains(body, probe.Expect) {
			return probe.Name
		}
	}
	return ""
}

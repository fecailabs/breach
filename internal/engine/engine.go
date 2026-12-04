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
		{"Nunjucks", "{{7*'7'}}", "NaN"},
		{"Twig", "{{7*7}}", "49"},
		{"Ruby ERB", "<%= 7*7 %>", "49"},
		{"Velocity", "#set($ess=7*7)$ess", "49"},
		{"FreeMarker", "${7?c}", "7"},
		{"Mako", "${'a'*3}", "aaa"},
		{"Smarty", "{math equation=\"7*7\"}", "49"},
		{"Razor", "@(7*7)", "49"},
		{"Generic ${}", "${7*7}", "49"},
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

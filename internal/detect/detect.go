package detect

import "strings"

func Evaluated(body, expression, product string) bool {
	if !strings.Contains(body, product) {
		return false
	}
	return !strings.Contains(body, expression)
}

func Reflected(body, marker string) bool {
	return strings.Contains(body, marker)
}

package detect

import "strings"

func Between(body, prefix, suffix string) (string, bool) {
	start := strings.Index(body, prefix)
	if start < 0 {
		return "", false
	}
	start += len(prefix)
	end := strings.Index(body[start:], suffix)
	if end < 0 {
		return "", false
	}
	return body[start : start+end], true
}

func Evaluated(body, prefix, suffix, expression, product string) bool {
	region, ok := Between(body, prefix, suffix)
	if !ok {
		return false
	}
	return strings.Contains(region, product) && !strings.Contains(region, expression)
}

func Reflected(body, marker string) bool {
	return strings.Contains(body, marker)
}

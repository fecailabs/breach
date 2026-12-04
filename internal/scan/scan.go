package scan

import (
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fecailabs/breach/internal/detect"
	"github.com/fecailabs/breach/internal/engine"
	"github.com/fecailabs/breach/internal/httpx"
	"github.com/fecailabs/breach/internal/payload"
)

var headerPoints = []string{"User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host", "X-Api-Version"}

var errNoParam = errors.New("parameter not present")

type Finding struct {
	URL        string `json:"url"`
	Method     string `json:"method"`
	Param      string `json:"param"`
	Where      string `json:"where"`
	Class      string `json:"class"`
	Engine     string `json:"engine,omitempty"`
	Payload    string `json:"payload"`
	Detail     string `json:"detail"`
	Confidence string `json:"confidence"`
}

type Options struct {
	Method       string
	Body         string
	Cookie       string
	Only         map[string]bool
	Technique    string
	DelaySeconds int
	Concurrency  int
	Delay        time.Duration
}

type target struct {
	name  string
	where string
	value string
}

type unit struct {
	url   string
	param target
}

func Run(client *httpx.Client, targets []string, options Options) []Finding {
	var units []unit
	for _, address := range targets {
		for _, item := range queryParams(address) {
			if allowed(options.Only, item.name) {
				units = append(units, unit{address, item})
			}
		}
		for _, item := range bodyTargets(options.Body) {
			if allowed(options.Only, item.name) {
				units = append(units, unit{address, item})
			}
		}
		for _, name := range headerPoints {
			if allowed(options.Only, name) {
				units = append(units, unit{address, target{name: name, where: "header", value: ""}})
			}
		}
		for _, item := range cookieParams(options.Cookie) {
			if allowed(options.Only, item.name) {
				units = append(units, unit{address, item})
			}
		}
	}

	concurrency := options.Concurrency
	if concurrency < 1 {
		concurrency = 1
	}
	semaphore := make(chan struct{}, concurrency)
	var mutex sync.Mutex
	var findings []Finding
	var waitGroup sync.WaitGroup

	for _, current := range units {
		waitGroup.Add(1)
		semaphore <- struct{}{}
		go func(item unit) {
			defer waitGroup.Done()
			defer func() { <-semaphore }()
			if options.Delay > 0 {
				time.Sleep(options.Delay)
			}
			if finding, ok := probe(client, options, item); ok {
				mutex.Lock()
				findings = append(findings, finding)
				mutex.Unlock()
			}
		}(current)
	}
	waitGroup.Wait()

	sort.Slice(findings, func(a, b int) bool {
		if findings[a].URL != findings[b].URL {
			return findings[a].URL < findings[b].URL
		}
		return findings[a].Param < findings[b].Param
	})
	return findings
}

func probe(client *httpx.Client, options Options, item unit) (Finding, bool) {
	baseline, err := send(client, options, item, item.param.value)
	if err != nil {
		return Finding{}, false
	}

	if strings.Contains(options.Technique, "s") {
		if finding, ok := template(client, options, item); ok {
			return finding, true
		}
	}
	if strings.Contains(options.Technique, "c") {
		if finding, ok := command(client, options, item, baseline.Elapsed); ok {
			return finding, true
		}
	}
	return Finding{}, false
}

func template(client *httpx.Client, options Options, item unit) (Finding, bool) {
	breakouts := append([]string{""}, payload.Breakouts()...)
	for _, breakout := range breakouts {
		for _, syntax := range payload.Syntaxes() {
			if finding, ok := tryTemplate(client, options, item, syntax, breakout); ok {
				return finding, true
			}
		}
	}
	return Finding{}, false
}

func tryTemplate(client *httpx.Client, options Options, item unit, syntax, breakout string) (Finding, bool) {
	first := payload.Compute()
	prefix := payload.Marker()
	suffix := payload.Marker()
	probe := prefix + breakout + payload.Wrap(syntax, first.Literal) + suffix
	response, err := send(client, options, item, probe)
	if err != nil {
		return Finding{}, false
	}
	if !detect.Evaluated(response.Body, prefix, suffix, first.Literal, first.Product) {
		return Finding{}, false
	}

	confidence := "medium"
	second := payload.Compute()
	prefix2 := payload.Marker()
	suffix2 := payload.Marker()
	confirm := prefix2 + breakout + payload.Wrap(syntax, second.Literal) + suffix2
	if reply, confirmErr := send(client, options, item, confirm); confirmErr == nil &&
		detect.Evaluated(reply.Body, prefix2, suffix2, second.Literal, second.Product) {
		confidence = "high"
	}

	name := engine.Identify(func(value string) (string, error) {
		reply, sendErr := send(client, options, item, breakout+value)
		if sendErr != nil {
			return "", sendErr
		}
		return reply.Body, nil
	})
	detail := "two independent arithmetic expressions evaluated inside the marked region"
	if breakout != "" {
		detail += " after breaking out with " + strconv.Quote(breakout)
	}
	return Finding{
		URL: item.url, Method: options.Method, Param: item.param.name, Where: item.param.where,
		Class: "template injection", Engine: name, Payload: breakout + payload.Wrap(syntax, first.Literal),
		Detail: detail, Confidence: confidence,
	}, true
}

func command(client *httpx.Client, options Options, item unit, baseline time.Duration) (Finding, bool) {
	marker := payload.Marker()
	for _, candidate := range payload.Echoes(marker) {
		response, err := send(client, options, item, item.param.value+candidate)
		if err != nil {
			continue
		}
		if detect.Reflected(response.Body, marker) {
			return Finding{
				URL: item.url, Method: options.Method, Param: item.param.name, Where: item.param.where,
				Class: "command injection", Payload: item.param.value + candidate,
				Detail: "injected command output reflected in the response", Confidence: "high",
			}, true
		}
	}

	seconds := options.DelaySeconds
	threshold := time.Duration(seconds) * time.Second * 4 / 5
	doubleThreshold := time.Duration(seconds*2) * time.Second * 4 / 5
	if baseline >= threshold {
		return Finding{}, false
	}
	base := payload.Times(seconds)
	doubles := payload.Times(seconds * 2)
	for index, candidate := range base {
		first, err := send(client, options, item, item.param.value+candidate.Payload)
		if err != nil || first.Elapsed < threshold {
			continue
		}
		second, err := send(client, options, item, item.param.value+candidate.Payload)
		if err != nil || second.Elapsed < threshold {
			continue
		}
		if index < len(doubles) {
			scaled, scaleErr := send(client, options, item, item.param.value+doubles[index].Payload)
			if scaleErr != nil || scaled.Elapsed < doubleThreshold {
				continue
			}
		}
		return Finding{
			URL: item.url, Method: options.Method, Param: item.param.name, Where: item.param.where,
			Class: "command injection", Engine: candidate.System, Payload: item.param.value + candidate.Payload,
			Detail: "injected delay reproduced above the threshold and scaled with a doubled delay", Confidence: "high",
		}, true
	}
	return Finding{}, false
}

func send(client *httpx.Client, options Options, item unit, value string) (*httpx.Response, error) {
	switch item.param.where {
	case "body":
		body, ok := injectBody(options.Body, item.param.name, value)
		if !ok {
			return nil, errNoParam
		}
		return client.Send("POST", item.url, body)
	case "json":
		body, ok := setJSON(options.Body, item.param.name, value)
		if !ok {
			return nil, errNoParam
		}
		return client.SendWith("POST", item.url, body, "application/json", nil)
	case "header":
		return client.SendWith(options.Method, item.url, options.Body, "", map[string]string{item.param.name: value})
	case "cookie":
		return client.SendWith(options.Method, item.url, options.Body, "", map[string]string{"Cookie": injectCookie(options.Cookie, item.param.name, value)})
	default:
		address, ok := injectQuery(item.url, item.param.name, value)
		if !ok {
			return nil, errNoParam
		}
		return client.Send(options.Method, address, options.Body)
	}
}

func bodyTargets(body string) []target {
	if body == "" {
		return nil
	}
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return jsonTargets(body)
	}
	return bodyParams(body)
}

func jsonTargets(body string) []target {
	var root interface{}
	if err := json.Unmarshal([]byte(body), &root); err != nil {
		return nil
	}
	var out []target
	walkJSON(root, "", &out)
	return out
}

func walkJSON(node interface{}, path string, out *[]target) {
	switch value := node.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			walkJSON(value[key], path+"/"+pointerEscape(key), out)
		}
	case []interface{}:
		for index := range value {
			walkJSON(value[index], path+"/"+strconv.Itoa(index), out)
		}
	case string:
		*out = append(*out, target{name: path, where: "json", value: value})
	}
}

func setJSON(body, pointer, value string) (string, bool) {
	var root interface{}
	if err := json.Unmarshal([]byte(body), &root); err != nil {
		return "", false
	}
	segments := strings.Split(strings.TrimPrefix(pointer, "/"), "/")
	if !assign(root, segments, value) {
		return "", false
	}
	encoded, err := json.Marshal(root)
	if err != nil {
		return "", false
	}
	return string(encoded), true
}

func assign(node interface{}, segments []string, value string) bool {
	if len(segments) == 0 {
		return false
	}
	key := pointerUnescape(segments[0])
	switch container := node.(type) {
	case map[string]interface{}:
		if len(segments) == 1 {
			container[key] = value
			return true
		}
		return assign(container[key], segments[1:], value)
	case []interface{}:
		index, err := strconv.Atoi(key)
		if err != nil || index < 0 || index >= len(container) {
			return false
		}
		if len(segments) == 1 {
			container[index] = value
			return true
		}
		return assign(container[index], segments[1:], value)
	default:
		return false
	}
}

func pointerEscape(key string) string {
	key = strings.ReplaceAll(key, "~", "~0")
	return strings.ReplaceAll(key, "/", "~1")
}

func pointerUnescape(key string) string {
	key = strings.ReplaceAll(key, "~1", "/")
	return strings.ReplaceAll(key, "~0", "~")
}

func cookieParams(cookie string) []target {
	if cookie == "" {
		return nil
	}
	var out []target
	for _, pair := range strings.Split(cookie, ";") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		name = strings.TrimSpace(name)
		if name != "" {
			out = append(out, target{name: name, where: "cookie", value: strings.TrimSpace(value)})
		}
	}
	return out
}

func injectCookie(cookie, name, value string) string {
	var parts []string
	replaced := false
	for _, pair := range strings.Split(cookie, ";") {
		trimmed := strings.TrimSpace(pair)
		if trimmed == "" {
			continue
		}
		key, _, _ := strings.Cut(trimmed, "=")
		if strings.TrimSpace(key) == name {
			parts = append(parts, name+"="+value)
			replaced = true
		} else {
			parts = append(parts, trimmed)
		}
	}
	if !replaced {
		parts = append(parts, name+"="+value)
	}
	return strings.Join(parts, "; ")
}

func queryParams(address string) []target {
	parsed, err := url.Parse(address)
	if err != nil {
		return nil
	}
	var out []target
	query := parsed.Query()
	keys := make([]string, 0, len(query))
	for key := range query {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		out = append(out, target{name: key, where: "query", value: query.Get(key)})
	}
	return out
}

func bodyParams(body string) []target {
	values, err := url.ParseQuery(body)
	if err != nil {
		return nil
	}
	var out []target
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		out = append(out, target{name: key, where: "body", value: values.Get(key)})
	}
	return out
}

func injectQuery(raw, param, value string) (string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	query := parsed.Query()
	if _, ok := query[param]; !ok {
		return "", false
	}
	query.Set(param, value)
	parsed.RawQuery = query.Encode()
	return parsed.String(), true
}

func injectBody(body, param, value string) (string, bool) {
	values, err := url.ParseQuery(body)
	if err != nil {
		return "", false
	}
	if _, ok := values[param]; !ok {
		return "", false
	}
	values.Set(param, value)
	return values.Encode(), true
}

func allowed(only map[string]bool, param string) bool {
	if len(only) == 0 {
		return true
	}
	return only[param]
}

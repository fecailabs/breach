package scan

import (
	"errors"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fecailabs/breach/internal/detect"
	"github.com/fecailabs/breach/internal/engine"
	"github.com/fecailabs/breach/internal/httpx"
	"github.com/fecailabs/breach/internal/payload"
)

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
		if options.Body != "" {
			for _, item := range bodyParams(options.Body) {
				if allowed(options.Only, item.name) {
					units = append(units, unit{address, item})
				}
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
	for _, candidate := range payload.Templates() {
		response, err := send(client, options, item, candidate.Expression)
		if err != nil {
			continue
		}
		if detect.Evaluated(response.Body, candidate.Expression, candidate.Product) {
			name := engine.Identify(func(value string) (string, error) {
				reply, sendErr := send(client, options, item, value)
				if sendErr != nil {
					return "", sendErr
				}
				return reply.Body, nil
			})
			return Finding{
				URL: item.url, Method: options.Method, Param: item.param.name, Where: item.param.where,
				Class: "template injection", Engine: name, Payload: candidate.Expression,
				Detail: "arithmetic expression evaluated to " + candidate.Product, Confidence: "high",
			}, true
		}
	}
	return Finding{}, false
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

	threshold := time.Duration(options.DelaySeconds) * time.Second * 4 / 5
	if baseline >= threshold {
		return Finding{}, false
	}
	for _, candidate := range payload.Times(options.DelaySeconds) {
		first, err := send(client, options, item, item.param.value+candidate)
		if err != nil || first.Elapsed < threshold {
			continue
		}
		second, err := send(client, options, item, item.param.value+candidate)
		if err != nil || second.Elapsed < threshold {
			continue
		}
		return Finding{
			URL: item.url, Method: options.Method, Param: item.param.name, Where: item.param.where,
			Class: "command injection", Payload: item.param.value + candidate,
			Detail: "injected delay reproduced a response time at or above the threshold twice", Confidence: "high",
		}, true
	}
	return Finding{}, false
}

func send(client *httpx.Client, options Options, item unit, value string) (*httpx.Response, error) {
	if item.param.where == "body" {
		body, ok := injectBody(options.Body, item.param.name, value)
		if !ok {
			return nil, errNoParam
		}
		return client.Send("POST", item.url, body)
	}
	address, ok := injectQuery(item.url, item.param.name, value)
	if !ok {
		return nil, errNoParam
	}
	return client.Send(options.Method, address, options.Body)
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

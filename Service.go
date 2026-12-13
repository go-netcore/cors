// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package cors

import (
	"strconv"
	"strings"
	"time"
)
import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/http/header"
	"github.com/go-netcore/abs/http/methods"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection/generic"
	"github.com/go-netcore/core/logging"
	"github.com/go-netcore/options"
)

type ICorsService interface {
	EvaluatePolicy(context http.IHttpContext, policy *Policy) *Result
	ApplyResult(result *Result, response http.IHttpResponse)
}

type service struct {
	_options *Options
	_logger  logging.ILogger
}

func (t *service) Ctor() {}
func (t *service) Ctor_(options options.IOptions[*Options], logger logging.ILogger) {
	if options == nil {
		panic("cors options cannot be nil")
	}
	t._options = options.Value()
	if t._options == nil {
		panic("cors options value cannot be nil")
	}
	t._logger = logger
}

func (t *service) EvaluatePolicy(ctx http.IHttpContext, policy *Policy) *Result {
	if ctx == nil {
		panic("http context cannot be nil")
	}
	if policy == nil {
		panic("cors policy cannot be nil")
	}
	validatePolicy(policy)

	headers := ctx.Request().Headers()
	origin, hasOrigin := singleOrigin(headers)
	isOptionsReq := methods.IsOptions(ctx.Request().Method().Get())
	isPreflightReq := isOptionsReq && hasOrigin && headers.ContainsKey(header.AccessControlRequestMethod)
	if isOptionsReq && !isPreflightReq {
		t.log(logging.INFORMATION, "the request is not preflight")
	}

	result := &Result{
		IsPreflightRequest:        isPreflightReq,
		IsPreflightRequestAllowed: true,
	}
	if hasOrigin {
		result.IsOriginAllowed = t.isOriginAllowed(policy, origin)
	}
	if policy.AllowAnyOrigin() {
		result.AllowedOrigin = "*"
		result.VaryByOrigin = false
	} else {
		result.AllowedOrigin = origin
		result.VaryByOrigin = hasOrigin
	}
	result.SupportsCredentials = policy.SupportCredentials
	result._preflightMaxAge = policy._mxa
	policy.ExposedHeaders.ForEach(func(_ int, value generic.StringValue) {
		result._allowedExposedHeaders = append(result._allowedExposedHeaders, string(value))
	})
	policy.Methods.ForEach(func(_ int, value generic.StringValue) {
		result._allowedMethods = append(result._allowedMethods, string(value))
	})
	policy.Headers.ForEach(func(_ int, value generic.StringValue) {
		result._allowedHeaders = append(result._allowedHeaders, string(value))
	})
	if isPreflightReq {
		result.IsPreflightRequestAllowed = t.isPreflightRequestAllowed(policy, headers)
		if result.IsPreflightRequestAllowed && policy.SupportCredentials {
			if policy.AllowAnyMethod() {
				result._allowedMethods = []string{strings.TrimSpace(headers.Get(header.AccessControlRequestMethod))}
			}
			if policy.AllowAnyHeader() {
				result._allowedHeaders, _ = parseRequestedHeaders(headers.Values(header.AccessControlRequestHeaders))
			}
		}
	}
	return result
}

func (t *service) EvaluatePolicyByName(ctx http.IHttpContext, name string) *Result {
	if ctx == nil {
		panic("http context cannot be nil")
	}
	p := t._options.GetPolicy(name)
	if p == nil {
		panic("cors policy cannot be nil")
	}
	return t.EvaluatePolicy(ctx, p)
}

func (t *service) isOriginAllowed(p *Policy, origin string) bool {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return false
	}
	if p.AllowAnyOrigin() {
		return true
	}
	predicate := p.IsOriginAllowed().Get()
	if predicate == nil {
		return false
	}
	if predicate(origin) {
		return true
	}
	t.log(logging.INFORMATION, "cors policy failure, origin not allowed - %s", origin)
	return false
}

func (t *service) isPreflightRequestAllowed(p *Policy, headers header.IHeader) bool {
	requestedMethod, ok := singlePreflightMethod(headers)
	if !ok {
		return false
	}
	if !p.AllowAnyMethod() && !containsCorsValue(p.Methods, string(requestedMethod)) {
		return false
	}

	requestedHeaders, ok := parseRequestedHeaders(headers.Values(header.AccessControlRequestHeaders))
	if !ok {
		return false
	}
	for _, requestedHeader := range requestedHeaders {
		if !p.AllowAnyHeader() && !containsCorsValue(p.Headers, requestedHeader) {
			return false
		}
	}
	return true
}

func (t *service) ApplyResult(result *Result, response http.IHttpResponse) {
	if result == nil {
		panic("cors result cannot be nil")
	}
	if response == nil {
		panic("http response cannot be nil")
	}

	h := response.Headers()
	if result.IsPreflightRequest {
		appendVary(h, header.AccessControlRequestMethod, header.AccessControlRequestHeaders)
	}
	if result.VaryByOrigin {
		appendVary(h, header.Origin)
	}
	if !result.IsOriginAllowed || (result.IsPreflightRequest && !result.IsPreflightRequestAllowed) {
		return
	}

	h.Set(header.AccessControlAllowOrigin, result.AllowedOrigin)
	if result.SupportsCredentials {
		h.Set(header.AccessControlAllowCredentials, "true")
	}
	if result.IsPreflightRequest {
		if len(result._allowedHeaders) > 0 {
			h.AccessControlAllowHeaders().Set(append([]string(nil), result._allowedHeaders...))
		}
		if len(result._allowedMethods) > 0 {
			h.AccessControlAllowMethods().Set(append([]string(nil), result._allowedMethods...))
		}
		if result._preflightMaxAge > 0 {
			seconds := int64(result._preflightMaxAge / time.Second)
			if seconds > 0 {
				h.Set(header.AccessControlMaxAge, strconv.FormatInt(seconds, 10))
			}
		}
	} else if len(result._allowedExposedHeaders) > 0 {
		h.AccessControlExposeHeaders().Set(append([]string(nil), result._allowedExposedHeaders...))
	}
}

func (t *service) log(level logging.LogLevel, format string, args ...any) {
	if t._logger != nil {
		t._logger.Log(level, format, args...)
	}
}

type Result struct {
	IsPreflightRequest        bool
	IsPreflightRequestAllowed bool
	AllowedOrigin             string
	IsOriginAllowed           bool
	SupportsCredentials       bool
	VaryByOrigin              bool
	_allowedMethods           []string
	_allowedHeaders           []string
	_allowedExposedHeaders    []string
	_preflightMaxAge          time.Duration
}

func (t *Result) Ctor() {}

func (t *Result) AllowedMethods() []string {
	return append([]string(nil), t._allowedMethods...)
}

func (t *Result) AllowedHeaders() []string {
	return append([]string(nil), t._allowedHeaders...)
}

func (t *Result) AllowedExposedHeaders() []string {
	return append([]string(nil), t._allowedExposedHeaders...)
}

func (t *Result) PreflightMaxAge() core.Property[time.Duration] {
	return core.PropertyFactory(func() time.Duration {
		return t._preflightMaxAge
	}, func(duration time.Duration) {
		if duration < 0 {
			panic("the cors preflight max age cannot be negative")
		}
		t._preflightMaxAge = duration
	})
}

func (t *Result) ToString() string {
	s := strings.Builder{}
	s.WriteString("AllowCredentials: ")
	s.WriteString(strconv.FormatBool(t.SupportsCredentials))
	s.WriteString(", PreflightMaxAge: ")
	if t._preflightMaxAge > 0 {
		s.WriteString(t._preflightMaxAge.String())
	} else {
		s.WriteString("null")
	}
	s.WriteString(", AllowOrigin: ")
	s.WriteString(t.AllowedOrigin)
	s.WriteString(", AllowExposedHeaders: {")
	s.WriteString(strings.Join(t._allowedExposedHeaders, ","))
	s.WriteByte('}')
	s.WriteString(", AllowHeaders: {")
	s.WriteString(strings.Join(t._allowedHeaders, ","))
	s.WriteByte('}')
	s.WriteString(", AllowMethods: {")
	s.WriteString(strings.Join(t._allowedMethods, ","))
	s.WriteByte('}')
	return s.String()
}

func singleOrigin(headers header.IHeader) (string, bool) {
	values := headers.Values(header.Origin)
	if len(values) != 1 {
		return "", false
	}
	origin := strings.TrimSpace(values[0])
	if origin == "" || strings.ContainsAny(origin, ",\r\n") {
		return "", false
	}
	return origin, true
}

func parseRequestedHeaders(values []string) ([]string, bool) {
	if len(values) == 0 {
		return nil, true
	}
	names := make([]string, 0, len(values))
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			name := strings.TrimSpace(part)
			if name == "" || strings.ContainsAny(name, " \t\r\n") {
				return nil, false
			}
			names = append(names, name)
		}
	}
	return names, true
}

func containsCorsValue(values []generic.StringValue, target string) bool {
	for _, value := range values {
		if strings.EqualFold(string(value), target) {
			return true
		}
	}
	return false
}

func appendVary(h header.IHeader, names ...string) {
	merged := make([]string, 0, len(names))
	seen := make(map[string]bool, len(names))
	wildcard := false
	for _, value := range h.Values(header.Vary) {
		for _, part := range strings.Split(value, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if part == "*" {
				wildcard = true
				break
			}
			key := strings.ToLower(part)
			if seen[key] {
				continue
			}
			seen[key] = true
			merged = append(merged, part)
		}
		if wildcard {
			break
		}
	}
	if wildcard {
		h.Set(header.Vary, "*")
		return
	}
	for _, name := range names {
		if name == "*" {
			h.Set(header.Vary, "*")
			return
		}
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		merged = append(merged, name)
	}
	if len(merged) > 0 {
		h.Set(header.Vary, strings.Join(merged, ", "))
	}
}

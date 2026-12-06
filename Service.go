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
	t._options = options.Value()
	t._logger = logger
}

func (t *service) EvaluatePolicy(ctx http.IHttpContext, policy *Policy) *Result {
	if policy.AllowAnyOrigin() && policy.SupportCredentials {
		panic("cors policy config error")
	}
	headers := ctx.Request().Headers()
	origin := headers.Values(header.Origin)
	isOptionsReq := methods.IsOptions(ctx.Request().Method().Get())
	isPreflightReq := isOptionsReq && headers.ContainsKey(header.AccessControlRequestMethod)
	if isOptionsReq && !isPreflightReq {
		t._logger.Log(logging.INFORMATION, "the request is not preflight")
	}
	result := &Result{ IsPreflightRequest: isPreflightReq, IsOriginAllowed: t.isOriginAllowed(policy, origin) }
	if policy.AllowAnyOrigin() {
		result.AllowedOrigin = "*"
		result.VaryByOrigin = policy.SupportCredentials
	} else {
		result.AllowedOrigin = headers.Get(header.Origin)
		result.VaryByOrigin = policy.Origins.Count() > 1 || !policy._d
	}
	result.SupportsCredentials = policy.SupportCredentials
	result._preflightMaxAge = policy._mxa
	policy.ExposedHeaders.ForEach(func(i int, value generic.StringValue) {
		result._allowedExposedHeaders = append(result._allowedExposedHeaders, string(value))
	})
	policy.Methods.ForEach(func(i int, value generic.StringValue) {
		result._allowedMethods = append(result._allowedMethods, string(value))
	})
	policy.Headers.ForEach(func(i int, value generic.StringValue) {
		result._allowedHeaders = append(result._allowedHeaders, string(value))
	})
	return result
}

func (t *service) EvaluatePolicyByName(ctx http.IHttpContext, name string) *Result {
	p := t._options.GetPolicy(name)
	if p == nil {
		panic("cors policy cannot be nil")
	}
	return t.EvaluatePolicy(ctx, p)
}

func (t *service) isOriginAllowed(p *Policy, origin []string) bool {
	s := strings.Join(origin, ",")
	if s == "" || strings.TrimSpace(s) == "" {
		//t._logger.Log(logging.WARNING, "the request not have origin header")
		return false
	}
	//t._logger.Log(logging.INFORMATION, "the request has origin header - %s", s)
	if p.AllowAnyOrigin() || p.IsOriginAllowed().Get()(s) {
		//t._logger.Log(logging.INFORMATION, "cors policy success")
		return true
	}
	t._logger.Log(logging.INFORMATION, "cors policy failure, origin not allowed - %s", s)
	return false
}

func (t *service) ApplyResult(result *Result, response http.IHttpResponse) {
	if !result.IsOriginAllowed {
		return
	}
	h := response.Headers()
	h.Add(header.AccessControlAllowOrigin, result.AllowedOrigin)
	if result.SupportsCredentials {
		h.Set(header.AccessControlAllowCredentials, "true")
	}
	if result.IsPreflightRequest {
		if len(result._allowedHeaders) > 0 {
			h.AccessControlAllowHeaders().Set(result._allowedHeaders)
		}
		if len(result._allowedMethods) > 0 {
			h.AccessControlAllowMethods().Set(result._allowedMethods)
		}
		if result._preflightMaxAge > 0 {
			h.AccessControlMaxAge().Set([]string{ strconv.FormatFloat(result._preflightMaxAge.Seconds(), 'E', 0, 64) })
		}
	} else {
		if len(result._allowedExposedHeaders) > 0 {
			h.AccessControlExposeHeaders().Set(result._allowedExposedHeaders)
		}
	}
	if result.VaryByOrigin {
		h.Add(header.Vary, "Origin")
	}
}

type Result struct {
	IsPreflightRequest		bool
	AllowedOrigin			string
	IsOriginAllowed			bool
	SupportsCredentials		bool
	VaryByOrigin			bool
	_allowedMethods			[]string
	_allowedHeaders			[]string
	_allowedExposedHeaders	[]string
	_preflightMaxAge		time.Duration
}

func (t *Result) Ctor() {}

func (t *Result) AllowedMethods() []string {
	return t._allowedMethods
}

func (t *Result) AllowedHeaders() []string {
	return t._allowedHeaders
}

func (t *Result) AllowedExposedHeaders() []string {
	return t._allowedExposedHeaders
}

func (t *Result) PreflightMaxAge() core.Property[time.Duration] {
	return core.PropertyFactory(func() time.Duration {
		return t._preflightMaxAge
	}, func(duration time.Duration) {
		if duration == 0 {
			panic("")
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
		s.WriteString(strconv.FormatInt(int64(t._preflightMaxAge), 10))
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

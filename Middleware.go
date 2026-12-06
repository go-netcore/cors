// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package cors

import (
	"strings"
)
import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/http/header"
	"github.com/go-netcore/abs/http/methods"
	"github.com/go-netcore/abs/http/status"
	"github.com/go-netcore/abs/routing"
	"github.com/go-netcore/core/logging"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/options"
)

const corsMetadataKey = "__cors_metadata"

type middleware struct {
	_n string
	_s ICorsService
	_p ICorsPolicyProvider
	_l logging.ILogger
	_o *Options
}

func (t *middleware) Ctor() {}
func (t *middleware) Ctor_(s ICorsService, p ICorsPolicyProvider, l logging.ILogger, options options.IOptions[*Options]) {
	if s == nil {
		panic("cors service cannot be nil")
	}
	if p == nil {
		panic("cors policy provider cannot be nil")
	}
	if options == nil {
		panic("cors options cannot be nil")
	}
	t._s = s
	t._p = p
	t._l = l
	t._o = options.Value()
	if t._o == nil {
		panic("cors options value cannot be nil")
	}
}
func (t *middleware) Ctor__(s ICorsService, p ICorsPolicyProvider, l logging.ILogger, options options.IOptions[*Options], n string) {
	t.Ctor_(s, p, l, options)
	t._n = strings.TrimSpace(n)
}

func (t *middleware) InvokeAsync(ctx http.IHttpContext, next http.RequestHandler) threading.Task {
	if ctx == nil {
		panic("http context cannot be nil")
	}
	if next == nil {
		panic("next request handler cannot be nil")
	}
	if t._s == nil || t._p == nil || t._o == nil {
		panic("cors middleware is not initialized")
	}

	c, ok := ctx.(routing.IHttpContext)
	if !ok {
		t.log(logging.WARNING, "cors middleware requires routing.IHttpContext, got %T", ctx)
		return next(ctx)
	}

	var metas []any
	if endpoint := c.GetEndPoint(); endpoint != nil {
		if metadata := endpoint.Metadata(); metadata != nil {
			metas = metadata.Get(corsMetadataKey)
		}
	}
	name := t._n
	if len(metas) > 0 {
		if meta, ok := metas[0].(ICorsMetadata); ok {
			policyName := strings.TrimSpace(meta.PolicyName())
			if policyName == "" {
				if isCorsPreflightRequest(ctx) {
					return t.completePreflight(ctx)
				}
				return next(ctx)
			}
			name = policyName
		}
	}

	policy := t._p.GetPolicyAsync(c, name).Result()
	if policy == nil {
		if !t._o.LogWarningSuppressed() {
			t.log(logging.WARNING, "not found cors policy")
		}
		return next(ctx)
	}

	result := t._s.EvaluatePolicy(ctx, policy)
	if result.IsPreflightRequest {
		t._s.ApplyResult(result, ctx.Response())
		return t.completePreflight(ctx)
	}
	if !result.IsOriginAllowed && !result.VaryByOrigin {
		return next(ctx)
	}
	if ctx.Response().HasStarted() {
		t.log(logging.ERROR, "cannot apply cors headers because the response has already started")
		return next(ctx)
	}
	ctx.Response().OnStarting(func(state any) threading.Task {
		responseState, ok := state.(*responseState)
		if !ok || responseState == nil {
			t.log(logging.ERROR, "invalid cors response state %T", state)
			return threading.CompletedTask()
		}
		defer func() {
			if err := recover(); err != nil {
				responseState._m.log(logging.ERROR, "set cors headers failed - %v", err)
			}
		}()
		responseState._m._s.ApplyResult(responseState._r, responseState._c.Response())
		return threading.CompletedTask()
	}, &responseState{t, ctx, result})
	return next(ctx)
}

func (t *middleware) completePreflight(ctx http.IHttpContext) threading.Task {
	ctx.Response().StatusCode().Set(status.NoContent)
	return ctx.Response().CompleteAsync()
}

func (t *middleware) log(level logging.LogLevel, format string, args ...any) {
	if t._l != nil {
		t._l.Log(level, format, args...)
	}
}

func isCorsPreflightRequest(ctx http.IHttpContext) bool {
	headers := ctx.Request().Headers()
	_, hasOrigin := singleOrigin(headers)
	return methods.IsOptions(ctx.Request().Method().Get()) && hasOrigin && headers.ContainsKey(header.AccessControlRequestMethod)
}

type responseState struct {
	_m *middleware
	_c http.IHttpContext
	_r *Result
}

// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package cors

import (
	"github.com/go-netcore/options"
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
)

const cors_middleware_key string = "__CorsMiddlewareWithEndpointInvoked"

type middleware struct {
	_n		string
	_s		ICorsService
	_p		ICorsPolicyProvider
	_l		logging.ILogger
	_o		*Options
}

func (t *middleware) Ctor() {}
func (t *middleware) Ctor_(s ICorsService, p ICorsPolicyProvider, l logging.ILogger, options options.IOptions[*Options]) {
	t._s = s
	t._p = p
	t._l = l
	t._o = options.Value()
}
func (t *middleware) Ctor__(s ICorsService, p ICorsPolicyProvider, l logging.ILogger, options options.IOptions[*Options], n string) {
	t.Ctor_(s, p , l, options)
	t._n = n
}

func (t *middleware) InvokeAsync(ctx http.IHttpContext, next http.RequestHandler) threading.Task {
	c := ctx.(routing.IHttpContext)
	if c == nil {
		return next(ctx)
	}
	endpoint := c.GetEndPoint()
	var metas []any
	if endpoint != nil {
		ctx.Items()[cors_middleware_key] = &struct {}{}
		metas = endpoint.Metadata().Get("__cors_metadata")
	}
	name := t._n
	if metas != nil && len(metas) > 0 {
		if meta, ok := metas[0].(ICorsMetadata); ok {
			if meta.PolicyName() == "" || strings.TrimSpace(meta.PolicyName()) == "" {
				if methods.IsOptions(ctx.Request().Method().Get()) && ctx.Request().Headers().ContainsKey(header.AccessControlRequestMethod) {
					ctx.Response().StatusCode().Set(status.NoContent)
					return ctx.Response().CompleteAsync().Wait()
				}
				return next(ctx)
			}
			name = meta.PolicyName()
		}
	}
	p := t._p.GetPolicyAsync(c, name).Result()
	if p == nil {
		if !t._o._sw {
			t._l.Log(logging.WARNING, "not found cors policy")
		}
		return next(ctx)
	}
	r := t._s.EvaluatePolicy(ctx, p)
	if r.IsPreflightRequest {
		t._s.ApplyResult(r, ctx.Response())
		ctx.Response().StatusCode().Set(204)
		return ctx.Response().StartAsync(nil).ContinueWith(func(states ...any) {
			w, _ := states[0].(http.IHttpResponse)
			w.CompleteAsync().Wait()
		}, ctx.Response())
	} else {
		ctx.Response().OnStarting(func(a any) threading.Task {
			state := a.(*responseState)
			defer func() {
				if err := recover(); err != nil {
					state._m._l.Log(logging.ERROR, "set cors headers failed - %v", err)
				}
			}()
			state._m._s.ApplyResult(state._r, state._c.Response())
			return threading.CompletedTask()
		}, &responseState{ t, ctx, r})
		return next(ctx)
	}
}

type responseState struct {
	_m *middleware
	_c http.IHttpContext
	_r *Result
}
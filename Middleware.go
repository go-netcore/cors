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
	"github.com/go-netcore/ginject"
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
	isPreflight := isCorsPreflightRequest(ctx)

	var metas []any
	if endpoint := t.resolveEndpoint(c, isPreflight); endpoint != nil {
		if metadata := endpoint.Metadata(); metadata != nil {
			metas = metadata.Get(corsMetadataKey)
		}
	}
	name := t._n
	if len(metas) > 0 {
		if meta, ok := metas[0].(ICorsMetadata); ok {
			if meta.Skip() {
				if isPreflight {
					return t.completeDeniedPreflight(ctx)
				}
				return next(ctx)
			}
			name = strings.TrimSpace(meta.PolicyName())
		}
	}

	policy := t._p.GetPolicyAsync(c, name).Result()
	if policy == nil {
		if !t._o.LogWarningSuppressed() {
			resolvedName := name
			if strings.TrimSpace(resolvedName) == "" {
				resolvedName = t._o.DefaultPolicyName().Get()
			}
			t.log(logging.WARNING, "not found cors policy: %s", resolvedName)
		}
		if isPreflight {
			return t.completeDeniedPreflight(ctx)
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

// resolveEndpoint 解析当前请求用于读取 CORS 元数据的端点。
// 普通请求直接使用上下文中的端点；预检请求优先按 Access-Control-Request-Method
// 查找目标业务端点，找不到时回退到当前端点。
func (t *middleware) resolveEndpoint(ctx routing.IHttpContext, isPreflight bool) routing.IEndpoint {
	if !isPreflight {
		return ctx.GetEndPoint()
	}
	method, ok := singlePreflightMethod(ctx.Request().Headers())
	if !ok {
		return ctx.GetEndPoint()
	}
	source := endpointDataSource(ctx)
	if source == nil {
		return ctx.GetEndPoint()
	}

	path := ctx.Request().Path().Get()
	if lookup, ok := source.(routing.IEndpointDataSourceLookup); ok {
		if endpoint, found := lookup.TryGetEndpoint(method, path); found {
			return endpoint
		}
		return ctx.GetEndPoint()
	}
	if endpoint := endpointFromSnapshot(source, method, path); endpoint != nil {
		return endpoint
	}
	return ctx.GetEndPoint()
}

// endpointDataSource 从请求服务中可选解析端点数据源。
// 未注册路由服务或当前上下文没有服务提供器时返回 nil，不影响 CORS 的其他行为。
func endpointDataSource(ctx http.IHttpContext) routing.IEndpointDataSource {
	services := ctx.RequestServices()
	if services == nil {
		return nil
	}
	provider := services.Get()
	if provider == nil {
		return nil
	}
	source, ok := ginject.GetService[routing.IEndpointDataSource](provider)
	if !ok {
		return nil
	}
	return source
}

// endpointFromSnapshot 从端点数据源快照中按请求方法和规范化路径查找端点。
// 该路径用于数据源没有实现 IEndpointDataSourceLookup 时的兼容查询。
func endpointFromSnapshot(source routing.IEndpointDataSource, method methods.HttpMethod, path string) routing.IEndpoint {
	endpoints := source.Endpoints()
	if endpoints == nil {
		return nil
	}
	return endpoints[method][normalizeCorsEndpointPath(path)]
}

// normalizeCorsEndpointPath 按路由模块的规则规范化端点路径。
// 空路径转换为根路径，并补齐前导斜杠、移除末尾斜杠。
func normalizeCorsEndpointPath(path string) string {
	if path == "" {
		return "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	for len(path) > 1 && strings.HasSuffix(path, "/") {
		path = strings.TrimSuffix(path, "/")
	}
	return path
}

// completePreflight 以 204 状态完成预检响应。
func (t *middleware) completePreflight(ctx http.IHttpContext) threading.Task {
	ctx.Response().StatusCode().Set(status.NoContent)
	return ctx.Response().CompleteAsync()
}

// completeDeniedPreflight 完成被拒绝的预检响应。
// 响应只写入必要的 Vary，不写任何 CORS 权限响应头。
func (t *middleware) completeDeniedPreflight(ctx http.IHttpContext) threading.Task {
	headers := ctx.Request().Headers()
	responseHeaders := ctx.Response().Headers()
	appendVary(responseHeaders, header.AccessControlRequestMethod, header.AccessControlRequestHeaders)
	if _, ok := singleOrigin(headers); ok {
		appendVary(responseHeaders, header.Origin)
	}
	return t.completePreflight(ctx)
}

// log 使用可选的 logger 输出 CORS 中间件日志。
func (t *middleware) log(level logging.LogLevel, format string, args ...any) {
	if t._l != nil {
		t._l.Log(level, format, args...)
	}
}

// isCorsPreflightRequest 判断当前请求是否为 CORS 预检请求。
// 预检请求必须是带单个有效 Origin 和 Access-Control-Request-Method 的 OPTIONS 请求。
func isCorsPreflightRequest(ctx http.IHttpContext) bool {
	headers := ctx.Request().Headers()
	_, hasOrigin := singleOrigin(headers)
	return methods.IsOptions(ctx.Request().Method().Get()) && hasOrigin && headers.ContainsKey(header.AccessControlRequestMethod)
}

// singlePreflightMethod 读取预检请求中的唯一合法目标方法。
// 多个值、空值或包含分隔符及控制字符的方法均视为非法。
func singlePreflightMethod(headers header.IHeader) (methods.HttpMethod, bool) {
	methodValues := headers.Values(header.AccessControlRequestMethod)
	if len(methodValues) != 1 {
		return "", false
	}
	method := strings.TrimSpace(methodValues[0])
	if method == "" || strings.ContainsAny(method, ",\r\n\t ") {
		return "", false
	}
	return methods.HttpMethod(method), true
}

type responseState struct {
	_m *middleware
	_c http.IHttpContext
	_r *Result
}

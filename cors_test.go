package cors

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/abs/http/header"
	"github.com/go-netcore/abs/http/methods"
	"github.com/go-netcore/abs/http/status"

	absrouting "github.com/go-netcore/abs/routing"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection/generic"
	"github.com/go-netcore/core/logging"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/ginject"
)

func TestPolicyWildcardChecks(t *testing.T) {
	policy := core.New[*Policy]()
	if policy.AllowAnyOrigin() || policy.AllowAnyMethod() || policy.AllowAnyHeader() {
		t.Fatal("empty policy must not allow any origin, method, or header")
	}

	policy.Origins.Add("*")
	policy.Methods.Add("*")
	policy.Headers.Add("*")
	if !policy.AllowAnyOrigin() || !policy.AllowAnyMethod() || !policy.AllowAnyHeader() {
		t.Fatal("single wildcard must enable all allow-any checks")
	}

	policy.Origins.Add("*")
	policy.Methods.Add("GET")
	policy.Headers.Add("X-Token")
	if policy.AllowAnyOrigin() || policy.AllowAnyMethod() || policy.AllowAnyHeader() {
		t.Fatal("wildcard must only be recognized as a unique value")
	}
}

func TestPolicyBuilderStoresEachCorsSetting(t *testing.T) {
	policy := mustPolicy(t, func(builder *PolicyBuilder) {
		builder.WithOrigins(" https://app.example ")
		builder.WithMethods("POST")
		builder.WithHeaders("X-Token")
		builder.WithExposedHeaders("X-Request-Id")
		builder.WithPreflightMaxAge(90 * time.Second)
		builder.AllowCredentials()
	})

	if policy.AllowAnyOrigin() || policy.AllowAnyMethod() || policy.AllowAnyHeader() {
		t.Fatal("explicit policy must not report allow-any")
	}
	assertStrings(t, "origins", corsStrings(policy.Origins.ToArray()), []string{"https://app.example"})
	assertStrings(t, "methods", corsStrings(policy.Methods.ToArray()), []string{"POST"})
	assertStrings(t, "headers", corsStrings(policy.Headers.ToArray()), []string{"X-Token"})
	assertStrings(t, "exposed headers", corsStrings(policy.ExposedHeaders.ToArray()), []string{"X-Request-Id"})
	if policy.PreflightMaxAge().Get() != 90*time.Second {
		t.Fatalf("preflight max age = %s", policy.PreflightMaxAge().Get())
	}
	if !policy.SupportCredentials {
		t.Fatal("credentials must be enabled")
	}
}

func TestPolicyBuilderRejectsInvalidConfiguration(t *testing.T) {
	assertPanic(t, func() {
		mustPolicy(t, func(builder *PolicyBuilder) {
			builder.AllowAnyOrigin().AllowCredentials()
		})
	})
	assertPanic(t, func() {
		builder := core.New[*PolicyBuilder]()
		builder.OriginAllowed(nil)
	})
	assertPanic(t, func() {
		builder := core.New[*PolicyBuilder]()
		builder.WithOrigins("https://a.example,https://b.example")
	})
	assertPanic(t, func() {
		builder := core.New[*PolicyBuilder]()
		builder.WithMethods("GET POST")
	})
	assertPanic(t, func() {
		builder := core.New[*PolicyBuilder]()
		builder.WithHeaders("")
	})
	assertPanic(t, func() {
		builder := core.New[*PolicyBuilder]()
		builder.WithPreflightMaxAge(-time.Second)
	})
	assertPanic(t, func() {
		mustPolicy(t, func(builder *PolicyBuilder) {
			builder.WithExposedHeaders("*").AllowCredentials()
		})
	})

	policy := core.New[*Policy]()
	assertPanic(t, func() {
		policy.IsOriginAllowed().Set(nil)
	})
	assertPanic(t, func() {
		policy.PreflightMaxAge().Set(-time.Second)
	})
	policy.PreflightMaxAge().Set(0)
}

func TestOptionsPolicyMapIsSnapshotAndValidatesNames(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) {
		builder.AllowAnyOrigin().AllowAnyMethod().AllowAnyHeader()
	})

	defaultName := options.DefaultPolicyName().Get()
	if options.GetPolicy(defaultName) == nil {
		t.Fatal("default policy was not registered")
	}
	snapshot := options.PolicyMap()
	delete(snapshot, defaultName)
	if options.GetPolicy(defaultName) == nil {
		t.Fatal("PolicyMap must return a map snapshot")
	}

	assertPanic(t, func() {
		options.AddDefaultPolicy(func(builder *PolicyBuilder) {
			builder.AllowAnyOrigin()
		})
	})
	assertPanic(t, func() {
		options.AddPolicy(" ", func(*Policy) {})
	})
	assertPanic(t, func() {
		options.AddPolicy("nil-configure", nil)
	})
	assertPanic(t, func() {
		options.AddPolicyByBuilder("nil-builder", nil)
	})
	assertPanic(t, func() {
		options.AddPolicy("wildcard-credentials", func(policy *Policy) {
			policy.Origins.Add("*")
			policy.SupportCredentials = true
		})
	})
	assertPanic(t, func() {
		options.AddPolicy("wildcard-exposed-headers", func(policy *Policy) {
			policy.ExposedHeaders.Add("*")
			policy.SupportCredentials = true
		})
	})
	assertPanic(t, func() {
		options.DefaultPolicyName().Set("renamed")
	})

	options.SuppressLogWarning()
	if !options.LogWarningSuppressed() {
		t.Fatal("warning suppression must be observable")
	}
}

func TestOptionsConcurrentPolicyAccess(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) {
		builder.AllowAnyOrigin().AllowAnyMethod().AllowAnyHeader()
	})

	const writers = 64
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			name := fmt.Sprintf("policy-%d", index)
			options.AddPolicyByBuilder(name, func(builder *PolicyBuilder) {
				builder.AllowAnyOrigin().AllowAnyMethod().AllowAnyHeader()
			})
			options.SuppressLogWarning()
			_ = options.DefaultPolicyName().Get()
		}(i)
	}
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			_ = options.PolicyMap()
			_ = options.GetPolicy(options.DefaultPolicyName().Get())
			_ = options.LogWarningSuppressed()
		}(i)
	}
	wg.Wait()
	if got := len(options.PolicyMap()); got != writers+1 {
		t.Fatalf("policy count = %d, want %d", got, writers+1)
	}
}

func TestServiceEvaluatesAndAppliesNormalRequest(t *testing.T) {
	policy := testExplicitPolicy(t)
	service := newTestService(t, newTestOptions(t))
	ctx := newTestRoutingContext(methods.GET).withHeader(header.Origin, "https://app.example")

	result := service.EvaluatePolicy(ctx, policy)
	if !result.IsOriginAllowed || result.IsPreflightRequest {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.AllowedOrigin != "https://app.example" || !result.VaryByOrigin {
		t.Fatalf("origin result = %q, vary = %v", result.AllowedOrigin, result.VaryByOrigin)
	}
	assertStrings(t, "allowed exposed headers", result.AllowedExposedHeaders(), []string{"X-Request-Id"})

	exposed := result.AllowedExposedHeaders()
	exposed[0] = "mutated"
	if got := result.AllowedExposedHeaders(); got[0] != "X-Request-Id" {
		t.Fatal("AllowedExposedHeaders must return a copy")
	}

	service.ApplyResult(result, ctx.Response())
	service.ApplyResult(result, ctx.Response())
	h := ctx.Response().Headers()
	if got := h.Values(header.AccessControlAllowOrigin); len(got) != 1 || got[0] != "https://app.example" {
		t.Fatalf("Access-Control-Allow-Origin = %#v", got)
	}
	if got := h.Get(header.AccessControlAllowCredentials); got != "true" {
		t.Fatalf("Access-Control-Allow-Credentials = %q", got)
	}
	assertStrings(t, "exposed response header", h.AccessControlExposeHeaders().Get(), []string{"X-Request-Id"})
	assertStrings(t, "vary", h.Values(header.Vary), []string{"Origin"})
}

func TestServiceEvaluatesPolicyByName(t *testing.T) {
	options := newTestOptions(t)
	options.AddPolicyByBuilder("named", func(builder *PolicyBuilder) { configureExplicitPolicy(builder) })
	service := newTestService(t, options)
	ctx := newTestRoutingContext(methods.GET).withHeader(header.Origin, "https://app.example")

	result := service.EvaluatePolicyByName(ctx, "named")
	if !result.IsOriginAllowed {
		t.Fatal("named policy must allow the configured origin")
	}
	assertPanic(t, func() {
		service.EvaluatePolicyByName(ctx, "missing")
	})
}

func TestServiceRejectsMissingInvalidAndMultipleOrigins(t *testing.T) {
	policy := testExplicitPolicy(t)
	service := newTestService(t, newTestOptions(t))

	tests := []struct {
		name    string
		origins []string
	}{
		{name: "missing"},
		{name: "empty", origins: []string{" "}},
		{name: "comma", origins: []string{"https://a.example,https://b.example"}},
		{name: "multiple", origins: []string{"https://a.example", "https://b.example"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := newTestRoutingContext(methods.GET)
			for _, origin := range test.origins {
				ctx.withHeader(header.Origin, origin)
			}
			result := service.EvaluatePolicy(ctx, policy)
			if result.IsOriginAllowed {
				t.Fatalf("origin values %#v must not be allowed", test.origins)
			}
			service.ApplyResult(result, ctx.Response())
			if values := ctx.Response().Headers().Values(header.AccessControlAllowOrigin); len(values) != 0 {
				t.Fatalf("unexpected CORS origin header: %#v", values)
			}
		})
	}
}

func TestServiceValidatesPreflightMethodAndHeaders(t *testing.T) {
	explicit := testExplicitPolicy(t)
	allowAny := mustPolicy(t, func(builder *PolicyBuilder) {
		builder.AllowAnyOrigin().AllowAnyMethod().AllowAnyHeader()
	})
	service := newTestService(t, newTestOptions(t))

	tests := []struct {
		name             string
		policy           *Policy
		method           string
		requestedHeaders string
		wantAllowed      bool
	}{
		{name: "exact", policy: explicit, method: "POST", requestedHeaders: "X-Token", wantAllowed: true},
		{name: "case insensitive", policy: explicit, method: "post", requestedHeaders: "x-token", wantAllowed: true},
		{name: "no requested headers", policy: explicit, method: "POST", wantAllowed: true},
		{name: "method denied", policy: explicit, method: "GET", requestedHeaders: "X-Token"},
		{name: "header denied", policy: explicit, method: "POST", requestedHeaders: "Authorization"},
		{name: "malformed headers", policy: explicit, method: "POST", requestedHeaders: "X-Token,,Authorization"},
		{name: "allow any", policy: allowAny, method: "CUSTOM", requestedHeaders: "X-Anything", wantAllowed: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := newPreflightContext("https://app.example", test.method, test.requestedHeaders)
			result := service.EvaluatePolicy(ctx, test.policy)
			if !result.IsPreflightRequest {
				t.Fatal("request must be recognized as preflight")
			}
			if !result.IsOriginAllowed {
				t.Fatal("test origin must be allowed")
			}
			if result.IsPreflightRequestAllowed != test.wantAllowed {
				t.Fatalf("preflight allowed = %v, want %v", result.IsPreflightRequestAllowed, test.wantAllowed)
			}
			service.ApplyResult(result, ctx.Response())
			values := ctx.Response().Headers().Values(header.AccessControlAllowOrigin)
			if test.wantAllowed && len(values) != 1 {
				t.Fatalf("allowed preflight must include origin, got %#v", values)
			}
			if !test.wantAllowed && len(values) != 0 {
				t.Fatalf("denied preflight must not include origin, got %#v", values)
			}
			if got := ctx.Response().Headers().Get(header.Vary); !strings.Contains(got, header.AccessControlRequestMethod) || !strings.Contains(got, header.AccessControlRequestHeaders) {
				t.Fatalf("preflight Vary = %q", got)
			}
		})
	}
}

func TestServiceAnyOriginAndPreflightHeaders(t *testing.T) {
	policy := mustPolicy(t, func(builder *PolicyBuilder) {
		builder.AllowAnyOrigin().AllowAnyMethod().AllowAnyHeader().WithPreflightMaxAge(2 * time.Hour)
	})
	service := newTestService(t, newTestOptions(t))
	ctx := newPreflightContext("https://any.example", "PATCH", "X-Anything")

	result := service.EvaluatePolicy(ctx, policy)
	if !result.IsOriginAllowed || !result.IsPreflightRequestAllowed {
		t.Fatalf("unexpected preflight result: %+v", result)
	}
	if result.AllowedOrigin != "*" || result.VaryByOrigin {
		t.Fatalf("any-origin result = %q, vary = %v", result.AllowedOrigin, result.VaryByOrigin)
	}
	service.ApplyResult(result, ctx.Response())
	h := ctx.Response().Headers()
	if got := h.Get(header.AccessControlAllowOrigin); got != "*" {
		t.Fatalf("Access-Control-Allow-Origin = %q", got)
	}
	if got := h.Get(header.AccessControlMaxAge); got != "7200" {
		t.Fatalf("Access-Control-Max-Age = %q, want 7200", got)
	}
	if got := h.Get(header.Vary); strings.Contains(got, header.Origin) {
		t.Fatalf("any-origin response must not vary by Origin: %q", got)
	}
}

func TestServiceRejectsMultiplePreflightMethods(t *testing.T) {
	policy := testExplicitPolicy(t)
	service := newTestService(t, newTestOptions(t))
	ctx := newPreflightContext("https://app.example", "POST", "X-Token")
	ctx.withHeader(header.AccessControlRequestMethod, "DELETE")

	result := service.EvaluatePolicy(ctx, policy)
	if result.IsPreflightRequestAllowed {
		t.Fatal("multiple Access-Control-Request-Method values must be rejected")
	}
}

func TestServiceEchoesWildcardPreflightValuesWhenCredentialsAreEnabled(t *testing.T) {
	policy := mustPolicy(t, func(builder *PolicyBuilder) {
		builder.WithOrigins("https://app.example").AllowAnyMethod().AllowAnyHeader().AllowCredentials()
	})
	service := newTestService(t, newTestOptions(t))
	ctx := newPreflightContext("https://app.example", "PATCH", "X-First, X-Second")

	result := service.EvaluatePolicy(ctx, policy)
	if !result.IsPreflightRequestAllowed {
		t.Fatal("preflight must be allowed")
	}
	assertStrings(t, "credentialed allowed methods", result.AllowedMethods(), []string{"PATCH"})
	assertStrings(t, "credentialed allowed headers", result.AllowedHeaders(), []string{"X-First", "X-Second"})

	service.ApplyResult(result, ctx.Response())
	h := ctx.Response().Headers()
	if got := h.Get(header.AccessControlAllowMethods); got != "PATCH" {
		t.Fatalf("Access-Control-Allow-Methods = %q", got)
	}
	assertStrings(t, "Access-Control-Allow-Headers", h.Values(header.AccessControlAllowHeaders), []string{"X-First", "X-Second"})
}

func TestServiceDeduplicatesVaryAndRejectsWildcardCredentials(t *testing.T) {
	policy := testExplicitPolicy(t)
	service := newTestService(t, newTestOptions(t))
	ctx := newPreflightContext("https://app.example", "POST", "X-Token")
	ctx.Response().Headers().Set(header.Vary, "Accept, Origin")
	result := service.EvaluatePolicy(ctx, policy)
	service.ApplyResult(result, ctx.Response())
	service.ApplyResult(result, ctx.Response())

	assertStrings(t, "vary", ctx.Response().Headers().Values(header.Vary), []string{
		"Accept, Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
	})
	if got := ctx.Response().Headers().Get(header.AccessControlMaxAge); got != "90" {
		t.Fatalf("Access-Control-Max-Age = %q, want 90", got)
	}

	invalid := core.New[*Policy]()
	invalid.Origins.Add("*")
	invalid.SupportCredentials = true
	assertPanic(t, func() {
		service.EvaluatePolicy(ctx, invalid)
	})

	invalidExposedHeaders := core.New[*Policy]()
	invalidExposedHeaders.ExposedHeaders.Add("*")
	invalidExposedHeaders.SupportCredentials = true
	assertPanic(t, func() {
		service.EvaluatePolicy(ctx, invalidExposedHeaders)
	})
}

func TestAppendVaryPreservesWildcard(t *testing.T) {
	for _, test := range []struct {
		name     string
		existing []string
		names    []string
	}{
		{name: "wildcard only", existing: []string{"*"}, names: []string{header.Origin}},
		{name: "wildcard among values", existing: []string{"Accept, *"}, names: []string{header.Origin}},
		{name: "multiple header values", existing: []string{"Accept", "*"}, names: []string{header.Origin}},
		{name: "append wildcard", existing: []string{"Accept"}, names: []string{header.Origin, "*"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := header.NewDefaultHeader()
			for _, value := range test.existing {
				h.Add(header.Vary, value)
			}
			appendVary(h, test.names...)
			if got := h.Get(header.Vary); got != "*" {
				t.Fatalf("Vary = %q, want *", got)
			}
			if values := h.Values(header.Vary); len(values) != 1 {
				t.Fatalf("Vary values = %#v, want one value", values)
			}
		})
	}
}

func TestResultPreflightMaxAgeAndSnapshots(t *testing.T) {
	result := &Result{_allowedMethods: []string{"POST"}, _allowedHeaders: []string{"X-Token"}}
	result.PreflightMaxAge().Set(0)
	assertPanic(t, func() {
		result.PreflightMaxAge().Set(-time.Second)
	})
	methodsSnapshot := result.AllowedMethods()
	headersSnapshot := result.AllowedHeaders()
	methodsSnapshot[0] = "GET"
	headersSnapshot[0] = "Authorization"
	assertStrings(t, "allowed methods", result.AllowedMethods(), []string{"POST"})
	assertStrings(t, "allowed headers", result.AllowedHeaders(), []string{"X-Token"})
	if text := result.ToString(); !strings.Contains(text, "AllowMethods: {POST}") || !strings.Contains(text, "AllowHeaders: {X-Token}") {
		t.Fatalf("Result.ToString() = %q", text)
	}
}

func TestMiddlewareAppliesHeadersOnResponseStart(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) { configureExplicitPolicy(builder) })
	middleware, _ := newTestMiddleware(t, options, "")
	ctx := newTestRoutingContext(methods.GET).withHeader(header.Origin, "https://app.example")

	nextCalled := false
	task := middleware.InvokeAsync(ctx, func(ctx http.IHttpContext) threading.Task {
		nextCalled = true
		ctx.Response().StatusCode().Set(200)
		return threading.CompletedTask()
	})
	task.Wait()
	if !nextCalled {
		t.Fatal("next handler was not invoked")
	}
	if got := ctx.Response().Headers().Get(header.AccessControlAllowOrigin); got != "" {
		t.Fatalf("CORS header was written before response start: %q", got)
	}

	ctx.Response().CompleteAsync().Wait()
	h := ctx.Response().Headers()
	if got := h.Get(header.AccessControlAllowOrigin); got != "https://app.example" {
		t.Fatalf("Access-Control-Allow-Origin = %q", got)
	}
	if got := h.Get(header.AccessControlAllowCredentials); got != "true" {
		t.Fatalf("Access-Control-Allow-Credentials = %q", got)
	}
	if got := h.Get(header.AccessControlExposeHeaders); got != "X-Request-Id" {
		t.Fatalf("Access-Control-Expose-Headers = %q", got)
	}
}

func TestMiddlewarePreflightCompletesWithoutBody(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) { configureExplicitPolicy(builder) })
	middleware, _ := newTestMiddleware(t, options, "")
	ctx := newPreflightContext("https://app.example", "POST", "X-Token")

	nextCalled := false
	task := middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	})
	task.Wait()
	if nextCalled {
		t.Fatal("preflight must not invoke next")
	}
	if !task.IsCompleted() {
		t.Fatal("preflight task must be completed")
	}
	response := ctx.Response().(*testResponse)
	if response.status != status.NoContent || !response.completed || response.bodyBytes != 0 {
		t.Fatalf("preflight response status=%d completed=%v body=%d", response.status, response.completed, response.bodyBytes)
	}
	h := response.Headers()
	if got := h.Get(header.AccessControlAllowOrigin); got != "https://app.example" {
		t.Fatalf("Access-Control-Allow-Origin = %q", got)
	}
	if got := h.Get(header.AccessControlAllowMethods); got != "POST" {
		t.Fatalf("Access-Control-Allow-Methods = %q", got)
	}
	if got := h.Get(header.AccessControlAllowHeaders); got != "X-Token" {
		t.Fatalf("Access-Control-Allow-Headers = %q", got)
	}
}

func TestMiddlewarePreflightCompletesWithConcurrentWork(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) { configureExplicitPolicy(builder) })
	middleware, _ := newTestMiddleware(t, options, "")
	base := newPreflightContext("https://app.example", "POST", "X-Token")
	response := &asyncCompleteTestResponse{testResponse: base.response}
	ctx := &asyncCompleteTestContext{testRoutingContext: base, response: response}

	started := make(chan struct{})
	result := make(chan threading.Task, 1)
	outer := threading.RunTask(func(...any) {
		close(started)
		result <- middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
			return threading.CompletedTask()
		})
	}, nil)
	<-started

	select {
	case task := <-result:
		task.Wait()
		if task.IsCanceled() {
			t.Fatalf("preflight task canceled: %v", task.(threading.TaskWithError).Error())
		}
		if !response.completed {
			t.Fatal("preflight response was not completed")
		}
		if got := response.Headers().Get(header.AccessControlAllowOrigin); got != "https://app.example" {
			t.Fatalf("Access-Control-Allow-Origin = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("preflight blocked")
	}
	outer.Wait()
}

func TestMiddlewareDeniedPreflightStillCompletesWithoutCorsPermission(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) { configureExplicitPolicy(builder) })
	middleware, _ := newTestMiddleware(t, options, "")
	ctx := newPreflightContext("https://app.example", "GET", "X-Token")

	nextCalled := false
	middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if nextCalled {
		t.Fatal("denied preflight must not invoke next")
	}
	response := ctx.Response().(*testResponse)
	if response.status != status.NoContent || !response.completed || response.bodyBytes != 0 {
		t.Fatalf("denied preflight status=%d completed=%v body=%d", response.status, response.completed, response.bodyBytes)
	}
	if got := response.Headers().Get(header.AccessControlAllowOrigin); got != "" {
		t.Fatalf("denied preflight exposed Access-Control-Allow-Origin=%q", got)
	}
	if got := response.Headers().Get(header.Vary); !strings.Contains(got, header.AccessControlRequestMethod) {
		t.Fatalf("denied preflight Vary = %q", got)
	}
}

func TestMiddlewarePreflightWithoutPolicyFailsClosed(t *testing.T) {
	options := newTestOptions(t)
	middleware, logger := newTestMiddleware(t, options, "")
	ctx := newPreflightContext("https://app.example", "POST", "X-Token")

	nextCalled := false
	middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if nextCalled {
		t.Fatal("preflight without a policy must not invoke next")
	}
	if logger.warningCount() == 0 {
		t.Fatal("missing policy must be logged")
	}
	assertDeniedPreflight(t, ctx)
}

func TestMiddlewarePreflightWithMissingNamedPolicyFailsClosed(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) { configureExplicitPolicy(builder) })
	middleware, logger := newTestMiddleware(t, options, "")
	ctx := newPreflightContext("https://app.example", "POST", "X-Token")
	ctx.endpoint = newCorsEndpoint("missing", false)

	nextCalled := false
	middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if nextCalled {
		t.Fatal("preflight with a missing named policy must not invoke next")
	}
	if !logger.hasWarningContaining("missing") {
		t.Fatal("missing named policy must be logged with its name")
	}
	assertDeniedPreflight(t, ctx)
}

func TestMiddlewareUsesEndpointPolicyMetadata(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) {
		builder.WithOrigins("https://default.example").WithMethods("GET")
	})
	options.AddPolicyByBuilder("named", func(builder *PolicyBuilder) {
		builder.WithOrigins("https://named.example").WithMethods("GET")
	})
	middleware, _ := newTestMiddleware(t, options, "")
	ctx := newTestRoutingContext(methods.GET).withHeader(header.Origin, "https://named.example")
	ctx.endpoint = newCorsEndpoint("named", false)

	nextCalled := false
	middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if !nextCalled {
		t.Fatal("next handler was not invoked")
	}
	ctx.Response().CompleteAsync().Wait()
	if got := ctx.Response().Headers().Get(header.AccessControlAllowOrigin); got != "https://named.example" {
		t.Fatalf("endpoint policy origin = %q", got)
	}
}

func TestMiddlewarePreflightResolvesPolicyFromRequestedMethodEndpoint(t *testing.T) {
	for _, test := range []struct {
		name   string
		lookup bool
	}{
		{name: "lookup", lookup: true},
		{name: "snapshot"},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := newTestOptions(t)
			options.AddDefaultPolicy(func(builder *PolicyBuilder) {
				builder.WithOrigins("https://default.example").WithMethods("GET").WithHeaders("X-Token")
			})
			options.AddPolicyByBuilder("ExampleUi", func(builder *PolicyBuilder) {
				builder.WithOrigins("https://named.example").WithMethods("POST").WithHeaders("X-Token")
			})
			options.AddPolicyByBuilder("CurrentPolicy", func(builder *PolicyBuilder) {
				builder.WithOrigins("https://current.example").WithMethods("POST").WithHeaders("X-Token")
			})
			middleware, _ := newTestMiddleware(t, options, "")

			source := newTestEndpointDataSource()
			source.add(methods.POST, "/example/User/Login", newCorsEndpoint("ExampleUi", false))
			var dataSource absrouting.IEndpointDataSource = source
			if test.lookup {
				dataSource = &testLookupEndpointDataSource{testEndpointDataSource: source}
			}

			path := "/example/User/Login"
			if !test.lookup {
				path = "example/User/Login/"
			}
			ctx := newPreflightContext("https://named.example", "POST", "X-Token").withPath(path)
			current := newCorsEndpoint("CurrentPolicy", false)
			ctx.endpoint = current
			useTestEndpointDataSource(ctx, dataSource)

			nextCalled := false
			middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
				nextCalled = true
				return threading.CompletedTask()
			}).Wait()
			if nextCalled {
				t.Fatal("preflight must not invoke next")
			}
			if ctx.GetEndPoint() != current {
				t.Fatal("preflight endpoint resolution must not mutate the current endpoint")
			}
			response := ctx.Response().(*testResponse)
			if response.status != status.NoContent || !response.completed {
				t.Fatalf("preflight status=%d completed=%v", response.status, response.completed)
			}
			if got := response.Headers().Get(header.AccessControlAllowOrigin); got != "https://named.example" {
				t.Fatalf("preflight endpoint policy origin = %q", got)
			}
		})
	}
}

func TestMiddlewarePreflightFallsBackToCurrentEndpointWhenTargetIsMissing(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) {
		builder.WithOrigins("https://default.example").WithMethods("POST").WithHeaders("X-Token")
	})
	options.AddPolicyByBuilder("CurrentPolicy", func(builder *PolicyBuilder) {
		builder.WithOrigins("https://current.example").WithMethods("POST").WithHeaders("X-Token")
	})
	middleware, _ := newTestMiddleware(t, options, "")

	source := &testLookupEndpointDataSource{testEndpointDataSource: newTestEndpointDataSource()}
	source.add(methods.GET, "/example/User/Login", newCorsEndpoint("ExampleUi", false))
	ctx := newPreflightContext("https://current.example", "POST", "X-Token").withPath("/example/User/Login")
	ctx.endpoint = newCorsEndpoint("CurrentPolicy", false)
	useTestEndpointDataSource(ctx, source)

	nextCalled := false
	middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if nextCalled {
		t.Fatal("preflight must not invoke next")
	}
	response := ctx.Response().(*testResponse)
	if got := response.Headers().Get(header.AccessControlAllowOrigin); got != "https://current.example" {
		t.Fatalf("preflight fallback policy origin = %q", got)
	}
}

func TestMiddlewarePreflightEmptyRequestedMethodEndpointPolicyUsesDefaultPolicy(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) { configureExplicitPolicy(builder) })
	middleware, _ := newTestMiddleware(t, options, "")

	source := &testLookupEndpointDataSource{testEndpointDataSource: newTestEndpointDataSource()}
	source.add(methods.POST, "/example/User/Login", newCorsEndpoint("", false))
	ctx := newPreflightContext("https://app.example", "POST", "X-Token").withPath("/example/User/Login")
	useTestEndpointDataSource(ctx, source)

	nextCalled := false
	middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if nextCalled {
		t.Fatal("preflight with an empty endpoint policy must not invoke next")
	}
	response := ctx.Response().(*testResponse)
	if response.status != status.NoContent || !response.completed {
		t.Fatalf("preflight status=%d completed=%v", response.status, response.completed)
	}
	if got := response.Headers().Get(header.AccessControlAllowOrigin); got != "https://app.example" {
		t.Fatalf("default policy origin = %q", got)
	}
}

func TestMiddlewarePreflightMissingRequestedMethodEndpointPolicyFailsClosed(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) { configureExplicitPolicy(builder) })
	middleware, _ := newTestMiddleware(t, options, "")

	source := &testLookupEndpointDataSource{testEndpointDataSource: newTestEndpointDataSource()}
	source.add(methods.POST, "/example/User/Login", newCorsEndpoint("missing", false))
	ctx := newPreflightContext("https://app.example", "POST", "X-Token").withPath("/example/User/Login")
	useTestEndpointDataSource(ctx, source)

	nextCalled := false
	middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if nextCalled {
		t.Fatal("preflight with a missing endpoint policy must not invoke next")
	}
	assertDeniedPreflight(t, ctx)
}

func TestMiddlewarePreflightInvalidRequestedMethodFailsClosed(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) { configureExplicitPolicy(builder) })
	middleware, _ := newTestMiddleware(t, options, "")

	source := &testLookupEndpointDataSource{testEndpointDataSource: newTestEndpointDataSource()}
	source.add(methods.POST, "/example/User/Login", newCorsEndpoint("ExampleUi", false))
	ctx := newPreflightContext("https://app.example", "POST", "X-Token").withPath("/example/User/Login")
	ctx.withHeader(header.AccessControlRequestMethod, "DELETE")
	useTestEndpointDataSource(ctx, source)

	nextCalled := false
	middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if nextCalled {
		t.Fatal("preflight with an invalid requested method must not invoke next")
	}
	assertDeniedPreflight(t, ctx)
}

func TestMiddlewareEmptyEndpointPolicyUsesDefaultPolicy(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) { configureExplicitPolicy(builder) })
	middleware, _ := newTestMiddleware(t, options, "")

	normal := newTestRoutingContext(methods.GET).withHeader(header.Origin, "https://app.example")
	normal.endpoint = newCorsEndpoint("", false)
	nextCalled := false
	middleware.InvokeAsync(normal, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if !nextCalled {
		t.Fatal("normal request with empty endpoint CORS policy must call next")
	}
	normal.Response().CompleteAsync().Wait()
	if got := normal.Response().Headers().Get(header.AccessControlAllowOrigin); got != "https://app.example" {
		t.Fatalf("empty endpoint policy origin = %q", got)
	}

	preflight := newPreflightContext("https://app.example", "POST", "X-Token")
	preflight.endpoint = newCorsEndpoint("", false)
	nextCalled = false
	middleware.InvokeAsync(preflight, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if nextCalled {
		t.Fatal("preflight with empty endpoint CORS policy must not call next")
	}
	response := preflight.Response().(*testResponse)
	if response.status != status.NoContent || !response.completed {
		t.Fatalf("empty endpoint preflight status=%d completed=%v", response.status, response.completed)
	}
	if got := response.Headers().Get(header.AccessControlAllowOrigin); got != "https://app.example" {
		t.Fatalf("empty endpoint preflight origin = %q", got)
	}
}

func TestMiddlewareEndpointCorsSkipDisablesNamedPolicy(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) { configureExplicitPolicy(builder) })
	options.AddPolicyByBuilder("named", func(builder *PolicyBuilder) { configureExplicitPolicy(builder) })
	middleware, _ := newTestMiddleware(t, options, "")

	normal := newTestRoutingContext(methods.GET).withHeader(header.Origin, "https://app.example")
	normal.endpoint = newCorsEndpoint("named", true)
	nextCalled := false
	middleware.InvokeAsync(normal, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if !nextCalled {
		t.Fatal("normal request with CORS skip must call next")
	}
	normal.Response().CompleteAsync().Wait()
	if got := normal.Response().Headers().Get(header.AccessControlAllowOrigin); got != "" {
		t.Fatalf("CORS skip wrote origin header %q", got)
	}

	preflight := newPreflightContext("https://app.example", "POST", "X-Token")
	preflight.endpoint = newCorsEndpoint("named", true)
	nextCalled = false
	middleware.InvokeAsync(preflight, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if nextCalled {
		t.Fatal("preflight with CORS skip must not call next")
	}
	assertDeniedPreflight(t, preflight)
}

func TestMiddlewareMissingDefaultPolicyLogsResolvedName(t *testing.T) {
	options := newTestOptions(t)
	middleware, logger := newTestMiddleware(t, options, "")
	ctx := newTestRoutingContext(methods.GET).withHeader(header.Origin, "https://app.example")
	ctx.endpoint = newCorsEndpoint("", false)

	nextCalled := false
	middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
		nextCalled = true
		return threading.CompletedTask()
	}).Wait()
	if !nextCalled {
		t.Fatal("missing default policy must fall back to next")
	}
	if !logger.hasWarningContaining(options.DefaultPolicyName().Get()) {
		t.Fatal("missing default policy warning must contain the resolved policy name")
	}
	ctx.Response().CompleteAsync().Wait()
	if got := ctx.Response().Headers().Get(header.AccessControlAllowOrigin); got != "" {
		t.Fatalf("missing default policy wrote origin header %q", got)
	}
}

func TestMiddlewareFallsBackSafely(t *testing.T) {
	options := newTestOptions(t)
	options.AddDefaultPolicy(func(builder *PolicyBuilder) { configureExplicitPolicy(builder) })
	middleware, logger := newTestMiddleware(t, options, "")

	t.Run("non routing context", func(t *testing.T) {
		ctx := newTestContext(methods.GET)
		nextCalled := false
		middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
			nextCalled = true
			return threading.CompletedTask()
		}).Wait()
		if !nextCalled {
			t.Fatal("non-routing context must fall back to next")
		}
		if logger.warningCount() == 0 {
			t.Fatal("non-routing context must be logged")
		}
	})

	t.Run("missing policy", func(t *testing.T) {
		ctx := newTestRoutingContext(methods.GET).withHeader(header.Origin, "https://app.example")
		ctx.endpoint = newCorsEndpoint("missing", false)
		nextCalled := false
		middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
			nextCalled = true
			return threading.CompletedTask()
		}).Wait()
		if !nextCalled {
			t.Fatal("missing policy must fall back to next")
		}
		ctx.Response().CompleteAsync().Wait()
		if got := ctx.Response().Headers().Get(header.AccessControlAllowOrigin); got != "" {
			t.Fatalf("missing policy wrote CORS header %q", got)
		}
	})

	t.Run("origin rejected", func(t *testing.T) {
		ctx := newTestRoutingContext(methods.GET).withHeader(header.Origin, "https://evil.example")
		nextCalled := false
		middleware.InvokeAsync(ctx, func(http.IHttpContext) threading.Task {
			nextCalled = true
			return threading.CompletedTask()
		}).Wait()
		if !nextCalled {
			t.Fatal("rejected origin must fall back to next")
		}
		ctx.Response().CompleteAsync().Wait()
		if got := ctx.Response().Headers().Get(header.AccessControlAllowOrigin); got != "" {
			t.Fatalf("rejected origin wrote CORS header %q", got)
		}
		if got := ctx.Response().Headers().Get(header.Vary); !strings.Contains(got, header.Origin) {
			t.Fatalf("rejected origin Vary = %q", got)
		}
	})
}

func TestCorsExtensionsRegisterMiddlewareAndValidateArguments(t *testing.T) {
	app := &recordingApplicationBuilder{}
	UseCors(app)
	UseCorsByPolicy(" named ", app)
	if len(app.calls) != 2 {
		t.Fatalf("middleware registrations = %d, want 2", len(app.calls))
	}
	if _, ok := app.calls[0].middleware.(*middleware); !ok {
		t.Fatalf("middleware type = %T", app.calls[0].middleware)
	}
	if len(app.calls[0].args) != 0 {
		t.Fatalf("UseCors args = %#v", app.calls[0].args)
	}
	if got := app.calls[1].args[0].(string); got != "named" {
		t.Fatalf("UseCorsByPolicy name = %q", got)
	}

	assertPanic(t, func() { UseCors(nil) })
	assertPanic(t, func() { UseCorsByPolicy(" ", app) })
	assertPanic(t, func() { UseCorsByPolicy("named", nil) })
	assertPanic(t, func() { AddCors(nil, nil) })
	assertPanic(t, func() { AddCors(func(*Options) {}, nil) })
}

func TestAddCorsRegistersResolvableServices(t *testing.T) {
	services := core.New[*ginject.ServiceCollection]()
	AddCors(func(options *Options) {
		options.AddDefaultPolicy(func(builder *PolicyBuilder) {
			builder.AllowAnyOrigin().AllowAnyMethod().AllowAnyHeader()
		})
	}, services)
	services.AddSingletonByFactory(core.TypeOf[logging.ILogger](), func(core.IServiceProvider) any {
		return &testLogger{}
	})

	provider := services.BuildServiceProvider(nil)
	corsService := ginject.GetRequiredService[ICorsService](provider)
	corsProvider := ginject.GetRequiredService[ICorsPolicyProvider](provider)
	ctx := newTestRoutingContext(methods.GET).withHeader(header.Origin, "https://app.example")
	policy := corsProvider.GetPolicyAsync(ctx, "").Result()
	if policy == nil {
		t.Fatal("default policy was not resolved from DI")
	}
	result := corsService.EvaluatePolicy(ctx, policy)
	if !result.IsOriginAllowed {
		t.Fatal("resolved CORS service did not evaluate the policy")
	}
}

func TestPolicyBuilderDisallowCredentials(t *testing.T) {
	policy := mustPolicy(t, func(builder *PolicyBuilder) {
		builder.AllowCredentials().DisallowCredentials().AllowAnyOrigin()
	})
	if policy.SupportCredentials {
		t.Fatal("DisallowCredentials must disable credentials")
	}
}

func testExplicitPolicy(t *testing.T) *Policy {
	t.Helper()
	return mustPolicy(t, func(builder *PolicyBuilder) {
		configureExplicitPolicy(builder)
	})
}

func configureExplicitPolicy(builder *PolicyBuilder) {
	builder.WithOrigins("https://app.example")
	builder.WithMethods("POST")
	builder.WithHeaders("X-Token")
	builder.WithExposedHeaders("X-Request-Id")
	builder.WithPreflightMaxAge(90 * time.Second)
	builder.AllowCredentials()
}

func mustPolicy(t *testing.T, configure func(*PolicyBuilder)) *Policy {
	t.Helper()
	builder := core.New[*PolicyBuilder]()
	configure(builder)
	return builder.Build()
}

func newTestOptions(t *testing.T) *Options {
	t.Helper()
	return core.New[*Options]()
}

func newTestService(t *testing.T, options *Options) *service {
	t.Helper()
	service := core.New[*service](testOptionsValue[*Options]{value: options}, &testLogger{})
	return service
}

func newTestMiddleware(t *testing.T, options *Options, name string) (*middleware, *testLogger) {
	t.Helper()
	logger := &testLogger{}
	provider := core.New[*provider](testOptionsValue[*Options]{value: options})
	service := core.New[*service](testOptionsValue[*Options]{value: options}, logger)
	middleware := &middleware{}
	if name == "" {
		middleware.Ctor_(service, provider, logger, testOptionsValue[*Options]{value: options})
	} else {
		middleware.Ctor__(service, provider, logger, testOptionsValue[*Options]{value: options}, name)
	}
	return middleware, logger
}

func newTestContext(method methods.HttpMethod) *testContext {
	return &testContext{
		request: &testRequest{method: method, path: "/", headers: header.NewDefaultHeader()},
		response: &testResponse{
			headers: header.NewDefaultHeader(),
		},
		items: make(map[any]any),
	}
}

func newTestRoutingContext(method methods.HttpMethod) *testRoutingContext {
	return &testRoutingContext{testContext: newTestContext(method)}
}

func (t *testRoutingContext) withHeader(name, value string) *testRoutingContext {
	t.request.headers.Add(name, value)
	return t
}

func (t *testRoutingContext) withPath(path string) *testRoutingContext {
	t.request.path = path
	return t
}

func useTestEndpointDataSource(ctx *testRoutingContext, source absrouting.IEndpointDataSource) {
	services := core.New[*ginject.ServiceCollection]()
	services.AddsSingletonByInstance(core.TypeOf[absrouting.IEndpointDataSource](), source)
	ctx.RequestServices().Set(services.BuildServiceProvider(nil))
}

func newPreflightContext(origin, method, requestedHeaders string) *testRoutingContext {
	ctx := newTestRoutingContext(methods.OPTIONS)
	ctx.withHeader(header.Origin, origin)
	ctx.withHeader(header.AccessControlRequestMethod, method)
	if requestedHeaders != "" {
		ctx.withHeader(header.AccessControlRequestHeaders, requestedHeaders)
	}
	return ctx
}

func assertStrings(t *testing.T, name string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s = %#v, want %#v", name, got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("%s = %#v, want %#v", name, got, want)
		}
	}
}

func assertDeniedPreflight(t *testing.T, ctx *testRoutingContext) {
	t.Helper()
	response := ctx.Response().(*testResponse)
	if response.status != status.NoContent || !response.completed || response.bodyBytes != 0 {
		t.Fatalf("denied preflight status=%d completed=%v body=%d", response.status, response.completed, response.bodyBytes)
	}
	for _, name := range []string{
		header.AccessControlAllowOrigin,
		header.AccessControlAllowCredentials,
		header.AccessControlAllowMethods,
		header.AccessControlAllowHeaders,
		header.AccessControlExposeHeaders,
		header.AccessControlMaxAge,
	} {
		if got := response.Headers().Get(name); got != "" {
			t.Fatalf("denied preflight wrote %s=%q", name, got)
		}
	}
	vary := response.Headers().Get(header.Vary)
	for _, name := range []string{
		header.AccessControlRequestMethod,
		header.AccessControlRequestHeaders,
		header.Origin,
	} {
		if !strings.Contains(vary, name) {
			t.Fatalf("denied preflight Vary=%q, missing %q", vary, name)
		}
	}
}

func corsStrings(values []generic.StringValue) []string {
	result := make([]string, len(values))
	for index, value := range values {
		result[index] = string(value)
	}
	return result
}

func assertPanic(t *testing.T, action func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	action()
}

type testOptionsValue[T any] struct {
	value T
}

func (t testOptionsValue[T]) Value() T { return t.value }

type testLogger struct {
	logging.ILogger
	mu       sync.Mutex
	messages []string
}

func (t *testLogger) Log(level logging.LogLevel, format string, args ...any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.messages = append(t.messages, string(level)+": "+fmt.Sprintf(format, args...))
}

func (t *testLogger) warningCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	count := 0
	for _, message := range t.messages {
		if strings.HasPrefix(message, string(logging.WARNING)+":") {
			count++
		}
	}
	return count
}

func (t *testLogger) hasWarningContaining(value string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, message := range t.messages {
		if strings.HasPrefix(message, string(logging.WARNING)+":") && strings.Contains(message, value) {
			return true
		}
	}
	return false
}

type testContext struct {
	http.IHttpContext
	request         *testRequest
	response        *testResponse
	items           map[any]any
	serviceProvider core.IServiceProvider
}

func (t *testContext) Request() http.IHttpRequest   { return t.request }
func (t *testContext) Response() http.IHttpResponse { return t.response }
func (t *testContext) Items() map[any]any           { return t.items }
func (t *testContext) RequestServices() core.Property[core.IServiceProvider] {
	return core.PropertyFactory(func() core.IServiceProvider {
		return t.serviceProvider
	}, func(provider core.IServiceProvider) {
		t.serviceProvider = provider
	})
}
func (t *testContext) GetItem(key any) (any, bool) {
	value, ok := t.items[key]
	return value, ok
}
func (t *testContext) SetItem(key any, value any) { t.items[key] = value }
func (t *testContext) RemoveItem(key any)         { delete(t.items, key) }

type testRoutingContext struct {
	*testContext
	endpoint absrouting.IEndpoint
}

func (t *testRoutingContext) GetEndPoint() absrouting.IEndpoint { return t.endpoint }
func (t *testRoutingContext) SetEndPoint(endpoint absrouting.IEndpoint) {
	t.endpoint = endpoint
}

type testRequest struct {
	http.IHttpRequest
	method  methods.HttpMethod
	path    string
	headers *header.DefaultHeader
}

func (t *testRequest) Method() core.Property[methods.HttpMethod] {
	return core.PropertyFactory(func() methods.HttpMethod { return t.method }, func(method methods.HttpMethod) {
		t.method = method
	})
}

func (t *testRequest) Path() core.Property[string] {
	return core.PropertyFactory(func() string { return t.path }, func(path string) {
		t.path = path
	})
}

func (t *testRequest) Headers() header.IHeader { return t.headers }

type responseStartCallback struct {
	callback func(any) threading.Task
	state    any
}

type testResponse struct {
	http.IHttpResponse
	mu          sync.Mutex
	headers     header.IHeader
	status      int
	started     bool
	startCalled bool
	completed   bool
	bodyBytes   int
	starting    []responseStartCallback
}

type asyncCompleteTestResponse struct {
	*testResponse
}

func (t *asyncCompleteTestResponse) CompleteAsync() threading.Task {
	return threading.RunTask(func(...any) {
		start := threading.RunTask(func(...any) {
			t.testResponse.StartAsync(nil).Wait()
		}, nil)
		start.Wait()
		if start.IsCanceled() {
			return
		}
		t.testResponse.mu.Lock()
		t.testResponse.completed = true
		t.testResponse.mu.Unlock()
	}, nil)
}

type asyncCompleteTestContext struct {
	*testRoutingContext
	response http.IHttpResponse
}

func (t *asyncCompleteTestContext) Response() http.IHttpResponse { return t.response }

func (t *testResponse) StatusCode() core.Property[int] {
	return core.PropertyFactory(func() int {
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.status
	}, func(status int) {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.status = status
	})
}

func (t *testResponse) Headers() header.IHeader { return t.headers }

func (t *testResponse) WriteBody(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bodyBytes += len(p)
	return len(p), nil
}

func (t *testResponse) StartAsync(*threading.CancellationToken) threading.Task {
	t.mu.Lock()
	if t.startCalled {
		t.mu.Unlock()
		return threading.CompletedTask()
	}
	t.startCalled = true
	callbacks := append([]responseStartCallback(nil), t.starting...)
	t.mu.Unlock()

	for index := len(callbacks) - 1; index >= 0; index-- {
		if task := callbacks[index].callback(callbacks[index].state); task != nil {
			task.Wait()
		}
	}
	t.mu.Lock()
	t.started = true
	t.mu.Unlock()
	return threading.CompletedTask()
}

func (t *testResponse) CompleteAsync() threading.Task {
	t.StartAsync(nil).Wait()
	t.mu.Lock()
	t.completed = true
	t.mu.Unlock()
	return threading.CompletedTask()
}

func (t *testResponse) HasStarted() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.started
}

func (t *testResponse) OnStarting(callback func(any) threading.Task, state any) {
	if callback == nil {
		panic("callback cannot be nil")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.startCalled || t.started {
		panic("response has already started")
	}
	t.starting = append(t.starting, responseStartCallback{callback: callback, state: state})
}

type testEndpoint struct {
	absrouting.IEndpoint
	metadata absrouting.IEndpointMetadata
}

type testEndpointDataSource struct {
	endpoints map[methods.HttpMethod]map[string]absrouting.IEndpoint
}

func newTestEndpointDataSource() *testEndpointDataSource {
	return &testEndpointDataSource{endpoints: make(map[methods.HttpMethod]map[string]absrouting.IEndpoint)}
}

func (t *testEndpointDataSource) add(method methods.HttpMethod, path string, endpoint absrouting.IEndpoint) {
	if t.endpoints[method] == nil {
		t.endpoints[method] = make(map[string]absrouting.IEndpoint)
	}
	t.endpoints[method][path] = endpoint
}

func (t *testEndpointDataSource) Endpoints() map[methods.HttpMethod]map[string]absrouting.IEndpoint {
	snapshot := make(map[methods.HttpMethod]map[string]absrouting.IEndpoint, len(t.endpoints))
	for method, endpoints := range t.endpoints {
		copied := make(map[string]absrouting.IEndpoint, len(endpoints))
		for path, endpoint := range endpoints {
			copied[path] = endpoint
		}
		snapshot[method] = copied
	}
	return snapshot
}

type testLookupEndpointDataSource struct {
	*testEndpointDataSource
}

func (t *testLookupEndpointDataSource) TryGetEndpoint(method methods.HttpMethod, path string) (absrouting.IEndpoint, bool) {
	endpoint, ok := t.endpoints[method][path]
	return endpoint, ok
}

func newTestEndpoint(metadata absrouting.IEndpointMetadata) *testEndpoint {
	return &testEndpoint{metadata: metadata}
}

func (t *testEndpoint) Metadata() absrouting.IEndpointMetadata { return t.metadata }

type testCorsMetadata struct {
	name string
	skip bool
}

func (t *testCorsMetadata) PolicyName() string { return t.name }
func (t *testCorsMetadata) Skip() bool         { return t.skip }

type testEndpointMetadata struct {
	values map[string][]any
}

func (t *testEndpointMetadata) Get(key string) []any {
	return append([]any(nil), t.values[key]...)
}

func (t *testEndpointMetadata) Set(key string, value any) {
	if t.values == nil {
		t.values = make(map[string][]any)
	}
	t.values[key] = append(t.values[key], value)
}

func newCorsEndpoint(policyName string, skip bool) *testEndpoint {
	metadata := &testEndpointMetadata{values: make(map[string][]any)}
	metadata.Set(corsMetadataKey, &testCorsMetadata{name: policyName, skip: skip})
	return newTestEndpoint(metadata)
}

type middlewareCall struct {
	middleware http.IMiddleware
	args       []any
}

type recordingApplicationBuilder struct {
	http.IApplicationBuilder
	calls []middlewareCall
}

func (t *recordingApplicationBuilder) UseMiddleware(middleware http.IMiddleware, args ...any) {
	t.calls = append(t.calls, middlewareCall{middleware: middleware, args: args})
}

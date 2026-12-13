// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by the Apache License 2.0, which can
// be found in the LICENSE file.

// Package cors provides Cross-Origin Resource Sharing middleware for
// GO-NETCORE HTTP pipelines.
//
// The module registers CORS services and policies in dependency injection,
// evaluates policies for ordinary and preflight requests, and writes the
// corresponding response headers. It is middleware only: it does not create an
// HTTP server, host, or endpoint, and it is not an authentication or
// authorization mechanism.
//
// # Requirements
//
// Go 1.21 or later, github.com/go-netcore/abs v1.0.4 or a compatible version,
// github.com/go-netcore/core v1.0.4 or a compatible version,
// github.com/go-netcore/ginject v1.0.3 or a compatible version, and
// github.com/go-netcore/options v1.0.4 or a compatible version are required.
//
// # Usage
//
//	cors.AddCors(func(options *cors.Options) {
//		options.AddDefaultPolicy(func(builder *cors.PolicyBuilder) {
//			builder.WithOrigins("https://app.example").
//				WithMethods("GET").
//				WithHeaders("X-Token").
//				WithExposedHeaders("X-Request-Id").
//				WithPreflightMaxAge(time.Hour).
//				AllowCredentials()
//		})
//	}, services)
//	cors.UseCors(app)
//
// AddCors registers options, ICorsService, and ICorsPolicyProvider. UseCors
// installs middleware with the default policy. UseCorsByPolicy selects a named
// policy statically. If a routing endpoint carries an ICorsMetadata value,
// Skip disables CORS; otherwise a non-empty policy name overrides both and an
// empty name selects the default policy. An endpoint without CORS metadata keeps
// the middleware's static selection. During preflight, endpoint metadata is resolved from the
// endpoint that handles the method named by Access-Control-Request-Method. This
// keeps controller-level named policies effective even though the current
// request method is OPTIONS. The current endpoint is used as a fallback when the
// requested endpoint cannot be resolved.
//
// # Policies
//
// Origins, methods, request headers, and exposed response headers are configured
// by repeating builder methods. An origin predicate can replace exact origin
// matching. AllowAnyOrigin, AllowAnyMethod, and AllowAnyHeader use a unique "*"
// entry. SupportCredentials is opt-in. The invalid combinations of wildcard
// origin with credentials and wildcard exposed headers with credentials are
// rejected while policies are stored or evaluated.
//
// # Request behavior
//
// A preflight request is OPTIONS with one valid Origin header and an
// Access-Control-Request-Method header. The middleware validates the requested
// method and requested headers against the policy, applies permitted CORS
// response headers, and completes with 204. A denied preflight still completes
// with 204 but omits CORS permission headers, so the browser blocks it.
// A preflight that cannot resolve a named or default policy, or whose endpoint
// sets Skip, also completes with 204 without invoking the next handler. The
// middleware reads endpoint metadata without changing the endpoint selected on
// the current request context. A missing-policy warning includes the resolved
// policy name.
//
// For ordinary requests, permitted CORS headers are applied through the response
// OnStarting callback. A rejected explicit origin still writes Vary: Origin when
// origin-dependent policy was evaluated, but no permission headers are written.
// Requests without Origin and non-CORS methods continue through the pipeline.
// Ordinary requests that cannot resolve a policy also continue through the
// pipeline.
// Multiple, empty, comma-separated, or malformed Origin values are not treated as
// an allowed origin.
//
// Preflight responses add Vary for Access-Control-Request-Method and
// Access-Control-Request-Headers. When credentials are enabled together with
// AllowAnyMethod or AllowAnyHeader, the requested method or header values are
// echoed instead of emitting the incompatible wildcard.
//
// # Lifecycle and concurrency
//
// Configure policies before the application starts serving traffic. Options,
// service, provider, and middleware instances are safe for concurrent request
// evaluation, but policies are expected to be treated as immutable after
// configuration. Duplicate policy names panic rather than replacing an existing
// policy. The default policy name must be selected before any policy is added.
//
// CORS middleware requires a routing.IHttpContext when endpoint metadata is used.
// Other context implementations pass through to the next handler with a warning.
// If a response has already started in an ordinary request, CORS headers cannot be
// added and the middleware logs the condition before continuing.
//
// # Current limitations
//
// Origin matching provides exact configured values or a caller-supplied predicate;
// built-in subdomain, port-range, and wildcard-pattern matching are not provided.
// There is no dynamic policy reload, Access-Control-Allow-Private-Network support,
// or public helper for attaching endpoint metadata. Preflight denial and missing
// preflight policies are represented by a 204 without CORS permission headers
// rather than a distinct error status.
// CORS controls browser reads and does not prevent direct HTTP clients from calling
// the service.
//
// # Core Objects
//
//	Options
//	Policy
//	PolicyBuilder
//	ICorsService
//	ICorsPolicyProvider
//	ICorsMetadata
//	Result
package cors

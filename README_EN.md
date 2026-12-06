# GO-NETCORE Cross-Origin Resource Sharing Middleware

[![Go Reference](https://pkg.go.dev/badge/github.com/go-netcore/cors.svg)](https://pkg.go.dev/github.com/go-netcore/cors)
[![Go 1.21+](https://img.shields.io/badge/Go-1.21%2B-00ADD8?logo=go&style=flat-square)](https://go.dev/dl/)
[![Apache-2.0 License](https://img.shields.io/badge/license-Apache--2.0-blue.svg?style=flat-square)](LICENSE)
[![Latest Tag](https://img.shields.io/github/v/tag/go-netcore/cors.svg?style=flat-square)](https://github.com/go-netcore/cors/tags)

<div align="left">

[中文](README.md) | English

</div>

`cors` provides Cross-Origin Resource Sharing middleware for the GO-NETCORE HTTP pipeline. It registers default and named policies, recognizes preflight requests, validates origins, methods, and requested headers, and writes CORS response headers when a policy permits the request.

This module is middleware only. It does not create an HTTP server, host, or endpoint, and it is not an authentication or authorization mechanism. CORS governs browser reads of cross-origin responses; it does not prevent direct HTTP clients from calling the service.

## Requirements

- Go 1.21 or later.
- `github.com/go-netcore/abs v1.0.2` or a compatible version.
- `github.com/go-netcore/core v1.0.2` or a compatible version.
- `github.com/go-netcore/ginject v1.0.1` or a compatible version.
- `github.com/go-netcore/options v1.0.1` or a compatible version.
- The quick-start example also uses `github.com/go-netcore/http v1.0.1` to construct the pipeline.

## Installation

```bash
go get github.com/go-netcore/cors@latest
```

## Quick Start

The program below registers CORS services and a default policy, then builds an HTTP pipeline containing the CORS middleware without starting a server:

```go
package main

import (
	"fmt"
	"time"

	abshttp "github.com/go-netcore/abs/http"
	"github.com/go-netcore/cors"
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/logging"
	"github.com/go-netcore/ginject"
	netcorehttp "github.com/go-netcore/http"
)

func main() {
	services := core.New[*ginject.ServiceCollection]()
	ginject.AddSingleton[abshttp.IMiddlewareFactory, *abshttp.MiddlewareFactory](services)
	ginject.AddSingleton[logging.ILogger, *logging.Logger](services)

	cors.AddCors(func(options *cors.Options) {
		options.AddDefaultPolicy(func(builder *cors.PolicyBuilder) {
			builder.WithOrigins("https://app.example").
				WithMethods("GET").WithMethods("POST").
				WithHeaders("X-Token").
				WithExposedHeaders("X-Request-Id").
				WithPreflightMaxAge(time.Hour).
				AllowCredentials()
		})
	}, services)

	app := core.New[*netcorehttp.ApplicationBuilder](services.BuildServiceProvider(nil))
	cors.UseCors(app)

	fmt.Printf("cors pipeline ready: %T\n", app.Build())
}
```

`UseCors` selects the default policy. `UseCorsByPolicy(name, app)` fixes a named policy for the entire pipeline. A routing endpoint carrying `ICorsMetadata` overrides the static selection with its non-empty policy name; an empty name disables CORS for that endpoint.

## Policy Model

- `WithOrigins` adds an exact origin string; empty values, commas, and line breaks are rejected.
- `OriginAllowed` supplies a custom origin predicate instead of exact origins.
- `WithMethods` and `WithHeaders` declare methods and request headers accepted by preflight.
- `WithExposedHeaders` declares response headers readable by browser code on ordinary requests.
- `AllowAnyOrigin`, `AllowAnyMethod`, and `AllowAnyHeader` use a unique `*` entry.
- `WithPreflightMaxAge` emits `Access-Control-Max-Age` as integer seconds.
- `AllowCredentials` and `DisallowCredentials` control credential support.
- `AddPolicyByBuilder` registers a named policy; `AddPolicy` configures a `Policy` directly.
- Policy and default-policy names must be non-empty; duplicate names panic rather than replacing silently.
- The default policy name must be selected before any policy is added.

## Preflight and Ordinary Requests

A preflight request is an OPTIONS request with one valid `Origin` and an `Access-Control-Request-Method` header. The middleware validates both the requested method and `Access-Control-Request-Headers`. A permitted preflight writes CORS headers and completes with 204; a denied preflight also completes with 204 but omits CORS permission headers, allowing the browser to block the real request.

Ordinary requests receive permitted CORS headers from the response `OnStarting` callback. A rejected explicit origin retains `Vary: Origin` but receives no `Access-Control-Allow-Origin`. Requests without `Origin`, and non-CORS methods, continue through the pipeline.

Preflight responses add `Vary` for `Access-Control-Request-Method` and `Access-Control-Request-Headers`. When credentials and any-method or any-header mode are enabled together, the response echoes requested values instead of emitting a wildcard incompatible with credentials.

## Security and Caching

- The combination of `AllowAnyOrigin` and `AllowCredentials` is rejected.
- The combination of `WithExposedHeaders("*")` and `AllowCredentials` is rejected.
- Multiple, empty, comma-joined, or line-broken `Origin` values are never treated as an allowed origin.
- Explicit-origin policies write `Vary: Origin`; preflight also varies by requested method and headers.
- Policies should be complete before traffic starts and treated as read-only afterward.

## Concurrency and Lifecycle

The `Options` policy table, default name, and warning switch are synchronized. `ICorsService`, `ICorsPolicyProvider`, and middleware instances can process requests concurrently. Policies should stop changing after registration.

When endpoint metadata is used, the context must implement `routing.IHttpContext`; other context implementations log a warning and continue to the next handler. For ordinary requests whose response has already started, CORS headers cannot be added and the middleware logs the condition before continuing.

## Current Limitations

- Origin matching provides exact strings or a custom predicate; subdomain, port-range, and wildcard-pattern matching are not built in.
- Dynamic policy reload and `Access-Control-Allow-Private-Network` are not provided.
- There is no public helper for attaching endpoint metadata; upper layers such as MVC currently integrate `ICorsMetadata`.
- A denied preflight is represented by 204 without CORS permission headers, not a distinct error status.
- CORS does not replace authentication, authorization, CSRF protection, or server-side access control.

## Documentation

- [API reference](https://pkg.go.dev/github.com/go-netcore/cors)
- [Guide](https://doc.go-netcore.net/en/cors)
- [Source repository](https://github.com/go-netcore/cors)

## License

This project is licensed under the [Apache License 2.0](LICENSE).

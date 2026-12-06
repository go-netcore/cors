// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package cors

import (
	"github.com/go-netcore/abs/http"
	"github.com/go-netcore/core"
	"github.com/go-netcore/ginject"
	"github.com/go-netcore/options"
)

// AddCors register cross-origin resource sharing service to container of
// dependency injection.
func AddCors(configure func(options *Options), services ginject.IServiceCollection) {
	options.Configure(configure, services)
	services.TryAdd(core.TypeOf[ICorsService](), core.TypeOf[*service](), 2)
	services.TryAdd(core.TypeOf[ICorsPolicyProvider](), core.TypeOf[*provider](), 2)
}
// UseCors register cross-origin resource sharing middleware to HTTP processing pipeline.
func UseCors(app http.IApplicationBuilder) {
	app.UseMiddleware(&middleware{})
}
// UseCorsByPolicy register cross-origin resource sharing middleware
// on specified policy to HTTP processing pipeline.
func UseCorsByPolicy(name string, app http.IApplicationBuilder) {
	app.UseMiddleware(&middleware{}, name)
}

// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

// Package cors provides the middleware for Cross-Origin Resource Sharing.
//
// The package implements a middleware for Cross-Origin Resource Sharing,
// this makes it easy to use CORS by simply configuring and specifying a
// few properties.
//
// # Use middleware
//
//		// register components of CORS in DI container and configure options
//		AddCors(func(options *Options) {
//		    options.AddDefaultPolicy(func(builder *PolicyBuilder) {
//		        // allowed any
//		        builder.OriginAllowed(func(s string) bool {
//		            return true
//		        }).AllowAnyHeader().AllowAnyMethod().AllowCredentials()
//		    })
//		}, services)
//
//		// register to pipeline by application builder
//		UseCors(app)
//
// # Core Object
//
// ICorsService,
// ICorsPolicyProvider,
// ICorsMetadata,
// Policy
package cors
// @ Create by 18lii 2025-6-15
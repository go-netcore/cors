// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package cors

import (
	"strings"
	"time"

	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection/generic"
)

type PolicyBuilder struct {
	_p *Policy
}

func (t *PolicyBuilder) Ctor() {
	policy := core.New[*Policy]()
	t._p = policy
}

func (t *PolicyBuilder) OriginAllowed(configure func(string) bool) *PolicyBuilder {
	if configure == nil {
		panic("the cors origin predicate cannot be nil")
	}
	t._p.IsOriginAllowed().Set(configure)
	return t
}

func (t *PolicyBuilder) WithOrigins(origin string) *PolicyBuilder {
	origin = strings.TrimSpace(origin)
	if origin == "" || strings.ContainsAny(origin, "\r\n,") {
		panic("the cors origin cannot be empty or contain comma or line break")
	}
	t._p.Origins.Add(generic.StringValue(origin))
	return t
}

func (t *PolicyBuilder) WithMethods(method string) *PolicyBuilder {
	method = requireCorsToken("method", method)
	t._p.Methods.Add(generic.StringValue(method))
	return t
}
func (t *PolicyBuilder) WithHeaders(header string) *PolicyBuilder {
	header = requireCorsToken("header", header)
	t._p.Headers.Add(generic.StringValue(header))
	return t
}

func (t *PolicyBuilder) WithExposedHeaders(header string) *PolicyBuilder {
	header = requireCorsToken("exposed header", header)
	t._p.ExposedHeaders.Add(generic.StringValue(header))
	return t
}

func (t *PolicyBuilder) WithPreflightMaxAge(duration time.Duration) *PolicyBuilder {
	t._p.PreflightMaxAge().Set(duration)
	return t
}

func (t *PolicyBuilder) AllowCredentials() *PolicyBuilder {
	t._p.SupportCredentials = true
	return t
}

func (t *PolicyBuilder) DisallowCredentials() *PolicyBuilder {
	t._p.SupportCredentials = false
	return t
}

func (t *PolicyBuilder) AllowAnyOrigin() *PolicyBuilder {
	t._p.Origins.Clear()
	t._p.Origins.Add("*")
	return t
}

func (t *PolicyBuilder) AllowAnyMethod() *PolicyBuilder {
	t._p.Methods.Clear()
	t._p.Methods.Add("*")
	return t
}

func (t *PolicyBuilder) AllowAnyHeader() *PolicyBuilder {
	t._p.Headers.Clear()
	t._p.Headers.Add("*")
	return t
}

func (t *PolicyBuilder) Build() *Policy {
	if t._p == nil {
		panic("the cors policy builder is not initialized")
	}
	validatePolicy(t._p)
	return t._p
}

func requireCorsToken(kind, value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, ",\r\n\t ") {
		panic("the cors " + kind + " must be a non-empty token without whitespace or comma")
	}
	return value
}

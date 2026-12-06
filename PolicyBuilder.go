// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package cors

import "github.com/go-netcore/core/collection/generic"

type PolicyBuilder struct {
	_p		*Policy
}

func (t *PolicyBuilder) Ctor() {
	policy := &Policy{}
	policy.Ctor()
	t._p = policy
}

func (t *PolicyBuilder) OriginAllowed(configure func(string) bool) *PolicyBuilder {
	t._p.IsOriginAllowed().Set(configure)
	return t
}

func (t *PolicyBuilder) WithOrigins(origin string) *PolicyBuilder {
	t._p.Origins.Add(generic.StringValue(origin))
	return t
}

func (t *PolicyBuilder) WithMethods(method string) *PolicyBuilder {
	t._p.Methods.Add(generic.StringValue(method))
	return t
}
func (t *PolicyBuilder) WithHeaders(header string) *PolicyBuilder {
	t._p.Methods.Add(generic.StringValue(header))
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
	if t._p.AllowAnyOrigin() && t._p.SupportCredentials {
		panic("invalid operation - cannot allow any origin and support credentials")
	}
	return t._p
}
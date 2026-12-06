// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package cors

import (
	"strings"
	"time"
)
import (
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/collection"
	"github.com/go-netcore/core/collection/generic"
)

type Policy struct {
	_ioa               func(string) bool
	_mxa               time.Duration
	_d                 bool
	SupportCredentials bool
	ExposedHeaders     collection.List[generic.StringValue]
	Headers            collection.List[generic.StringValue]
	Methods            collection.List[generic.StringValue]
	Origins            collection.List[generic.StringValue]
}

func (t *Policy) Ctor() {
	t._d = true
	t._ioa = t.defaultOriginAllowed
	t.ExposedHeaders = collection.List[generic.StringValue]{}
	t.Headers = collection.List[generic.StringValue]{}
	t.Methods = collection.List[generic.StringValue]{}
	t.Origins = collection.List[generic.StringValue]{}
}

func (t *Policy) PreflightMaxAge() core.Property[time.Duration] {
	return core.PropertyFactory(func() time.Duration {
		return t._mxa
	}, func(duration time.Duration) {
		if duration < 0 {
			panic("the cors preflight max age cannot be negative")
		}
		t._mxa = duration
	})
}

func (t *Policy) AllowAnyHeader() bool {
	return t.Headers.Count() == 1 && t.Headers[0] == generic.StringValue("*")
}

func (t *Policy) AllowAnyMethod() bool {
	return t.Methods.Count() == 1 && t.Methods[0] == generic.StringValue("*")
}

func (t *Policy) AllowAnyOrigin() bool {
	return t.Origins.Count() == 1 && t.Origins[0] == generic.StringValue("*")
}

func (t *Policy) IsOriginAllowed() core.Property[func(string) bool] {
	return core.PropertyFactory(func() func(string) bool {
		return t._ioa
	}, func(f func(string) bool) {
		if f == nil {
			panic("the cors origin predicate cannot be nil")
		}
		t._ioa = f
		t._d = false
	})
}

func (t *Policy) defaultOriginAllowed(origin string) bool {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return false
	}
	return t.Origins.Contains(generic.StringValue(origin), &generic.StringValueEqualityComparer{})
}

func validatePolicy(policy *Policy) {
	if policy == nil {
		panic("cors policy cannot be nil")
	}
	if policy.AllowAnyOrigin() && policy.SupportCredentials {
		panic("invalid operation - cannot allow any origin and support credentials")
	}
	if policy.SupportCredentials && containsCorsValue(policy.ExposedHeaders, "*") {
		panic("invalid operation - cannot expose any header and support credentials")
	}
}

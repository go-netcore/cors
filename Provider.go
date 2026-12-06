// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package cors

import "strings"
import (
	"github.com/go-netcore/abs/routing"
	"github.com/go-netcore/core/threading"
	"github.com/go-netcore/options"
)

type ICorsPolicyProvider interface {
	GetPolicyAsync(context routing.IHttpContext, name string) threading.TaskAny[*Policy]
}

type provider struct {
	_options	*Options
}


func (t *provider) Ctor() {}

func (t *provider) Ctor_(options options.IOptions[*Options]) {
	t._options = options.Value()
}

func (t *provider) GetPolicyAsync(context routing.IHttpContext, name string) threading.TaskAny[*Policy] {
	if context == nil {
		panic("http context cannot be nil")
	}
	if name == "" || strings.TrimSpace(name) == "" {
		name = t._options.DefaultPolicyName().Get()
	}
	if v, o := t._options._mp[name]; o {
		return v.PolicyTask
	}
	return threading.FromResult[*Policy](nil)
}
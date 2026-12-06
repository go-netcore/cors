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
	_options *Options
}

func (t *provider) Ctor() {}

func (t *provider) Ctor_(options options.IOptions[*Options]) {
	if options == nil {
		panic("cors options cannot be nil")
	}
	t._options = options.Value()
	if t._options == nil {
		panic("cors options value cannot be nil")
	}
}

func (t *provider) GetPolicyAsync(context routing.IHttpContext, name string) threading.TaskAny[*Policy] {
	if context == nil {
		panic("http context cannot be nil")
	}
	if strings.TrimSpace(name) == "" {
		name = t._options.DefaultPolicyName().Get()
	}
	if task := t._options.policyTask(name); task != nil {
		return task.PolicyTask
	}
	return threading.FromResult[*Policy](nil)
}

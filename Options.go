// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package cors

import "strings"
import (
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/threading"
)

type PolicyTask struct {
	Policy     *Policy
	PolicyTask threading.TaskAny[*Policy]
}

type Options struct {
	_dn		string
	_mp		map[string]*PolicyTask
	_sw		bool
}

func (t *Options) Ctor() {
	t._dn = "__default_cors_policy"
	t._mp = make(map[string]*PolicyTask)
}

func (t *Options) PolicyMap() map[string]*PolicyTask {
	return t._mp
}

func (t *Options) DefaultPolicyName() core.Property[string] {
	return core.PropertyFactory(func() string {
		return t._dn
	}, func(s string) {
		if s == "" || strings.TrimSpace(s) == "" {
			panic("cors default policy name cannot be empty or space")
		}
		t._dn = s
	})
}

func (t *Options) AddDefaultPolicy(configure func(*PolicyBuilder)) {
	if configure == nil {
		panic("configure cannot be nil")
	}
	t.AddPolicyByBuilder(t._dn, configure)
}

func (t *Options) AddPolicy(name string, configure func(policy *Policy)) {
	p := core.New[*Policy]()
	configure(p)
	t._mp[name] = &PolicyTask{ p, threading.FromResult(p)}
}

func (t *Options) AddPolicyByBuilder(name string, configure func(builder *PolicyBuilder)) {
	b := core.New[*PolicyBuilder]()
	configure(b)
	p := b.Build()
	t._mp[name] = &PolicyTask{ p, threading.FromResult(p)}
}

func (t *Options) GetPolicy(name string) *Policy {
	if name == "" || strings.TrimSpace(name) == "" {
		panic("policy name cannot be empty or space")
	}
	if v, o := t._mp[name]; o {
		return v.Policy
	}
	return nil
}

func (t *Options) SuppressLogWarning() {
	t._sw = true
}
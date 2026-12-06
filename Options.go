// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package cors

import (
	"strings"
	"sync"
)
import (
	"github.com/go-netcore/core"
	"github.com/go-netcore/core/threading"
)

type PolicyTask struct {
	Policy     *Policy
	PolicyTask threading.TaskAny[*Policy]
}

type Options struct {
	_mu sync.RWMutex
	_dn string
	_mp map[string]*PolicyTask
	_sw bool
}

func (t *Options) Ctor() {
	t._dn = "__default_cors_policy"
	t._mp = make(map[string]*PolicyTask)
}

func (t *Options) PolicyMap() map[string]*PolicyTask {
	t._mu.RLock()
	defer t._mu.RUnlock()
	policies := make(map[string]*PolicyTask, len(t._mp))
	for name, policy := range t._mp {
		policies[name] = policy
	}
	return policies
}

func (t *Options) DefaultPolicyName() core.Property[string] {
	return core.PropertyFactory(func() string {
		t._mu.RLock()
		defer t._mu.RUnlock()
		return t._dn
	}, func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			panic("cors default policy name cannot be empty or space")
		}
		t._mu.Lock()
		defer t._mu.Unlock()
		if len(t._mp) > 0 {
			panic("cors default policy name must be set before policies are added")
		}
		t._dn = s
	})
}

func (t *Options) AddDefaultPolicy(configure func(*PolicyBuilder)) {
	if configure == nil {
		panic("configure cannot be nil")
	}
	t.AddPolicyByBuilder(t.DefaultPolicyName().Get(), configure)
}

func (t *Options) AddPolicy(name string, configure func(policy *Policy)) {
	name = requirePolicyName(name)
	if configure == nil {
		panic("configure cannot be nil")
	}
	p := core.New[*Policy]()
	configure(p)
	t.storePolicy(name, p)
}

func (t *Options) AddPolicyByBuilder(name string, configure func(builder *PolicyBuilder)) {
	name = requirePolicyName(name)
	if configure == nil {
		panic("configure cannot be nil")
	}
	b := core.New[*PolicyBuilder]()
	configure(b)
	p := b.Build()
	t.storePolicy(name, p)
}

func (t *Options) GetPolicy(name string) *Policy {
	name = requirePolicyName(name)
	if task := t.policyTask(name); task != nil {
		return task.Policy
	}
	return nil
}

func (t *Options) SuppressLogWarning() {
	t._mu.Lock()
	defer t._mu.Unlock()
	t._sw = true
}

func (t *Options) LogWarningSuppressed() bool {
	t._mu.RLock()
	defer t._mu.RUnlock()
	return t._sw
}

func (t *Options) policyTask(name string) *PolicyTask {
	t._mu.RLock()
	defer t._mu.RUnlock()
	return t._mp[name]
}

func (t *Options) storePolicy(name string, policy *Policy) {
	validatePolicy(policy)
	task := &PolicyTask{Policy: policy, PolicyTask: threading.FromResult(policy)}
	t._mu.Lock()
	defer t._mu.Unlock()
	if t._mp == nil {
		t._mp = make(map[string]*PolicyTask)
	}
	if _, ok := t._mp[name]; ok {
		panic("cors policy already exists: " + name)
	}
	t._mp[name] = task
}

func requirePolicyName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		panic("policy name cannot be empty or space")
	}
	return name
}

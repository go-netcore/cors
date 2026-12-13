// Copyright (c) 2025 18lii. All rights reserved. Use of this
// source code is governed by Apache-style license that can
// be found in the LICENSE file.

package cors

// ICorsMetadata controls CORS policy selection for a routing endpoint.
// When Skip is true, the endpoint disables CORS regardless of PolicyName.
// Otherwise, a non-empty PolicyName selects a named policy and an empty name
// selects the default policy.
type ICorsMetadata interface {
	PolicyName() string
	Skip() bool
}

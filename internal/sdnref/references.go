/*
Copyright 2026 The Cozyplane Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package sdnref validates the names that sdn.cozystack.io objects refer to each other by.
package sdnref

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
)

// ObjectName reports whether name can name an object.
func ObjectName(name string) bool {
	return name != "" && len(name) <= validation.DNS1123SubdomainMaxLength && len(validation.IsDNS1123Subdomain(name)) == 0
}

// NamespaceName reports whether name can name a namespace.
func NamespaceName(name string) bool {
	return name != "" && len(name) <= validation.DNS1123LabelMaxLength && len(validation.IsDNS1123Label(name)) == 0
}

// ValidateObjectName returns what keeps name at path from naming an object.
func ValidateObjectName(name string, path *field.Path) field.ErrorList {
	return validateName(name, path, validation.DNS1123SubdomainMaxLength, validation.IsDNS1123Subdomain)
}

// ValidateNamespaceName returns what keeps name at path from naming a namespace.
func ValidateNamespaceName(name string, path *field.Path) field.ErrorList {
	return validateName(name, path, validation.DNS1123LabelMaxLength, validation.IsDNS1123Label)
}

// validateName checks the length first, so an oversized name is neither parsed nor echoed.
func validateName(name string, path *field.Path, maxLen int, check func(string) []string) field.ErrorList {
	if name == "" {
		return field.ErrorList{field.Required(path, "")}
	}
	if len(name) > maxLen {
		return field.ErrorList{field.TooLong(path, "", maxLen)}
	}
	var errs field.ErrorList
	for _, msg := range check(name) {
		errs = append(errs, field.Invalid(path, name, msg))
	}
	return errs
}

// MaxSecurityGroupsPerPort is how many SecurityGroups a Port can be attached to.
const MaxSecurityGroupsPerPort = sdnv1alpha1.MaxSecurityGroupsPerPort

// ValidateSecurityGroups returns what keeps names at path from being a Port's SecurityGroups.
func ValidateSecurityGroups(names []string, path *field.Path) field.ErrorList {
	var errs field.ErrorList
	if len(names) > MaxSecurityGroupsPerPort {
		errs = append(errs, field.TooMany(path, len(names), MaxSecurityGroupsPerPort))
	}
	seen := map[string]bool{}
	for i, name := range names {
		errs = append(errs, ValidateObjectName(name, path.Index(i))...)
		if seen[name] {
			errs = append(errs, field.Duplicate(path.Index(i), name))
		}
		seen[name] = true
	}
	return errs
}

// ParseSecurityGroups reads the comma-separated SecurityGroup names of a pod's annotation.
func ParseSecurityGroups(value string) ([]string, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	parts := strings.Split(value, ",")
	if len(parts) > MaxSecurityGroupsPerPort {
		return nil, fmt.Errorf("names %d SecurityGroups, at most %d", len(parts), MaxSecurityGroupsPerPort)
	}
	names := make([]string, 0, len(parts))
	for _, part := range parts {
		names = append(names, strings.TrimSpace(part))
	}
	if errs := ValidateSecurityGroups(names, nil); len(errs) != 0 {
		return nil, fmt.Errorf("%s", errs[0].ErrorBody())
	}
	return names, nil
}

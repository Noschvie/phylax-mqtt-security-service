// SPDX-License-Identifier: AGPL-3.0-or-later

package rules

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// anyDevice stands for an arbitrary device topic when a filter is checked
// against cmnd/<topic>/…; a literal level or %u in a filter does not match it.
const anyDevice = "pmss-any-device"

// ACLInput is an ACL as sent by the caller; Allow and Priority are pointers
// to tell "missing" from false/0 (A-7: allow is required).
type ACLInput struct {
	ACLType  string `json:"acltype"`
	Topic    string `json:"topic"`
	Allow    *bool  `json:"allow"`
	Priority *int   `json:"priority"`
}

// ACL is a checked ACL with the defaults filled in.
type ACL struct {
	ACLType  string
	Topic    string
	Allow    bool
	Priority int
}

// FieldError is a validation error with a JSON Pointer into the body.
type FieldError struct {
	Pointer string
	Code    string
	Detail  string
}

// Warning for the response (specification 3.6).
type Warning struct {
	Code    string `json:"code"`
	Pointer string `json:"pointer"`
	Detail  string `json:"detail"`
}

// CheckACLs validates a full ACL list. pointer is the JSON Pointer of the
// list, e.g. "/acls". It returns the checked ACLs or field errors.
func CheckACLs(in []ACLInput, pointer string) ([]ACL, []FieldError) {
	var errs []FieldError
	out := make([]ACL, 0, len(in))
	seen := map[[2]string]int{}
	for i, a := range in {
		p := fmt.Sprintf("%s/%d", pointer, i)
		ok := true
		if a.ACLType == "" {
			errs = append(errs, FieldError{p + "/acltype", "required", "Field 'acltype' is required."})
			ok = false
		} else if !slices.Contains(ACLTypes, a.ACLType) {
			errs = append(errs, FieldError{p + "/acltype", "invalid_acltype", fmt.Sprintf("Unknown acltype '%s'.", a.ACLType)})
			ok = false
		}
		if msg := CheckTopicFilter(a.Topic); msg != "" {
			code := "invalid_topic"
			if a.Topic == "" {
				code = "required"
			}
			errs = append(errs, FieldError{p + "/topic", code, "Field 'topic': " + msg + "."})
			ok = false
		}
		if a.Allow == nil {
			errs = append(errs, FieldError{p + "/allow", "required", "Field 'allow' is required."})
			ok = false
		}
		prio := 0
		if a.Priority != nil {
			prio = *a.Priority
			if msg := CheckPriority(prio); msg != "" {
				errs = append(errs, FieldError{p + "/priority", "out_of_range", "Field 'priority' " + msg + "."})
				ok = false
			}
		}
		if !ok {
			continue
		}
		key := [2]string{a.ACLType, a.Topic}
		if j, dup := seen[key]; dup {
			errs = append(errs, FieldError{p, "duplicate_acl", fmt.Sprintf("Same acltype and topic as %s/%d.", pointer, j)})
			continue
		}
		seen[key] = i
		out = append(out, ACL{ACLType: a.ACLType, Topic: a.Topic, Allow: *a.Allow, Priority: prio})
	}
	return out, errs
}

// DenyWarnings returns a warning for every deny rule that does not have a
// higher priority than an overlapping allow rule of the same type: with
// equal priority the order is undefined (design 7.3, FILEDOWNLOAD case).
// Pointers refer to the positions in the request list.
func DenyWarnings(acls []ACL, pointer string) []Warning {
	warnings := []Warning{}
	for i, d := range acls {
		if d.Allow {
			continue
		}
		for _, a := range acls {
			if !a.Allow || a.ACLType != d.ACLType || a.Priority < d.Priority || !FiltersOverlap(a.Topic, d.Topic) {
				continue
			}
			warnings = append(warnings, Warning{
				Code:    "deny_priority_not_higher",
				Pointer: fmt.Sprintf("%s/%d", pointer, i),
				Detail: fmt.Sprintf("Deny rule for '%s' has priority %d, allow rule '%s' has %d; evaluation order is undefined.",
					d.Topic, d.Priority, a.Topic, a.Priority),
			})
			break
		}
	}
	return warnings
}

// ExposureWarnings returns a warning for every allow rule of type
// publishClientReceive that delivers Tasmota's MQTT file transfer commands
// (cmnd/<topic>/FILEUPLOAD and FILEDOWNLOAD) of any device to the role: these
// carry the device's MQTT password in clear text. Filters with a literal
// topic level or %u only reach one device and are fine. Pointers refer to
// the positions in the request list.
func ExposureWarnings(acls []ACL, pointer string) []Warning {
	warnings := []Warning{}
	for i, a := range acls {
		if !a.Allow || a.ACLType != "publishClientReceive" {
			continue
		}
		for _, name := range []string{"FILEUPLOAD", "FILEDOWNLOAD"} {
			if !filterMatches(a.Topic, "cmnd/"+anyDevice+"/"+name) {
				continue
			}
			warnings = append(warnings, Warning{
				Code:    "cmnd_receive_exposed",
				Pointer: fmt.Sprintf("%s/%d", pointer, i),
				Detail: fmt.Sprintf("Allow rule for '%s' delivers 'cmnd/<topic>/%s', which carries the device MQTT password in clear text.",
					a.Topic, name),
			})
			break
		}
	}
	return warnings
}

// ACLWarnings returns all warnings for an ACL list, ordered by position.
func ACLWarnings(acls []ACL, pointer string) []Warning {
	all := append(DenyWarnings(acls, pointer), ExposureWarnings(acls, pointer)...)
	slices.SortStableFunc(all, func(a, b Warning) int { return cmp.Compare(posOf(a.Pointer), posOf(b.Pointer)) })
	return all
}

func posOf(pointer string) int {
	n, _ := strconv.Atoi(pointer[strings.LastIndexByte(pointer, '/')+1:])
	return n
}

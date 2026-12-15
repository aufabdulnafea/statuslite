package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Assertion is one extra rule a check must pass, like Gatus conditions: `json:status == ok`, `header:Content-Type contains json`,
// `response_time < 500ms`. Subjects: status, body, json:<path>, header:<name>, response_time, cert_days.
type Assertion struct {
	Subject string `yaml:"subject"`
	Op      string `yaml:"op"`
	Value   string `yaml:"value"`
}

var assertOps = []string{"==", "!=", "<=", ">=", "<", ">", "contains", "!contains", "matches", "!matches", "exists", "!exists"}

func (a Assertion) String() string { return strings.TrimSpace(a.Subject + " " + a.Op + " " + a.Value) }

// soft assertions only judge speed or expiry: with Degrade on they make a check degraded instead of down.
func (a Assertion) soft() bool { return a.Subject == "response_time" || a.Subject == "cert_days" }

// parseAssertions reads one assertion per line: "<subject> <op> <value>". Blank lines and lines starting with # are skipped.
func parseAssertions(text string) ([]Assertion, error) {
	var out []Assertion
	for l := range strings.Lines(text) {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		subj, rest, _ := strings.Cut(l, " ")
		rest = strings.TrimSpace(rest)
		op, val, _ := strings.Cut(rest, " ")
		a := Assertion{Subject: subj, Op: op, Value: strings.TrimSpace(val)}
		if err := a.validate(); err != nil {
			return nil, fmt.Errorf("rule %q: %w", l, err)
		}
		out = append(out, a)
	}
	return out, nil
}

func (a Assertion) validate() error {
	subj, arg, hasArg := strings.Cut(a.Subject, ":")
	switch {
	case !slices.Contains([]string{"status", "body", "json", "header", "response_time", "cert_days"}, subj):
		return fmt.Errorf("unknown subject %q: use status, body, json:<path>, header:<name>, response_time or cert_days", a.Subject)
	case (subj == "json" || subj == "header") && (!hasArg || arg == ""):
		return fmt.Errorf("%s needs a name, like %s:status", subj, subj)
	case !slices.Contains(assertOps, a.Op):
		return fmt.Errorf("unknown operator %q: use one of %s", a.Op, strings.Join(assertOps, " "))
	case a.Op != "exists" && a.Op != "!exists" && a.Value == "":
		return errors.New("a value is required")
	case len(a.Value) > 1000:
		return errors.New("value is too long")
	}
	if strings.HasSuffix(a.Op, "matches") {
		if _, err := regexp.Compile(a.Value); err != nil {
			return fmt.Errorf("bad regular expression: %v", err)
		}
	}
	if subj == "json" {
		if _, err := splitPath(arg); err != nil {
			return err
		}
	}
	return nil
}

// facts is what a check found, for assertions.
type facts struct {
	status   int
	body     []byte
	header   http.Header
	duration time.Duration
	cert     time.Time
	json     any // parsed body, lazily
	jsonErr  error
	parsed   bool
}

// eval checks every assertion and returns the first hard failure and the first soft one.
func evalAll(as []Assertion, f *facts) (hard, soft string) {
	for _, a := range as {
		if err := a.eval(f); err != nil {
			if a.soft() && soft == "" {
				soft = err.Error()
			} else if !a.soft() && hard == "" {
				hard = err.Error()
			}
		}
	}
	return hard, soft
}

func (a Assertion) eval(f *facts) error {
	subj, arg, _ := strings.Cut(a.Subject, ":")
	var got string
	found := true
	switch subj {
	case "status":
		got = strconv.Itoa(f.status)
	case "body":
		got = string(f.body)
	case "header":
		vs, ok := f.header[http.CanonicalHeaderKey(arg)]
		got, found = strings.Join(vs, ", "), ok
	case "response_time":
		got = strconv.FormatInt(f.duration.Milliseconds(), 10)
	case "cert_days":
		if f.cert.IsZero() {
			found = false
		} else {
			got = strconv.Itoa(int(time.Until(f.cert).Hours() / 24))
		}
	case "json":
		if !f.parsed {
			f.parsed = true
			dec := json.NewDecoder(bytes.NewReader(f.body))
			dec.UseNumber()
			f.jsonErr = dec.Decode(&f.json)
		}
		if f.jsonErr != nil {
			return fmt.Errorf("%s: body is not JSON", a.Subject)
		}
		v, ok := jsonPath(f.json, arg)
		got, found = jsonString(v), ok
	}
	want := a.Value
	if subj == "response_time" { // "500ms" and "2s" read as milliseconds
		if d, err := time.ParseDuration(want); err == nil {
			want = strconv.FormatInt(d.Milliseconds(), 10)
		}
	}
	ok := false
	switch a.Op {
	case "exists":
		ok = found
	case "!exists":
		ok = !found
	case "==":
		ok = found && (got == want || numCmp(got, want) == 0)
	case "!=":
		ok = !found || got != want && numCmp(got, want) != 0
	case "<", "<=", ">", ">=":
		c := numCmp(got, want)
		ok = found && c != 2 && map[string]bool{"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0}[a.Op]
	case "contains":
		ok = found && strings.Contains(got, want)
	case "!contains":
		ok = !strings.Contains(got, want)
	case "matches", "!matches":
		re, _ := regexp.Compile(want) // validated on save
		ok = found && re.MatchString(got) == (a.Op == "matches")
	}
	if ok {
		return nil
	}
	if !found {
		return fmt.Errorf("%s is missing, want %s %s", a.Subject, a.Op, a.Value)
	}
	if len(got) > 80 {
		got = got[:77] + "…"
	}
	return fmt.Errorf("%s is %q, want %s %s", a.Subject, got, a.Op, a.Value)
}

// numCmp compares two numbers: -1, 0 or 1; 2 when either isn't a number.
func numCmp(a, b string) int {
	x, err1 := strconv.ParseFloat(strings.TrimSpace(a), 64)
	y, err2 := strconv.ParseFloat(strings.TrimSpace(b), 64)
	switch {
	case err1 != nil || err2 != nil:
		return 2
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

// splitPath reads a JSON path like "data.items[0].name" (a leading "$." is allowed). A last segment "#" or "length()"
// gives the length of an array, object or string.
func splitPath(p string) ([]string, error) {
	p = strings.TrimPrefix(strings.TrimPrefix(p, "$"), ".")
	var out []string
	for _, seg := range strings.Split(p, ".") {
		name, idx, _ := strings.Cut(seg, "[")
		if name != "" {
			out = append(out, name)
		}
		for idx != "" {
			n, rest, ok := strings.Cut(idx, "]")
			if _, err := strconv.Atoi(n); !ok || err != nil {
				return nil, fmt.Errorf("bad JSON path %q", p)
			}
			out = append(out, "["+n)
			idx = strings.TrimPrefix(rest, "[")
		}
	}
	return out, nil
}

func jsonPath(v any, p string) (any, bool) {
	segs, err := splitPath(p)
	if err != nil {
		return nil, false
	}
	for i, s := range segs {
		if (s == "#" || s == "length()") && i == len(segs)-1 {
			switch x := v.(type) {
			case []any:
				return json.Number(strconv.Itoa(len(x))), true
			case map[string]any:
				return json.Number(strconv.Itoa(len(x))), true
			case string:
				return json.Number(strconv.Itoa(len([]rune(x)))), true
			}
			return nil, false
		}
		if n, ok := strings.CutPrefix(s, "["); ok {
			arr, isArr := v.([]any)
			k, _ := strconv.Atoi(n)
			if !isArr || k < 0 || k >= len(arr) {
				return nil, false
			}
			v = arr[k]
			continue
		}
		obj, isObj := v.(map[string]any)
		if !isObj {
			return nil, false
		}
		if v, isObj = obj[s]; !isObj {
			return nil, false
		}
	}
	return v, true
}

func jsonString(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

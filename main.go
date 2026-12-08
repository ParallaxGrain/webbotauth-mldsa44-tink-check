// Command webbotauth-mldsa44-tink-check verifies the ML-DSA-44 and dual-signature test vectors proposed in
// webbotauth/draft-ietf-webbotauth-httpsig-protocol PR #166 with Go and Tink (github.com/tink-crypto/tink-go/v2).
//
// The vectors are read straight from the draft text at the PR's head commit, unfolded from RFC 8792 line
// wrapping. Signature bases are rebuilt from the header fields (RFC 9421 Section 2.5) and compared with the bases
// printed in the draft where it prints one. Signatures are verified with Tink primitives only; the key type
// decides the algorithm (RFC 9421 Section 3.2, step 6) and an alg parameter, when present, must agree with it.
//
// Usage: go run . [path/to/draft.md]   (without a path the pinned file is downloaded and its SHA-256 checked)
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/signature"
	"github.com/tink-crypto/tink-go/v2/signature/ed25519"
	"github.com/tink-crypto/tink-go/v2/signature/mldsa"
	"github.com/tink-crypto/tink-go/v2/tink"
)

const (
	prCommit   = "d1244e764e8f69facb08a3e9bf23bf79089e0d9e"
	draftURL   = "https://raw.githubusercontent.com/thibmeu/draft-ietf-webbotauth-httpsig-protocol/" + prCommit + "/draft-ietf-webbotauth-httpsig-protocol.md"
	draftSHA   = "85deda3593c968c1174a8bf3bf6ef5abaa0a30f7ca335994438cf6e7b9d47c83"
	cachedFile = "testdata/draft-ietf-webbotauth-httpsig-protocol-d1244e7.md"
	// RFC 9421 Appendix B.2 test-request (Host: example.com) and the directory fetch in the draft's examples.
	requestAuthority   = "example.com"
	directoryAuthority = "signature-agent.test"
)

// ---------------------------------------------------------------------------------------------------------------
// Reading the draft

func loadDraft() (string, error) {
	if len(os.Args) > 1 {
		b, err := os.ReadFile(os.Args[1])
		return string(b), err
	}
	if b, err := os.ReadFile(cachedFile); err == nil {
		return checkSHA(b)
	}
	resp, err := http.Get(draftURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("GET %s: %s", draftURL, resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if _, err := checkSHA(b); err != nil {
		return "", err
	}
	_ = os.MkdirAll(filepath.Dir(cachedFile), 0o755)
	_ = os.WriteFile(cachedFile, b, 0o644)
	return string(b), nil
}

func checkSHA(b []byte) (string, error) {
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != draftSHA {
		return "", fmt.Errorf("draft SHA-256 is %x, expected %s", sum, draftSHA)
	}
	return string(b), nil
}

// section returns the text from the heading line to the next heading of the same or a higher level.
func section(doc, heading string) (string, error) {
	lines := strings.Split(doc, "\n")
	level := strings.Index(heading, " ")
	for i, l := range lines {
		if strings.TrimSpace(l) != heading {
			continue
		}
		var out []string
		for _, m := range lines[i+1:] {
			if h := strings.Index(m, " "); h > 0 && h <= level && strings.Trim(m[:h], "#") == "" {
				break
			}
			out = append(out, m)
		}
		return strings.Join(out, "\n"), nil
	}
	return "", fmt.Errorf("heading %q not found", heading)
}

// blocks returns the ~~~ code blocks of a section, unfolded from RFC 8792 single-backslash wrapping.
func blocks(sec string) []string {
	var out []string
	parts := strings.Split(sec, "\n~~~")
	for i := 1; i < len(parts); i += 2 {
		out = append(out, unfold(strings.TrimPrefix(parts[i], "\n")))
	}
	return out
}

func unfold(b string) string {
	lines := strings.Split(strings.TrimRight(b, "\n"), "\n")
	if len(lines) > 0 && strings.HasPrefix(lines[0], "NOTE: '\\' line wrapping per RFC 8792") {
		lines = lines[1:]
		if len(lines) > 0 && lines[0] == "" {
			lines = lines[1:]
		}
	}
	var out []string
	cur := ""
	joining := false
	for _, l := range lines {
		if joining {
			l = strings.TrimLeft(l, " \t")
		}
		if strings.HasSuffix(l, "\\") {
			cur += strings.TrimSuffix(l, "\\")
			joining = true
			continue
		}
		out = append(out, cur+l)
		cur, joining = "", false
	}
	return strings.Join(out, "\n")
}

func headerFields(block string) map[string]string {
	h := map[string]string{}
	for _, l := range strings.Split(block, "\n") {
		if i := strings.Index(l, ": "); i > 0 && !strings.HasPrefix(l, "\"") {
			h[strings.ToLower(l[:i])] = strings.TrimSpace(l[i+2:])
		}
	}
	return h
}

// ---------------------------------------------------------------------------------------------------------------
// A small RFC 9651 structured-field reader, enough for Signature-Agent, Signature-Input and Signature.

type param struct {
	name  string
	value any // string (sf-string), token, int64, bool, []byte
}

type item struct {
	value  any
	params []param
}

type member struct {
	name   string
	inner  []item // set when the member is an inner list
	isList bool
	item   item
	params []param
}

type token string

type sfReader struct {
	s string
	i int
}

func (r *sfReader) skipSP() {
	for r.i < len(r.s) && r.s[r.i] == ' ' {
		r.i++
	}
}
func (r *sfReader) skipOWS() {
	for r.i < len(r.s) && (r.s[r.i] == ' ' || r.s[r.i] == '\t') {
		r.i++
	}
}
func (r *sfReader) eof() bool  { return r.i >= len(r.s) }
func (r *sfReader) peek() byte { return r.s[r.i] }

func (r *sfReader) key() (string, error) {
	start := r.i
	for !r.eof() {
		c := r.peek()
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '*' {
			r.i++
			continue
		}
		break
	}
	if start == r.i {
		return "", fmt.Errorf("key expected at %d", r.i)
	}
	return r.s[start:r.i], nil
}

func (r *sfReader) bare() (any, error) {
	if r.eof() {
		return nil, errors.New("item expected")
	}
	switch c := r.peek(); {
	case c == '"':
		r.i++
		var b strings.Builder
		for !r.eof() {
			c := r.peek()
			r.i++
			switch c {
			case '\\':
				if r.eof() {
					return nil, errors.New("bad escape")
				}
				b.WriteByte(r.peek())
				r.i++
			case '"':
				return b.String(), nil
			default:
				b.WriteByte(c)
			}
		}
		return nil, errors.New("unterminated string")
	case c == ':':
		end := strings.IndexByte(r.s[r.i+1:], ':')
		if end < 0 {
			return nil, errors.New("unterminated byte sequence")
		}
		raw := r.s[r.i+1 : r.i+1+end]
		r.i += end + 2
		return base64.StdEncoding.DecodeString(raw)
	case c == '?':
		r.i += 2
		return r.s[r.i-1] == '1', nil
	case c == '-' || (c >= '0' && c <= '9'):
		start := r.i
		r.i++
		for !r.eof() && r.peek() >= '0' && r.peek() <= '9' {
			r.i++
		}
		var n int64
		_, err := fmt.Sscan(r.s[start:r.i], &n)
		return n, err
	default:
		start := r.i
		for !r.eof() && !strings.ContainsRune(" ;,()=", rune(r.peek())) {
			r.i++
		}
		return token(r.s[start:r.i]), nil
	}
}

func (r *sfReader) parameters() ([]param, error) {
	var ps []param
	for !r.eof() && r.peek() == ';' {
		r.i++
		r.skipSP()
		k, err := r.key()
		if err != nil {
			return nil, err
		}
		var v any = true
		if !r.eof() && r.peek() == '=' {
			r.i++
			if v, err = r.bare(); err != nil {
				return nil, err
			}
		}
		ps = append(ps, param{k, v})
	}
	return ps, nil
}

func parseDictionary(s string) ([]member, error) {
	r := &sfReader{s: s}
	var ms []member
	for {
		r.skipSP()
		k, err := r.key()
		if err != nil {
			return nil, err
		}
		m := member{name: k}
		if r.eof() || r.peek() != '=' {
			m.item = item{value: true}
		} else {
			r.i++
			if !r.eof() && r.peek() == '(' {
				r.i++
				m.isList = true
				for {
					r.skipSP()
					if r.eof() {
						return nil, errors.New("unterminated inner list")
					}
					if r.peek() == ')' {
						r.i++
						break
					}
					v, err := r.bare()
					if err != nil {
						return nil, err
					}
					ps, err := r.parameters()
					if err != nil {
						return nil, err
					}
					m.inner = append(m.inner, item{v, ps})
				}
			} else {
				v, err := r.bare()
				if err != nil {
					return nil, err
				}
				m.item.value = v
			}
		}
		if m.params, err = r.parameters(); err != nil {
			return nil, err
		}
		if m.isList {
			m.item.params = m.params
		} else {
			m.item.params = m.params
		}
		ms = append(ms, m)
		r.skipOWS()
		if r.eof() {
			return ms, nil
		}
		if r.peek() != ',' {
			return nil, fmt.Errorf("comma expected at %d in %q", r.i, s)
		}
		r.i++
		r.skipOWS()
	}
}

func serializeBare(v any) string {
	switch x := v.(type) {
	case string:
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(x) + `"`
	case token:
		return string(x)
	case int64:
		return fmt.Sprint(x)
	case bool:
		if x {
			return "?1"
		}
		return "?0"
	case []byte:
		return ":" + base64.StdEncoding.EncodeToString(x) + ":"
	}
	panic(fmt.Sprintf("unknown item %T", v))
}

func serializeParams(ps []param) string {
	var b strings.Builder
	for _, p := range ps {
		b.WriteString(";" + p.name)
		if v, ok := p.value.(bool); ok && v {
			continue
		}
		b.WriteString("=" + serializeBare(p.value))
	}
	return b.String()
}

func serializeInnerList(m member) string {
	var parts []string
	for _, it := range m.inner {
		parts = append(parts, serializeBare(it.value)+serializeParams(it.params))
	}
	return "(" + strings.Join(parts, " ") + ")" + serializeParams(m.params)
}

func serializeDictionary(ms []member) string {
	var parts []string
	for _, m := range ms {
		if m.isList {
			parts = append(parts, m.name+"="+serializeInnerList(m))
		} else {
			parts = append(parts, m.name+"="+serializeBare(m.item.value)+serializeParams(m.params))
		}
	}
	return strings.Join(parts, ", ")
}

func paramOf(ps []param, name string) (any, bool) {
	for _, p := range ps {
		if p.name == name {
			return p.value, true
		}
	}
	return nil, false
}

func memberOf(ms []member, name string) (member, bool) {
	for _, m := range ms {
		if m.name == name {
			return m, true
		}
	}
	return member{}, false
}

// ---------------------------------------------------------------------------------------------------------------
// RFC 9421 signature base

type message struct {
	authority    string            // @authority of the request (for a response: of the request that fetched it)
	isResponse   bool              // components flagged ;req read the request; others read this message
	fields       map[string]string // lower-cased header fields of this message
	requestField map[string]string
}

func componentValue(msg message, it item) (string, error) {
	name, ok := it.value.(string)
	if !ok {
		return "", errors.New("component identifier is not a string")
	}
	_, req := paramOf(it.params, "req")
	if req && !msg.isResponse {
		return "", errors.New(";req on a request")
	}
	switch name {
	case "@authority":
		if msg.isResponse && !req {
			return "", errors.New("@authority on a response needs ;req")
		}
		return msg.authority, nil
	}
	if strings.HasPrefix(name, "@") {
		return "", fmt.Errorf("derived component %s not supported here", name)
	}
	fields := msg.fields
	if req {
		fields = msg.requestField
	}
	raw, ok := fields[name]
	if !ok {
		return "", fmt.Errorf("field %s absent", name)
	}
	if k, ok := paramOf(it.params, "key"); ok {
		ms, err := parseDictionary(raw)
		if err != nil {
			return "", fmt.Errorf("%s is not a dictionary: %w", name, err)
		}
		m, ok := memberOf(ms, k.(string))
		if !ok {
			return "", fmt.Errorf("%s has no member %q", name, k)
		}
		if m.isList {
			return serializeInnerList(m), nil
		}
		return serializeBare(m.item.value) + serializeParams(m.params), nil
	}
	return strings.TrimSpace(raw), nil
}

func signatureBase(msg message, input member) (string, error) {
	var lines []string
	for _, it := range input.inner {
		v, err := componentValue(msg, it)
		if err != nil {
			return "", err
		}
		lines = append(lines, serializeBare(it.value)+serializeParams(it.params)+": "+v)
	}
	lines = append(lines, `"@signature-params": `+serializeInnerList(input))
	return strings.Join(lines, "\n"), nil
}

// ---------------------------------------------------------------------------------------------------------------
// Keys and Tink

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Pub string `json:"pub"`
}

type verifierKey struct {
	kid       string
	algorithm string // the alg value this key type implies
	verifier  tink.Verifier
}

func b64url(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func thumbprint(k jwk) (string, error) {
	var canon string
	switch {
	case k.Kty == "OKP" && k.Crv == "Ed25519": // RFC 7638 Section 3.2: crv, kty, x
		canon = fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":"%s"}`, k.X)
	case k.Kty == "AKP" && k.Alg == "ML-DSA-44": // RFC 9964 Section 6: alg, kty, pub
		canon = fmt.Sprintf(`{"alg":"ML-DSA-44","kty":"AKP","pub":"%s"}`, k.Pub)
	default:
		return "", fmt.Errorf("unsupported JWK kty=%s crv=%s alg=%s", k.Kty, k.Crv, k.Alg)
	}
	sum := sha256.Sum256([]byte(canon))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func newVerifier(k jwk) (verifierKey, error) {
	km := keyset.NewManager()
	var id uint32
	var alg string
	switch {
	case k.Kty == "OKP" && k.Crv == "Ed25519":
		raw, err := b64url(k.X)
		if err != nil {
			return verifierKey{}, err
		}
		params, err := ed25519.NewParameters(ed25519.VariantNoPrefix)
		if err != nil {
			return verifierKey{}, err
		}
		pk, err := ed25519.NewPublicKey(raw, 0, params)
		if err != nil {
			return verifierKey{}, err
		}
		if id, err = km.AddKey(pk); err != nil {
			return verifierKey{}, err
		}
		alg = "ed25519"
	case k.Kty == "AKP" && k.Alg == "ML-DSA-44":
		raw, err := b64url(k.Pub)
		if err != nil {
			return verifierKey{}, err
		}
		params, err := mldsa.NewParameters(mldsa.MLDSA44, mldsa.VariantNoPrefix)
		if err != nil {
			return verifierKey{}, err
		}
		pk, err := mldsa.NewPublicKey(raw, 0, params)
		if err != nil {
			return verifierKey{}, err
		}
		if id, err = km.AddKey(pk); err != nil {
			return verifierKey{}, err
		}
		alg = "ml-dsa-44"
	default:
		return verifierKey{}, fmt.Errorf("unsupported JWK %s/%s/%s", k.Kty, k.Crv, k.Alg)
	}
	if err := km.SetPrimary(id); err != nil {
		return verifierKey{}, err
	}
	h, err := km.Handle()
	if err != nil {
		return verifierKey{}, err
	}
	v, err := signature.NewVerifier(h)
	if err != nil {
		return verifierKey{}, err
	}
	return verifierKey{kid: k.Kid, algorithm: alg, verifier: v}, nil
}

// ---------------------------------------------------------------------------------------------------------------
// Checks

type result struct {
	name string
	err  error
}

var results []result

func check(name string, err error) {
	results = append(results, result{name, err})
	status := "PASS"
	if err != nil {
		status = "FAIL"
	}
	fmt.Printf("%s  %s", status, name)
	if err != nil {
		fmt.Printf(": %v", err)
	}
	fmt.Println()
}

// verifyLabel rebuilds the base for one label and verifies it with the key its keyid names.
// It returns errNoKey when the verifier does not hold that key.
var errNoKey = errors.New("key not held by this verifier")

func verifyLabel(msg message, label string, keys map[string]verifierKey, printedBases []string, mutate func([]byte) []byte) (string, error) {
	inputs, err := parseDictionary(msg.fields["signature-input"])
	if err != nil {
		return "", err
	}
	sigs, err := parseDictionary(msg.fields["signature"])
	if err != nil {
		return "", err
	}
	in, ok := memberOf(inputs, label)
	if !ok || !in.isList {
		return "", fmt.Errorf("no Signature-Input member %s", label)
	}
	sm, ok := memberOf(sigs, label)
	if !ok {
		return "", fmt.Errorf("no Signature member %s", label)
	}
	sig, ok := sm.item.value.([]byte)
	if !ok {
		return "", fmt.Errorf("Signature member %s is not a byte sequence", label)
	}
	kidV, _ := paramOf(in.params, "keyid")
	kid, _ := kidV.(string)
	key, ok := keys[kid]
	if !ok {
		return "", errNoKey
	}
	if a, ok := paramOf(in.params, "alg"); ok && a.(string) != key.algorithm { // RFC 9421 3.2 step 6.5
		return "", fmt.Errorf("alg %q does not match the %s key", a, key.algorithm)
	}
	base, err := signatureBase(msg, in)
	if err != nil {
		return "", err
	}
	if printedBases != nil {
		found := false
		for _, p := range printedBases {
			if p == base {
				found = true
			}
		}
		if !found {
			return "", fmt.Errorf("rebuilt base for %s matches no base printed in the draft:\n%s", label, base)
		}
	}
	if mutate != nil {
		sig = mutate(bytes.Clone(sig))
	}
	if err := key.verifier.Verify(sig, []byte(base)); err != nil {
		return "", fmt.Errorf("%s (%s): %w", label, key.algorithm, err)
	}
	return key.algorithm, nil
}

func flipByte(b []byte) []byte { b[len(b)/2] ^= 0x01; return b }

// swapMembers reverses the member order of the three dictionaries on a dual-signed request.
func swapMembers(h map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range h {
		out[k] = v
	}
	for _, f := range []string{"signature-agent", "signature-input", "signature"} {
		ms, err := parseDictionary(h[f])
		if err != nil {
			return nil, err
		}
		for i, j := 0, len(ms)-1; i < j; i, j = i+1, j-1 {
			ms[i], ms[j] = ms[j], ms[i]
		}
		out[f] = serializeDictionary(ms)
	}
	return out, nil
}

func classify(bs []string) (bases []string, headers []map[string]string, bodies []string) {
	for _, b := range bs {
		switch {
		case strings.HasPrefix(b, `"@`):
			bases = append(bases, b)
		case strings.HasPrefix(b, `{"keys"`):
			bodies = append(bodies, b)
		case strings.Contains(b, "Signature-Input: "):
			headers = append(headers, headerFields(b))
		}
	}
	return
}

func digestOK(body, field string) error {
	sum := sha256.Sum256([]byte(body))
	want := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	if field != want {
		return fmt.Errorf("Content-Digest %s, body hashes to %s", field, want)
	}
	return nil
}

func run() error {
	doc, err := loadDraft()
	if err != nil {
		return err
	}
	fmt.Printf("draft: PR #166 head %s (SHA-256 %s…)\n\n", prCommit[:7], draftSHA[:16])

	mlSec, err := section(doc, "## ML-DSA-44")
	if err != nil {
		return err
	}
	dualSec, err := section(doc, "## Multiple Signatures: Ed25519 and ML-DSA-44")
	if err != nil {
		return err
	}
	get := func(parent, heading string) ([]string, []map[string]string, []string, error) {
		s, err := section(parent, heading)
		if err != nil {
			return nil, nil, nil, err
		}
		b, h, bo := classify(blocks(s))
		return b, h, bo, nil
	}
	singleBases, singleHdr, _, err := get(mlSec, "### Signature-Agent Included Present on the Request")
	if err != nil {
		return err
	}
	dirBases, dirHdr, dirBody, err := get(mlSec, "### Signed Directory Response {#example-mldsa44-directory}")
	if err != nil {
		return err
	}
	dualBases, dualHdr, _, err := get(dualSec, "### Dual-Signed Request")
	if err != nil {
		return err
	}
	_, dualDirHdr, dualDirBody, err := get(dualSec, "### Dual-Key Signed Directory Response")
	if err != nil {
		return err
	}
	if len(singleHdr) != 1 || len(dirHdr) != 1 || len(dirBody) != 1 || len(dualHdr) != 1 || len(dualDirHdr) != 1 || len(dualDirBody) != 1 {
		return fmt.Errorf("unexpected vector layout: %d %d %d %d %d %d", len(singleHdr), len(dirHdr), len(dirBody), len(dualHdr), len(dualDirHdr), len(dualDirBody))
	}

	// Keys come from the two published directory bodies.
	keys := map[string]verifierKey{}
	for i, body := range []string{dirBody[0], dualDirBody[0]} {
		where := []string{"ML-DSA-44 directory", "dual-key directory"}[i]
		var set struct {
			Keys []jwk `json:"keys"`
		}
		if err := json.Unmarshal([]byte(body), &set); err != nil {
			return err
		}
		for _, k := range set.Keys {
			tp, err := thumbprint(k)
			if err == nil && tp != k.Kid {
				err = fmt.Errorf("kid %s, thumbprint %s", k.Kid, tp)
			}
			check(fmt.Sprintf("%s: %s key kid equals its JWK thumbprint", where, map[string]string{"OKP": "Ed25519", "AKP": "ML-DSA-44"}[k.Kty]), err)
			v, err := newVerifier(k)
			if err != nil {
				return err
			}
			keys[k.Kid] = v
		}
	}
	edOnly := map[string]verifierKey{}
	for kid, k := range keys {
		if k.algorithm == "ed25519" {
			edOnly[kid] = k
		}
	}

	req := func(h map[string]string) message { return message{authority: requestAuthority, fields: h} }
	resp := func(h map[string]string) message {
		return message{authority: directoryAuthority, isResponse: true, fields: h, requestField: map[string]string{}}
	}
	expect := func(want string) func(string, error) error {
		return func(got string, err error) error {
			if err == nil && got != want {
				return fmt.Errorf("verified with %s, expected %s", got, want)
			}
			return err
		}
	}

	// 1. Single ML-DSA-44 signature.
	check("single request: sig2 verifies with ML-DSA-44, base matches the draft",
		expect("ml-dsa-44")(verifyLabel(req(singleHdr[0]), "sig2", keys, singleBases, nil)))

	// 2. Dual-signed request as given, and with the members of all three dictionaries swapped.
	swapped, err := swapMembers(dualHdr[0])
	if err != nil {
		return err
	}
	for _, v := range []struct {
		name string
		h    map[string]string
	}{{"as given", dualHdr[0]}, {"members swapped", swapped}} {
		check("dual request ("+v.name+"): sig1 verifies with Ed25519, base matches the draft",
			expect("ed25519")(verifyLabel(req(v.h), "sig1", keys, dualBases, nil)))
		check("dual request ("+v.name+"): sig2 verifies with ML-DSA-44, base matches the draft",
			expect("ml-dsa-44")(verifyLabel(req(v.h), "sig2", keys, dualBases, nil)))
		// A verifier that holds only the Ed25519 key verifies sig1 and simply has no key for sig2.
		_, errML := verifyLabel(req(v.h), "sig2", edOnly, nil, nil)
		var e error
		if !errors.Is(errML, errNoKey) {
			e = fmt.Errorf("sig2 with an Ed25519-only key set: %v", errML)
		} else if _, e1 := verifyLabel(req(v.h), "sig1", edOnly, nil, nil); e1 != nil {
			e = e1
		}
		check("dual request ("+v.name+"): Ed25519-only verifier verifies sig1, has no key for sig2", e)
	}
	fmt.Printf("  swapped Signature-Input: %.70s…\n", swapped["signature-input"])

	// 3. Signed directory responses.
	check("ML-DSA-44 directory: Content-Digest matches the body", digestOK(dirBody[0], dirHdr[0]["content-digest"]))
	check("ML-DSA-44 directory: binding0 verifies with ML-DSA-44, base matches the draft",
		expect("ml-dsa-44")(verifyLabel(resp(dirHdr[0]), "binding0", keys, dirBases, nil)))
	check("dual-key directory: Content-Digest matches the body", digestOK(dualDirBody[0], dualDirHdr[0]["content-digest"]))
	check("dual-key directory: binding0 verifies with Ed25519",
		expect("ed25519")(verifyLabel(resp(dualDirHdr[0]), "binding0", keys, nil, nil)))
	check("dual-key directory: binding1 verifies with ML-DSA-44",
		expect("ml-dsa-44")(verifyLabel(resp(dualDirHdr[0]), "binding1", keys, nil, nil)))

	// 4. Controls: the same checks must fail on a corrupted signature or a changed base.
	shouldFail := func(name string, err error) {
		if err == nil {
			check("control: "+name+" is rejected", errors.New("it verified"))
			return
		}
		check("control: "+name+" is rejected", nil)
	}
	_, e := verifyLabel(req(singleHdr[0]), "sig2", keys, nil, flipByte)
	shouldFail("single request, sig2 with one bit flipped", e)
	_, e = verifyLabel(req(dualHdr[0]), "sig1", keys, nil, flipByte)
	shouldFail("dual request, sig1 with one bit flipped", e)
	_, e = verifyLabel(req(dualHdr[0]), "sig2", keys, nil, flipByte)
	shouldFail("dual request, sig2 with one bit flipped", e)
	_, e = verifyLabel(resp(dirHdr[0]), "binding0", keys, nil, flipByte)
	shouldFail("ML-DSA-44 directory, binding0 with one bit flipped", e)
	_, e = verifyLabel(resp(dualDirHdr[0]), "binding1", keys, nil, flipByte)
	shouldFail("dual-key directory, binding1 with one bit flipped", e)
	_, e = verifyLabel(message{authority: "example.org", fields: singleHdr[0]}, "sig2", keys, nil, nil)
	shouldFail("single request verified for another @authority", e)
	wrongKey := map[string]string{}
	for k, v := range dualHdr[0] {
		wrongKey[k] = v
	}
	wrongKey["signature-agent"] = regexp.MustCompile(`sig2="[^"]*"`).ReplaceAllString(wrongKey["signature-agent"], `sig2="https://other.test/.well-known/http-message-signatures-directory"`)
	_, e = verifyLabel(req(wrongKey), "sig2", keys, nil, nil)
	shouldFail("dual request with the sig2 Signature-Agent member changed", e)
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	failed := 0
	for _, r := range results {
		if r.err != nil {
			failed++
		}
	}
	fmt.Printf("\n%d checks, %d failed\n", len(results), failed)
	if failed > 0 {
		os.Exit(1)
	}
}

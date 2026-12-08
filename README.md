# webbotauth-mldsa44-tink-check

A Go program that checks the ML-DSA-44 and dual-signature test vectors proposed in
[webbotauth/draft-ietf-webbotauth-httpsig-protocol#166](https://github.com/webbotauth/draft-ietf-webbotauth-httpsig-protocol/pull/166)
with [Tink](https://github.com/tink-crypto/tink-go) (`github.com/tink-crypto/tink-go/v2` v2.9.0).

The program reads the vectors from the draft text at the PR head, commit `d1244e7`, and checks the file's SHA-256 first.
It unfolds the RFC 8792 line wrapping, rebuilds each signature base from the header fields (RFC 9421 Section 2.5) and,
where the draft prints a base, requires the rebuilt one to match it byte for byte. Signatures are verified with Tink's
`signature/ed25519` and `signature/mldsa` packages only (ML-DSA-44, no output prefix, empty context). The key type
selects the algorithm (RFC 9421 Section 3.2, step 6), and an `alg` parameter, when present, has to agree with it.

## Run

```
go run .              # downloads the pinned draft file into testdata/ and checks its SHA-256
go run . path/to.md   # checks a local copy instead
```

Requires Go 1.26 or later.

## Checks

1. The `kid` of each directory key equals its JWK thumbprint (RFC 7638 for Ed25519, RFC 9964 Section 6 for ML-DSA-44).
2. The single ML-DSA-44 request: `sig2` verifies.
3. The dual-signed request, as given and with the members of `Signature-Agent`, `Signature-Input` and `Signature`
   swapped: `sig1` verifies with Ed25519 and `sig2` with ML-DSA-44. A verifier that holds only the Ed25519 key
   verifies `sig1` and has no key for `sig2`.
4. The ML-DSA-44 directory response: `Content-Digest` matches the body and `binding0` verifies.
5. The dual-key directory response: `Content-Digest` matches the body, `binding0` verifies with Ed25519 and
   `binding1` with ML-DSA-44.
6. Controls that must be rejected: one flipped bit in each signature, the single request checked against another
   `@authority`, and the dual request with its `sig2` `Signature-Agent` member changed.

The structured-field reader in `main.go` covers what these three fields use. It is not a general RFC 9651 parser.

## Result

8 December 2026, Go 1.27.4, tink-go v2.9.0:

```
draft: PR #166 head d1244e7 (SHA-256 85deda3593c968c1…)

PASS  ML-DSA-44 directory: ML-DSA-44 key kid equals its JWK thumbprint
PASS  dual-key directory: Ed25519 key kid equals its JWK thumbprint
PASS  dual-key directory: ML-DSA-44 key kid equals its JWK thumbprint
PASS  single request: sig2 verifies with ML-DSA-44, base matches the draft
PASS  dual request (as given): sig1 verifies with Ed25519, base matches the draft
PASS  dual request (as given): sig2 verifies with ML-DSA-44, base matches the draft
PASS  dual request (as given): Ed25519-only verifier verifies sig1, has no key for sig2
PASS  dual request (members swapped): sig1 verifies with Ed25519, base matches the draft
PASS  dual request (members swapped): sig2 verifies with ML-DSA-44, base matches the draft
PASS  dual request (members swapped): Ed25519-only verifier verifies sig1, has no key for sig2
  swapped Signature-Input: sig2=("@authority" "signature-agent";key="sig2");created=1735689600;ke…
PASS  ML-DSA-44 directory: Content-Digest matches the body
PASS  ML-DSA-44 directory: binding0 verifies with ML-DSA-44, base matches the draft
PASS  dual-key directory: Content-Digest matches the body
PASS  dual-key directory: binding0 verifies with Ed25519
PASS  dual-key directory: binding1 verifies with ML-DSA-44
PASS  control: single request, sig2 with one bit flipped is rejected
PASS  control: dual request, sig1 with one bit flipped is rejected
PASS  control: dual request, sig2 with one bit flipped is rejected
PASS  control: ML-DSA-44 directory, binding0 with one bit flipped is rejected
PASS  control: dual-key directory, binding1 with one bit flipped is rejected
PASS  control: single request verified for another @authority is rejected
PASS  control: dual request with the sig2 Signature-Agent member changed is rejected

22 checks, 0 failed
```

## Licence

CC0 1.0 Universal. The draft text is downloaded when the program runs and is not redistributed here.

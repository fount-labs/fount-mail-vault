package wire

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

const (
	AttestationSocket = "/tinfoil/attestation.sock"
	// MaxDocumentBytes bounds one attestation document. Live V3 documents
	// measured 86-124 KiB (2026-12-14: vaults, edge, coordinator, Cloud vault);
	// 1 MiB leaves room for larger collateral without letting a caller who has
	// proved nothing make a vault hold tens of megabytes per request.
	MaxDocumentBytes = 1 << 20
	MaxBodyBytes     = 2*MaxDocumentBytes + 64<<10
)

// BeginResponse carries the holder's one-use nonce. HolderKey is the holder's
// transfer key, which a booting coordinator needs for its BootProof; it's
// unauthenticated here, and a wrong one only makes a proof the holder refuses.
// A holder that predates boot proofs leaves it out.
type BeginResponse struct {
	Nonce     string `json:"nonce"`
	HolderKey []byte `json:"holder_key,omitempty"`
}

// FinishRequest is the requester's document for the holder's nonce, plus a nonce
// of its own for the holder's document.
//
// CoordinatorKey, from a Cloud coordinator only, asks the vault to boot a
// generation for that per-boot Ed25519 key. The document is then for
// BootNonce(nonce, key) rather than the nonce, so it vouches for the key, and
// BootProof shows the requester holds the transfer key the document endorses.
// A Cloud vault boots nothing without it.
type FinishRequest struct {
	Nonce          string `json:"nonce"`
	AnswerNonce    string `json:"answer_nonce"`
	Document       []byte `json:"document"`
	CoordinatorKey []byte `json:"coordinator_key,omitempty"`
	BootProof      []byte `json:"boot_proof,omitempty"`
}

// FinishResponse carries the sealed payload. HolderKey is unauthenticated on its
// own: a vault checks it against Document, and the edge relies on the commitment.
// SendSealed is the send keyset in its own box, sealed to the requester's
// send-transfer key, when its document endorses one; Sealed then leaves it out.
type FinishResponse struct {
	Document   []byte `json:"document"`
	HolderKey  []byte `json:"holder_key"`
	Sealed     []byte `json:"sealed"`
	SendSealed []byte `json:"send_sealed,omitempty"`
}

// Payload is what a keyset box holds. S3 credentials ride along when the vault
// has them; they rotate, so the commitment doesn't cover them. The send keyset
// rides along when the vault has it and may serve it to this requester. A reader
// that predates it ignores the field, as encoding/json does with unknown fields.
//
// GenerationKeyset and Register go only to vaults, never to a coordinator.
// GenerationCertificate goes only to a coordinator whose pull booted a
// generation.
type Payload struct {
	Keyset                []byte          `json:"keyset"`
	S3                    *S3Credentials  `json:"s3,omitempty"`
	SendKeyset            []byte          `json:"send_keyset,omitempty"`
	GenerationKeyset      []byte          `json:"generation_keyset,omitempty"`
	Register              json.RawMessage `json:"register,omitempty"`
	GenerationCertificate string          `json:"generation_certificate,omitempty"`
}

type S3Credentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
}

// Attester produces this enclave's attestation document for a nonce.
type Attester interface {
	Attest(ctx context.Context, nonce []byte) ([]byte, error)
}

// HolderCheck verifies the holder's document for the requester's nonce and
// returns its attested key. A vault passes one. The edge passes nil and relies on
// the commitment, because verifying would take tinfoil-go and its dependencies.
type HolderCheck func(doc, nonce []byte) (*ecdh.PublicKey, error)

type PullResult struct {
	Keyset *Keyset
	S3     *S3Credentials
	// SendKeyset is nil when the holder has none, when nothing could
	// authenticate it (no send commitment and no HolderCheck), or when the
	// requester's document endorses a send-transfer key, which gets the send
	// keyset in its own box instead (PullSendKeyset).
	SendKeyset *SendKeyset
	// GenerationKeyset and Register are a vault holder's, kept only by a
	// requester with a HolderCheck or a Generation commitment.
	GenerationKeyset *GenerationKeyset
	Register         json.RawMessage
	// GenerationCertificate is set by PullBoot.
	GenerationCertificate string
	HolderKey             *ecdh.PublicKey
	Elapsed               time.Duration
}

// Commitments are what a requester accepts. Keyset is KEYSET_COMMITMENT. Send is
// SEND_KEYSET_COMMITMENT: when it's set, a send keyset that doesn't match fails
// the pull, and when it's empty, only a requester with a HolderCheck keeps one.
// Generation is GENERATION_AUTHORITY_KEY: when it's set, a generation keyset
// with another public key fails the pull.
type Commitments struct {
	Keyset     string
	Send       string
	Generation string
}

// Pull fetches the keyset from a holder at base, such as https://vault-a.example.
// With an empty commitment it needs a HolderCheck, because nothing else would
// authenticate the keys. It never returns a send keyset; PullKeysets does.
func Pull(ctx context.Context, client *http.Client, base string, me *ecdh.PrivateKey, a Attester, check HolderCheck, commitment string) (*PullResult, error) {
	return pull(ctx, client, base, me, a, check, Commitments{Keyset: commitment}, false, nil)
}

// PullBoot is a Cloud coordinator's pull: Pull, plus a new generation for
// coordinatorKey, its per-boot Ed25519 key, which the holder certifies with
// the generation authority. The certificate must verify under authority and
// name coordinatorKey.
func PullBoot(ctx context.Context, client *http.Client, base string, me *ecdh.PrivateKey, a Attester, check HolderCheck, commitment string, coordinatorKey, authority ed25519.PublicKey) (*PullResult, error) {
	if len(coordinatorKey) != ed25519.PublicKeySize {
		return nil, errors.New("a boot needs the coordinator's Ed25519 key")
	}
	got, err := pull(ctx, client, base, me, a, check, Commitments{Keyset: commitment}, false, coordinatorKey)
	if err != nil {
		return nil, err
	}
	if got.GenerationCertificate == "" {
		return nil, errors.New("the holder booted no generation")
	}
	c, err := VerifyGenerationCertificate(got.GenerationCertificate, authority)
	if err != nil {
		return nil, err
	}
	if !ed25519.PublicKey(c.CoordinatorKey).Equal(coordinatorKey) {
		return nil, errors.New("the generation certificate names another coordinator key")
	}
	return got, nil
}

// PullKeysets is Pull, plus the send keyset. A holder with no send keyset isn't an
// error: SendKeyset is nil, and the caller decides whether to try another holder.
func PullKeysets(ctx context.Context, client *http.Client, base string, me *ecdh.PrivateKey, a Attester, check HolderCheck, want Commitments) (*PullResult, error) {
	return pull(ctx, client, base, me, a, check, want, true, nil)
}

func pull(ctx context.Context, client *http.Client, base string, me *ecdh.PrivateKey, a Attester, check HolderCheck, want Commitments, takeSend bool, coordinatorKey ed25519.PublicKey) (*PullResult, error) {
	commitment := want.Keyset
	if commitment == "" && check == nil {
		return nil, errors.New("pulling with no commitment needs a holder check")
	}
	ex, err := exchange(ctx, client, base, me, a, check, coordinatorKey)
	if err != nil {
		return nil, err
	}
	plaintext, err := Open(PurposeKeyset, me, ex.holder, ex.nonces, ex.finished.Sealed)
	if err != nil {
		return nil, err
	}
	var payload Payload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, fmt.Errorf("decoding payload: %w", err)
	}
	keyset, err := ParseKeyset(payload.Keyset)
	if err != nil {
		return nil, err
	}
	if commitment != "" && !keyset.Matches(commitment) {
		return nil, fmt.Errorf("keyset %s doesn't match the commitment %s", keyset.Commitment(), commitment)
	}
	var send *SendKeyset
	if takeSend && len(payload.SendKeyset) > 0 && (want.Send != "" || check != nil) {
		if send, err = ParseSendKeyset(payload.SendKeyset); err != nil {
			return nil, err
		}
		if want.Send != "" && !send.Matches(want.Send) {
			return nil, fmt.Errorf("send keyset %s doesn't match the send commitment %s", send.Commitment(), want.Send)
		}
	}
	res := &PullResult{Keyset: keyset, S3: payload.S3, SendKeyset: send, HolderKey: ex.holder, Elapsed: time.Since(ex.start),
		GenerationCertificate: payload.GenerationCertificate}
	if takeSend && len(payload.GenerationKeyset) > 0 && (want.Generation != "" || check != nil) {
		gen, err := ParseGenerationKeyset(payload.GenerationKeyset)
		if err != nil {
			return nil, err
		}
		if want.Generation != "" && !gen.Matches(want.Generation) {
			return nil, fmt.Errorf("generation keyset %s doesn't match the generation authority key %s", gen.AuthorityKey(), want.Generation)
		}
		res.GenerationKeyset = gen
		if check != nil {
			res.Register = payload.Register
		}
	}
	return res, nil
}

// SendPullResult is what a send-transfer requester gets: the send keyset only.
type SendPullResult struct {
	// SendKeyset is nil when the holder has none to give this requester.
	SendKeyset *SendKeyset
	HolderKey  *ecdh.PublicKey
	Elapsed    time.Duration
}

// PullSendKeyset is the send container's pull. me is its send-transfer key, and
// its document must endorse that key as SendTransferKeyID. It opens only the
// send keyset's own box; the keyset's box is sealed to a key it doesn't hold. A
// holder with no send keyset isn't an error, and neither is one that predates
// the separate box: both leave SendKeyset nil.
func PullSendKeyset(ctx context.Context, client *http.Client, base string, me *ecdh.PrivateKey, a Attester, check HolderCheck, sendCommitment string) (*SendPullResult, error) {
	if sendCommitment == "" && check == nil {
		return nil, errors.New("pulling the send keyset with no send commitment needs a holder check")
	}
	ex, err := exchange(ctx, client, base, me, a, check, nil)
	if err != nil {
		return nil, err
	}
	res := &SendPullResult{HolderKey: ex.holder, Elapsed: time.Since(ex.start)}
	if len(ex.finished.SendSealed) == 0 {
		return res, nil
	}
	plaintext, err := Open(PurposeSendKeyset, me, ex.holder, ex.nonces, ex.finished.SendSealed)
	if err != nil {
		return nil, fmt.Errorf("send keyset box: %w", err)
	}
	send, err := ParseSendKeyset(plaintext)
	clear(plaintext)
	if err != nil {
		return nil, err
	}
	if sendCommitment != "" && !send.Matches(sendCommitment) {
		return nil, fmt.Errorf("send keyset %s doesn't match the send commitment %s", send.Commitment(), sendCommitment)
	}
	res.SendKeyset = send
	return res, nil
}

type exchanged struct {
	finished FinishResponse
	holder   *ecdh.PublicKey
	nonces   Nonces
	start    time.Time
}

// exchange runs begin and finish: the requester attests to the holder's nonce,
// and, with a HolderCheck, checks the holder's document for its own. With a
// coordinator key it attests to BootNonce instead, and sends the key with a
// BootProof made with me.
func exchange(ctx context.Context, client *http.Client, base string, me *ecdh.PrivateKey, a Attester, check HolderCheck, coordinatorKey ed25519.PublicKey) (*exchanged, error) {
	start := time.Now()
	var begun BeginResponse
	if err := PostJSON(ctx, client, base+"/transfer/begin", nil, &begun); err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	issued, err := DecodeNonce(begun.Nonce)
	if err != nil {
		return nil, fmt.Errorf("holder's nonce: %w", err)
	}
	answer, err := RandomNonce()
	if err != nil {
		return nil, err
	}
	attested := issued
	if coordinatorKey != nil {
		attested = BootNonce(issued, coordinatorKey)
	}
	doc, err := a.Attest(ctx, attested)
	if err != nil {
		return nil, fmt.Errorf("attesting to holder: %w", err)
	}
	nonces := Nonces{Issued: issued, Answer: answer}
	req := FinishRequest{Nonce: begun.Nonce, AnswerNonce: hex.EncodeToString(answer), Document: doc, CoordinatorKey: coordinatorKey}
	// A holder that names no key predates boot proofs and boots without one.
	if coordinatorKey != nil && len(begun.HolderKey) > 0 {
		named, err := ParseRawKey(begun.HolderKey)
		if err != nil {
			return nil, fmt.Errorf("holder key at begin: %w", err)
		}
		if req.BootProof, err = BootProof(me, named, me.PublicKey(), named, nonces, coordinatorKey); err != nil {
			return nil, err
		}
	}
	var finished FinishResponse
	if err := PostJSON(ctx, client, base+"/transfer/finish", req, &finished); err != nil {
		return nil, fmt.Errorf("finish: %w", err)
	}
	holder, err := ParseRawKey(finished.HolderKey)
	if err != nil {
		return nil, fmt.Errorf("holder key: %w", err)
	}
	if check != nil {
		attested, err := check(finished.Document, answer)
		if err != nil {
			return nil, fmt.Errorf("verifying holder: %w", err)
		}
		if !attested.Equal(holder) {
			return nil, errors.New("verifying holder: its key isn't the one its document endorses")
		}
	}
	return &exchanged{finished: finished, holder: holder, nonces: nonces, start: start}, nil
}

// PostJSON posts in (or nothing) and decodes a 200 into out. Any other status is
// an error carrying the peer's own reason.
func PostJSON(ctx context.Context, client *http.Client, url string, in, out any) error {
	var body bytes.Buffer
	if in != nil {
		if err := json.NewEncoder(&body).Encode(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("peer answered %d: %.400s", resp.StatusCode, raw)
	}
	return json.Unmarshal(raw, out)
}

// SocketAttester asks Tinfoil's attestation socket for a document.
type SocketAttester struct{ client *http.Client }

func NewSocketAttester(path string) *SocketAttester {
	return &SocketAttester{client: &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", path)
			},
		},
	}}
}

// Attest retries a 503, which the socket returns until it's ready and while the
// release has no current freshness witness.
func (a *SocketAttester) Attest(ctx context.Context, nonce []byte) ([]byte, error) {
	url := "http://localhost/.well-known/tinfoil-attestation?nonce=" + hex.EncodeToString(nonce)
	var last error
	for range 10 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, err := a.client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("attestation socket: %w", err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, MaxDocumentBytes))
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("reading attestation: %w", err)
		}
		switch resp.StatusCode {
		case http.StatusOK:
			return body, nil
		case http.StatusServiceUnavailable:
			last = fmt.Errorf("attestation socket answered 503: %.200s", body)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
			}
		default:
			return nil, fmt.Errorf("attestation socket answered %d: %.200s", resp.StatusCode, body)
		}
	}
	return nil, last
}

package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type pqVector struct {
	Seeds struct {
		MLKEM  []byte `json:"mlkem768_d_z"`
		X25519 []byte `json:"x25519"`

		P256 []byte `json:"p256"`
	} `json:"seeds"`
	Hybrid struct {
		PublicBlob []byte `json:"public_blob"`
		Ciphertext []byte `json:"ciphertext"`
		Request    []byte `json:"agent_request"`
		Reply      []byte `json:"agent_reply"`

		XWingSecret []byte `json:"xwing_secret"`
		Secret      []byte `json:"secret"`
	} `json:"hybrid_kem"`
	Age struct {
		Recipient string `json:"recipient"`
		Identity  string `json:"test_identity"`
		FileKey   []byte `json:"file_key"`
		Argument  string `json:"argument"`
		Body      []byte `json:"body"`

		Tag        string `json:"tag"`
		LegacyTag  string `json:"legacy_tag"`
		LegacyBody []byte `json:"legacy_body"`
	} `json:"age"`
}

func (v *pqVector) secret() []byte {
	if len(v.Hybrid.XWingSecret) != 0 {
		return v.Hybrid.XWingSecret
	}
	return v.Hybrid.Secret
}

type pqCase struct {
	name, stanzaType, vector string
	kemID                    uint16
	info                     string
	flag                     agent.SignatureFlags
}

var pqCases = []pqCase{
	{mlkem768X25519Name, mlkem768X25519Name, pqH1JSON, mlkem768X25519KEMID, mlkem768X25519HPKEInfo, lughFlagMLKEM768X25519},
	{mlkem768P256Name, mlkem768P256V2StanzaType, pqP256JSON, mlkem768P256KEMID, mlkem768P256V2HPKEInfo, lughFlagMLKEM768P256},
}

func loadPQVector(t *testing.T, data string) *pqVector {
	t.Helper()
	var v pqVector
	if err := json.Unmarshal([]byte(data), &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

type fakeLughAgent struct {
	agent.Agent
	pq          *mlkem.DecapsulationKey768
	classical   *ecdh.PrivateKey
	key         *agent.Key
	keys        []*agent.Key
	listCalls   atomic.Int64
	signCalls   atomic.Int64
	signError   error
	replyFormat string
	replyRest   []byte
	replyLength int
}

var _ agent.ExtendedAgent = (*fakeLughAgent)(nil)

func newFakeLughAgent(t *testing.T) *fakeLughAgent {
	t.Helper()
	return loadPQVector(t, pqH1JSON).agent(t)
}

func (v *pqVector) agent(t *testing.T) *fakeLughAgent {
	t.Helper()
	pq, err := mlkem.NewDecapsulationKey768(v.Seeds.MLKEM)
	if err != nil {
		t.Fatal(err)
	}
	curve, seed, format := ecdh.X25519(), v.Seeds.X25519, mlkem768X25519Name
	if len(v.Seeds.P256) != 0 {
		curve, seed, format = ecdh.P256(), v.Seeds.P256, mlkem768P256Name
	}
	classical, err := curve.NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeLughAgent{
		Agent: agent.NewKeyring(), pq: pq, classical: classical,
		key: fakeKey(format, pq, classical),
	}
}

func fakeKey(format string, pq *mlkem.DecapsulationKey768, classical *ecdh.PrivateKey) *agent.Key {
	public := append(pq.EncapsulationKey().Bytes(), classical.PublicKey().Bytes()...)
	blob := ssh.Marshal(struct {
		Type string
		Key  []byte
	}{format, public})
	return &agent.Key{Format: format, Blob: blob}
}

func differentFakeKey(t *testing.T, a *fakeLughAgent) *agent.Key {
	t.Helper()
	pq, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{1}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return fakeKey(a.key.Format, pq, a.classical)
}

func (a *fakeLughAgent) List() ([]*agent.Key, error) {
	a.listCalls.Add(1)
	if a.keys != nil {
		return a.keys, nil
	}
	return []*agent.Key{a.key}, nil
}

func (a *fakeLughAgent) SignWithFlags(key ssh.PublicKey, enc []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	a.signCalls.Add(1)
	var wantFlag agent.SignatureFlags
	var encSize int
	var label, format string
	switch a.classical.Curve() {
	case ecdh.X25519():
		wantFlag, encSize = lughFlagMLKEM768X25519, mlkem768X25519EncSize
		label, format = "\\.//^\\", mlkem768X25519Name
	case ecdh.P256():
		wantFlag, encSize = lughFlagMLKEM768P256, mlkem768P256EncSize
		label, format = "MLKEM768-P256", mlkem768P256Name
	default:
		return nil, errors.New("unsupported test curve")
	}
	if !bytes.Equal(key.Marshal(), a.key.Blob) || flags != wantFlag || len(enc) != encSize {
		return nil, errors.New("unexpected KEM request")
	}
	if a.signError != nil {
		return nil, a.signError
	}
	pqSecret, err := a.pq.Decapsulate(enc[:mlkem.CiphertextSize768])
	if err != nil {
		return nil, err
	}
	defer clear(pqSecret)
	peer, err := a.classical.Curve().NewPublicKey(enc[mlkem.CiphertextSize768:])
	if err != nil {
		return nil, err
	}
	classicalSecret, err := a.classical.ECDH(peer)
	if err != nil {
		return nil, err
	}
	defer clear(classicalSecret)
	h := sha3.New256()
	h.Write(pqSecret)
	h.Write(classicalSecret)
	h.Write(peer.Bytes())
	h.Write(a.classical.PublicKey().Bytes())
	h.Write([]byte(label))
	secret := h.Sum(nil)
	if a.replyLength != 0 {
		secret = make([]byte, a.replyLength)
	}
	if a.replyFormat != "" {
		format = a.replyFormat
	}
	return &ssh.Signature{Format: format, Blob: secret, Rest: a.replyRest}, nil
}

func (a *fakeLughAgent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

type countingListener struct {
	net.Listener
	dialCount atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.dialCount.Add(1)
	}
	return c, err
}

func serveFakeLugh(t *testing.T, a *fakeLughAgent) (string, *countingListener) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lugh.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	listener := &countingListener{Listener: ln}
	var mu sync.Mutex
	connections := make(map[net.Conn]struct{})
	var workers sync.WaitGroup
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			connections[c] = struct{}{}
			mu.Unlock()
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer c.Close()
				defer func() {
					mu.Lock()
					delete(connections, c)
					mu.Unlock()
				}()
				_ = agent.ServeAgent(a, c)
			}()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-stopped
		mu.Lock()
		for c := range connections {
			c.Close()
		}
		mu.Unlock()
		workers.Wait()
	})
	return path, listener
}

func pinnedPayload(t *testing.T, a *fakeLughAgent, socket string) []byte {
	t.Helper()
	hash := sha256.Sum256(a.key.Blob)
	data, err := encodeIdentityPayload(hash, socket)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mustIdentity(t *testing.T, data []byte) age.Identity {
	t.Helper()
	id, err := newLughIdentity(data)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustRecipient(t *testing.T, a *fakeLughAgent) (age.Recipient, string) {
	t.Helper()
	r, encoded, err := parseLughPublicKey(a.key.Blob)
	if err != nil {
		t.Fatal(err)
	}
	return r, encoded
}

func wrapFileKey(t *testing.T, r age.Recipient, fileKey []byte) *age.Stanza {
	t.Helper()
	ss, err := r.Wrap(fileKey)
	if err != nil || len(ss) != 1 {
		t.Fatalf("Wrap: stanzas=%d, error=%v", len(ss), err)
	}
	return ss[0]
}

func encryptBytes(t *testing.T, plaintext []byte, recipients ...age.Recipient) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := age.Encrypt(&out, recipients...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func decryptBytes(t *testing.T, ciphertext []byte, id age.Identity) []byte {
	t.Helper()
	r, err := age.Decrypt(bytes.NewReader(ciphertext), id)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return plaintext
}

func packet(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

func sshString(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(b)))
	return append(dst, b...)
}

func readPacket(r io.Reader) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > 1<<20 {
		return nil, errors.New("agent packet too large")
	}
	b := make([]byte, 4+int(n))
	copy(b, size[:])
	_, err := io.ReadFull(r, b[4:])
	return b, err
}

func TestPQVectors(t *testing.T) {
	for _, tc := range pqCases {
		t.Run(tc.name, tc.testVector)
	}
}

func (tc pqCase) testVector(t *testing.T) {
	v := loadPQVector(t, tc.vector)
	if _, got, err := parseLughPublicKey(v.Hybrid.PublicBlob); err != nil || got != v.Age.Recipient {
		t.Fatalf("recipient: got %q, error %v", got, err)
	}
	if got, err := openHPKE(tc.kemID, tc.info, v.secret(), v.Age.Body); err != nil || !bytes.Equal(got, v.Age.FileKey) {
		t.Fatalf("HPKE open: got %x, error %v", got, err)
	}
	tampered := bytes.Clone(v.Age.Body)
	tampered[0] ^= 1
	if _, err := openHPKE(tc.kemID, tc.info, v.secret(), tampered); !errors.Is(err, errHPKEOpenFailed) {
		t.Fatalf("tampered HPKE body returned %v", err)
	}
	if got := base64.RawStdEncoding.EncodeToString(v.Hybrid.Ciphertext); got != v.Age.Argument {
		t.Fatal("frozen age argument differs from KEM ciphertext")
	}
	a := v.agent(t)
	if !bytes.Equal(a.key.Blob, v.Hybrid.PublicBlob) {
		t.Fatal("seed-derived public key differs from frozen public key")
	}
	sig, err := a.SignWithFlags(a.key, v.Hybrid.Ciphertext, tc.flag)
	if err != nil || sig == nil || sig.Format != tc.name || len(sig.Rest) != 0 || !bytes.Equal(sig.Blob, v.secret()) {
		t.Fatalf("fake agent differs from frozen vector: %v", err)
	}
	clear(sig.Blob)

	args := []string{v.Age.Argument}
	if tc.name == mlkem768P256Name {
		args = []string{v.Age.Tag, v.Age.Argument}
		checkVectorWire(t, a, v, &age.Stanza{Type: mlkem768P256StanzaType, Args: []string{v.Age.LegacyTag, v.Age.Argument}, Body: v.Age.LegacyBody})
	}
	checkVectorWire(t, a, v, &age.Stanza{Type: tc.stanzaType, Args: args, Body: v.Age.Body})
}

func checkVectorWire(t *testing.T, a *fakeLughAgent, v *pqVector, stanza *age.Stanza) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "lugh.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := ln.(*net.UnixListener).SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			result <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		list, err := readPacket(c)
		if err != nil {
			result <- err
			return
		}
		if !bytes.Equal(list, packet([]byte{11})) {
			result <- fmt.Errorf("unexpected list request: %x", list)
			return
		}
		answer := binary.BigEndian.AppendUint32([]byte{12}, 1)
		answer = sshString(answer, v.Hybrid.PublicBlob)
		answer = sshString(answer, nil)
		if _, err := c.Write(packet(answer)); err != nil {
			result <- err
			return
		}
		request, err := readPacket(c)
		if err != nil {
			result <- err
			return
		}
		if !bytes.Equal(request, v.Hybrid.Request) {
			result <- fmt.Errorf("KEM request differs from frozen agent_request")
			return
		}
		_, err = c.Write(v.Hybrid.Reply)
		result <- err
	}()
	id := mustIdentity(t, pinnedPayload(t, a, path))
	got, err := id.Unwrap([]*age.Stanza{stanza})
	if err != nil || !bytes.Equal(got, v.Age.FileKey) {
		t.Fatalf("vector unwrap: got %x, error %v", got, err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

// protocolStanza serializes the public age-plugin stanza format.
func protocolStanza(s *age.Stanza) string {
	var b strings.Builder
	b.WriteString("-> " + s.Type)
	for _, arg := range s.Args {
		b.WriteByte(' ')
		b.WriteString(arg)
	}
	b.WriteByte('\n')
	body := base64.RawStdEncoding.EncodeToString(s.Body)
	for len(body) >= 64 {
		b.WriteString(body[:64])
		b.WriteByte('\n')
		body = body[64:]
	}
	b.WriteString(body)
	b.WriteByte('\n')
	return b.String()
}

func readProtocolStanza(r *bufio.Reader) (*age.Stanza, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "->" {
		return nil, fmt.Errorf("invalid stanza header %q", line)
	}
	s := &age.Stanza{Type: fields[1], Args: fields[2:]}
	for {
		line, err = r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimSuffix(line, "\n")
		b, err := base64.RawStdEncoding.Strict().DecodeString(line)
		if err != nil {
			return nil, err
		}
		s.Body = append(s.Body, b...)
		if len(line) < 64 {
			return s, nil
		}
	}
}

func runPluginProtocol(t *testing.T, recipient bool, input ...*age.Stanza) []*age.Stanza {
	t.Helper()
	p, err := newPlugin()
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	defer inR.Close()
	defer inW.Close()
	defer outR.Close()
	defer outW.Close()
	var stderr bytes.Buffer
	p.SetIO(inR, outW, &stderr)
	done := make(chan int, 1)
	go func() {
		var code int
		if recipient {
			code = p.RecipientV1()
		} else {
			code = p.IdentityV1()
		}
		outW.Close()
		inR.Close()
		done <- code
	}()
	timer := time.AfterFunc(10*time.Second, func() {
		inW.CloseWithError(errors.New("plugin protocol timeout"))
		outR.CloseWithError(errors.New("plugin protocol timeout"))
	})
	defer timer.Stop()
	var initial strings.Builder
	for _, s := range input {
		initial.WriteString(protocolStanza(s))
	}
	initial.WriteString(protocolStanza(&age.Stanza{Type: "done"}))
	if _, err := io.WriteString(inW, initial.String()); err != nil {
		t.Fatalf("sending plugin protocol: %v", err)
	}
	r := bufio.NewReader(outR)
	var output []*age.Stanza
	for {
		s, err := readProtocolStanza(r)
		if err != nil {
			code := <-done
			t.Fatalf("reading plugin protocol: %v (exit %d, stderr %q)", err, code, stderr.String())
		}
		if s.Type == "done" {
			break
		}
		response := "ok"
		if strings.HasPrefix(s.Type, "grease-") {
			response = "unsupported"
		} else {
			output = append(output, s)
		}
		if _, err := io.WriteString(inW, protocolStanza(&age.Stanza{Type: response})); err != nil {
			t.Fatalf("acknowledging plugin stanza: %v", err)
		}
	}
	if code := <-done; code != 0 {
		t.Fatalf("plugin exit %d: %s", code, stderr.String())
	}
	return output
}

func TestRoundTripNativeAndPlugin(t *testing.T) {
	for _, tc := range pqCases {
		t.Run(tc.name, tc.testRoundTrip)
	}
}

func (tc pqCase) testRoundTrip(t *testing.T) {
	v := loadPQVector(t, tc.vector)
	a := v.agent(t)
	socket, _ := serveFakeLugh(t, a)
	t.Setenv(envLughSock, socket)
	pinned := pinnedPayload(t, a, socket)
	portable := pinnedPayload(t, a, "")
	nativeRecipient, encoded := mustRecipient(t, a)
	var decryptID age.Identity
	if tc.name == mlkem768X25519Name {
		nativeID, err := age.ParseHybridIdentity(v.Age.Identity)
		if err != nil {
			t.Fatal(err)
		}
		if nativeID.Recipient().String() != encoded {
			t.Fatal("native identity does not match fake socket")
		}
		decryptID = nativeID
	} else {
		var err error
		nativeRecipient, err = tag.ParseHybridRecipient(encoded)
		if err != nil {
			t.Fatal(err)
		}
		decryptID = mustIdentity(t, pinned)
	}
	plaintext := []byte("hybrid encryption across plugin boundaries\n")
	ciphertext := encryptBytes(t, plaintext, nativeRecipient)
	for _, tc := range []struct {
		name string
		data []byte
	}{{"pinned", pinned}, {"portable", portable}, {"empty", nil}} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "pinned" {
				t.Setenv(envLughSock, filepath.Join(t.TempDir(), "wrong.sock"))
			}
			if got := decryptBytes(t, ciphertext, mustIdentity(t, tc.data)); !bytes.Equal(got, plaintext) {
				t.Fatalf("plaintext %q", got)
			}
		})
	}
	r, err := newLughRecipientFromIdentity(pinned)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext = encryptBytes(t, plaintext, r)
	if got := decryptBytes(t, ciphertext, decryptID); !bytes.Equal(got, plaintext) {
		t.Fatalf("recipient from identity: plaintext %q", got)
	}
	classical, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if w, err := age.Encrypt(io.Discard, r, classical.Recipient()); err == nil {
		w.Close()
		t.Fatal("mixed post-quantum and classical recipients were accepted")
	}
	other, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ciphertext = encryptBytes(t, plaintext, r, other.Recipient())
	for _, id := range []age.Identity{other, mustIdentity(t, pinned)} {
		if got := decryptBytes(t, ciphertext, id); !bytes.Equal(got, plaintext) {
			t.Fatalf("mixed hybrid plaintext %q", got)
		}
	}

	encodedID := plugin.EncodeIdentity(pluginName, pinned)
	fileKey := []byte("0123456789abcdef")
	output := runPluginProtocol(t, true,
		&age.Stanza{Type: "add-identity", Args: []string{encodedID}},
		&age.Stanza{Type: "extension-labels"},
		&age.Stanza{Type: "wrap-file-key", Body: fileKey},
	)
	var wrapped *age.Stanza
	var labels bool
	for _, s := range output {
		switch s.Type {
		case "labels":
			labels = len(s.Args) == 1 && s.Args[0] == "postquantum"
		case "recipient-stanza":
			if len(s.Args) < 2 || s.Args[0] != "0" {
				t.Fatalf("bad recipient-stanza: %+v", s)
			}
			wrapped = &age.Stanza{Type: s.Args[1], Args: s.Args[2:], Body: s.Body}
		default:
			t.Fatalf("unexpected recipient protocol stanza: %+v", s)
		}
	}
	if !labels || wrapped == nil || wrapped.Type != tc.stanzaType {
		t.Fatalf("recipient protocol labels=%v stanza=%+v", labels, wrapped)
	}
	if got, err := decryptID.Unwrap([]*age.Stanza{wrapped}); err != nil || !bytes.Equal(got, fileKey) {
		t.Fatalf("protocol unwrap: %x, %v", got, err)
	}
	args := append([]string{"0", wrapped.Type}, wrapped.Args...)
	output = runPluginProtocol(t, false,
		&age.Stanza{Type: "add-identity", Args: []string{encodedID}},
		&age.Stanza{Type: "recipient-stanza", Args: args, Body: wrapped.Body},
	)
	if len(output) != 1 || output[0].Type != "file-key" || len(output[0].Args) != 1 || output[0].Args[0] != "0" || !bytes.Equal(output[0].Body, fileKey) {
		t.Fatalf("identity protocol output: %+v", output)
	}
}

func TestUnwrapEdgeCases(t *testing.T) {
	a := newFakeLughAgent(t)
	socket, listener := serveFakeLugh(t, a)
	id := mustIdentity(t, pinnedPayload(t, a, socket))
	fileKey := []byte("0123456789abcdef")
	recipient, _ := mustRecipient(t, a)
	good := wrapFileKey(t, recipient, fileKey)
	assertNoDial := func(t *testing.T, before int64) {
		t.Helper()
		// The control connection drains the listener's accept queue, so an
		// earlier unexpected connection cannot be missed by the counter.
		c, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := agent.NewClient(c).List(); err != nil {
			t.Fatal(err)
		}
		if n := listener.dialCount.Load() - before - 1; n != 0 {
			t.Fatalf("unexpected socket dials = %d", n)
		}
		if a.signCalls.Load() != 0 {
			t.Fatal("unexpected signing request")
		}
	}

	t.Run("unrelated", func(t *testing.T) {
		before := listener.dialCount.Load()
		_, err := id.Unwrap([]*age.Stanza{{Type: "X25519", Args: []string{"anything"}}})
		if !errors.Is(err, age.ErrIncorrectIdentity) {
			t.Fatalf("got %v, want incorrect identity", err)
		}
		assertNoDial(t, before)
	})

	enc, err := base64.RawStdEncoding.DecodeString(good.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	zeroPeer := append([]byte(nil), enc...)
	clear(zeroPeer[len(zeroPeer)-32:])
	badTrailingBits := func(s string) string {
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
		last := strings.IndexByte(alphabet, s[len(s)-1])
		if last < 0 || last&15 != 0 {
			t.Fatal("unexpected final base64 character")
		}
		return s[:len(s)-1] + string(alphabet[last|1])
	}
	nonCanonical := badTrailingBits(good.Args[0])
	vP256 := loadPQVector(t, pqP256JSON)
	tagArg, encArg, body := vP256.Age.Tag, vP256.Age.Argument, vP256.Age.Body
	goodP256 := &age.Stanza{Type: mlkem768P256V2StanzaType, Args: []string{tagArg, encArg}, Body: body}
	encP256 := vP256.Hybrid.Ciphertext
	offCurve := bytes.Clone(encP256)
	clear(offCurve[mlkem.CiphertextSize768+1:])
	b64 := base64.RawStdEncoding.EncodeToString
	badStanzas := []struct {
		name   string
		stanza *age.Stanza
	}{
		{"no-args", &age.Stanza{Type: good.Type, Body: good.Body}},
		{"two-args", &age.Stanza{Type: good.Type, Args: []string{good.Args[0], good.Args[0]}, Body: good.Body}},
		{"padding", &age.Stanza{Type: good.Type, Args: []string{good.Args[0] + "=="}, Body: good.Body}},
		{"newline", &age.Stanza{Type: good.Type, Args: []string{good.Args[0][:4] + "\n" + good.Args[0][4:]}, Body: good.Body}},
		{"trailing-bits", &age.Stanza{Type: good.Type, Args: []string{nonCanonical}, Body: good.Body}},
		{"short-enc", &age.Stanza{Type: good.Type, Args: []string{base64.RawStdEncoding.EncodeToString(enc[:len(enc)-1])}, Body: good.Body}},
		{"long-enc", &age.Stanza{Type: good.Type, Args: []string{base64.RawStdEncoding.EncodeToString(append(append([]byte(nil), enc...), 0))}, Body: good.Body}},
		{"zero-peer", &age.Stanza{Type: good.Type, Args: []string{base64.RawStdEncoding.EncodeToString(zeroPeer)}, Body: good.Body}},
		{"short-body", &age.Stanza{Type: good.Type, Args: good.Args, Body: good.Body[:len(good.Body)-1]}},
		{"long-body", &age.Stanza{Type: good.Type, Args: good.Args, Body: append(append([]byte(nil), good.Body...), 0)}},
		{"p256-legacy-one-arg", &age.Stanza{Type: mlkem768P256StanzaType, Args: []string{encArg}, Body: vP256.Age.LegacyBody}},
		{"p256-one-arg", &age.Stanza{Type: goodP256.Type, Args: []string{encArg}, Body: body}},
		{"p256-three-args", &age.Stanza{Type: goodP256.Type, Args: []string{tagArg, encArg, encArg}, Body: body}},
		{"p256-short-tag", &age.Stanza{Type: goodP256.Type, Args: []string{tagArg[:4], encArg}, Body: body}},
		{"p256-tag-trailing-bits", &age.Stanza{Type: goodP256.Type, Args: []string{badTrailingBits(tagArg), encArg}, Body: body}},
		{"p256-short-enc", &age.Stanza{Type: goodP256.Type, Args: []string{tagArg, b64(encP256[:len(encP256)-1])}, Body: body}},
		{"p256-off-curve-point", &age.Stanza{Type: goodP256.Type, Args: []string{tagArg, b64(offCurve)}, Body: body}},
		{"p256-short-body", &age.Stanza{Type: goodP256.Type, Args: goodP256.Args, Body: body[:len(body)-1]}},
	}
	for _, tc := range badStanzas {
		t.Run(tc.name, func(t *testing.T) {
			before := listener.dialCount.Load()
			_, err := id.Unwrap([]*age.Stanza{tc.stanza})
			if err == nil || errors.Is(err, age.ErrIncorrectIdentity) {
				t.Fatalf("malformed stanza returned %v", err)
			}
			assertNoDial(t, before)
		})
	}

	p256 := vP256.agent(t)
	p256Socket, _ := serveFakeLugh(t, p256)
	p256ID := mustIdentity(t, pinnedPayload(t, p256, p256Socket))
	checkP256 := func(t *testing.T, want []byte, wantCalls int64, stanzas ...*age.Stanza) {
		t.Helper()
		before := p256.signCalls.Load()
		got, err := p256ID.Unwrap(stanzas)
		if want == nil {
			if !errors.Is(err, age.ErrIncorrectIdentity) {
				t.Fatalf("got %v, want incorrect identity", err)
			}
		} else if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("P-256 unwrap: %x, %v", got, err)
		}
		if n := p256.signCalls.Load() - before; n != wantCalls {
			t.Fatalf("sign calls = %d, want %d", n, wantCalls)
		}
	}
	wrongTag := &age.Stanza{Type: goodP256.Type, Args: []string{vP256.Age.LegacyTag, encArg}, Body: body}
	t.Run("p256-wrong-tag-skips-sign", func(t *testing.T) {
		checkP256(t, nil, 0, wrongTag)
		legacy := &age.Stanza{Type: mlkem768P256StanzaType, Args: goodP256.Args, Body: vP256.Age.LegacyBody}
		checkP256(t, nil, 0, legacy)
	})
	t.Run("p256-second-stanza-skips-first", func(t *testing.T) {
		checkP256(t, vP256.Age.FileKey, 1, wrongTag, goodP256)
	})
	t.Run("p256-cross-algo-mismatch", func(t *testing.T) {
		checkP256(t, nil, 0, good)
	})
	t.Run("p256-tag-match-tampered-body", func(t *testing.T) {
		tampered := *goodP256
		tampered.Body = bytes.Clone(goodP256.Body)
		tampered.Body[0] ^= 1
		checkP256(t, nil, 1, &tampered)
		checkP256(t, vP256.Age.FileKey, 2, &tampered, goodP256)
	})

	other, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	otherStanza := wrapFileKey(t, other.Recipient(), fileKey)
	t.Run("second-stanza-matches", func(t *testing.T) {
		before := a.signCalls.Load()
		got, err := id.Unwrap([]*age.Stanza{otherStanza, good})
		if err != nil || !bytes.Equal(got, fileKey) {
			t.Fatalf("multi-stanza unwrap: %x, %v", got, err)
		}
		if n := a.signCalls.Load() - before; n != 2 {
			t.Fatalf("sign calls = %d, want 2", n)
		}
	})
	t.Run("no-stanza-matches", func(t *testing.T) {
		before := a.signCalls.Load()
		_, err := id.Unwrap([]*age.Stanza{otherStanza, otherStanza})
		if !errors.Is(err, age.ErrIncorrectIdentity) {
			t.Fatalf("got %v, want incorrect identity", err)
		}
		if n := a.signCalls.Load() - before; n != 2 {
			t.Fatalf("sign calls = %d, want 2", n)
		}
	})
	t.Run("pin-mismatch", func(t *testing.T) {
		otherHash := sha256.Sum256(differentFakeKey(t, a).Blob)
		data, err := encodeIdentityPayload(otherHash, socket)
		if err != nil {
			t.Fatal(err)
		}
		before := a.signCalls.Load()
		_, err = mustIdentity(t, data).Unwrap([]*age.Stanza{good})
		if !errors.Is(err, age.ErrIncorrectIdentity) {
			t.Fatalf("pin mismatch returned %v", err)
		}
		if a.signCalls.Load() != before {
			t.Fatal("pin mismatch requested signing")
		}
		if _, err := newLughRecipientFromIdentity(data); !errors.Is(err, errKeyMismatch) {
			t.Fatalf("recipient pin mismatch returned %v, want key mismatch", err)
		}
	})
	checkUnpinned := func(t *testing.T, other *agent.Key) {
		t.Helper()
		fake := newFakeLughAgent(t)
		fake.keys = []*agent.Key{other, fake.key}
		path, _ := serveFakeLugh(t, fake)
		t.Setenv(envLughSock, path)
		_, err := mustIdentity(t, nil).Unwrap([]*age.Stanza{good})
		if err == nil || errors.Is(err, age.ErrIncorrectIdentity) {
			t.Fatalf("multiple unpinned keys returned %v", err)
		}
		if fake.signCalls.Load() != 0 {
			t.Fatal("multiple unpinned keys requested signing")
		}
	}
	t.Run("multiple-keys-unpinned", func(t *testing.T) {
		checkUnpinned(t, differentFakeKey(t, a))
	})
	t.Run("mixed-keys-unpinned", func(t *testing.T) {
		checkUnpinned(t, p256.key)
	})
	t.Run("empty-keys", func(t *testing.T) {
		fake := newFakeLughAgent(t)
		fake.keys = []*agent.Key{}
		path, _ := serveFakeLugh(t, fake)
		t.Setenv(envLughSock, path)
		_, err := mustIdentity(t, nil).Unwrap([]*age.Stanza{good})
		if err == nil || errors.Is(err, age.ErrIncorrectIdentity) {
			t.Fatalf("empty key list returned %v", err)
		}
		if fake.signCalls.Load() != 0 {
			t.Fatal("empty key list requested signing")
		}
	})
	t.Run("select-pinned-key", func(t *testing.T) {
		fake := newFakeLughAgent(t)
		fake.keys = []*agent.Key{differentFakeKey(t, fake), fake.key}
		path, _ := serveFakeLugh(t, fake)
		got, err := mustIdentity(t, pinnedPayload(t, fake, path)).Unwrap([]*age.Stanza{good})
		if err != nil || !bytes.Equal(got, fileKey) {
			t.Fatalf("pinned key selection: %x, %v", got, err)
		}
		if fake.signCalls.Load() != 1 {
			t.Fatalf("sign calls = %d, want 1", fake.signCalls.Load())
		}
	})
	t.Run("wrong-key-type", func(t *testing.T) {
		fake := newFakeLughAgent(t)
		fake.key = &agent.Key{
			Format: "ssh-mldsa44-ed25519",
			Blob: ssh.Marshal(struct {
				Type string
				Key  []byte
			}{"ssh-mldsa44-ed25519", []byte("signing key")}),
		}
		path, _ := serveFakeLugh(t, fake)
		data, err := encodeIdentityPayload(sha256.Sum256(fake.key.Blob), path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = mustIdentity(t, data).Unwrap([]*age.Stanza{good})
		if err == nil || errors.Is(err, age.ErrIncorrectIdentity) {
			t.Fatalf("wrong socket key type returned %v", err)
		}
		t.Setenv(envLughSock, path)
		_, err = mustIdentity(t, nil).Unwrap([]*age.Stanza{good})
		if err == nil || errors.Is(err, age.ErrIncorrectIdentity) {
			t.Fatalf("unpinned wrong socket key type returned %v", err)
		}
		if fake.signCalls.Load() != 0 {
			t.Fatal("wrong socket key type requested signing")
		}
	})
	t.Run("unreachable", func(t *testing.T) {
		data := pinnedPayload(t, a, filepath.Join(t.TempDir(), "missing.sock"))
		_, err := mustIdentity(t, data).Unwrap([]*age.Stanza{good})
		if err == nil || errors.Is(err, age.ErrIncorrectIdentity) {
			t.Fatalf("unreachable socket returned %v", err)
		}
	})
	t.Run("unset-socket", func(t *testing.T) {
		t.Setenv(envLughSock, "")
		missing, err := newLughIdentity(nil)
		if err == nil {
			_, err = missing.Unwrap([]*age.Stanza{good})
		}
		if err == nil || errors.Is(err, age.ErrIncorrectIdentity) {
			t.Fatalf("unset socket returned %v", err)
		}
	})
	t.Run("relative-socket", func(t *testing.T) {
		t.Setenv(envLughSock, "lugh.sock")
		_, err := mustIdentity(t, nil).Unwrap([]*age.Stanza{good})
		if err == nil || errors.Is(err, age.ErrIncorrectIdentity) {
			t.Fatalf("relative socket returned %v", err)
		}
		if _, err := newLughRecipientFromIdentity(nil); err == nil {
			t.Fatal("recipient from relative socket unexpectedly succeeded")
		}
	})
	for _, tc := range []struct {
		name      string
		configure func(*fakeLughAgent)
	}{
		{"pin-error", func(a *fakeLughAgent) { a.signError = errors.New("PIN rejected") }},
		{"reply-format", func(a *fakeLughAgent) { a.replyFormat = "ssh-ed25519" }},
		{"reply-rest", func(a *fakeLughAgent) { a.replyRest = []byte{1} }},
		{"reply-short", func(a *fakeLughAgent) { a.replyLength = 31 }},
		{"reply-long", func(a *fakeLughAgent) { a.replyLength = 33 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeLughAgent(t)
			tc.configure(fake)
			path, _ := serveFakeLugh(t, fake)
			_, err := mustIdentity(t, pinnedPayload(t, fake, path)).Unwrap([]*age.Stanza{good})
			if err == nil || errors.Is(err, age.ErrIncorrectIdentity) {
				t.Fatalf("agent failure returned %v", err)
			}
			if fake.signCalls.Load() != 1 {
				t.Fatalf("sign calls = %d, want 1", fake.signCalls.Load())
			}
		})
	}
	if a.listCalls.Load() == 0 {
		t.Fatal("agent key was never listed")
	}
}

func TestParseLughPublicKeyErrors(t *testing.T) {
	a := newFakeLughAgent(t)
	public := append(a.pq.EncapsulationKey().Bytes(), a.classical.PublicKey().Bytes()...)
	p256 := loadPQVector(t, pqP256JSON).agent(t)
	p256Public := append(p256.pq.EncapsulationKey().Bytes(), p256.classical.PublicKey().Bytes()...)
	offCurve := bytes.Clone(p256Public)
	clear(offCurve[mlkem.EncapsulationKeySize768+1:])
	marshal := func(typ string, key []byte) []byte {
		return ssh.Marshal(struct {
			Type string
			Key  []byte
		}{typ, key})
	}
	zeroPublic := append([]byte(nil), public...)
	clear(zeroPublic[len(zeroPublic)-32:])
	invalidPQ := append([]byte(nil), public...)
	for i := range invalidPQ[:mlkem.EncapsulationKeySize768] {
		invalidPQ[i] = 0xff
	}
	for _, tc := range []struct {
		name string
		blob []byte
	}{
		{"trailing", append(append([]byte(nil), a.key.Blob...), 0)},
		{"wrong-type", marshal("ssh-ed25519", public)},
		{"short-key", marshal(mlkem768X25519Name, public[:len(public)-1])},
		{"long-key", marshal(mlkem768X25519Name, append(append([]byte(nil), public...), 0))},
		{"zero-x25519", marshal(mlkem768X25519Name, zeroPublic)},
		{"invalid-mlkem", marshal(mlkem768X25519Name, invalidPQ)},
		{"p256-short-key", marshal(mlkem768P256Name, p256Public[:len(p256Public)-1])},
		{"p256-long-key", marshal(mlkem768P256Name, append(p256Public, 0))},
		{"p256-invalid-point", marshal(mlkem768P256Name, offCurve)},
		{"p256-invalid-mlkem", marshal(mlkem768P256Name, append(invalidPQ[:mlkem.EncapsulationKeySize768], p256.classical.PublicKey().Bytes()...))},
		{"unsupported-mlkem768p384", marshal("mlkem768p384", p256Public)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, recipient, err := parseLughPublicKey(tc.blob); err == nil {
				t.Fatalf("accepted malformed public key as %q", recipient)
			}
		})
	}
}

func TestIdentityPayloadCodec(t *testing.T) {
	hash := sha256.Sum256([]byte("synthetic public key"))
	empty, err := decodeIdentityPayload(nil)
	if err != nil || empty.HasHash || empty.Socket != "" {
		t.Fatalf("empty payload = %+v, %v", empty, err)
	}
	for _, socket := range []string{"", "/tmp/lugh.sock", "/tmp/钥匙.sock"} {
		t.Run(socket, func(t *testing.T) {
			data, err := encodeIdentityPayload(hash, socket)
			if err != nil {
				t.Fatal(err)
			}
			got, err := decodeIdentityPayload(data)
			if err != nil || !got.HasHash || got.Hash != hash || got.Socket != socket {
				t.Fatalf("round trip = %+v, %v", got, err)
			}
		})
	}
	unknown := make([]byte, 33)
	unknown[0] = 2
	if _, err := decodeIdentityPayload(unknown); err == nil {
		t.Fatal("accepted unknown identity version")
	}
	for n := 1; n <= 32; n++ {
		data := make([]byte, n)
		data[0] = identityVersion
		if _, err := decodeIdentityPayload(data); err == nil {
			t.Fatalf("accepted truncated identity of %d bytes", n)
		}
	}
	for _, socket := range []string{"/tmp/nul\x00sock", "/tmp/invalid\xff", "lugh.sock", "./lugh.sock"} {
		if _, err := encodeIdentityPayload(hash, socket); err == nil {
			t.Fatalf("encoded invalid socket path %q", socket)
		}
		data := append([]byte{identityVersion}, hash[:]...)
		data = append(data, socket...)
		if _, err := decodeIdentityPayload(data); err == nil {
			t.Fatalf("decoded invalid socket path %q", socket)
		}
	}
}

func TestCLIIntegrationWithAge(t *testing.T) {
	dir := t.TempDir()
	pluginPath := filepath.Join(dir, "age-plugin-lugh")
	t.Setenv("CGO_ENABLED", "0")
	build := exec.Command("go", "build", "-o", pluginPath, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building plugin: %v\n%s", err, out)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := exec.Command(pluginPath, "-identity", "-socket", "./lugh.sock").CombinedOutput(); err == nil {
		t.Fatalf("relative -socket unexpectedly succeeded: %s", out)
	}

	var agePath string
	var lookErr error
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	ageDir := filepath.Join(home, "git", "age")
	if _, err := os.Stat(ageDir); err == nil {
		agePath = filepath.Join(dir, "age")
		build := exec.Command("go", "build", "-o", agePath, "./cmd/age")
		build.Dir = ageDir
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("building age: %v\n%s", err, out)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		agePath, lookErr = exec.LookPath("age")
	} else {
		t.Fatal(err)
	}

	for _, tc := range pqCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.testCLI(t, pluginPath, agePath, lookErr)
		})
	}
}

func (tc pqCase) testCLI(t *testing.T, pluginPath, agePath string, lookErr error) {
	a := loadPQVector(t, tc.vector).agent(t)
	socket, _ := serveFakeLugh(t, a)
	dir := t.TempDir()
	run := func(t *testing.T, input []byte, name string, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Stdin = bytes.NewReader(input)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, stderr.String())
		}
		return out
	}
	recipient := strings.TrimSpace(string(run(t, nil, pluginPath, "-recipient", "-socket", socket)))
	_, want := mustRecipient(t, a)
	var parseErr error
	if tc.name == mlkem768P256Name {
		_, parseErr = tag.ParseHybridRecipient(recipient)
	} else {
		_, parseErr = age.ParseHybridRecipient(recipient)
	}
	if parseErr != nil || recipient != want {
		t.Fatalf("CLI recipient %q: %v", recipient, parseErr)
	}
	pinnedText := string(run(t, nil, pluginPath, "-identity", "-socket", socket))
	if !strings.Contains(pinnedText, "# socket:") || !strings.Contains(pinnedText, "# public key:") || !strings.Contains(pinnedText, "AGE-PLUGIN-LUGH-1") {
		t.Fatalf("pinned CLI identity missing fields: %q", pinnedText)
	}
	t.Setenv(envLughSock, socket)
	portableText := string(run(t, nil, pluginPath, "-identity"))
	if strings.Contains(portableText, "# socket:") || !strings.Contains(portableText, "# public key:") || !strings.Contains(portableText, "AGE-PLUGIN-LUGH-1") {
		t.Fatalf("portable CLI identity has wrong fields: %q", portableText)
	}
	checkIdentity := func(text, wantSocket string) {
		t.Helper()
		for _, line := range strings.Split(text, "\n") {
			if !strings.HasPrefix(line, "AGE-PLUGIN-LUGH-1") {
				continue
			}
			name, data, err := plugin.ParseIdentity(line)
			if err != nil || name != pluginName {
				t.Fatalf("invalid identity %q: %v", line, err)
			}
			spec, err := decodeIdentityPayload(data)
			if err != nil || !spec.HasHash || spec.Hash != sha256.Sum256(a.key.Blob) || spec.Socket != wantSocket {
				t.Fatalf("CLI identity payload = %+v, %v", spec, err)
			}
			return
		}
		t.Fatal("CLI identity line missing")
	}
	checkIdentity(pinnedText, socket)
	checkIdentity(portableText, "")
	pinnedFile := filepath.Join(dir, "pinned.txt")
	portableFile := filepath.Join(dir, "portable.txt")
	if err := os.WriteFile(pinnedFile, []byte(pinnedText), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(portableFile, []byte(portableText), 0600); err != nil {
		t.Fatal(err)
	}

	t.Run("age", func(t *testing.T) {
		if lookErr != nil {
			t.Skip("age binary not found")
		}
		plaintext := []byte("CLI interoperability with a fake lugh agent\n")
		for _, tc := range []struct {
			name    string
			encrypt []string
			decrypt []string
		}{
			{"native-recipient", []string{"-r", recipient}, []string{"-d", "-i", pinnedFile}},
			{"empty-plugin-identity", []string{"-e", "-j", "lugh"}, []string{"-d", "-j", "lugh"}},
			{"pinned-identity", []string{"-e", "-i", pinnedFile}, []string{"-d", "-i", pinnedFile}},
			{"portable-identity", []string{"-e", "-i", portableFile}, []string{"-d", "-i", portableFile}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ciphertext := run(t, plaintext, agePath, tc.encrypt...)
				got := run(t, ciphertext, agePath, tc.decrypt...)
				if !bytes.Equal(got, plaintext) {
					t.Fatalf("plaintext = %q", got)
				}
			})
		}
	})
}

// Public synthetic H1 vector shared with lugh.
const pqH1JSON = `{"seeds":{"mlkem768_d_z":"wrMPgjPmGqT8cyr68khlbrH85fSb0QX2VfRvd07/nKeflVUpDmbRlk7Ie1dGrY4UfTssrI80KIOAPVngE806wg==","x25519":"wi0vY0q1UxbaEcUfYH4zn72k5H9swnCoO/TBETQAH5E="},"hybrid_kem":{"public_blob":"AAAADm1sa2VtNzY4eDI1NTE5AAAEwIrntqZqXHkFKuKijrMVqhGyJ604HIERTPykyhJnAhu7MTVDRgASXeCMVMryYghqGHCQaQuqie0HvfVJFZdHlXuyVUyhW3BAMVMpF5OyQZjFNARIdLsQYnpsBCCAVAO7o9HhRRNQA6nSzfsiesOMafZBJSOIoDMIS+bsF0Icmem5igRaXQGJeprowsPnmUYraD51jgQ6BXAnZ5f2KzboMTxgJwaaiB9hCfZ1zFbsCj+aHFc8fbpwgheXobpCA0e8rDgWM3fATIlKFSKynp7iOYajYNUyHnCZjxIbh5Kbk/mifk9kUoT1hPEiVtEVl9iosyj4OV02nnFXg8sVH7FpjNVou8y1cN/xj5QVNkmlTet6W4SLzKEQxKlDnIpkqtHzyQLjaT57HGjpb+hRKNeEpixgF5tKbUq4KkkJn3yms7g6cVbzKhThUsJVkt8QeUlXojJ0GGgnZbhQgvYRNvzyqglVL5dpv9w4JatCREJVGBZFu8TllxhXY3KAlNCTXi6iY1sReXi3pViTJAukQ6/8ZKPESJNKsHtFWyjYLNtieyOUPtNMN8Vqc/e8B2NJzMLpYRmnI/gwiQdsbIIVI27jZlsQAy4UD8zFiAQzY9N0wLikq0GrbiX3xt+pCWQ6WMGmMzfAbfdYj1vss84XOmmjrvn4lqWgcNI2EJywE5/Rt5rAzg1xTcLhhVBmHB2Vkh+Mr3KzeF9VboA0n7obOjdkDrrCYi/rlA1wo+PXstWEewzDZ6nWbaW5gyWsUd6hW+sqpKCyBV+UFiUrbRrGv7gHMpJ6Zw7jgsXrMfinmIZIuTJkQK4ExOESnhTxnRv8mWPotNT4U91CbMYqn3IQVrGABpRgHAhTx2fDsnB4KdnsERrrpPyQo53RBVNie0vkOvSJoDtmqmi4zYGsL9f1lXX3p2rct7AMM9kRVtjqMadjb5Y1E6haDZQkDn8LmMdJjo5WXpQ6JV2msipQsNu3MDWoZilKzKMKVqMzi6gVi64jtZZYAY7kdMuLhnX6tuiWJ4iEzdOyJ5nYEG8MGNgCTC88tT2Huz8Duqc8p7/pyStVqJtSyw1oiOlGIUTnTRpyQAGWrraxSaGCl6e8G6Eia+NSArVHuu77Td3kh1B4KwCiynObvP9QOaNaxKlkfrezaV6Ebe3ERE+Hi4SzDx+HLr4nXymnVwVaMOpCQJz3YwBgxxC7c41YiMnjJb7YbsLhLOhDIxtSQi6SGcBXgYLrGMViHu6aHz84n/U3cGtQYo2bextnY0rmZCaHlIQhfmI1YI0EL7qBtn1EurdwINCVyU5nJgtboreHGRHoa2ZAHFSErJSlr31YQ13HyC5FoWgyAT6Gy5UmpfZ7GOLbcVHWCcUyoc5UUcSBZzTxKDvcVxBkEt9xb1qEqyvnE7+ZgB7WZcxWxYIFb9pRaRS8yTwrVzpZzRQwOWbTnSWyr1XDbxXmBhxanNb3ftzJFIgXgqqlwu/0beTCW1nxsj08tRhayimIAKKTWV2af/WDqdI0VVKhC/6lyv2XsGA6q/00m2VbTnp1m6XsLlqj9mjAth69OOvJuWk21r1i0Oby845jFwU6ebIa8nWN7kBj9SNf/9JFlxfALms2MjkqqybbiMROcOenJxE=","ciphertext":"8GIVlvZQlLXVIUmm24rTzpPL67JKd1eQ/riabdFOMzMQ5Xscd4N3B8//O15l1LjovpKfnwrVhuoCXJoUoPdMRVNFMmQLN87aDNAAOYObczwUI2Ya73UtpCTkTv66Qya55tMWobQWpYqy0U27nCivsLD3cXYTqb3iDdn+Aid4hRFSM6kDubGRaM5Cph8MpZhAa82fceK9X9mih3TGd7b4/ID9p7I25KDoGa4UjTgI7YnlkKCChZy7MSxv80q2YrrYgf+0BOvHV3rbzMhwIIokhkEGrQ9Z1JpefzyWc4ztTSaeAeUsxMq5zxhx3VD9EL6ST85GU5GoCwb3BOl4hI3DaQWSc4i3ddsV1DOYdP/Xpy/KTF6zWrTPqjs0bkhIlqaroMyyBbmsWvUiyZ4qpQCfyHa833pSAh/zxlBg4qTnuePmSC4kedyit2bGzI1PTHr2KZnXKu+RAdQplMZb+GeQ6T9YDgZHAU/GCa/IFY5fGWDBlSx5qzZCp3pMSrJpH5OpW7i2LRnpcpmVk3EX9znDCbMXnAJcgUleVCVjA/fgu8bni1xkA+OwWuTMEOh8wJ5uHj1uBVhIM/2fHvcNEw7gEkBIMotzZndGbjy2Qe9tU/4s8OkVbrs9zcOAEPSHWHKTBHuJhGHwFl8Q2Z1DCfGusrAwtetMvEAX8fF8ZTbO6XSQ3scmOebuxwqubHhVnqU3vRHhjxdhHLfeZLqQ+G+BT5gWeXio4PNXNak1JdJqU+5IXeQW0DbHxX2yX8t1kIUq40IbhWKqH0R3qvaJgZcoSHGFRiVawhtgqcmofSN3h2y3GB20iYt/ym69f2h9If40Vv+CUqzBYlb9Wpmjt1QLzTEDOByRJJ/7c1dum7zfcH4YrJtiQAUXDDQVbwinLJs00WZ6KanRhjoNsMJ4Pp9hmNW6TFwTzPD3soF2HjP7T2N255fWlByhKQhQ3Numw/BOoz0e0Qcodim7gzQxSilmQw4nPmH1NsZ8euqJ6xk4Nuq0qs42jjNsAl/6RqRwuqS1bf8oz8MwB6BJ8BKMAlH6RsaQIm5wVJm/xqCrM79IieQRcb5qOFafcKPhOMbseNWC9KuaqT1bbNN19QcFm2XEH9UlL3XxW+baiDWi1QLkmqKCLM9DkAmcPmTveL68e8MD4ATnmobXxl6FvehoyrhV/wj7Gv0UGqddJNyM1XDbqxfILk3QJh7V2bU/1Gth0frawA7laZaOHvcqYn/p39xFQIbR/cRnI5I1Dy0rAYY4IOpmbigxdVKUvHWnXoNuUatm1eWXjQM7SV3yPhlApizc7xHetrO/+1Yag6gRWSRAKQtxcsDnsnhTZwUpSFRvMN1Tsis/m9IALjN727quZMqsQVlXpaUETOAbpGZyB32Xa0PDV9gK8Pd28q6Urc/R/pOT3zAJoc5WyYisKIylPOMSxoCuGS42STb8cESZ38w8SAE/Pl9thpJsnBKM+EWBV0+WhA2Y7lq1Ox7Dt24rsluUXg==","xwing_secret":"5yF8djIle9dk2s/SzK9uOpUu/ZsVkVYnBBfOnY9g+mY=","agent_request":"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","agent_reply":"AAAAOw4AAAA2AAAADm1sa2VtNzY4eDI1NTE5AAAAIOchfHYyJXvXZNrP0syvbjqVLv2bFZFWJwQXzp2PYPpm"},"age":{"recipient":"age1pq13tnmdfn2t3us22hz528tx9d2zxez0tfcrjq3zn8u5n9pyeczrwanzd2rgcqpyh0q332v4unzpp4psuysdy964z0dq77l2jg4jare27aj24x2zkmsgqc4x2ghjweyrxx9xszysa9mzp385mqyyzq9gqam50g7z3gn2qp6n5kdlv384suvd8myzffr3zsrxzztumkpwssun85mnzsytfwsrzt6nt5v9sl8n9rzk6p7wk8qgws9wqnk09lk9vmwsvfuvqnsdx5grassnan4e3twcz3lngw9w0rahfcgy9uh5xayyq68hjkrs93nwlqyez22z53t9857ugucdgmq65epuuye3ufphpujnwflngn7faj99p84sncjy4k3zkta329n9rurjhfknec40q7tz50mz6vv645thn94wr0lrru5z5mynf2dada9hpytejs3p39fgwwg5e9268eujqhrdyl8k8rga9h7s5fg67z2vtrqz7d55m22hq4yjzvl0jnt8wp6w9t0x2s5u9fvy4vjmug8jj2h5ge8gxrgyajms5yz7cgndl8j4gy42tuhdxlacwp94dpygsj4rqtytw7yukt3s4mrw2qff5yntch2yc6mz9uh3da9tzfjgzaygwhlce9rc3yfxj4s0dz4k2xc9ndky7erjsldxnphc4488aauqa35nnxza9s3nferlqcgjpmvdjpp2gmwudn9kyqr9c2qlnx93qzrxc7nwnqt3f9tgx4kuf0hcm06jzty8fvvrf3nxlqxma6c3ad7ev7wzuaxngawl8ufdfdqwrfrvyyukqfel5dhntqvurt3fhpwrp2svcwpm9vjr7x27u4n0p042m5qxj0m5xe6xajqawkzvgh7h9qdwz3784aj6kz8krxrv75avmd9hxpjttz3m6s4h6e25jstyp2ljstz22mdrtrtlwq8x2f85ecwuwpvt6e3lzne3pjghyexgs9wqnzwzy57znce6xlun9373dx5lpfa6snvcc4f7uss26ccqp55vqwqs578vlpmyurc98v7cyg6awj0ey9rnhgs25mz0d97gwh53xsrke42dzuvmqdv9ltlt9t477nk4h9hkqxr8kg32mvw5vd8vdhevdgn4pdqm9pypelshxx8fx8gu4j7jsaz2hdxkg49pvxmkucrt2rx999vegc2263n8zagzk96uga4jevqrrhywn9chpn4l2mw39383zzvm5ajy7vasyr0psvdsqjv9u7t20v8hvls8w488jnml6wf9d263x6jevxk3z8fgcs5fe6drfeyqqvk46mtzjdps2t600qm5y3xhc6jq2650whwldxamey82puzkq9zefeeh08l2qu6xkky49j8adand90ggm0dc3zylputsjes78u896lzwhef5ats2k3safpyp88hvvqxp3cshdec6kyge83jt0kcdmpwzt8ggv33k5jz96fpnszhsxpwkxx9vg0waxsl8uuflafhwp44qc5dnda3kemrftnxgf58jjzzzlnzx4sg6pp0h2qmvl2yh2mhqgxsjhy5ueexpdd69du8ryg7s6mxgqw9fp9vjjj67l2cgdwu0jpwgksksvsp86rvh9fx5hm8kx8zmdc4r4sfc5e2rnj528zgzee57y5rhhzhzpjp9hm3dadgf2etuufmlxvqrmtxtnzkckpq2m762953f0xf8s44wwjee52rqwtx6wwjtv402hpk790xqcw948xk7aldejg53qtc9249cthlgm0ycfd4nudj857t2xz6eg5csq9zjdv4mxnl7kp6n53524f2zzl75h90m9asvqa2hlf5ndj4knn6wkd6tmpwt23lv6xqkc0t6w8texukjdkkh43dpehj7w8xx9c98fumyxhjwkx7usrr7534ll7jgkt30spwdvmrywf24vndhzxyfecw0fe8zynzjf23","test_identity":"AGE-SECRET-KEY-PQ-1GPQ5YS6YG4RYWJZFFF95CN2WFAG9Z5JN2324V46CT9D9KHZATE0SW8AR5A","file_key":"8PHy8/T19vf4+fr7/P3+/w==","argument":"8GIVlvZQlLXVIUmm24rTzpPL67JKd1eQ/riabdFOMzMQ5Xscd4N3B8//O15l1LjovpKfnwrVhuoCXJoUoPdMRVNFMmQLN87aDNAAOYObczwUI2Ya73UtpCTkTv66Qya55tMWobQWpYqy0U27nCivsLD3cXYTqb3iDdn+Aid4hRFSM6kDubGRaM5Cph8MpZhAa82fceK9X9mih3TGd7b4/ID9p7I25KDoGa4UjTgI7YnlkKCChZy7MSxv80q2YrrYgf+0BOvHV3rbzMhwIIokhkEGrQ9Z1JpefzyWc4ztTSaeAeUsxMq5zxhx3VD9EL6ST85GU5GoCwb3BOl4hI3DaQWSc4i3ddsV1DOYdP/Xpy/KTF6zWrTPqjs0bkhIlqaroMyyBbmsWvUiyZ4qpQCfyHa833pSAh/zxlBg4qTnuePmSC4kedyit2bGzI1PTHr2KZnXKu+RAdQplMZb+GeQ6T9YDgZHAU/GCa/IFY5fGWDBlSx5qzZCp3pMSrJpH5OpW7i2LRnpcpmVk3EX9znDCbMXnAJcgUleVCVjA/fgu8bni1xkA+OwWuTMEOh8wJ5uHj1uBVhIM/2fHvcNEw7gEkBIMotzZndGbjy2Qe9tU/4s8OkVbrs9zcOAEPSHWHKTBHuJhGHwFl8Q2Z1DCfGusrAwtetMvEAX8fF8ZTbO6XSQ3scmOebuxwqubHhVnqU3vRHhjxdhHLfeZLqQ+G+BT5gWeXio4PNXNak1JdJqU+5IXeQW0DbHxX2yX8t1kIUq40IbhWKqH0R3qvaJgZcoSHGFRiVawhtgqcmofSN3h2y3GB20iYt/ym69f2h9If40Vv+CUqzBYlb9Wpmjt1QLzTEDOByRJJ/7c1dum7zfcH4YrJtiQAUXDDQVbwinLJs00WZ6KanRhjoNsMJ4Pp9hmNW6TFwTzPD3soF2HjP7T2N255fWlByhKQhQ3Numw/BOoz0e0Qcodim7gzQxSilmQw4nPmH1NsZ8euqJ6xk4Nuq0qs42jjNsAl/6RqRwuqS1bf8oz8MwB6BJ8BKMAlH6RsaQIm5wVJm/xqCrM79IieQRcb5qOFafcKPhOMbseNWC9KuaqT1bbNN19QcFm2XEH9UlL3XxW+baiDWi1QLkmqKCLM9DkAmcPmTveL68e8MD4ATnmobXxl6FvehoyrhV/wj7Gv0UGqddJNyM1XDbqxfILk3QJh7V2bU/1Gth0frawA7laZaOHvcqYn/p39xFQIbR/cRnI5I1Dy0rAYY4IOpmbigxdVKUvHWnXoNuUatm1eWXjQM7SV3yPhlApizc7xHetrO/+1Yag6gRWSRAKQtxcsDnsnhTZwUpSFRvMN1Tsis/m9IALjN727quZMqsQVlXpaUETOAbpGZyB32Xa0PDV9gK8Pd28q6Urc/R/pOT3zAJoc5WyYisKIylPOMSxoCuGS42STb8cESZ38w8SAE/Pl9thpJsnBKM+EWBV0+WhA2Y7lq1Ox7Dt24rsluUXg","body":"EoatXQWR4DbxhVJfhhBmRNfA+mbrZ0OPtdQGfvcolG4="}}`

// Public synthetic ML-KEM-768 + P-256 wire vector.
const pqP256JSON = `{"seeds":{"mlkem768_d_z":"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQg==","p256":"UVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVE="},"hybrid_kem":{"public_blob":"AAAADG1sa2VtNzY4cDI1NgAABOE+h7y7hXWiN2SGFUo9Y50Bhp+ChMvHsgb14JQCIBEnBZdQkGN+IEEy2nQkJx5+k7r3dmvlHCWq146bUK7EpFe6mkc4g2lcw2fHIVWz96TsurqxE1NGWy2oaRj+SHaMC7j+qUZ4i04HFwORViPAx5oNAk/3IGVE8UpycgovvFWrzA3SAok12rN3XGuVM2e5WKI4KJNr/BrlqAwDioyWIY45O0kI/DNmBZNunDLtsZuz4ck3yjeJzL6TFcRU6UsBtiBYOHy658l6Up2LM1emdIQfNnzUNHKRB502C2yTi1i7gHclYDJM6c7IxybGgZRFsyqi6KXQIYB0F6Mum8OSaHGGSUR9c16DS24B25tBiQD9gkSrhw4/1Q4J9pp9VklVQWMnOGnIp0qtCa4pmYy1RZCt+ssaSx9DVVp15s9qqZ/qLLOW7DyHEgxNoLOBh2KTDM6iAivEuk0g2mU71DH/p3J5sS9Iw5Lb1YKMiQiZA5q4ySuZ0pQ9F05/WYPNQwTjYMppQHVCt2/bSSONpksKBRV3tJLu1ylH+gpQu29lNmzzt0iauJU6UZmfE5HcOczIXLXsdrwfGhaCZ6ol4YRPZ08QW7TbNx242XXMZpx25Y4koqaQEk/l9FPuGYviGxOSxj5DV54yR1EW8qiOsMaJFH/IAi+kwo+H5BpiSMPcNmalAjd6ixAZh1WdDI7vtl9W7BbBQKUY97D+k6v/asaPGBNw5RcQ/LNUR3UuzC8NQS86scvvGcSlCLPE96wlyY6EYwA27K9DnGtGApT/2aITiV9sSXzrxRETqnW7XK4IBCggd2cwaovGNqgSsMfByT46WZ2rEj3c+1cwY0aFnMoed7FEtgRqXAV+GSJYczmzZMCZ7HTLoxu/Mh0/F5oicM25RlbgC513+cez5cP2GinWo8V5Kh+eJjdPxXY4ADOAYLpF8ozQSKXTG1IHIXjrOjKtUWpsyZnAOQv7bJSxpSeN93XyS1RISTMuZYvMm22mXAOfvMkX5pphKqzK3FrA8QO8aZOBm1jE2j4XRgO3bBMnciGiypQgtxzQa78FRFlTsxGV2o9MYqmvlsO9MmweQT9jgVT1hIbelyzHpQ8dWwZU4Y6J81z6U62ZNRvZd3PPUgrCW17lDLfD1RxdAGA9LLZeZnZ/dlY0MM+qK6EfYkiyACDmcMttin7pK4iI6Sr6qsVmwog8so3fAipO5H7ZMy/oNKiu9r2WU5Xp+V0AgRij9pfzQh/uiQjeFw+FJWc7pVlCe7Dug8iqO21QUhb6tQESA4G8KQk5xSA+iVztJZsYdrfPojcsxHZLJlvVcSPuCGRCM5VLCiyUQAZjVUAEWreXtWCul3zRMm5FPJfOcrvLhcRDhCcmzLtbBp8uoaY6RSCHrC0uwwuKAKeUWYvHvDxw1h/sqj3meLkKaCxjgFcNmgZxAQmDaXIIlVUB+jkWBGgalFQy51eqEizduQpmQshQsnb/5095CCxbCIWtRrZF5rgTe1AtYq7Vcylb6sJ23EbQtxFBqAvlkFUAy7fGRQQMu5Kd3EvPg2u88ly3Ou9DC7r6LjC8YabfBo1BBtPLi0w2BASaZRc9SKCgxwbu7Cp1rh9WeTvpiLLUB+mn06unV0qepRAdrOqt9CtmFUOjU+T1BexBKB34U1/sxZEuo57WtQVo","ciphertext":"32YrvwXIyez5zSoZxqbUn2kBxa6K6IbEIDcMcn0DmxDe1sa19RSJynHI55211XK2a9D2tb7g5KH2mpJoMAwiOwEMTExjdjDAa5SQgg8mXxsgKjVcLRurAVe/E3A6gRL9V1YTz6bUFmnVmtBOH2DuIM8L/PrP+vWsnBKbujiwzoE4EXG0nUSFNS0TMczXozgHXFjk4i2sQzgfGHAjS8dUXjxeo/E2OUg4jJ/+JLT/5YYHEijIskc23hVYBU66eS/l4Ed+nQSHf8+VSNhCamgLVU/RPun1WUPr4SnGeH4vcmnDrJ6pxzXnEj/zmDEuWW7vuoJ5OHUKZ9fR3+/MzIXmVW9lsWxexGTbv5xJjzcp/GcyVHQrdi1FaQVn68CAg16yqvSlYtcu3MgVMwGALH84/2WJyC0rDRollVI3IpUniyma+/z/ZchyOZiZ6/Y18Dq5HnR53aAbpOd+OxHLrTk6UEc0LWFBMWLqlBuZwZbzq6S+X/dZqFNAX3bu25nKRzvWC+raNvb47I+CXGRvXelfRm398q37KBIA2qdjD/UP+b8d+IblHPX0ihIklDIBJ7w6RVm+q+tRWprHFutrLws35sDTz97juYDQrf0Jo4y0xY7Dk/uxDg8YChuOSoQID6y1QBEhrOWRaTiF4t6gGOIU18rlALb5RTEkiC4Ce+9pvzKwZ+YsOdAakKmlCnvJk+OjSf7uA8jV6ZATSSGaoa5yR/30xCrxigLCUydayEhycjeq7cdWnzgwsxVMGTS9RECLQMue4Ah3Rd8C2PrymYzImbmaK+oBNWG35fZhi0XKAdT1M7wFwLiYDfMyZXw+HW9SMHD93Ws4fEinTGAO2M9XCEmTzWFHBLRVAS9178TJPRP+nKjkEgiHnzI9QHlMDsgbJWotWpA5VfUfQVTrEEXxjWmOQTnrMN/QBiRYPVvU8AAjp2jIIIymz8ZXLQ8gSvPZFGM6KS9GPHzCyTz7sBxOzZOT0KNrPpZkQ1RPTAdI/K+5wkyNnXbo0NFvCh5jc3fVn5yL8AT0Y9g4Fk4ISuFHWQGUajdNi27gWhcKlZ8sABzGPNyNguHnBWnERKDNGWXCO1+vdsJ3kKuUSpFVqudmzK7Kq3eThpKwJv+ZV/a3ma2nEYrnxD+rbPiOoCUZqZ3GwioQ61Uy61x+87WmqpvJKRHsb2CPRYo2dTKhKVW3Aw/wf8dTUVSLMceKbXtVZ1vcVj+HreZcIiUg62cDgTf8OtxELaevXppgm8mhbdloqhfKBCvuUDsXl7ArQewgWOOJtHe9CGHyIwJAjFCFApb+eAMQCS9HHDKJ+Ng/t5bKdgKXiR2p0dXphrZT+qnHwgKcQnzYE8NkLAaugoOh/jFRCMXcWSi0ZyqS0oVzsK+dVOme6XcRMYSunnLwjR6c6s/JUc0HwQqgjOSb1bgSChP7pHHtakCMDE7pTWQLtJG4fbgEwbRUjd6O5AAtts5Q0FblMCjbkkaOZbOTQ7jQhqKSxEClQpll5ywkFsd4T4l6+SmEaDa9HEKzz75be+HnhORv0g==","secret":"PefZ81hDsYQ8WL2WcDY9zvCcUKRuOy2uGjY/NhOVFv8=","agent_request":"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","agent_reply":"AAAAOQ4AAAA0AAAADG1sa2VtNzY4cDI1NgAAACA959nzWEOxhDxYvZZwNj3O8JxQpG47La4aNj82E5UW/w=="},"age":{"recipient":"age1tagpq186rmewu9wk3rweyxz49r6cuaqxrflq5ye0rmyph4uz2qygq3yuzew5ysvdlzqsfjmf6zgfc706fm4amkd0j3cfd2678fk59wcjj90w56guugx62ucdnuwg24k0m6fm96h2c3x56xtvk6s6gcley8drqthrl2j3nc3d8qw9crj9tz8sx8ngxsynlhypj5fu22wfeq5tau2k4ucrwjq2yntk4nwawxh9fnv7u43g3c9zfkhlq6uk5qcqu23jtzrr3e8dys3lpnvczexm5uxtkmrxanu8yn0j3h38xtayc4c32wjjcpkcs9swruhtnuj7jjnk9nx4axwjzp7dnu6s689yg8n5mqkmyn3dvthqrhy4sryn8femyvwfkxsx2ytve25t52t5ppsp6p0gewn0pey6r3sey5gltnt6p5kmspmwd5rzgqlkpyf2u8pcla2rsf76d864jf24qkxfecd8y2wj4dpxhznxvvk4zept06evdyk86r24d8tek0d25el63vkwtwc0y8zgxymg9nsxrk9ycve63qy27yhfxjpkn9802rrla8wfumzt6gcwfdh4vz3jys3xgrn2uvj2ue622r696w0avc8n2rqn3kpjnfgp659dm0mdyj8rdxfv9q29thkjfwa4efglaq559mdajnvm8nkayf4wy48fgen8cnj8wrnnxgtj67ca4urudpdqn84gj7rpz0va83qka5mvm3mwxewhxxd8rkuk8zfg4xjqfyle0520hpnzlzrvfe9337gdteuvj82yt092ywkrrgj9rleqpzlfxz37r7gxnzfrpacdnx55prw75tzqvcw4vapj8wldjl2mkpds2q55v00v87jw4l76kx3uvpxu89zug0ev65ga6janp0p4qj7w43e0h3n399pzeufaavyhycaprrqqmwet6rn345vq55llv6yyuftakyjl8tc5g382n4hdw2uzqy9qs8weesd29uvd4gz2cv0swf8ca9n8dtzg7ae76hxp35dpvueg080v2ykczx5hq90cvjykrn8xekfsyea36vhgcmhuep60chng38pndegetwqzuawluu0vl9c0mp52wk50zhj2slncnrwn79wcuqqvuqvzaytu5v6py2t5cm2grjz78t8ge265t2dnyenspep0ake99355ncmam47f94gjzfxvhxtz7vndk6vhqrn77vj9lxnfsj4tx2m3dvpugrh35e8qvmtrzd50shgcpmwmqnyaezrgk2jsstw8xsdwls23ze2we3r9w63axx92d0jmpm6vnvreqn7cup2n6cfpk7jukv0fg0r4dsv48p36ylxh862wkejdgmm9mh8n6jptp9khh9pjmu84gut5qxq0fvke0xvanlwetrgvx04g46z8mzfzeqqg8xwr9kmzn7ay4c3z8f9ta243txc2yrev5dmupz5nhy0mvnxtlgxj52aa4ajefet60et5qgzx9r76tlxssla6ys3hshp7zj2eem54v5y7asa6pu323md4g9y9h6k5q3yquphs5sjww9yqlgjh8dykd3sa4he73rwtxywe9jvk74wy37uzryggee2jc29j2yqpnr24qqgk4hj76kpt5h0ngnymj98jtuuu4mewzugsuyyunvew6mq60jagdx8fzjppav95hvxzu2qznegkvtc77rcuxkrlk2500x0zus56pvvwq9wrv6qecszzvrd9eq3924q8arj9sydqdfg4pjuat65y3vmkus5ejzepgtyahlua8hjzpvtvygtt2xkez7dwqn0dgz6c4w64ejjkl2cfmdc3kskug5r2qtukg92qxtklry2pqvhwffmhzte7pkh08jtjmn4m6rpwa05t3sh3s6dhcx34qsd57t3dxrvpqynfj3w02g5zsvwphwas48ttsl2eunh6vgkt2q06d86w46w462n6j3q8dva2klg2mxz4p6x5ly75z7csfgrhu9xhlvckgjagu7666s26qvapsj6","file_key":"8PHy8/T19vf4+fr7/P3+/w==","tag":"A2/FfA","argument":"32YrvwXIyez5zSoZxqbUn2kBxa6K6IbEIDcMcn0DmxDe1sa19RSJynHI55211XK2a9D2tb7g5KH2mpJoMAwiOwEMTExjdjDAa5SQgg8mXxsgKjVcLRurAVe/E3A6gRL9V1YTz6bUFmnVmtBOH2DuIM8L/PrP+vWsnBKbujiwzoE4EXG0nUSFNS0TMczXozgHXFjk4i2sQzgfGHAjS8dUXjxeo/E2OUg4jJ/+JLT/5YYHEijIskc23hVYBU66eS/l4Ed+nQSHf8+VSNhCamgLVU/RPun1WUPr4SnGeH4vcmnDrJ6pxzXnEj/zmDEuWW7vuoJ5OHUKZ9fR3+/MzIXmVW9lsWxexGTbv5xJjzcp/GcyVHQrdi1FaQVn68CAg16yqvSlYtcu3MgVMwGALH84/2WJyC0rDRollVI3IpUniyma+/z/ZchyOZiZ6/Y18Dq5HnR53aAbpOd+OxHLrTk6UEc0LWFBMWLqlBuZwZbzq6S+X/dZqFNAX3bu25nKRzvWC+raNvb47I+CXGRvXelfRm398q37KBIA2qdjD/UP+b8d+IblHPX0ihIklDIBJ7w6RVm+q+tRWprHFutrLws35sDTz97juYDQrf0Jo4y0xY7Dk/uxDg8YChuOSoQID6y1QBEhrOWRaTiF4t6gGOIU18rlALb5RTEkiC4Ce+9pvzKwZ+YsOdAakKmlCnvJk+OjSf7uA8jV6ZATSSGaoa5yR/30xCrxigLCUydayEhycjeq7cdWnzgwsxVMGTS9RECLQMue4Ah3Rd8C2PrymYzImbmaK+oBNWG35fZhi0XKAdT1M7wFwLiYDfMyZXw+HW9SMHD93Ws4fEinTGAO2M9XCEmTzWFHBLRVAS9178TJPRP+nKjkEgiHnzI9QHlMDsgbJWotWpA5VfUfQVTrEEXxjWmOQTnrMN/QBiRYPVvU8AAjp2jIIIymz8ZXLQ8gSvPZFGM6KS9GPHzCyTz7sBxOzZOT0KNrPpZkQ1RPTAdI/K+5wkyNnXbo0NFvCh5jc3fVn5yL8AT0Y9g4Fk4ISuFHWQGUajdNi27gWhcKlZ8sABzGPNyNguHnBWnERKDNGWXCO1+vdsJ3kKuUSpFVqudmzK7Kq3eThpKwJv+ZV/a3ma2nEYrnxD+rbPiOoCUZqZ3GwioQ61Uy61x+87WmqpvJKRHsb2CPRYo2dTKhKVW3Aw/wf8dTUVSLMceKbXtVZ1vcVj+HreZcIiUg62cDgTf8OtxELaevXppgm8mhbdloqhfKBCvuUDsXl7ArQewgWOOJtHe9CGHyIwJAjFCFApb+eAMQCS9HHDKJ+Ng/t5bKdgKXiR2p0dXphrZT+qnHwgKcQnzYE8NkLAaugoOh/jFRCMXcWSi0ZyqS0oVzsK+dVOme6XcRMYSunnLwjR6c6s/JUc0HwQqgjOSb1bgSChP7pHHtakCMDE7pTWQLtJG4fbgEwbRUjd6O5AAtts5Q0FblMCjbkkaOZbOTQ7jQhqKSxEClQpll5ywkFsd4T4l6+SmEaDa9HEKzz75be+HnhORv0g","body":"gBsCCbSKGOlkc11v3cBsiVH/DJhkTTSUh1sAFg0XEBE=","legacy_tag":"MOSKlA","legacy_body":"CqsMhbaCfDcUpl/HldBJw9dpj4G2WvZWgoeiRz/8FKs="}}`

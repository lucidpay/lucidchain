package note

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/lucidpay/lucidchain/x/shield/zk"
)

// Wire format of one note ciphertext, identical in length for every output (real or dummy):
//
//	kem_ct (1088) || AES-256-GCM(plaintext 256 B) (256 + 16)   = 1360 bytes
//
// Plaintext: [0] version | [1..9) value u64 LE | [9..49) rand 10 x u32 LE | [49] memo_len | memo | zeros.
// rho is not sent: it is the nullifier of the input with the same index, which the recipient reads
// from the transaction. The chain never looks inside; the proof does not cover these bytes' contents,
// so a recipient MUST re-derive the commitment after decrypting (Decrypt does).
const (
	PlaintextBytes  = 256
	CiphertextBytes = mlkem.CiphertextSize768 + PlaintextBytes + 16
	MaxMemoBytes    = 200
	noteVersion     = 1
	domKDF          = "lucidchain/shield/v1/note-kdf"
)

var (
	ErrNotForUs   = errors.New("note: ciphertext is not a valid note for this wallet")
	ErrMemoTooBig = errors.New("note: memo too long")
)

// Note is a decrypted, verified note. Everything needed to spend it is here.
type Note struct {
	Value uint64
	Asset uint32
	Rho   zk.Digest // nullifier of input j
	Rand  zk.NoteRand
	Memo  []byte
}

func aeadFor(ss, ekBytes, kemCT []byte) (cipher.AEAD, []byte, error) {
	h := sha256.Sum256(ekBytes)
	x := shake(domKDF, append(append(append([]byte{}, ss...), h[:]...), kemCT...))
	key, nonce := make([]byte, 32), make([]byte, 12)
	x.Read(key)
	x.Read(nonce)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	g, err := cipher.NewGCM(blk)
	return g, nonce, err
}

// aad binds a ciphertext to its chain, output slot and commitment, so it cannot be moved.
func aad(chainID string, j int, cm zk.Digest) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(chainID)))
	b = append(b, chainID...)
	b = append(b, byte(j))
	return append(b, digestBytes(cm)...)
}

func seal(ek *mlkem.EncapsulationKey768, pt []byte, ad []byte) ([]byte, error) {
	ss, kemCT := ek.Encapsulate()
	g, nonce, err := aeadFor(ss, ek.Bytes(), kemCT)
	if err != nil {
		return nil, err
	}
	return g.Seal(kemCT, nonce, pt, ad), nil // kemCT || ciphertext || tag
}

// Encrypt encrypts a note for the recipient address. j is the output slot, cm its commitment.
func Encrypt(to Address, n Note, chainID string, j int, cm zk.Digest) ([]byte, error) {
	if len(n.Memo) > MaxMemoBytes {
		return nil, ErrMemoTooBig
	}
	pt := make([]byte, PlaintextBytes)
	pt[0] = noteVersion
	binary.LittleEndian.PutUint64(pt[1:], n.Value)
	for i, x := range n.Rand {
		binary.LittleEndian.PutUint32(pt[9+4*i:], x)
	}
	pt[49] = byte(len(n.Memo))
	copy(pt[50:], n.Memo)
	return seal(to.Enc, pt, aad(chainID, j, cm))
}

// Dummy returns a ciphertext of the same length and shape for a dummy output: encrypted to a
// throwaway key that is discarded, with a random plaintext. It decrypts for nobody.
func Dummy(chainID string, j int, cm zk.Digest) ([]byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	pt := make([]byte, PlaintextBytes)
	if _, err := rand.Read(pt); err != nil {
		return nil, err
	}
	return seal(dk.EncapsulationKey(), pt, aad(chainID, j, cm))
}

// Decrypt tries to read output j. rho is the nullifier of input j and asset the transaction's asset
// (both public). It returns ErrNotForUs for anything that is not a valid note for this wallet, whether
// foreign, corrupt or maliciously inconsistent: the commitment is recomputed and must equal cm.
func (k *Keys) Decrypt(ct []byte, chainID string, j int, cm zk.Digest, rho zk.Digest, asset uint32) (*Note, error) {
	if len(ct) != CiphertextBytes {
		return nil, ErrNotForUs
	}
	kemCT, body := ct[:mlkem.CiphertextSize768], ct[mlkem.CiphertextSize768:]
	ss, err := k.Dec.Decapsulate(kemCT) // implicit rejection: a wrong key gives a random secret, not an error
	if err != nil {
		return nil, ErrNotForUs
	}
	g, nonce, err := aeadFor(ss, k.Dec.EncapsulationKey().Bytes(), kemCT)
	if err != nil {
		return nil, err
	}
	pt, err := g.Open(nil, nonce, body, aad(chainID, j, cm))
	if err != nil || len(pt) != PlaintextBytes || pt[0] != noteVersion {
		return nil, ErrNotForUs
	}
	n := &Note{Value: binary.LittleEndian.Uint64(pt[1:]), Asset: asset, Rho: rho}
	for i := range n.Rand {
		n.Rand[i] = binary.LittleEndian.Uint32(pt[9+4*i:])
	}
	ml := int(pt[49])
	if ml > MaxMemoBytes || !zk.IsCanonical(n.Rand[:]) {
		return nil, ErrNotForUs
	}
	n.Memo = append([]byte(nil), pt[50:50+ml]...)
	if zk.NoteCommitment(&k.PK, n.Value, asset, &rho, &n.Rand) != cm {
		return nil, ErrNotForUs // authentic ciphertext, but not the note the chain committed to
	}
	return n, nil
}

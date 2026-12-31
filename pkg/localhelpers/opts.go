package localhelpers

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"
	"math"

	"github.com/otpki/iogo/crypto/x509"

	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	"github.com/otpki/otpki/pkg/converters"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func SerializeSignerOpts(opts crypto.SignerOpts) (*anypb.Any, error) {
	if opts == nil {
		return nil, nil
	}
	switch o := opts.(type) {
	case crypto.Hash:
		hash, err := protoHash(o)
		if err != nil {
			return nil, err
		}
		return anypb.New(wrapperspb.UInt32(hash))
	case *rsa.PSSOptions:
		saltLength, err := protoOptionInt32("PSS salt length", o.SaltLength)
		if err != nil {
			return nil, err
		}
		hash, err := protoHash(o.Hash)
		if err != nil {
			return nil, err
		}
		return anypb.New(&keyPB.RSAPSSOptions{
			SaltLength: saltLength,
			Hash:       hash,
		})
	case *ed25519.Options:
		hash, err := protoHash(o.Hash)
		if err != nil {
			return nil, err
		}
		return anypb.New(&keyPB.Ed25519Options{
			Hash:    hash,
			Context: o.Context,
		})
	case *x509.ExtendedSignerOpts:
		innerOpts, err := SerializeSignerOpts(o.SignerOpts)
		if err != nil {
			return nil, err
		}
		sigAlg, err := converters.ConvertSignatureAlgorithmToProto(o.SignatureAlgorithm)
		if err != nil {
			return nil, err
		}
		return anypb.New(&keyPB.ExtendedSignOptions{
			SignatureAlgorithm: sigAlg,
			Opts:               innerOpts,
		})
	default:
		if h := o.HashFunc(); h != 0 {
			return SerializeSignerOpts(h)
		}
	}
	return nil, nil
}

func DeserializeSignerOpts(anyOpts *anypb.Any) (crypto.SignerOpts, error) {
	if anyOpts == nil {
		return nil, nil
	}
	// crypto.Hash
	uintVal := &wrapperspb.UInt32Value{}
	if err := anyOpts.UnmarshalTo(uintVal); err == nil {
		return crypto.Hash(uintVal.Value), nil
	}
	// RSA PSS
	pssOpts := &keyPB.RSAPSSOptions{}
	if err := anyOpts.UnmarshalTo(pssOpts); err == nil {
		return &rsa.PSSOptions{
			SaltLength: int(pssOpts.SaltLength),
			Hash:       crypto.Hash(pssOpts.Hash),
		}, nil
	}
	// Ed25519
	edOpts := &keyPB.Ed25519Options{}
	if err := anyOpts.UnmarshalTo(edOpts); err == nil {
		return &ed25519.Options{
			Hash:    crypto.Hash(edOpts.Hash),
			Context: edOpts.Context,
		}, nil
	}
	// Extended
	exOpts := &keyPB.ExtendedSignOptions{}
	if err := anyOpts.UnmarshalTo(exOpts); err == nil {
		innerOpts, err := DeserializeSignerOpts(exOpts.GetOpts())
		if err != nil {
			return nil, err
		}
		sigAlg, err := converters.ConvertProtoToSignatureAlgorithm(exOpts.GetSignatureAlgorithm())
		if err != nil {
			return nil, err
		}
		return &x509.ExtendedSignerOpts{
			SignatureAlgorithm: sigAlg,
			SignerOpts:         innerOpts,
		}, nil
	}
	return nil, nil
}

func SerializeDecrypterOpts(opts crypto.DecrypterOpts) (*anypb.Any, error) {
	if opts == nil {
		return nil, nil
	}
	switch o := opts.(type) {
	case *rsa.OAEPOptions:
		hash, err := protoHash(o.Hash)
		if err != nil {
			return nil, err
		}
		return anypb.New(&keyPB.RSAOAEPOptions{
			Hash:  hash,
			Label: o.Label,
		})
	case *rsa.PKCS1v15DecryptOptions: //nolint:staticcheck // Preserve explicitly requested legacy decryption options across plugin boundaries.
		keyLength, err := protoOptionInt32("PKCS#1 session key length", o.SessionKeyLen)
		if err != nil {
			return nil, err
		}
		return anypb.New(&keyPB.RSAPKCS1V15DecryptOptions{
			SessionKeyLen: keyLength,
		})
	default:
		return nil, nil
	}
}

func protoHash(hash crypto.Hash) (uint32, error) {
	if hash > math.MaxUint32 {
		return 0, fmt.Errorf("hash identifier %d exceeds uint32 range", hash)
	}
	return uint32(hash), nil
}

func protoOptionInt32(name string, value int) (int32, error) {
	if value < math.MinInt32 || value > math.MaxInt32 {
		return 0, fmt.Errorf("%s %d exceeds int32 range", name, value)
	}
	return int32(value), nil
}

func DeserializeDecrypterOpts(anyOpts *anypb.Any) (crypto.DecrypterOpts, error) {
	if anyOpts == nil {
		return nil, nil
	}

	// RSA OAEP
	oaepOpts := &keyPB.RSAOAEPOptions{}
	if err := anyOpts.UnmarshalTo(oaepOpts); err == nil {
		return &rsa.OAEPOptions{
			Hash:  crypto.Hash(oaepOpts.Hash),
			Label: oaepOpts.Label,
		}, nil
	}

	// RSA PKCS1v15
	pkcsOpts := &keyPB.RSAPKCS1V15DecryptOptions{}
	if err := anyOpts.UnmarshalTo(pkcsOpts); err == nil {
		return &rsa.PKCS1v15DecryptOptions{ //nolint:staticcheck // Preserve explicitly requested legacy decryption options across plugin boundaries.
			SessionKeyLen: int(pkcsOpts.SessionKeyLen),
		}, nil
	}

	return nil, nil
}

package localhelpers

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"math/big"
	"sync"

	"github.com/cloudflare/circl/ecc/brainpool"
	"github.com/cloudflare/circl/ecc/nist"
	"github.com/cloudflare/circl/ecc/secg"
	"github.com/cloudflare/circl/ecc/x962"
	"github.com/cloudflare/circl/ecc/x963"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/dilithium/mode2"
	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/cloudflare/circl/sign/dilithium/mode5"
	circlEcdsa "github.com/cloudflare/circl/sign/ecdsa"
	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/helpers"
	"github.com/samber/oops"

	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
)

var PublicKeyTypes = map[x509.PublicKeyAlgorithm][]keyPB.KeyType{
	x509.RSA: {
		keyPB.KeyType_KEY_TYPE_RSA_1024,
		keyPB.KeyType_KEY_TYPE_RSA_1536,
		keyPB.KeyType_KEY_TYPE_RSA_2048,
		keyPB.KeyType_KEY_TYPE_RSA_3072,
		keyPB.KeyType_KEY_TYPE_RSA_4096,
		keyPB.KeyType_KEY_TYPE_RSA_6144,
		keyPB.KeyType_KEY_TYPE_RSA_8192,
	},
	x509.DSA: {},
	x509.ECDSA: {
		keyPB.KeyType_KEY_TYPE_ECDSA_P192,
		keyPB.KeyType_KEY_TYPE_ECDSA_P224,
		keyPB.KeyType_KEY_TYPE_ECDSA_P256,
		keyPB.KeyType_KEY_TYPE_ECDSA_P384,
		keyPB.KeyType_KEY_TYPE_ECDSA_P521,
		keyPB.KeyType_KEY_TYPE_ECDSA_B163,
		keyPB.KeyType_KEY_TYPE_ECDSA_K163,
		keyPB.KeyType_KEY_TYPE_ECDSA_B233,
		keyPB.KeyType_KEY_TYPE_ECDSA_K233,
		keyPB.KeyType_KEY_TYPE_ECDSA_B283,
		keyPB.KeyType_KEY_TYPE_ECDSA_K283,
		keyPB.KeyType_KEY_TYPE_ECDSA_B409,
		keyPB.KeyType_KEY_TYPE_ECDSA_K409,
		keyPB.KeyType_KEY_TYPE_ECDSA_B571,
		keyPB.KeyType_KEY_TYPE_ECDSA_K571,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P160T1,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P192T1,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P224T1,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P256T1,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P320T1,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P384T1,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P512T1,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P160R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P192R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P224R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P256R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P320R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P384R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_BP_P512R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECP192R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECP224R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECP256R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECP384R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECP521R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT113R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT113R2,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT131R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT131R2,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT163K1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT163R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT163R2,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT193R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT193R2,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT233K1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT233R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT239K1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT283K1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT283R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT409K1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT409R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT571K1,
		keyPB.KeyType_KEY_TYPE_ECDSA_SECT571R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_PRIME192V1,
		keyPB.KeyType_KEY_TYPE_ECDSA_PRIME192V2,
		keyPB.KeyType_KEY_TYPE_ECDSA_PRIME192V3,
		keyPB.KeyType_KEY_TYPE_ECDSA_PRIME239V1,
		keyPB.KeyType_KEY_TYPE_ECDSA_PRIME239V2,
		keyPB.KeyType_KEY_TYPE_ECDSA_PRIME239V3,
		keyPB.KeyType_KEY_TYPE_ECDSA_PRIME256V1,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2PNG176W1,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2PNG163V1,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2PNG163V2,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2PNG163V3,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2PNG208W1,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB191V3,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB191V2,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB191V1,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB239V3,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB239V2,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB239V1,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2PNB272W1,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2PNB304W1,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2PNB368W1,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB359V1,
		keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB431R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIP224R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIP384R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIP521R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT163K1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT163R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT163R2,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT193R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT193R2,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT233K1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT233R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT239K1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT283K1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT283R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT409K1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT409R1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT571K1,
		keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT571R1,
	},
	x509.Ed25519:    {keyPB.KeyType_KEY_TYPE_ED25519},
	x509.Ed448:      {keyPB.KeyType_KEY_TYPE_ED448},
	x509.Dilithium2: {keyPB.KeyType_KEY_TYPE_DILITHIUM_2},
	x509.Dilithium3: {keyPB.KeyType_KEY_TYPE_DILITHIUM_3},
	x509.Dilithium5: {keyPB.KeyType_KEY_TYPE_DILITHIUM_5},
	x509.MLDSA: {
		keyPB.KeyType_KEY_TYPE_MLDSA_44,
		keyPB.KeyType_KEY_TYPE_MLDSA_65,
		keyPB.KeyType_KEY_TYPE_MLDSA_87,
	},
	x509.SLHDSASHA128s:   {keyPB.KeyType_KEY_TYPE_SLHDSA_SHA128S},
	x509.SLHDSASHAKE128s: {keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE128S},
	x509.SLHDSASHA128f:   {keyPB.KeyType_KEY_TYPE_SLHDSA_SHA128F},
	x509.SLHDSASHAKE128f: {keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE128F},
	x509.SLHDSASHA192s:   {keyPB.KeyType_KEY_TYPE_SLHDSA_SHA192S},
	x509.SLHDSASHAKE192s: {keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE192S},
	x509.SLHDSASHA192f:   {keyPB.KeyType_KEY_TYPE_SLHDSA_SHA192F},
	x509.SLHDSASHAKE192f: {keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE192F},
	x509.SLHDSASHA256s:   {keyPB.KeyType_KEY_TYPE_SLHDSA_SHA256S},
	x509.SLHDSASHAKE256s: {keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE256S},
	x509.SLHDSASHA256f:   {keyPB.KeyType_KEY_TYPE_SLHDSA_SHA256F},
	x509.SLHDSASHAKE256f: {keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE256F},
}

var RSASigningAlgorithms = []x509.SignatureAlgorithm{
	x509.SHA1WithRSA,
	x509.SHA256WithRSA,
	x509.SHA384WithRSA,
	x509.SHA512WithRSA,
	x509.SHA256WithRSAPSS,
	x509.SHA384WithRSAPSS,
	x509.SHA512WithRSAPSS,
	x509.SHAKE128WithRSAPSS,
	x509.SHAKE256WithRSAPSS,
	x509.SHA3256WithRSA,
	x509.SHA3384WithRSA,
	x509.SHA3512WithRSA,
}

var ECDSASigningAlgorithms = []x509.SignatureAlgorithm{
	x509.ECDSAWithSHA1,
	x509.ECDSAWithSHA256,
	x509.ECDSAWithSHA384,
	x509.ECDSAWithSHA512,
	x509.ECDSAWithSHAKE128,
	x509.ECDSAWithSHAKE256,
	x509.ECDSAWithSHA3256,
	x509.ECDSAWithSHA3384,
	x509.ECDSAWithSHA3512,
}

func genericGenRSA(rand io.Reader, bits int) (crypto.PublicKey, crypto.PrivateKey, error) {
	priv, err := rsa.GenerateKey(rand, bits)
	if err != nil {
		return nil, nil, err
	}
	return priv.Public(), priv, nil
}

func genericGenECDSA(rand io.Reader, curve elliptic.Curve) (crypto.PublicKey, crypto.PrivateKey, error) {
	priv, err := circlEcdsa.GenerateKey(curve, rand)
	if err != nil {
		return nil, nil, err
	}
	return priv.Public(), priv, nil
}

func genericGenMLDSA(params mldsa.Parameters) (crypto.PublicKey, crypto.PrivateKey, error) {
	priv, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, nil, err
	}
	return priv.Public(), priv, nil
}

type KeyDataEntry struct {
	CompatibleSigningAlgorithms []x509.SignatureAlgorithm
	PublicKeyAlgorithm          x509.PublicKeyAlgorithm
	IsPostQuantum               bool
	BitSize                     int
	Curve                       elliptic.Curve
	GenerateKey                 func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error)
}

var KeyInformation = map[keyPB.KeyType]*KeyDataEntry{
	keyPB.KeyType_KEY_TYPE_RSA_1024:         {BitSize: 1024},
	keyPB.KeyType_KEY_TYPE_RSA_1536:         {BitSize: 1536},
	keyPB.KeyType_KEY_TYPE_RSA_2048:         {BitSize: 2048},
	keyPB.KeyType_KEY_TYPE_RSA_3072:         {BitSize: 3072},
	keyPB.KeyType_KEY_TYPE_RSA_4096:         {BitSize: 4096},
	keyPB.KeyType_KEY_TYPE_RSA_6144:         {BitSize: 6144},
	keyPB.KeyType_KEY_TYPE_RSA_8192:         {BitSize: 8192},
	keyPB.KeyType_KEY_TYPE_ECDSA_P192:       {BitSize: 192, Curve: nist.P192()},
	keyPB.KeyType_KEY_TYPE_ECDSA_P224:       {BitSize: 224, Curve: nist.P224()},
	keyPB.KeyType_KEY_TYPE_ECDSA_P256:       {BitSize: 256, Curve: nist.P256()},
	keyPB.KeyType_KEY_TYPE_ECDSA_P384:       {BitSize: 384, Curve: nist.P384()},
	keyPB.KeyType_KEY_TYPE_ECDSA_P521:       {BitSize: 521, Curve: nist.P521()},
	keyPB.KeyType_KEY_TYPE_ECDSA_B163:       {BitSize: 163, Curve: nist.B163()},
	keyPB.KeyType_KEY_TYPE_ECDSA_K163:       {BitSize: 163, Curve: nist.K163()},
	keyPB.KeyType_KEY_TYPE_ECDSA_B233:       {BitSize: 233, Curve: nist.B233()},
	keyPB.KeyType_KEY_TYPE_ECDSA_K233:       {BitSize: 233, Curve: nist.K233()},
	keyPB.KeyType_KEY_TYPE_ECDSA_B283:       {BitSize: 283, Curve: nist.B283()},
	keyPB.KeyType_KEY_TYPE_ECDSA_K283:       {BitSize: 283, Curve: nist.K283()},
	keyPB.KeyType_KEY_TYPE_ECDSA_B409:       {BitSize: 409, Curve: nist.B409()},
	keyPB.KeyType_KEY_TYPE_ECDSA_K409:       {BitSize: 409, Curve: nist.K409()},
	keyPB.KeyType_KEY_TYPE_ECDSA_B571:       {BitSize: 571, Curve: nist.B571()},
	keyPB.KeyType_KEY_TYPE_ECDSA_K571:       {BitSize: 571, Curve: nist.K571()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P160T1:  {BitSize: 160, Curve: brainpool.P160t1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P192T1:  {BitSize: 192, Curve: brainpool.P192t1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P224T1:  {BitSize: 224, Curve: brainpool.P224t1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P256T1:  {BitSize: 256, Curve: brainpool.P256t1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P320T1:  {BitSize: 320, Curve: brainpool.P320t1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P384T1:  {BitSize: 384, Curve: brainpool.P384t1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P512T1:  {BitSize: 512, Curve: brainpool.P512t1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P160R1:  {BitSize: 160, Curve: brainpool.P160r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P192R1:  {BitSize: 192, Curve: brainpool.P192r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P224R1:  {BitSize: 224, Curve: brainpool.P224r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P256R1:  {BitSize: 256, Curve: brainpool.P256r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P320R1:  {BitSize: 320, Curve: brainpool.P320r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P384R1:  {BitSize: 384, Curve: brainpool.P384r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_BP_P512R1:  {BitSize: 512, Curve: brainpool.P512r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECP192R1:  {BitSize: 192, Curve: secg.Secp192r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECP224R1:  {BitSize: 224, Curve: secg.Secp224r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECP256R1:  {BitSize: 256, Curve: secg.Secp256r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECP384R1:  {BitSize: 384, Curve: secg.Secp384r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECP521R1:  {BitSize: 521, Curve: secg.Secp521r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT113R1:  {BitSize: 113, Curve: secg.Sect113r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT113R2:  {BitSize: 113, Curve: secg.Sect113r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT131R1:  {BitSize: 131, Curve: secg.Sect131r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT131R2:  {BitSize: 131, Curve: secg.Sect131r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT163K1:  {BitSize: 163, Curve: secg.Sect163k1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT163R1:  {BitSize: 163, Curve: secg.Sect163r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT163R2:  {BitSize: 163, Curve: secg.Sect163r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT193R1:  {BitSize: 193, Curve: secg.Sect193r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT193R2:  {BitSize: 193, Curve: secg.Sect193r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT233K1:  {BitSize: 233, Curve: secg.Sect233k1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT233R1:  {BitSize: 233, Curve: secg.Sect233r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT239K1:  {BitSize: 239, Curve: secg.Sect239k1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT283K1:  {BitSize: 283, Curve: secg.Sect283k1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT283R1:  {BitSize: 283, Curve: secg.Sect283r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT409K1:  {BitSize: 409, Curve: secg.Sect409k1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT409R1:  {BitSize: 409, Curve: secg.Sect409r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT571K1:  {BitSize: 571, Curve: secg.Sect571k1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_SECT571R1:  {BitSize: 571, Curve: secg.Sect571r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_PRIME192V1: {BitSize: 192, Curve: x962.Prime192v1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_PRIME192V2: {BitSize: 192, Curve: x962.Prime192v2()},
	keyPB.KeyType_KEY_TYPE_ECDSA_PRIME192V3: {BitSize: 192, Curve: x962.Prime192v3()},
	keyPB.KeyType_KEY_TYPE_ECDSA_PRIME239V1: {BitSize: 239, Curve: x962.Prime239v1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_PRIME239V2: {BitSize: 239, Curve: x962.Prime239v2()},
	keyPB.KeyType_KEY_TYPE_ECDSA_PRIME239V3: {BitSize: 239, Curve: x962.Prime239v3()},
	keyPB.KeyType_KEY_TYPE_ECDSA_PRIME256V1: {BitSize: 256, Curve: x962.Prime256v1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2PNG176W1: {BitSize: 176, Curve: x962.C2pnb176w1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2PNG163V1: {BitSize: 163, Curve: x962.C2pnb163v1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2PNG163V2: {BitSize: 163, Curve: x962.C2pnb163v2()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2PNG163V3: {BitSize: 163, Curve: x962.C2pnb163v3()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2PNG208W1: {BitSize: 208, Curve: x962.C2pnb208w1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB191V3: {BitSize: 191, Curve: x962.C2tnb191v3()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB191V2: {BitSize: 191, Curve: x962.C2tnb191v2()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB191V1: {BitSize: 191, Curve: x962.C2tnb191v1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB239V3: {BitSize: 239, Curve: x962.C2tnb239v3()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB239V2: {BitSize: 239, Curve: x962.C2tnb239v2()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB239V1: {BitSize: 239, Curve: x962.C2tnb239v1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2PNB272W1: {BitSize: 272, Curve: x962.C2pnb272w1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2PNB304W1: {BitSize: 304, Curve: x962.C2pnb304w1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2PNB368W1: {BitSize: 368, Curve: x962.C2pnb368w1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB359V1: {BitSize: 359, Curve: x962.C2tnb359v1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_C2TNB431R1: {BitSize: 431, Curve: x962.C2tnb431r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIP224R1: {BitSize: 224, Curve: x963.Ansip224r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIP384R1: {BitSize: 384, Curve: x963.Ansip384r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIP521R1: {BitSize: 521, Curve: x963.Ansip521r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT163K1: {BitSize: 163, Curve: x963.Ansit163k1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT163R1: {BitSize: 163, Curve: x963.Ansit163r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT163R2: {BitSize: 163, Curve: x963.Ansit163r2()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT193R1: {BitSize: 193, Curve: x963.Ansit193r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT193R2: {BitSize: 193, Curve: x963.Ansit193r2()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT233K1: {BitSize: 233, Curve: x963.Ansit233k1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT233R1: {BitSize: 233, Curve: x963.Ansit233r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT239K1: {BitSize: 239, Curve: x963.Ansit239k1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT283K1: {BitSize: 283, Curve: x963.Ansit283k1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT283R1: {BitSize: 283, Curve: x963.Ansit283r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT409K1: {BitSize: 409, Curve: x963.Ansit409k1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT409R1: {BitSize: 409, Curve: x963.Ansit409r1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT571K1: {BitSize: 571, Curve: x963.Ansit571k1()},
	keyPB.KeyType_KEY_TYPE_ECDSA_ANSIT571R1: {BitSize: 571, Curve: x963.Ansit571r1()},
	keyPB.KeyType_KEY_TYPE_ED25519: {
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.PureEd25519},
		PublicKeyAlgorithm:          x509.Ed25519,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return ed25519.GenerateKey(rand)
		},
	},
	keyPB.KeyType_KEY_TYPE_ED448: {
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.PureEd448},
		PublicKeyAlgorithm:          x509.Ed448,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return ed448.GenerateKey(rand)
		},
	},
	keyPB.KeyType_KEY_TYPE_DILITHIUM_2: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.PureDilithium2},
		PublicKeyAlgorithm:          x509.Dilithium2,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return mode2.GenerateKey(rand)
		},
	},
	keyPB.KeyType_KEY_TYPE_DILITHIUM_3: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.PureDilithium3},
		PublicKeyAlgorithm:          x509.Dilithium3,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return mode3.GenerateKey(rand)
		},
	},
	keyPB.KeyType_KEY_TYPE_DILITHIUM_5: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.PureDilithium5},
		PublicKeyAlgorithm:          x509.Dilithium5,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return mode5.GenerateKey(rand)
		},
	},
	keyPB.KeyType_KEY_TYPE_MLDSA_44: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.MLDSA44},
		PublicKeyAlgorithm:          x509.MLDSA,
		GenerateKey: func(_ io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return genericGenMLDSA(mldsa.MLDSA44())
		},
	},
	keyPB.KeyType_KEY_TYPE_MLDSA_65: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.MLDSA65},
		PublicKeyAlgorithm:          x509.MLDSA,
		GenerateKey: func(_ io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return genericGenMLDSA(mldsa.MLDSA65())
		},
	},
	keyPB.KeyType_KEY_TYPE_MLDSA_87: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.MLDSA87},
		PublicKeyAlgorithm:          x509.MLDSA,
		GenerateKey: func(_ io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return genericGenMLDSA(mldsa.MLDSA87())
		},
	},
	keyPB.KeyType_KEY_TYPE_SLHDSA_SHA128S: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.SLHDSAWithSHA128s},
		PublicKeyAlgorithm:          x509.SLHDSASHA128s,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return slhdsa.GenerateKey(rand, slhdsa.SHA2_128s)
		},
	},
	keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE128S: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.SLHDSAWithSHAKE128s},
		PublicKeyAlgorithm:          x509.SLHDSASHAKE128s,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return slhdsa.GenerateKey(rand, slhdsa.SHAKE_128s)
		},
	},
	keyPB.KeyType_KEY_TYPE_SLHDSA_SHA128F: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.SLHDSAWithSHA128f},
		PublicKeyAlgorithm:          x509.SLHDSASHA128f,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return slhdsa.GenerateKey(rand, slhdsa.SHA2_128f)
		},
	},
	keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE128F: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.SLHDSAWithSHAKE128f},
		PublicKeyAlgorithm:          x509.SLHDSASHAKE128f,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return slhdsa.GenerateKey(rand, slhdsa.SHAKE_128f)
		},
	},
	keyPB.KeyType_KEY_TYPE_SLHDSA_SHA192S: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.SLHDSAWithSHA192s},
		PublicKeyAlgorithm:          x509.SLHDSASHA192s,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return slhdsa.GenerateKey(rand, slhdsa.SHA2_192s)
		},
	},
	keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE192S: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.SLHDSAWithSHAKE192s},
		PublicKeyAlgorithm:          x509.SLHDSASHAKE192s,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return slhdsa.GenerateKey(rand, slhdsa.SHAKE_192s)
		},
	},
	keyPB.KeyType_KEY_TYPE_SLHDSA_SHA192F: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.SLHDSAWithSHA192f},
		PublicKeyAlgorithm:          x509.SLHDSASHA192f,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return slhdsa.GenerateKey(rand, slhdsa.SHA2_192f)
		},
	},
	keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE192F: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.SLHDSAWithSHAKE192f},
		PublicKeyAlgorithm:          x509.SLHDSASHAKE192f,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return slhdsa.GenerateKey(rand, slhdsa.SHAKE_192f)
		},
	},
	keyPB.KeyType_KEY_TYPE_SLHDSA_SHA256S: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.SLHDSAWithSHA256s},
		PublicKeyAlgorithm:          x509.SLHDSASHA256s,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return slhdsa.GenerateKey(rand, slhdsa.SHA2_256s)
		},
	},
	keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE256S: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.SLHDSAWithSHAKE256s},
		PublicKeyAlgorithm:          x509.SLHDSASHAKE256s,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return slhdsa.GenerateKey(rand, slhdsa.SHAKE_256s)
		},
	},
	keyPB.KeyType_KEY_TYPE_SLHDSA_SHA256F: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.SLHDSAWithSHA256f},
		PublicKeyAlgorithm:          x509.SLHDSASHA256f,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return slhdsa.GenerateKey(rand, slhdsa.SHA2_256f)
		},
	},
	keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE256F: {
		IsPostQuantum:               true,
		CompatibleSigningAlgorithms: []x509.SignatureAlgorithm{x509.SLHDSAWithSHAKE256f},
		PublicKeyAlgorithm:          x509.SLHDSASHAKE256f,
		GenerateKey: func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
			return slhdsa.GenerateKey(rand, slhdsa.SHAKE_256f)
		},
	},
}

func GetRSAKeyTypeByBitLength(bitLen int) (keyPB.KeyType, error) {
	for _, keyType := range PublicKeyTypes[x509.RSA] {
		if keyData, ok := KeyInformation[keyType]; ok {
			if keyData.BitSize == bitLen {
				return keyType, nil
			}
		}
	}
	return 0, oops.In(helpers.ServiceName).Errorf("no key type found for bit length %d", bitLen)
}

func bigIntEqual(a, b *big.Int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Cmp(b) == 0
}

func GetECDSAKeyTypeByCurve(curve elliptic.Curve) (keyPB.KeyType, error) {
	for _, keyType := range PublicKeyTypes[x509.ECDSA] {
		if keyData, ok := KeyInformation[keyType]; ok {
			if keyData.Curve != nil && curve != nil {
				kParams := curve.Params()
				infoParams := keyData.Curve.Params()

				// check all the parameters for the proper values
				// ignoring name; B is nil on curves that omit it (e.g. brainpool r)
				if kParams.BitSize == infoParams.BitSize &&
					bigIntEqual(kParams.P, infoParams.P) &&
					bigIntEqual(kParams.N, infoParams.N) &&
					bigIntEqual(kParams.B, infoParams.B) &&
					bigIntEqual(kParams.Gx, infoParams.Gx) &&
					bigIntEqual(kParams.Gy, infoParams.Gy) {
					return keyType, nil
				}
			}
		}
	}
	return 0, oops.In(helpers.ServiceName).Errorf("no key type found for curve %s", curve.Params().Name)
}

func GetExtendedKeyTypeByName(name string) (keyPB.KeyType, error) {
	switch name {
	case "Ed25519":
		return keyPB.KeyType_KEY_TYPE_ED25519, nil
	case "Ed448":
		return keyPB.KeyType_KEY_TYPE_ED448, nil
	case "Dilithium2":
		return keyPB.KeyType_KEY_TYPE_DILITHIUM_2, nil
	case "Dilithium3":
		return keyPB.KeyType_KEY_TYPE_DILITHIUM_3, nil
	case "Dilithium5":
		return keyPB.KeyType_KEY_TYPE_DILITHIUM_5, nil
	case "ML-KEM-768":
		return keyPB.KeyType_KEY_TYPE_MLKEM_768, nil
	case "ML-KEM-1024":
		return keyPB.KeyType_KEY_TYPE_MLKEM_1024, nil
	case "ML-DSA-44":
		return keyPB.KeyType_KEY_TYPE_MLDSA_44, nil
	case "ML-DSA-65":
		return keyPB.KeyType_KEY_TYPE_MLDSA_65, nil
	case "ML-DSA-87":
		return keyPB.KeyType_KEY_TYPE_MLDSA_87, nil
	case "SLH-DSA-SHA2-128s":
		return keyPB.KeyType_KEY_TYPE_SLHDSA_SHA128S, nil
	case "SLH-DSA-SHAKE-128s":
		return keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE128S, nil
	case "SLH-DSA-SHA2-128f":
		return keyPB.KeyType_KEY_TYPE_SLHDSA_SHA128F, nil
	case "SLH-DSA-SHAKE-128f":
		return keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE128F, nil
	case "SLH-DSA-SHA2-192s":
		return keyPB.KeyType_KEY_TYPE_SLHDSA_SHA192S, nil
	case "SLH-DSA-SHAKE-192s":
		return keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE192S, nil
	case "SLH-DSA-SHA2-192f":
		return keyPB.KeyType_KEY_TYPE_SLHDSA_SHA192F, nil
	case "SLH-DSA-SHAKE-192f":
		return keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE192F, nil
	case "SLH-DSA-SHA2-256s":
		return keyPB.KeyType_KEY_TYPE_SLHDSA_SHA256S, nil
	case "SLH-DSA-SHAKE-256s":
		return keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE256S, nil
	case "SLH-DSA-SHA2-256f":
		return keyPB.KeyType_KEY_TYPE_SLHDSA_SHA256F, nil
	case "SLH-DSA-SHAKE-256f":
		return keyPB.KeyType_KEY_TYPE_SLHDSA_SHAKE256F, nil
	default:
		return 0, oops.In(helpers.ServiceName).Errorf("no key type found for name %s", name)
	}
}

func DetermineKeyType(pKey any) (keyPB.KeyType, error) {
	switch k := pKey.(type) {
	case *rsa.PrivateKey:
		return GetRSAKeyTypeByBitLength(k.N.BitLen())
	case *rsa.PublicKey:
		// this is not compatible with the above call
		return GetRSAKeyTypeByBitLength(k.N.BitLen())
	case *ecdsa.PrivateKey:
		return GetECDSAKeyTypeByCurve(k.Curve)
	case *circlEcdsa.PrivateKey:
		pub, ok := k.Public().(*ecdsa.PublicKey)
		if !ok {
			break
		}
		return GetECDSAKeyTypeByCurve(pub.Curve)
	case *ecdsa.PublicKey:
		// this is not compatible with the above call
		return GetECDSAKeyTypeByCurve(k.Curve)
	case ed25519.PrivateKey, ed25519.PublicKey:
		return keyPB.KeyType_KEY_TYPE_ED25519, nil
	case *mldsa.PrivateKey:
		return mldsaKeyType(k.PublicKey().Parameters())
	case *mldsa.PublicKey:
		return mldsaKeyType(k.Parameters())
	case *mlkem.DecapsulationKey768, *mlkem.EncapsulationKey768:
		return keyPB.KeyType_KEY_TYPE_MLKEM_768, nil
	case *mlkem.DecapsulationKey1024, *mlkem.EncapsulationKey1024:
		return keyPB.KeyType_KEY_TYPE_MLKEM_1024, nil
	case sign.PrivateKey:
		return GetExtendedKeyTypeByName(k.Scheme().Name())
	case sign.PublicKey:
		return GetExtendedKeyTypeByName(k.Scheme().Name())
	}
	return 0, oops.In(helpers.ServiceName).New("could not find an appropriate key type for the given private key")
}

// mldsaKeyType maps an ML-DSA parameter set to its key type. ML-DSA keys are
// crypto/mldsa rather than circl, so they cannot go through
// GetExtendedKeyTypeByName.
func mldsaKeyType(params mldsa.Parameters) (keyPB.KeyType, error) {
	switch params {
	case mldsa.MLDSA44():
		return keyPB.KeyType_KEY_TYPE_MLDSA_44, nil
	case mldsa.MLDSA65():
		return keyPB.KeyType_KEY_TYPE_MLDSA_65, nil
	case mldsa.MLDSA87():
		return keyPB.KeyType_KEY_TYPE_MLDSA_87, nil
	}
	return 0, oops.In(helpers.ServiceName).Errorf("no key type found for ML-DSA parameters %s", params)
}

func IsPostQuantum(keyType keyPB.KeyType) bool {
	if keyData, ok := KeyInformation[keyType]; ok {
		return keyData.IsPostQuantum
	}
	return false
}

func GetCompatibleSigningAlgorithms(keyType keyPB.KeyType) []x509.SignatureAlgorithm {
	if keyData, ok := KeyInformation[keyType]; ok {
		return keyData.CompatibleSigningAlgorithms
	}
	return nil
}

func GenerateKeyPair(keyType keyPB.KeyType) (crypto.PublicKey, crypto.PrivateKey, error) {
	if keyDataEntry, ok := KeyInformation[keyType]; ok {
		return keyDataEntry.GenerateKey(rand.Reader)
	}
	return nil, nil, oops.In(helpers.ServiceName).Errorf("unsupported key type: %s", keyType.String())
}

var (
	initOnce sync.Once
	PQTypes  []keyPB.KeyType
)

func init() {
	initOnce.Do(initKeyData)
}

func initKeyData() {
	// init KeyInformation
	for keyType, keyAlgos := range PublicKeyTypes {
		for _, keyAlgo := range keyAlgos {
			if keyDataEntry, ok := KeyInformation[keyAlgo]; ok {
				keyDataEntry.PublicKeyAlgorithm = keyType
				switch keyType {
				case x509.RSA:
					keyDataEntry.CompatibleSigningAlgorithms = append(keyDataEntry.CompatibleSigningAlgorithms, RSASigningAlgorithms...)
					keyDataEntry.GenerateKey = func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
						return genericGenRSA(rand, keyDataEntry.BitSize)
					}
				case x509.ECDSA:
					keyDataEntry.CompatibleSigningAlgorithms = append(keyDataEntry.CompatibleSigningAlgorithms, ECDSASigningAlgorithms...)
					keyDataEntry.GenerateKey = func(rand io.Reader) (crypto.PublicKey, crypto.PrivateKey, error) {
						return genericGenECDSA(rand, keyDataEntry.Curve)
					}
				default:
					continue
				}
			}
		}
	}

	// init PQTypes
	for keyType, keyData := range KeyInformation {
		if keyData.IsPostQuantum {
			PQTypes = append(PQTypes, keyType)
		}
	}
}

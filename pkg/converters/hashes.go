package converters

import (
	stdCrypto "crypto"

	"github.com/otpki/iogo/crypto"
)

var HashNames = map[string]crypto.Hasher{
	stdCrypto.MD4.String():         stdCrypto.MD4,
	stdCrypto.MD5.String():         stdCrypto.MD5,
	stdCrypto.SHA1.String():        stdCrypto.SHA1,
	stdCrypto.SHA224.String():      stdCrypto.SHA224,
	stdCrypto.SHA256.String():      stdCrypto.SHA256,
	stdCrypto.SHA384.String():      stdCrypto.SHA384,
	stdCrypto.SHA512.String():      stdCrypto.SHA512,
	stdCrypto.MD5SHA1.String():     stdCrypto.MD5SHA1,
	stdCrypto.RIPEMD160.String():   stdCrypto.RIPEMD160,
	stdCrypto.SHA3_224.String():    stdCrypto.SHA3_224,
	stdCrypto.SHA3_256.String():    stdCrypto.SHA3_256,
	stdCrypto.SHA3_384.String():    stdCrypto.SHA3_384,
	stdCrypto.SHA3_512.String():    stdCrypto.SHA3_512,
	stdCrypto.SHA512_224.String():  stdCrypto.SHA512_224,
	stdCrypto.SHA512_256.String():  stdCrypto.SHA512_256,
	stdCrypto.BLAKE2s_256.String(): stdCrypto.BLAKE2s_256,
	stdCrypto.BLAKE2b_256.String(): stdCrypto.BLAKE2b_256,
	stdCrypto.BLAKE2b_384.String(): stdCrypto.BLAKE2b_384,
	stdCrypto.BLAKE2b_512.String(): stdCrypto.BLAKE2b_512,
	crypto.SHAKE128.String():       crypto.SHAKE128,
	crypto.SHAKE256.String():       crypto.SHAKE256,
}

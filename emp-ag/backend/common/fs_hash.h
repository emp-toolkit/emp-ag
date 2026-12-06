#ifndef EMP_AG_BACKEND_COMMON_FS_HASH_H__
#define EMP_AG_BACKEND_COMMON_FS_HASH_H__
//
// The hash behind emp-ag's check digests: the F_eq window folds and their
// commit-open, the EchoBC view digests, the sampleRandom coin commitments,
// the shared-zero / d-vector / MAC-view digests. Both parties compute and
// compare these, so they only have to agree. FsHash is emp::Hash, the hash
// emp-tool's build picks (CMake EMP_HASH_BACKEND), which also hashes the
// IOChannel Fiat-Shamir transcript.
//
// The MITCCRH garbling hash is AES-based and does not go through this alias.
//
#include "emp-tool/runtime/crypto/hash.h"
#include "emp-ag/backend/common/test_hooks.h"

EMP_AG_NAMESPACE_BEGIN

using FsHash = emp::Hash;

EMP_AG_NAMESPACE_END
#endif  // EMP_AG_BACKEND_COMMON_FS_HASH_H__

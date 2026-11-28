#ifndef EMP_AG_BACKEND_TRIPLE_AND_PREP_H__
#define EMP_AG_BACKEND_TRIPLE_AND_PREP_H__
//
// The function-dependent preprocessing of AND gates. For every AND gate (alpha, beta,
// gamma) of a chunk the garbling needs an aShare of lambda_alpha * lambda_beta under the
// session's global keys, from the aShares of the gate's input-wire masks: lambda_alpha of
// its first input and lambda_beta of its second. An AndPrep computes them. Per chunk of n
// AND gates the garbling (garble/passes/draw_beaver.h) calls validate(n) before it draws
// the chunk's output masks, writes each gate's input masks into inputs(n), and calls
// run(n, out).
//
// emp-ag has two: LeakyAndPrep (triple/leaky_and_prep.h: leaky AND triples merged by
// bucketing, then Beaver) and CutAndChoosePrep (triple/cut_and_choose_triples.h:
// cut-and-choose triples, then Beaver). A session can be given another through its
// constructor (AndPrepFactory, below). Whichever it is, the protocol alone is responsible
// for its products: the garbling's checks certify the garbled circuit against them, not
// the products themselves. So a protocol guarantees:
//   1. out[i] is lambda_alpha * lambda_beta of gate i, authenticated under the Deltas.
//   2. lambda_alpha never enters a position whose leakage the protocol does not remove
//      (above all, a leaky AND's hashed operand a), and lambda_beta at most one whose
//      leakage excludes it.
//   3. It uses fresh aShares, each once, and consumes no triple twice.
//   4. Before Beaver's x (and y) leave, the consistency check (check2) of every share
//      drawn since the last call is folded at a coin drawn after those shares, and at
//      nP > 2 every party has compared its view of that check with every peer. These
//      shares include the walk's output masks, which are drawn with their check2
//      deferred. The comparison is either its own flight (AShareSource::settle_check2) or
//      rides an agreement the protocol runs anyway: the protocol takes the view
//      (AShareSource::take_pending_check2) and puts it into an agreement that aborts
//      unless every party holds the same view. Taking the view clears it, so a view taken
//      and never agreed on goes unchecked, and nothing aborts. Every value the check
//      opened is checked against its MACs before run() returns. Beaver's finish() and,
//      after run(), the garbling assert that no view is left uncompared and no draw
//      unfolded (AShareSource::check2_pending).
//   5. The returned coin is held by every party, drawn in this call after everything its
//      checks depend on is fixed, and fresh per call. It may be predictable: a party
//      may know or steer it (the cut-and-choose protocol's is Fiat-Shamir at nP == 2).
//      The session uses it only to key the chunk's half-gate hash, whose keys are public
//      anyway and must only be fresh per chunk.
//   6. It sizes its own buckets or batches, under its own bound. Every coin such a bound
//      rests on (rotations, a cut, a sacrifice's pairing) is commit-then-open, drawn after
//      what it checks is fixed. A hash of the transcript will not do: the last party to
//      speak before it can try its own free choices offline and send the one whose coin
//      it likes.
//   7. Every COT behind a message it sends has passed its consistency check before that
//      message leaves (AShareSource::maybe_flush_cot_check), and so has every COT behind
//      the walk's masks before run() returns: the garbled rows the session sends next
//      carry each garbler's keys on those masks. After run() the garbling asserts that no
//      COT was drawn after the protocol's last check (AShareSource::cots_unchecked).
// Every party runs the same protocol with the same parameters, and calls it at the same
// points with the same n.
//
// The pieces emp-ag's two protocols are built from, which another protocol may call too.
// A change to any of them is noted in the changelog.
//   LeakyAnd (triple/laand.h)      The half-gate leaky ANDs: produce_rows() sends every
//       row in one flight and every s-bit in the next, with a caller's bytes (Carry) on
//       each; feq_commit() and finish_check() are the check (at nP == 2, an F_eq whose
//       commitment rides the caller's next flight, then the nonce flight). A b-reader
//       (RowB) gives b's MAC and key per candidate; b enters only the linear phi, so it
//       may be any aShare the parties hold, computed or stored, but never a hashed
//       operand. A window wider than ssp + 2 bits, and roots for the hash streams, are
//       options.
//   bucket_coin_commit / _open (common/bucket_coin.h)   The zero-flight two-party bucket
//       coin: its commitment rides the rows, its opening the s-bits. Every coin that
//       decides buckets, cuts or pairings is commit-then-open and drawn after what it
//       checks is fixed (guarantee 6 above); a transcript hash is not enough.
//   merge_combine (triple/merge.h)  Folds buckets into row 0 given each member's row and
//       index and its opened difference.
//   TripleBank (below)              Random triples served in order; the cut-and-choose
//       bank is one (triple/cut_and_choose_triples.h), and a protocol that keeps one
//       exposes it (AndPrep::triples()), so the session's other users of triples, such as
//       share evaluation (triple/share_eval.h), draw from the same bank.
//   Beaver (triple/beaver.h)        begin(), open() (x, and y, in one flight; with
//       PairwiseOpenCheck the tags ride it), finish().
//   PairwiseOpenCheck / SymmetricOpenCheck (ashare/open_check.h)   The MAC checks of
//       opened bits.
//   uniform_index (common/uniform_index.h), the window fold and row packing
//       (common/laand_window.h), F_eq (common/feq.h), add_public_one (ashare/share.h).
//
#include "emp-ag/backend/ashare/open_check.h"   // OpenCheckKind
#include "emp-ag/backend/ashare/source.h"       // AShareSource
#include "emp-ag/backend/ashare/share.h"        // AShareBundleVec
#include "emp-ag/backend/common/netmp.h"
#include "emp-tool/runtime/core/block.h"
#include "emp-tool/runtime/crypto/ro.h"
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>
#include "emp-ag/backend/common/test_hooks.h"

EMP_AG_NAMESPACE_BEGIN

// What a protocol gets from its session, once, after setup.
template <int nP>
struct AndPrepContext {
  NetIOMP<nP> *io = nullptr;
  NetIOMPGroup<nP> *grp = nullptr;   // the session's lanes (mesh(0) == io), or null
  ThreadPool *pool = nullptr;
  int party = 0;
  int ssp = 40;
  block session_id = zero_block;
  AShareSource<nP> *abit = nullptr;  // the session's aShares (fresh per draw)
  // The open checker the session's options choose, which a protocol that checks its
  // openings runs: the session binds the choice into its id.
  OpenCheckKind open_check = kBuildOpenCheck;
};

// Where the walk writes AND gate i's input masks, alpha (the gate's first input) and beta
// (its second): this party's share bits, and either its MACs and keys per peer (share.h)
// or their SPDZ collapse mu = x * Delta ^ XOR_p (MAC_p ^ KEY_p), as the protocol asks. The
// walk skips a null pointer.
template <int nP>
struct AndInputs {
  unsigned char *alpha_bit = nullptr, *beta_bit = nullptr;
  block *alpha_mac[nP + 1] = {}, *alpha_key[nP + 1] = {};
  block *beta_mac[nP + 1] = {}, *beta_key[nP + 1] = {};
  block *alpha_mu = nullptr, *beta_mu = nullptr;
};

// Authenticated random AND triples (a, b, c = a AND b) under the session's global keys,
// each served once and in order: take(n, mac, key) writes n of them into mac[p] and
// key[p] for every peer p, resized to 3n: a at [0, n), b at [n, 2n), c at [2n, 3n), this
// party's share in bit 0 of its MACs (share.h). Every party calls take() at the same
// points with the same n. A bank checks its triples before it serves them.
template <int nP>
class TripleBank {
public:
  virtual ~TripleBank() = default;
  virtual void take(int64_t n, BlockVec mac[nP + 1], BlockVec key[nP + 1]) = 0;
};

template <int nP>
class AndPrep {
public:
  virtual ~AndPrep() = default;
  // Aborts unless a chunk of n AND gates can be served.
  virtual void validate(int64_t n) = 0;
  // The buffers for n gates' input masks, owned by the protocol and valid until run().
  virtual AndInputs<nP> inputs(int64_t n) = 0;
  // out[i] = lambda_alpha_i * lambda_beta_i for the n gates written into inputs(n).
  // Returns the call's coin; a caller derives from it under a domain of its own.
  virtual block run(int64_t n, AShareBundleVec<nP> &out) = 0;
  // The protocol's bank of random triples, if it keeps one; run() takes from it too.
  virtual TripleBank<nP> *triples() { return nullptr; }
};

// How a session builds its protocol for the AND gates, after setup. `id` names the
// protocol and its parameters: a session binds the id into its session id before setup
// (garble/protocol.h), so parties that chose differently fail setup. Every protocol has
// one. The leaky ANDs (LeakyAndPrep), the default, have kLeakyAndPrepId, which leaves the
// session id as it is. A factory with neither id nor protocol asks for the default.
//
// `draws` states the protocol's share draws for a session's COT plan
// (AGMPCSession::planned_cots): the length of each draw from the session's pool
// (AShareSource::compute or compute_deferred), in order, when a fresh protocol's only
// call is run(n) at statistical security ssp. A session runs a protocol without it, but
// cannot plan for one.
template <int nP>
struct AndPrepFactory {
  std::string id;
  std::function<std::unique_ptr<AndPrep<nP>>(const AndPrepContext<nP> &)> make;
  std::function<std::vector<int64_t>(int64_t n, int ssp)> draws;
};

inline constexpr std::string_view kLeakyAndPrepId = "emp-ag:leaky-and";

// A supplied protocol needs an id, and an id needs a protocol: either alone is a mistake,
// not a request for the default.
template <int nP>
inline void validate_and_prep_factory(const AndPrepFactory<nP> &f) {
  if (!f.make) {
    expecting(f.id.empty(), "AND-gate protocol: an id without a protocol");
    return;
  }
  expecting(!f.id.empty(), "AND-gate protocol: a supplied protocol needs an id");
}

// The session id under the protocol `id` names: unchanged for the leaky ANDs.
inline block bind_and_prep(block session_id, const std::string &id) {
  expecting(!id.empty(), "AND-gate protocol: an empty id");
  if (id == kLeakyAndPrepId) return session_id;
  return RO("emp-ag:and-prep", session_id).absorb(std::string_view(id)).squeeze_block();
}

EMP_AG_NAMESPACE_END
#endif  // EMP_AG_BACKEND_TRIPLE_AND_PREP_H__

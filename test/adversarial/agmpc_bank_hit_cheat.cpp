// Adversarial: the COT check on a call served from the cut-and-choose triple bank.
//
// The session's first AND gate fills the bank (cnc=<batch>, one lane); the second reveal's
// chain of AND gates is then served from the bank alone, a call that draws no COTs of its
// own. Its output masks come from one draw of more than one SoftSpoken chunk, so the draw
// sends fresh corrections. tamper_draw=<k> names that draw: party 1 complements the first
// correction it sends party 2 there, which makes every COT of that chunk inconsistent and
// the keys party 2 holds on those masks wrong (and the two ends' transcripts differ, which
// the check catches too). Every AND gate of the chain but the last feeds the next, so
// Beaver's x opens those masks.
//
// The call must run the COT check before Beaver's x and the garbled rows, so party 2 aborts
// there ("SoftSpoken subspace VOLE check failed"). Without that check, the open check of x
// (at nP == 2) or the share-consistency tags (at nP > 2) fail first, and the regex tells
// the two apart. The first reveal prints "bank filled", which the regex requires before
// the abort: a tamper aimed at an earlier draw aborts before it, and one aimed past the
// chain's draw tampers with nothing and reaches the BAD line. The bank must hold the
// chain's triples (cnc > kChain), or the chain's call would refill and abort in the
// refill's own check.
//
// With the share argument the same holds in share mode (nP == 2): one AND layer on two
// random shares fills the bank, then a fresh draw of 2 kChain random shares (the one
// tamper_draw names) feeds one layer of kChain AND gates that the bank serves alone. The
// layer must run the COT check before its x and y; without it, the layer's tag check
// fails first ("share evaluation: MAC tag mismatch"). At nP > 2 the draw's own
// share-consistency check would catch the tamper before any layer runs.
//
// expecting() prints and exits nonzero, so the test is ctest-gated with the
// PASS_REGULAR_EXPRESSION of its abort (test/adversarial/CMakeLists.txt).
#include "emp-tool/emp-tool.h"
#include "emp-ag/emp-ag.h"
#include "../test_options.h"
#include <cstdint>
#include <iostream>
using namespace std;
using namespace emp;

#ifndef CHEAT_NP
#define CHEAT_NP 2
#endif
const static int nP = CHEAT_NP;
static_assert(ag::kTestHooks, "a fault-injection test needs a hooks build (EMP_AG_TEST_HOOKS)");

// More AND gates than one SoftSpoken chunk has COTs, so their masks need a fresh chunk
// whatever a checked chunk left over.
constexpr int kChain = 20000;
static_assert(kChain > ag::SoftSpokenCot::kChunkOTs, "the chain's draw must start a fresh chunk");

// n AND gates in one layer, gate i on inputs 2i and 2i + 1; every gate is an output.
static circuit::BooleanProgram and_layer(uint32_t n) {
  circuit::BooleanProgram p;
  p.num_inputs = 2 * n;
  p.num_wires = 3 * n;
  for (uint32_t i = 0; i < n; ++i) {
    circuit::Gate g;
    g.op = circuit::Op::And;
    g.in0 = 2 * i;
    g.in1 = 2 * i + 1;
    g.out = 2 * n + i;
    p.gates.push_back(g);
    p.outputs.push_back(2 * n + i);
  }
  return p;
}

int main(int argc, char **argv) {
  const int party = parse_party(argv, nP);
  if (party > nP) return 0;
  const TestArgs args(argc, argv, {"share", TEST_OPTION_ARGS});
  expecting(test_options(args).cut_and_choose_batch > kChain,
            "agmpc_bank_hit_cheat: the bank must hold the chain's triples (cnc > kChain)");
  ThreadPool pool(ag::default_pool_size(nP));
  AGMPCSession<nP> sess(party, peer_port(), nullptr, &pool, test_options(args), 40,
                        /*lanes=*/1);
  using Bit = Bit_T<typename AGMPCSession<nP>::ctx_t>;

  if (args.has("share")) {
    expecting(nP == 2, "agmpc_bank_hit_cheat: share mode runs at nP = 2");
    (void)sess.share_reveal(sess.share_evaluate(and_layer(1), sess.share_random(2)), PUBLIC);
    cout << "agmpc_bank_hit_cheat[np=" << nP << ",party=" << party << "]: bank filled" << endl;
    const auto r = sess.share_random(2 * (int64_t)kChain);
    (void)sess.share_reveal(sess.share_evaluate(and_layer(kChain), r), PUBLIC);
    cout << "agmpc_bank_hit_cheat[np=" << nP << ",party=" << party
         << "]: BAD! inconsistent COTs NOT detected before the bank-served layer" << endl;
    return 1;
  }

  auto a = sess.input<Bit>(1, party == 1);
  auto b = sess.input<Bit>(2, party == 2);
  (void)sess.reveal(a & b, PUBLIC);   // the bank's first batch
  cout << "agmpc_bank_hit_cheat[np=" << nP << ",party=" << party << "]: bank filled" << endl;

  Bit acc = a;
  for (int i = 0; i < kChain; ++i) acc = (acc ^ a) & b;
  (void)sess.reveal(acc, PUBLIC);

  cout << "agmpc_bank_hit_cheat[np=" << nP << ",party=" << party
       << "]: BAD! inconsistent COTs NOT detected before the bank-hit call" << endl;
  return 1;
}

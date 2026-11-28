// Adversarial: the aShare consistency checks (check1, check2) at nP >= 3.
//
// Built with the test-only hooks in backend/ashare/ (ashare_gen.h and the mints):
//   split_choice -- party 2 holds different bits toward party 3 than toward
//     everyone else, so its shares disagree across peers while every MAC stays valid.
//     Party 3's check of party 2's tag aborts at the input draw.
//   flip_bw -- party 2 sends party 3 a different consistency value bw than it
//     sends everyone else. Party 3's check of party 2's tag aborts at the input draw.
//   two_world (with split_choice) -- party 2 sends each peer the bw its bits
//     toward that peer give, and opens each input mask to its owner with the bit it holds
//     toward that owner. Every tag and every MAC check passes, so without the agreement on
//     the views two honest parties would reveal different outputs.
//   split_delta -- party 2's global key toward party 3 differs from the one
//     toward everyone else; check1 on the first draw aborts ("cheat check1").
// With the and argument the circuit has one AND, so the call of the AND gates' protocol
// compares the views on its leaky-AND check's commitment flight, before Beaver's x;
// split_draw=0 then splits only the first input's draw, which keeps the triples
// consistent, and that comparison aborts ("cheat aShare: parties saw different
// consistency values"). With the bank argument and cut-and-choose triples (cnc=<batch>),
// a first AND fills the bank and a third input's draw is the split one (split_draw names
// it); the next AND gates are served from the bank alone, and their call must compare the
// views before x and y leave: the same abort, where comparing them only after x, in the
// symmetric open check, would abort with "open check: parties saw different values
// opened without an echo".
// Otherwise the circuit is PURE-LINEAR (c = a ^ b), so no triple is generated and no open
// check runs: the consistency views are still pending at the reveal, where settle_check2()
// must agree on them, so every honest party aborts with "cheat aShare" there or at the tag
// check. No fault here touches anything the other checks see (the COTs are valid, the
// input Lambda echo agrees, and there is no AND for the c_gamma MACCheck), so reaching the
// end of main() means it went undetected.
//
// expecting() prints and exits nonzero, so each variant is ctest-gated with the
// PASS_REGULAR_EXPRESSION of its abort (test/adversarial/CMakeLists.txt): it PASSES iff
// that abort fires.
#include "emp-tool/emp-tool.h"
#include "emp-ag/emp-ag.h"
#include "../test_options.h"
using namespace std;
using namespace emp;
#ifndef CONSISTENCY_NP
#define CONSISTENCY_NP 3
#endif
const static int nP = CONSISTENCY_NP;
static_assert(ag::kTestHooks, "a fault-injection test needs a hooks build (EMP_AG_TEST_HOOKS)");
int main(int argc, char **argv) {
  int party = parse_party(argv, nP);
  if (party > nP) return 0;
  ThreadPool pool(ag::default_pool_size(nP));
  const TestArgs args(argc, argv, {"and", "bank", TEST_OPTION_ARGS});
  AGMPCSession<nP> sess(party, peer_port(), nullptr, &pool, test_options(args));
  using U32 = UInt_T<typename AGMPCSession<nP>::ctx_t, 32>;
  auto a = sess.input<U32>(1, party == 1 ? 0xa5c3f00du : 0);
  auto b = sess.input<U32>(2, party == 2 ? 0x1234abcdu : 0);
  if (args.has("bank")) {
    (void)sess.reveal(a & b, PUBLIC);   // fills the bank
    auto c = sess.input<U32>(1, party == 1 ? 0x0f1e2d3cu : 0);
    (void)sess.reveal(c & a, PUBLIC);   // served from the bank; aborts by here
  } else {
    // and: one call of the AND gates' protocol, which compares the views before x;
    // otherwise pure-linear: no triples, no open check.
    auto c = args.has("and") ? (a & b) : (a ^ b);
    (void)sess.reveal(c, PUBLIC);   // aborts by here (settle_check2 before the reveal)
  }
  cout << "agmpc_share_consistency[np=" << nP << ",party=" << party
       << "]: BAD! inconsistent shares NOT detected" << endl;
  return 1;
}

// The pairwise open check (ashare/open_check.h, PairwiseOpenCheck) on its own, with no
// channel: both parties run in one process, each tag is handed to the verifier, and the
// verifier compares it with the hash of its own keys and the bits it received
// (check_result(peer_tags)).
//
//   - Honest openings pass, in both directions, at sizes on both sides of a range's end
//     and in calls of several runs. A tag does not depend on how a run's ranges are split
//     among lanes, nor on the size of the pool add() runs on; it does depend on the
//     purpose and on how many calls came before.
//   - One flipped bit aborts. A flipped bit whose MAC is moved by a wrong guess of the
//     verifier's Delta aborts; moved by the right Delta it passes, so the abort is the
//     guess's.
//   - Two values whose MACs the opener chose so that their terms would cancel in a sum of
//     per-value terms (equal MACs, or MACs that differ by the XOR of two position
//     constants), both bits flipped, abort.
//   - A lane that starts inside a range, goes backwards or stops inside a range is
//     refused; so is a range recorded twice or not at all.
//
// Every verification runs in a child process: a failed check ends its process.
#include "emp-ag/backend/ashare/open_check.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>
using namespace emp;
using namespace emp::ag;

using Check = PairwiseOpenCheck<2>;
constexpr int64_t R = Check::kRange;
constexpr const char *kPurpose = "emp-ag:test:open-check";
constexpr const char *kFail = "open-check test: tag mismatch";
constexpr const char *kOrder = "a lane must record whole ranges";
constexpr const char *kOnce = "not recorded exactly once";
static block session_id() { return makeBlock(0x6f70656e, 0x636865636b); }
static bool same_block(const block &a, const block &b) {
  return std::memcmp(&a, &b, sizeof(block)) == 0;
}

// ---- child processes ----

struct ChildResult {
  int status = -1;
  std::string err;
};
template <class Body>
static ChildResult in_child(Body &&body) {
  int fd[2];
  expecting(pipe(fd) == 0, "open_check_test: pipe");
  std::fflush(nullptr);
  const pid_t child = fork();
  expecting(child >= 0, "open_check_test: fork");
  if (child == 0) {
    close(fd[0]);
    dup2(fd[1], 2);
    close(fd[1]);
    alarm(60);   // a run that hangs ends as a failure
    const int rc = body();
    std::fflush(nullptr);
    std::_Exit(rc);
  }
  close(fd[1]);
  ChildResult res;
  char buf[512];
  for (ssize_t n; (n = read(fd[0], buf, sizeof(buf))) > 0;) res.err.append(buf, (size_t)n);
  close(fd[0]);
  int status = 0;
  expecting(waitpid(child, &status, 0) == child, "open_check_test: waitpid");
  if (WIFEXITED(status)) res.status = WEXITSTATUS(status);
  return res;
}

static bool report(const std::string &what, bool ok) {
  std::printf("  %-70s %s\n", what.c_str(), ok ? "ok" : "WRONG");
  return ok;
}
static bool passes(const std::string &what, const ChildResult &r) {
  const bool ok = r.status == 0;
  if (!ok) std::printf("    status %d: %s\n", r.status, r.err.c_str());
  return report(what, ok);
}
static bool aborts(const std::string &what, const ChildResult &r, const char *message) {
  const bool ok = r.status == 1 && r.err.find(message) != std::string::npos;
  if (!ok) std::printf("    status %d: %s\n", r.status, r.err.c_str());
  return report(what, ok);
}

// ---- the dealt values ----

// Values both parties open to each other, in runs. Party p holds, per value, its bit, its
// MAC on it under the peer's Delta and its key on the peer's bit.
struct Values {
  block delta[3];
  std::vector<int64_t> len;   // the runs, in order
  int64_t n = 0;
  std::vector<unsigned char> bit[3];
  BlockVec mac[3], key[3];
};

static Values deal(uint64_t seed, const std::vector<int64_t> &runs) {
  const block s = makeBlock(0x76616c, seed);
  PRG prg(&s);
  Values v;
  prg.random_block(v.delta + 1, 2);
  v.delta[0] = zero_block;
  v.delta[1] = _mm_andnot_si128(bit1_mask, v.delta[1] | bit0_mask);
  v.delta[2] = v.delta[2] | bit0_mask | bit1_mask;
  v.len = runs;
  for (const int64_t len : runs) v.n += len;
  for (int p = 1; p <= 2; ++p) {
    v.bit[p].resize((size_t)v.n);
    v.mac[p].resize((size_t)v.n);
    v.key[p].resize((size_t)v.n);
  }
  for (int64_t i = 0; i < v.n; ++i) {
    block rnd[3];
    prg.random_block(rnd + 1, 2);
    bool x[3];
    prg.random_bool(x + 1, 2);
    for (int p = 1; p <= 2; ++p) {
      v.key[p][(size_t)i] = _mm_andnot_si128(bit0_mask, rnd[p]);
      v.bit[p][(size_t)i] = x[p];
    }
    for (int p = 1; p <= 2; ++p) {
      const int q = 3 - p;
      v.mac[p][(size_t)i] = v.key[q][(size_t)i] ^ (select_mask[v.bit[p][(size_t)i]] & v.delta[q]);
    }
  }
  return v;
}

// Make value j of the opener's equal to `mac`, keeping the opening consistent: the
// verifier's key on it follows.
static void set_mac(Values &v, int opener, int64_t j, const block &mac) {
  v.mac[opener][(size_t)j] = mac;
  const int q = 3 - opener;
  v.key[q][(size_t)j] = mac ^ (select_mask[v.bit[opener][(size_t)j]] & v.delta[q]);
}

// ---- recording the values ----

// How a run's ranges are split among lanes: `per_lane` ranges per lane (0: one lane for
// the whole run).
struct Split {
  const char *name;
  int64_t per_lane;
};
static const Split kSplits[] = {
    {"one lane", 0}, {"a lane per range", 1}, {"three ranges a lane", 3}};

static std::vector<Check::Run> begin_runs(Check &c, const Values &v) {
  std::vector<Check::Run> runs;
  for (const int64_t len : v.len) runs.push_back(c.begin(len));
  return runs;
}

// put(lane, k, i) for value k of each run, i its index over all runs.
template <class Put>
static void feed(Check &c, const Values &v, const std::vector<Check::Run> &runs, const Split &s,
                 Put &&put) {
  int64_t base = 0;
  for (size_t r = 0; r < runs.size(); ++r) {
    const int64_t n = v.len[r], width = s.per_lane == 0 ? n : s.per_lane * R;
    for (int64_t lo = 0; lo < n; lo += width) {
      auto lane = c.lane(runs[r]);
      for (int64_t k = lo; k < std::min(lo + width, n); ++k) put(lane, k, base + k);
      c.merge(lane);
    }
    base += n;
  }
}

// What one opener sends: its bits and its MACs (an honest opener's, or changed).
struct Opening {
  std::vector<unsigned char> bit;
  BlockVec mac;
};
static Opening honest(const Values &v, int opener) { return {v.bit[opener], v.mac[opener]}; }

// The opener's tag on what it sends.
static block tag_of(const Values &v, int opener, const Opening &o, const Split &s,
                    const char *purpose = kPurpose) {
  ThreadPool pool(2);
  Check c(nullptr, &pool, opener, v.delta[opener], session_id(), nullptr, nullptr, purpose, kFail);
  const auto runs = begin_runs(c, v);
  feed(c, v, runs, s, [&](auto &lane, int64_t k, int64_t i) {
    lane.sent(3 - opener, k, o.mac[(size_t)i]);
  });
  return c.tag(3 - opener);
}

// The verifier's check of what the opener sent: returns 0, or ends the process.
static int verify(const Values &v, int opener, const Opening &o, const Split &s = kSplits[0]) {
  const int verifier = 3 - opener;
  block tags[3] = {};
  tags[opener] = tag_of(v, opener, o, s);
  ThreadPool pool(2);
  Check c(nullptr, &pool, verifier, v.delta[verifier], session_id(), nullptr, nullptr, kPurpose,
          kFail);
  const auto runs = begin_runs(c, v);
  feed(c, v, runs, s, [&](auto &lane, int64_t k, int64_t i) {
    lane.expected(opener, k, v.key[verifier][(size_t)i], o.bit[(size_t)i]);
  });
  c.check_result(tags);
  return 0;
}

// ---- the cases ----

static const std::vector<std::vector<int64_t>> kShapes = {
    {1}, {R - 1}, {R}, {R + 1}, {700, 2000, 1, 3000}, {5000, 4096},
};

static bool honest_openings() {
  bool ok = true;
  uint64_t seed = 1;
  for (const auto &shape : kShapes) {
    const Values v = deal(seed++, shape);
    std::string name = "honest, runs";
    for (const int64_t len : shape) name += " " + std::to_string(len);
    for (int opener = 1; opener <= 2; ++opener) {
      const Opening o = honest(v, opener);
      const block want = tag_of(v, opener, o, kSplits[0]);
      bool same = true;
      for (const Split &s : kSplits) same = same && same_block(tag_of(v, opener, o, s), want);
      // add() on pools of several sizes, one run per call to add().
      for (const int threads : {1, 2, 3, 8}) {
        ThreadPool pool(threads);
        Check c(nullptr, &pool, opener, v.delta[opener], session_id(), nullptr, nullptr, kPurpose,
                kFail);
        int64_t base = 0;
        for (const int64_t len : v.len) {
          const unsigned char *bits[3] = {nullptr, v.bit[1].data() + base, v.bit[2].data() + base};
          c.add(len, bits, [&](int, int64_t k) { return v.mac[opener][(size_t)(base + k)]; },
                [&](int, int64_t k) { return v.key[opener][(size_t)(base + k)]; });
          base += len;
        }
        same = same && same_block(c.tag(3 - opener), want);
      }
      ok = report(name + ", party " + std::to_string(opener) + " opens: one tag for every split",
                  same) && ok;
      for (const Split &s : kSplits)
        ok = passes(name + ", party " + std::to_string(opener) + " opens, " + s.name,
                    in_child([&] { return verify(v, opener, o, s); })) && ok;
    }
  }
  return ok;
}

// Both parties open to each other through add(), call after call: every call passes, and
// a call's tags differ from the previous call's on the same values.
static bool calls_and_purpose() {
  const Values v = deal(50, {1500});
  const block first = tag_of(v, 1, honest(v, 1), kSplits[0]);
  const block other = tag_of(v, 1, honest(v, 1), kSplits[0], "emp-ag:test:open-check:other");
  bool ok = report("another purpose: another tag", !same_block(first, other));
  ok = passes("three calls in both directions", in_child([&] {
    ThreadPool pool(3);
    Check c1(nullptr, &pool, 1, v.delta[1], session_id(), nullptr, nullptr, kPurpose, kFail);
    Check c2(nullptr, &pool, 2, v.delta[2], session_id(), nullptr, nullptr, kPurpose, kFail);
    const unsigned char *bits[3] = {nullptr, v.bit[1].data(), v.bit[2].data()};
    block last = zero_block;
    for (int call = 0; call < 3; ++call) {
      c1.add(v.n, bits, [&](int, int64_t k) { return v.mac[1][(size_t)k]; },
             [&](int, int64_t k) { return v.key[1][(size_t)k]; });
      c2.add(v.n, bits, [&](int, int64_t k) { return v.mac[2][(size_t)k]; },
             [&](int, int64_t k) { return v.key[2][(size_t)k]; });
      const block tags1[3] = {zero_block, zero_block, c2.tag(1)};
      const block tags2[3] = {zero_block, c1.tag(2), zero_block};
      expecting(call == 0 || !same_block(tags2[1], last), "open-check test: a call's tag repeats");
      last = tags2[1];
      c1.check_result(tags1);
      c2.check_result(tags2);
    }
    return 0;
  })) && ok;
  return ok;
}

static bool flips() {
  bool ok = true;
  const Values v = deal(60, {700, 2000});
  for (int opener = 1; opener <= 2; ++opener) {
    const std::string who = "party " + std::to_string(opener) + " opens: ";
    for (const int64_t j : {(int64_t)0, (int64_t)R, (int64_t)2699}) {
      Opening o = honest(v, opener);
      o.bit[(size_t)j] ^= 1;
      ok = aborts(who + "value " + std::to_string(j) + " flipped",
                  in_child([&] { return verify(v, opener, o, kSplits[1]); }), kFail) && ok;
      // The MAC moved by a guess of the verifier's Delta: a wrong one aborts, the right
      // one passes.
      const block wrong = v.delta[3 - opener] ^ makeBlock(0, 4);
      Opening g = o;
      g.mac[(size_t)j] = g.mac[(size_t)j] ^ wrong;
      ok = aborts(who + "value " + std::to_string(j) + " flipped, MAC moved by a wrong Delta",
                  in_child([&] { return verify(v, opener, g, kSplits[1]); }), kFail) && ok;
      Opening r = o;
      r.mac[(size_t)j] = r.mac[(size_t)j] ^ v.delta[3 - opener];
      ok = passes(who + "value " + std::to_string(j) + " flipped, MAC moved by the right Delta",
                  in_child([&] { return verify(v, opener, r, kSplits[1]); })) && ok;
    }
  }
  return ok;
}

// The opener chooses two of its MACs so that their terms would cancel in a sum of
// per-value terms, and flips both bits.
static bool chosen_macs() {
  bool ok = true;
  for (int opener = 1; opener <= 2; ++opener) {
    const std::string who = "party " + std::to_string(opener) + " opens: ";
    const int64_t i = 3, j = R + 7;   // in different ranges of one run
    Values eq = deal(70, {2 * R});
    set_mac(eq, opener, j, eq.mac[opener][(size_t)i]);
    Values tw = deal(71, {2 * R});
    set_mac(tw, opener, j,
            tw.mac[opener][(size_t)i] ^ makeBlock((uint64_t)i, 0) ^ makeBlock((uint64_t)j, 0));
    const std::pair<const char *, const Values *> cases[] = {
        {"equal MACs", &eq}, {"MACs apart by two position constants", &tw}};
    for (const auto &[name, vals] : cases) {
      const Values &v = *vals;
      ok = passes(who + name + ", honest",
                  in_child([&] { return verify(v, opener, honest(v, opener)); })) && ok;
      Opening o = honest(v, opener);
      o.bit[(size_t)i] ^= 1;
      o.bit[(size_t)j] ^= 1;
      ok = aborts(who + name + ", both bits flipped",
                  in_child([&] { return verify(v, opener, o, kSplits[1]); }), kFail) && ok;
    }
  }
  return ok;
}

// Lanes that break the rules, and ranges recorded twice or not at all.
static bool misuse() {
  const Values v = deal(80, {3 * R});
  auto with_checker = [&](auto &&f) {
    return in_child([&] {
      ThreadPool pool(2);
      Check c(nullptr, &pool, 1, v.delta[1], session_id(), nullptr, nullptr, kPurpose, kFail);
      const Check::Run run = c.begin(3 * R);
      f(c, run);
      return 0;
    });
  };
  auto rec = [&](Check &c, const Check::Run &run, int64_t lo, int64_t hi, bool backward = false) {
    auto lane = c.lane(run);
    for (int64_t t = lo; t < hi; ++t) {
      const int64_t k = backward ? hi - 1 - (t - lo) : t;
      lane.sent(2, k, v.mac[1][(size_t)k]);
    }
    c.merge(lane);
  };
  bool ok = true;
  ok = aborts("a lane starting inside a range",
              with_checker([&](Check &c, const Check::Run &run) { rec(c, run, 1, R + 1); }),
              kOrder) && ok;
  ok = aborts("a lane going backwards",
              with_checker([&](Check &c, const Check::Run &run) { rec(c, run, 0, R, true); }),
              kOrder) && ok;
  ok = aborts("a lane stopping inside a range",
              with_checker([&](Check &c, const Check::Run &run) { rec(c, run, 0, R / 2); }),
              kOrder) && ok;
  ok = aborts("a range recorded twice", with_checker([&](Check &c, const Check::Run &run) {
                rec(c, run, 0, 2 * R);
                rec(c, run, R, 2 * R);
              }), kOnce) && ok;
  ok = aborts("a range never recorded", with_checker([&](Check &c, const Check::Run &run) {
                rec(c, run, 0, R);
                rec(c, run, 2 * R, 3 * R);
                (void)c.tag(2);
              }), kOnce) && ok;
  return ok;
}

int main() {
  std::printf("pairwise open check, ranges of %lld values\n", (long long)R);
  bool ok = honest_openings();
  ok = calls_and_purpose() && ok;
  ok = flips() && ok;
  ok = chosen_macs() && ok;
  ok = misuse() && ok;
  std::printf("%s\n", ok ? "GOOD" : "FAILED");
  return ok ? 0 : 1;
}
